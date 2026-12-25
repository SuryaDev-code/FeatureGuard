"""Application service for OpenAPI contract inspection, drafts, and human review (M20.7A).

Reuses existing M20 parser/normalizer/synthesizer and workspace persistence APIs.
Never executes candidate code, never performs network requests, never auto-approves
drafts, and never mutates requirements, bindings, runs, or M4 verdicts.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from featureguard.contracts import (
    CONTRACT_SCHEMA_VERSION,
    ContractLimits,
    DraftGenerationLimits,
    DraftSynthesisResult,
    OpenAPIContract,
    OpenAPIParseError,
    deserialize_contract,
    normalize_openapi_document,
    parse_openapi_document,
    serialize_contract,
    synthesize_contract_drafts,
)
from featureguard.contracts.import_bundle import (
    CONTRACT_IMPORT_SCHEMA_VERSION,
    ApprovedContractImportBundle,
    ContractImportStalenessResult,
    ContractImportStalenessStatus,
    build_import_bundle,
    deserialize_import_bundle,
    serialize_import_bundle,
)
from featureguard.contracts.review import (
    CONTRACT_REVIEW_SCHEMA_VERSION,
    ContractDraftReviewRecord,
    compute_draft_set_sha256,
    deserialize_review_record,
    export_review_template as _build_review_template,
    serialize_review_record,
    validate_review_decisions,
)
from featureguard.project import (
    ArtifactCategory,
    ArtifactInfo,
    ProjectError,
    ProjectNotFoundError,
    artifact_exists,
    list_artifacts,
    load_artifact,
    open_project,
    save_artifact,
    write_atomic_json_file,
)
from featureguard.services.errors import (
    ServiceApprovalError,
    ServiceNotFoundError,
    ServiceValidationError,
)


class ContractService:
    """Framework-agnostic service for local OpenAPI contract intelligence and review."""

    def _open_handle(self, project_root: str | Path) -> Any:
        try:
            return open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def inspect_file(
        self,
        file_path: str | Path,
        *,
        format_hint: str | None = None,
        limits: ContractLimits | None = None,
    ) -> OpenAPIContract:
        """Read, strictly parse, and normalize a local OpenAPI 3.0/3.1 document offline."""
        active_limits = limits or ContractLimits()
        path = Path(file_path)
        if not path.is_file():
            raise ServiceNotFoundError(f"OpenAPI document not found: {path.name!r}.")
        try:
            size = path.stat().st_size
            if size > active_limits.max_document_bytes:
                raise ServiceValidationError(
                    f"OpenAPI document exceeds max_document_bytes ({active_limits.max_document_bytes})."
                )
            raw_bytes = path.read_bytes()
        except OSError as exc:
            raise ServiceValidationError(
                f"Cannot read OpenAPI document ({type(exc).__name__})."
            ) from exc

        try:
            parsed = parse_openapi_document(raw_bytes, source_format=format_hint, limits=active_limits)
            return normalize_openapi_document(parsed, limits=active_limits)
        except (OpenAPIParseError, ValueError) as exc:
            raise ServiceValidationError(f"Invalid OpenAPI document: {exc}") from exc

    def save_contract(
        self,
        project_root: str | Path,
        contract: OpenAPIContract,
        *,
        name: str,
        overwrite: bool = False,
    ) -> Path:
        """Persist a normalized ``OpenAPIContract`` in ``artifacts/``."""
        handle = self._open_handle(project_root)
        try:
            return save_artifact(
                handle.root_path,
                ArtifactCategory.ARTIFACTS,
                name,
                serialize_contract(contract),
                schema_version=CONTRACT_SCHEMA_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def list_contracts(self, project_root: str | Path) -> tuple[ArtifactInfo, ...]:
        """List persisted artifacts in ``artifacts/`` (contract inspection is read-only)."""
        handle = self._open_handle(project_root)
        try:
            return list_artifacts(handle.root_path, ArtifactCategory.ARTIFACTS)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def load_contract(self, project_root: str | Path, name: str) -> OpenAPIContract:
        """Load and strictly validate a persisted ``OpenAPIContract``."""
        handle = self._open_handle(project_root)
        if not artifact_exists(handle.root_path, ArtifactCategory.ARTIFACTS, name):
            raise ServiceNotFoundError(f"Contract artifact {name!r} not found in project.")
        try:
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.ARTIFACTS,
                name,
                expected_schema_version=CONTRACT_SCHEMA_VERSION,
            )
            return deserialize_contract(payload)
        except (ProjectError, ValueError) as exc:
            raise ServiceValidationError(f"Invalid persisted contract {name!r}: {exc}") from exc

    def generate_and_save_drafts(
        self,
        project_root: str | Path,
        contract_name: str,
        *,
        draft_set_name: str,
        limits: DraftGenerationLimits | None = None,
        overwrite: bool = False,
    ) -> tuple[DraftSynthesisResult, Path]:
        """Synthesize unapproved drafts from a persisted contract and save to ``artifacts/``."""
        handle = self._open_handle(project_root)
        contract = self.load_contract(handle.root_path, contract_name)
        result = synthesize_contract_drafts(contract, limits=limits)
        try:
            saved = save_artifact(
                handle.root_path,
                ArtifactCategory.ARTIFACTS,
                draft_set_name,
                result.to_dict(),
                schema_version=CONTRACT_SCHEMA_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return result, saved

    def load_draft_set(self, project_root: str | Path, draft_set_name: str) -> dict[str, Any]:
        """Load a persisted draft-set payload from ``artifacts/``."""
        handle = self._open_handle(project_root)
        if not artifact_exists(handle.root_path, ArtifactCategory.ARTIFACTS, draft_set_name):
            raise ServiceNotFoundError(f"Draft set {draft_set_name!r} not found in project.")
        try:
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.ARTIFACTS,
                draft_set_name,
                expected_schema_version=CONTRACT_SCHEMA_VERSION,
            )
        except ProjectError as exc:
            raise ServiceValidationError(f"Invalid draft set {draft_set_name!r}: {exc}") from exc
        if "payload_drafts" not in payload or "assertion_drafts" not in payload:
            raise ServiceValidationError(
                f"Artifact {draft_set_name!r} is not a contract draft set."
            )
        return payload

    def export_review_template(
        self,
        project_root: str | Path,
        draft_set_name: str,
        *,
        output_path: str | Path | None = None,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        """Build (and optionally write) an unresolved human review template."""
        draft_set = self.load_draft_set(project_root, draft_set_name)
        try:
            template = _build_review_template(draft_set_name, draft_set)
        except ValueError as exc:
            raise ServiceValidationError(str(exc)) from exc
        if output_path is not None:
            target = Path(output_path)
            try:
                write_atomic_json_file(target, template, overwrite=overwrite)
            except ProjectError as exc:
                raise ServiceValidationError(str(exc)) from exc
        return template

    def record_review(
        self,
        project_root: str | Path,
        contract_name: str,
        draft_set_name: str,
        *,
        review_name: str,
        reviewer_id: str,
        decisions: Sequence[Mapping[str, Any]],
        reviewed_at: datetime | None = None,
        overwrite: bool = False,
    ) -> tuple[ContractDraftReviewRecord, Path]:
        """Fail-closed validation and persistence of explicit human review decisions."""
        handle = self._open_handle(project_root)
        contract = self.load_contract(handle.root_path, contract_name)
        draft_set = self.load_draft_set(handle.root_path, draft_set_name)

        try:
            record = validate_review_decisions(
                draft_set_name,
                draft_set,
                contract_id=contract.contract_id,
                contract_sha256=contract.content_sha256(),
                reviewer_id=reviewer_id,
                decisions=decisions,
                reviewed_at=reviewed_at,
            )
        except ValueError as exc:
            raise ServiceApprovalError(f"Contract draft review rejected: {exc}") from exc

        try:
            saved = save_artifact(
                handle.root_path,
                ArtifactCategory.APPROVALS,
                review_name,
                serialize_review_record(record),
                schema_version=CONTRACT_REVIEW_SCHEMA_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return record, saved

    def load_review(
        self,
        project_root: str | Path,
        review_name: str,
        *,
        verify_against_contract: str | None = None,
        verify_against_draft_set: str | None = None,
    ) -> ContractDraftReviewRecord:
        """Load a persisted review record and optionally fail-closed verify freshness."""
        handle = self._open_handle(project_root)
        if not artifact_exists(handle.root_path, ArtifactCategory.APPROVALS, review_name):
            raise ServiceNotFoundError(f"Review record {review_name!r} not found in project.")
        try:
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.APPROVALS,
                review_name,
                expected_schema_version=CONTRACT_REVIEW_SCHEMA_VERSION,
            )
            record = deserialize_review_record(payload)
        except (ProjectError, ValueError) as exc:
            raise ServiceValidationError(f"Invalid review record {review_name!r}: {exc}") from exc

        if verify_against_contract is not None:
            contract = self.load_contract(handle.root_path, verify_against_contract)
            if (
                record.contract_id != contract.contract_id
                or record.contract_sha256 != contract.content_sha256()
            ):
                raise ServiceApprovalError(
                    f"Review record {review_name!r} is stale for contract {verify_against_contract!r}."
                )

        if verify_against_draft_set is not None:
            draft_set = self.load_draft_set(handle.root_path, verify_against_draft_set)
            actual_ds_sha = compute_draft_set_sha256(draft_set)
            if (
                record.draft_set_name != verify_against_draft_set
                or record.draft_set_sha256 != actual_ds_sha
            ):
                raise ServiceApprovalError(
                    f"Review record {review_name!r} is stale for draft set {verify_against_draft_set!r}."
                )

        return record

    def write_approved_export(
        self,
        output_path: str | Path,
        payload: Mapping[str, Any],
        *,
        overwrite: bool = False,
    ) -> Path:
        """Atomically write an approved contract export JSON file."""
        target = Path(output_path)
        try:
            write_atomic_json_file(target, dict(payload), overwrite=overwrite)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return target

    def import_approved_drafts(
        self,
        project_root: str | Path,
        contract_name: str,
        draft_set_name: str,
        *,
        review_name: str,
        importer_id: str,
        import_name: str,
        imported_at: datetime | None = None,
        overwrite: bool = False,
    ) -> tuple[ApprovedContractImportBundle, Path]:
        """Validate review/contract/draft freshness and persist an immutable import bundle."""
        handle = self._open_handle(project_root)
        contract = self.load_contract(handle.root_path, contract_name)
        draft_set = self.load_draft_set(handle.root_path, draft_set_name)
        review = self.load_review(
            handle.root_path,
            review_name,
            verify_against_contract=contract_name,
            verify_against_draft_set=draft_set_name,
        )

        try:
            bundle = build_import_bundle(
                contract_id=contract.contract_id,
                contract_sha256=contract.content_sha256(),
                draft_set_name=draft_set_name,
                draft_set_payload=draft_set,
                review=review,
                importer_id=importer_id,
                imported_at=imported_at,
            )
        except ValueError as exc:
            raise ServiceApprovalError(f"Approved contract import rejected: {exc}") from exc

        try:
            saved = save_artifact(
                handle.root_path,
                ArtifactCategory.ARTIFACTS,
                import_name,
                serialize_import_bundle(bundle),
                schema_version=CONTRACT_IMPORT_SCHEMA_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return bundle, saved

    def load_import_bundle(
        self,
        project_root: str | Path,
        import_name: str,
    ) -> ApprovedContractImportBundle:
        """Load and strictly validate a persisted ``ApprovedContractImportBundle``."""
        handle = self._open_handle(project_root)
        if not artifact_exists(handle.root_path, ArtifactCategory.ARTIFACTS, import_name):
            raise ServiceNotFoundError(f"Import bundle {import_name!r} not found in project.")
        try:
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.ARTIFACTS,
                import_name,
                expected_schema_version=CONTRACT_IMPORT_SCHEMA_VERSION,
            )
            return deserialize_import_bundle(payload)
        except (ProjectError, ValueError) as exc:
            raise ServiceValidationError(f"Invalid import bundle {import_name!r}: {exc}") from exc

    def check_import_staleness(
        self,
        project_root: str | Path,
        import_name: str,
        *,
        contract_name: str | None = None,
    ) -> ContractImportStalenessResult:
        """Read-only SHA-256 staleness check of an import bundle against its persisted contract."""
        handle = self._open_handle(project_root)
        if not artifact_exists(handle.root_path, ArtifactCategory.ARTIFACTS, import_name):
            raise ServiceNotFoundError(f"Import bundle {import_name!r} not found in project.")

        try:
            bundle = self.load_import_bundle(handle.root_path, import_name)
        except ServiceValidationError as exc:
            return ContractImportStalenessResult(
                import_name=import_name,
                status=ContractImportStalenessStatus.INVALID_BUNDLE,
                contract_name=contract_name,
                message=str(exc),
                recommended_action=(
                    "Preserve this bundle for audit, inspect integrity, and regenerate a new "
                    "bundle from a valid reviewed draft set."
                ),
            )

        matched_name: str | None = contract_name
        contract: OpenAPIContract | None = None

        if contract_name is not None:
            try:
                contract = self.load_contract(handle.root_path, contract_name)
            except ServiceNotFoundError:
                return ContractImportStalenessResult(
                    import_name=import_name,
                    status=ContractImportStalenessStatus.CONTRACT_NOT_FOUND,
                    import_id=bundle.import_id,
                    contract_name=contract_name,
                    contract_id=bundle.contract_id,
                    recorded_contract_sha256=bundle.contract_sha256,
                    message=f"Referenced contract {contract_name!r} was not found in workspace.",
                    recommended_action=(
                        "Re-inspect and save the contract or pass the correct --contract <name>."
                    ),
                )
            except ServiceValidationError as exc:
                return ContractImportStalenessResult(
                    import_name=import_name,
                    status=ContractImportStalenessStatus.UNVERIFIABLE,
                    import_id=bundle.import_id,
                    contract_name=contract_name,
                    contract_id=bundle.contract_id,
                    recorded_contract_sha256=bundle.contract_sha256,
                    message=f"Referenced contract {contract_name!r} could not be validated: {exc}",
                    recommended_action="Repair or re-import the contract artifact before trusting this bundle.",
                )
        else:
            candidates: list[tuple[str, OpenAPIContract]] = []
            for info in self.list_contracts(handle.root_path):
                if info.name == import_name:
                    continue
                try:
                    c = self.load_contract(handle.root_path, info.name)
                except (ServiceNotFoundError, ServiceValidationError):
                    continue
                if c.contract_id == bundle.contract_id:
                    candidates.append((info.name, c))

            if len(candidates) == 0:
                return ContractImportStalenessResult(
                    import_name=import_name,
                    status=ContractImportStalenessStatus.CONTRACT_NOT_FOUND,
                    import_id=bundle.import_id,
                    contract_id=bundle.contract_id,
                    recorded_contract_sha256=bundle.contract_sha256,
                    message=(
                        f"No persisted contract with contract_id {bundle.contract_id!r} found in workspace."
                    ),
                    recommended_action=(
                        "Re-inspect and save the contract or specify --contract <name> explicitly."
                    ),
                )
            if len(candidates) > 1:
                names = ", ".join(sorted(n for n, _ in candidates))
                return ContractImportStalenessResult(
                    import_name=import_name,
                    status=ContractImportStalenessStatus.UNVERIFIABLE,
                    import_id=bundle.import_id,
                    contract_id=bundle.contract_id,
                    recorded_contract_sha256=bundle.contract_sha256,
                    message=(
                        f"Multiple persisted contracts share contract_id {bundle.contract_id!r}: {names}."
                    ),
                    recommended_action="Rerun with explicit --contract <name> to disambiguate.",
                )
            matched_name, contract = candidates[0]

        current_sha = contract.content_sha256()
        if current_sha == bundle.contract_sha256 and contract.contract_id == bundle.contract_id:
            return ContractImportStalenessResult(
                import_name=import_name,
                status=ContractImportStalenessStatus.CURRENT,
                import_id=bundle.import_id,
                contract_name=matched_name,
                contract_id=bundle.contract_id,
                recorded_contract_sha256=bundle.contract_sha256,
                current_contract_sha256=current_sha,
                message="Persisted contract SHA-256 matches the imported bundle.",
                recommended_action="No re-import required; bundle remains advisory and non-executable.",
            )

        return ContractImportStalenessResult(
            import_name=import_name,
            status=ContractImportStalenessStatus.STALE,
            import_id=bundle.import_id,
            contract_name=matched_name,
            contract_id=bundle.contract_id,
            recorded_contract_sha256=bundle.contract_sha256,
            current_contract_sha256=current_sha,
            message=(
                "Persisted contract fingerprint differs from the imported bundle "
                "(bundle preserved as historical evidence)."
            ),
            recommended_action=(
                "Regenerate drafts from the updated contract, record a new human review, "
                "and run 'featureguard contract import-approved' under a new bundle name."
            ),
        )
