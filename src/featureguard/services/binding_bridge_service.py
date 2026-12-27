"""Verified read-only M20 -> M6 binding mapping template service (M22.2).

Verifies the complete M20 provenance chain (contract freshness, review record
presence & integrity, and full bundle rebuild digest equality) before writing
a deterministic, unresolved mapping template JSON file.

Zero matching, zero scoring, zero suggestions, zero ActionBinding creation,
zero network access, and never writes into ``bindings/``, ``approvals/``, or
``artifacts/``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from featureguard.contracts import (
    BINDING_MAPPING_SCHEMA_VERSION,
    ContractDraftReviewRecord,
    ContractImportStalenessStatus,
    ParameterLocation,
    build_import_bundle,
)
from featureguard.project import (
    ArtifactCategory,
    ProjectError,
    ProjectNotFoundError,
    list_artifacts,
    open_project,
    write_atomic_json_file,
)
from featureguard.services.contract_service import ContractService
from featureguard.services.errors import (
    ServiceApprovalError,
    ServiceNotFoundError,
    ServiceValidationError,
)
from featureguard.services.model_service import ModelReviewService

_FORBIDDEN_OUTPUT_CATEGORIES = (
    ArtifactCategory.BINDINGS,
    ArtifactCategory.APPROVALS,
    ArtifactCategory.ARTIFACTS,
)


def compute_transitions_sha256(transitions: tuple[Any, ...]) -> str:
    """Canonical SHA-256 over sorted transition identity & action claim refs."""
    canonical = [
        {
            "transition_id": t.transition_id,
            "name": t.name,
            "entity_name": t.entity_name,
            "requirement_id": t.action_claim.requirement_id,
            "claim_ref": t.action_claim.claim_ref,
        }
        for t in sorted(transitions, key=lambda item: item.transition_id)
    ]
    encoded = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class BindingBridgeService:
    """Read-only verification & template exporter for M20 -> M6 binding mapping."""

    def __init__(
        self,
        *,
        contract_service: ContractService | None = None,
        model_service: ModelReviewService | None = None,
    ) -> None:
        self._contracts = contract_service or ContractService()
        self._models = model_service or ModelReviewService()

    def _open_handle(self, project_root: str | Path) -> Any:
        try:
            return open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def _find_review_by_sha256(
        self,
        root: Path,
        target_sha256: str,
    ) -> ContractDraftReviewRecord:
        for info in list_artifacts(root, ArtifactCategory.APPROVALS):
            try:
                rec = self._contracts.load_review(root, info.name)
            except (ServiceNotFoundError, ServiceValidationError, ServiceApprovalError):
                continue
            if rec.content_sha256() == target_sha256:
                return rec
        raise ServiceApprovalError(
            "No valid review record in approvals/ matches bundle.review_sha256."
        )

    def _ensure_safe_output_path(self, root: Path, output_path: str | Path) -> Path:
        target = Path(output_path).resolve(strict=False)
        root_resolved = root.resolve(strict=True)
        for cat in _FORBIDDEN_OUTPUT_CATEGORIES:
            cat_dir = (root_resolved / cat.value).resolve(strict=False)
            if target.is_relative_to(cat_dir):
                raise ServiceValidationError(
                    f"Output path must not be inside project '{cat.value}/' directory."
                )
        if target.exists():
            raise ServiceValidationError(
                f"Output file {target.name!r} already exists; refusing to overwrite."
            )
        return target

    def export_mapping_template(
        self,
        project_root: str | Path,
        *,
        candidate_name: str,
        import_name: str,
        contract_name: str,
        output_path: str | Path,
    ) -> dict[str, Any]:
        """Verify full M20 chain and write a deterministic unresolved mapping template."""
        handle = self._open_handle(project_root)
        root = handle.root_path

        # 1. Load bundle & verify contract staleness is CURRENT
        bundle = self._contracts.load_import_bundle(root, import_name)
        staleness = self._contracts.check_import_staleness(
            root, import_name, contract_name=contract_name
        )
        if staleness.status is not ContractImportStalenessStatus.CURRENT:
            raise ServiceApprovalError(
                f"Import bundle {import_name!r} is not CURRENT for contract "
                f"{contract_name!r} (status={staleness.status.value}): {staleness.message}"
            )
        contract = self._contracts.load_contract(root, contract_name)

        # 2. Find matching review record in approvals/ by exact content_sha256
        review = self._find_review_by_sha256(root, bundle.review_sha256)

        # 3. Load draft set & rebuild bundle with stored importer_id and imported_at
        draft_set = self._contracts.load_draft_set(root, bundle.draft_set_name)
        try:
            rebuilt = build_import_bundle(
                contract_id=contract.contract_id,
                contract_sha256=contract.content_sha256(),
                draft_set_name=bundle.draft_set_name,
                draft_set_payload=draft_set,
                review=review,
                importer_id=bundle.importer_id,
                imported_at=bundle.imported_at,
            )
        except ValueError as exc:
            raise ServiceApprovalError(
                f"Import bundle {import_name!r} failed rebuild verification: {exc}"
            ) from exc

        if rebuilt.content_sha256() != bundle.content_sha256():
            raise ServiceApprovalError(
                f"Import bundle {import_name!r} content_sha256 does not match rebuilt bundle "
                "(edited or inconsistent bundle detected)."
            )

        # 4. Load candidate StateModel with at least one transition
        candidate = self._models.load_candidate(root, candidate_name)
        if candidate.model is None or not candidate.model.transitions:
            raise ServiceValidationError(
                f"Candidate model {candidate_name!r} must have a StateModel with at least one transition."
            )

        # 5. Validate output path before any write (never overwrite; never inside protected dirs)
        target = self._ensure_safe_output_path(root, output_path)

        # 6. Build deterministic template (no matching, scoring, suggestions, or new timestamps)
        ops_by_id = {op.operation_id: op for op in contract.operations}
        sec_by_name = {s.name: s for s in contract.security_schemes}

        valid_payload_ids_by_op: dict[str, list[str]] = {}
        for pd in bundle.approved_payload_drafts:
            if pd.get("category") != "valid":
                continue
            prov = pd.get("provenance")
            op_id = prov.get("operation_id") if isinstance(prov, dict) else None
            did = pd.get("draft_id")
            if isinstance(op_id, str) and isinstance(did, str):
                valid_payload_ids_by_op.setdefault(op_id, []).append(did)

        operations_list: list[dict[str, Any]] = []
        for tmpl in sorted(bundle.binding_templates, key=lambda t: str(t.get("operation_id", ""))):
            op_id = str(tmpl.get("operation_id", ""))
            op = ops_by_id.get(op_id)
            path_param_names = (
                sorted(p.name for p in op.parameters if p.location is ParameterLocation.PATH)
                if op is not None
                else []
            )
            sec_details = (
                [
                    sec_by_name[sname].to_dict()
                    for sname in sorted(op.security_schemes)
                    if sname in sec_by_name
                ]
                if op is not None
                else []
            )
            operations_list.append(
                {
                    "operation_id": op_id,
                    "method": tmpl.get("method"),
                    "path": tmpl.get("path"),
                    "path_param_names": path_param_names,
                    "security_schemes": sec_details,
                    "valid_payload_draft_ids": sorted(valid_payload_ids_by_op.get(op_id, [])),
                }
            )

        transitions_sha = compute_transitions_sha256(candidate.model.transitions)
        template: dict[str, Any] = {
            "schema_version": BINDING_MAPPING_SCHEMA_VERSION,
            "candidate_id": candidate.candidate_id,
            "candidate_version": candidate.candidate_version,
            "transitions_sha256": transitions_sha,
            "import_name": import_name,
            "import_content_sha256": bundle.content_sha256(),
            "contract_id": contract.contract_id,
            "contract_sha256": contract.content_sha256(),
            "operations": operations_list,
            "decisions": [
                {
                    "transition_id": t.transition_id,
                    "decision": None,
                    "operation_id": None,
                    "payload_draft_id": None,
                    "path_params": {},
                    "query_params": {},
                    "headers": {},
                    "extract_vars": {},
                }
                for t in sorted(candidate.model.transitions, key=lambda item: item.transition_id)
            ],
        }

        try:
            write_atomic_json_file(target, template, overwrite=False)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return template
