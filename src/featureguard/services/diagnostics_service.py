"""Application service orchestrating FeatureGuard M11 Intelligent Failure Diagnostics."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from featureguard.code_intel import analyze_codebase_deep
from featureguard.diagnostics import (
    DiagnosticLimits,
    DiagnosticWorkflow,
    FailureCase,
    FailureComparisonReport,
    FaultLocalizationReport,
    ReproductionApproval,
    ReproductionApprovalRequest,
    ReproductionResult,
    ReproductionStatus,
    capture_failure_case,
    compare_failure_runs,
    deserialize_failure_case,
    generate_diagnostic_workflow,
    localize_faults,
    prepare_reproduction,
    render_diagnostic_workflow_markdown,
    reproduce_failure,
    serialize_diagnostic_workflow,
    serialize_failure_case,
)
from featureguard.project import (
    ArtifactCategory,
    ProjectError,
    ProjectNotFoundError,
    open_project,
    write_atomic_json_value,
    write_atomic_text_file,
)
from featureguard.services.candidate_service import CandidateService
from featureguard.services.errors import (
    ServiceNotFoundError,
    ServiceValidationError,
)
from featureguard.services.model_service import ModelReviewService
from featureguard.services.requirement_service import RequirementReviewService
from featureguard.services.serialization import serialize_action_bindings
from featureguard.services.verification_service import VerificationService

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
HISTORICAL_KNOWLEDGE_LABEL = (
    "HISTORICAL KNOWLEDGE — ADVISORY ONLY — NOT CURRENT PROJECT EVIDENCE"
)
_DIAG_SUBDIRS = {
    "failures": "failures",
    "localizations": "localizations",
    "workflows": "workflows",
    "reproductions": "reproductions",
    "comparisons": "comparisons",
}


def _validate_artifact_id(artifact_id: str, label: str = "id") -> str:
    if not isinstance(artifact_id, str) or not _SAFE_ID_RE.match(artifact_id.strip()):
        raise ServiceValidationError(f"Invalid {label}: {artifact_id!r}.")
    cleaned = artifact_id.strip()
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise ServiceValidationError(f"Unsafe {label}: {artifact_id!r}.")
    return cleaned


def _diagnostics_dir(project_root: Path, bucket: str) -> Path:
    sub = _DIAG_SUBDIRS[bucket]
    base = project_root / ArtifactCategory.ARTIFACTS.value / "diagnostics" / sub
    return base


def _artifact_path(project_root: Path, bucket: str, artifact_id: str) -> Path:
    safe_id = _validate_artifact_id(artifact_id, f"{bucket}_id")
    base = _diagnostics_dir(project_root, bucket)
    target = (base / f"{safe_id}.json").resolve()
    base_resolved = base.resolve()
    if base_resolved not in target.parents:
        raise ServiceValidationError(f"Artifact path escapes diagnostics directory: {artifact_id!r}.")
    if target.is_symlink():
        raise ServiceValidationError(f"Symlink artifact rejected: {artifact_id!r}.")
    return target


def _prepare_export_target(output_path: str | Path) -> Path:
    if not str(output_path).strip():
        raise ServiceValidationError("Export output path cannot be empty.")
    raw = Path(output_path)
    if ".." in raw.parts:
        raise ServiceValidationError("Export output path must not contain '..' traversal segments.")
    return raw


class DiagnosticsService:
    """Thin orchestration service for M11.2–M11.5 diagnostics (strictly advisory)."""

    def __init__(
        self,
        verification_service: VerificationService | None = None,
        requirement_service: RequirementReviewService | None = None,
        candidate_service: CandidateService | None = None,
        model_service: ModelReviewService | None = None,
    ) -> None:
        self._verification = verification_service or VerificationService()
        self._requirements = requirement_service or RequirementReviewService()
        self._candidates = candidate_service or CandidateService()
        self._models = model_service or ModelReviewService(self._requirements)

    def _compute_bindings_fingerprint(self, root: Path, bindings_name: str) -> str:
        bindings = self._models.load_bindings(root, bindings_name)
        canonical = json.dumps(
            serialize_action_bindings(bindings),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _open_root(self, project_root: str | Path) -> Path:
        try:
            return open_project(project_root).root_path
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def _write_json(self, target: Path, payload: dict[str, Any], *, overwrite: bool) -> Path:
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            write_atomic_json_value(target, payload, overwrite=overwrite)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return target

    def capture_from_run(
        self,
        project_root: str | Path,
        run_name: str,
        *,
        binding_fingerprint: str | None = None,
        limits: DiagnosticLimits | None = None,
        overwrite: bool = False,
    ) -> FailureCase:
        """Capture and persist a secret-safe ``FailureCase`` from a saved ``RunRecord``."""
        root = self._open_root(project_root)
        record = self._verification.load_run(root, run_name)
        case = capture_failure_case(
            record,
            binding_fingerprint=binding_fingerprint,
            limits=limits,
        )
        target = _artifact_path(root, "failures", case.failure_case_id)
        self._write_json(target, serialize_failure_case(case), overwrite=overwrite)
        return case

    def list_failure_cases(self, project_root: str | Path) -> tuple[str, ...]:
        """List persisted ``failure_case_id`` entries in deterministic order."""
        root = self._open_root(project_root)
        base = _diagnostics_dir(root, "failures")
        if not base.is_dir():
            return ()
        ids: list[str] = []
        for entry in sorted(base.iterdir(), key=lambda p: p.name):
            if entry.is_file() and not entry.is_symlink() and entry.suffix == ".json":
                ids.append(entry.stem)
        return tuple(ids)

    def load_failure_case(self, project_root: str | Path, failure_case_id: str) -> FailureCase:
        """Load and strictly validate a persisted ``FailureCase``."""
        root = self._open_root(project_root)
        target = _artifact_path(root, "failures", failure_case_id)
        if not target.is_file():
            raise ServiceNotFoundError(f"FailureCase '{failure_case_id}' not found.")
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ServiceValidationError(f"Corrupt FailureCase '{failure_case_id}': {exc}") from exc
        try:
            return deserialize_failure_case(raw)
        except ValueError as exc:
            raise ServiceValidationError(f"Invalid FailureCase '{failure_case_id}': {exc}") from exc

    def localize(
        self,
        project_root: str | Path,
        failure_case_id: str,
        *,
        source_root: str | Path | None = None,
        spec_name: str | None = None,
        limits: DiagnosticLimits | None = None,
        overwrite: bool = False,
    ) -> FaultLocalizationReport:
        """Generate and persist a deterministic ``FaultLocalizationReport``."""
        root = self._open_root(project_root)
        case = self.load_failure_case(root, failure_case_id)
        deep = None
        if source_root is not None:
            spec = self._requirements.load_spec(root, spec_name) if spec_name else None
            deep = analyze_codebase_deep(source_root, spec=spec)
        report = localize_faults(case, deep_analysis=deep, limits=limits)
        target = _artifact_path(root, "localizations", report.localization_id)
        if not target.exists() or overwrite:
            self._write_json(target, report.to_dict(), overwrite=overwrite)
        return report

    def build_workflow(
        self,
        project_root: str | Path,
        failure_case_id: str,
        *,
        source_root: str | Path | None = None,
        spec_name: str | None = None,
        limits: DiagnosticLimits | None = None,
        overwrite: bool = False,
    ) -> DiagnosticWorkflow:
        """Generate and persist an evidence-linked ``DiagnosticWorkflow``."""
        root = self._open_root(project_root)
        case = self.load_failure_case(root, failure_case_id)
        loc = self.localize(
            root,
            failure_case_id,
            source_root=source_root,
            spec_name=spec_name,
            limits=limits,
            overwrite=overwrite,
        )
        workflow = generate_diagnostic_workflow(case, loc, limits=limits)
        target = _artifact_path(root, "workflows", workflow.workflow_id)
        self._write_json(target, serialize_diagnostic_workflow(workflow), overwrite=overwrite)
        return workflow

    def prepare_reproduction_request(
        self,
        project_root: str | Path,
        failure_case_id: str,
        *,
        target_base_url: str,
        http_methods: tuple[str, ...] = ("GET",),
        candidate_config_name: str | None = None,
        spec_name: str | None = None,
        bindings_name: str | None = None,
        approval_name: str | None = None,
    ) -> ReproductionApprovalRequest:
        """Prepare a fingerprinted reproduction request using current workspace state."""
        root = self._open_root(project_root)
        case = self.load_failure_case(root, failure_case_id)
        cur_cand_fp = None
        if candidate_config_name:
            cand = self._candidates.get_candidate(root, candidate_config_name)
            cur_cand_fp = cand.config_fingerprint
        cur_spec_id = None
        cur_spec_hashes = None
        if spec_name:
            spec = self._requirements.load_spec(root, spec_name)
            cur_spec_id = spec.spec_id
            cur_spec_hashes = (spec.original_text_sha256, spec.normalized_text_sha256)
        cur_bind_fp = (
            self._compute_bindings_fingerprint(root, bindings_name) if bindings_name else None
        )
        cur_appr_fp = (
            self._models.load_approval(root, approval_name).approval_fingerprint
            if approval_name
            else None
        )
        return prepare_reproduction(
            case,
            target_base_url=target_base_url,
            http_methods=http_methods,
            current_candidate_config_fingerprint=cur_cand_fp,
            current_spec_id=cur_spec_id,
            current_spec_hashes=cur_spec_hashes,
            current_binding_fingerprint=cur_bind_fp,
            current_approval_fingerprint=cur_appr_fp,
        )

    def execute_reproduction(
        self,
        project_root: str | Path,
        request: ReproductionApprovalRequest,
        *,
        approval: ReproductionApproval | None = None,
        candidate_config_name: str | None = None,
        spec_name: str | None = None,
        bindings_name: str | None = None,
        approval_name: str | None = None,
        run_kwargs: dict[str, Any] | None = None,
    ) -> ReproductionResult:
        """Independently load current workspace fingerprints, failing closed if required state is missing."""
        from featureguard.diagnostics import ReproductionDiagnostic

        root = self._open_root(project_root)
        missing_diags: list[ReproductionDiagnostic] = []

        # Fail closed when request is bound to a fingerprint but caller omits the artifact name
        if request.candidate_config_fingerprint is not None and not candidate_config_name:
            missing_diags.append(
                ReproductionDiagnostic(
                    code="MISSING_CANDIDATE_NAME",
                    message="candidate_config_name is required to verify candidate_config_fingerprint.",
                )
            )
        if (request.spec_id is not None or request.spec_hashes is not None) and not spec_name:
            missing_diags.append(
                ReproductionDiagnostic(
                    code="MISSING_SPEC_NAME",
                    message="spec_name is required to verify specification fingerprint.",
                )
            )
        if request.binding_fingerprint is not None and not bindings_name:
            missing_diags.append(
                ReproductionDiagnostic(
                    code="MISSING_BINDINGS_NAME",
                    message="bindings_name is required to verify binding_fingerprint.",
                )
            )
        if request.approval_fingerprint is not None and not approval_name:
            missing_diags.append(
                ReproductionDiagnostic(
                    code="MISSING_APPROVAL_NAME",
                    message="approval_name is required to verify approval_fingerprint.",
                )
            )

        if missing_diags:
            return ReproductionResult(
                failure_case_id=request.failure_case_id,
                case_sha256=request.case_sha256,
                status=ReproductionStatus.BLOCKED_STALE,
                executed=False,
                new_run_workflow_id=None,
                new_run_record=None,
                candidate_config_fingerprint=request.candidate_config_fingerprint,
                spec_hashes=request.spec_hashes,
                binding_fingerprint=request.binding_fingerprint,
                approval_id=approval.approval_id if approval else None,
                comparison_possible=False,
                unavailable_artifacts=request.missing_artifacts,
                diagnostics=tuple(missing_diags),
            )

        cur_cand_fp = None
        cur_spec_id = None
        cur_spec_hashes = None
        cur_bind_fp = None
        cur_appr_fp = None
        try:
            if candidate_config_name:
                cand = self._candidates.get_candidate(root, candidate_config_name)
                cur_cand_fp = cand.config_fingerprint
            if spec_name:
                spec = self._requirements.load_spec(root, spec_name)
                cur_spec_id = spec.spec_id
                cur_spec_hashes = (spec.original_text_sha256, spec.normalized_text_sha256)
            if bindings_name:
                cur_bind_fp = self._compute_bindings_fingerprint(root, bindings_name)
            if approval_name:
                appr_rec = self._models.load_approval(root, approval_name)
                if not getattr(appr_rec, "approved", True):
                    return ReproductionResult(
                        failure_case_id=request.failure_case_id,
                        case_sha256=request.case_sha256,
                        status=ReproductionStatus.BLOCKED_UNAPPROVED,
                        executed=False,
                        new_run_workflow_id=None,
                        new_run_record=None,
                        candidate_config_fingerprint=request.candidate_config_fingerprint,
                        spec_hashes=request.spec_hashes,
                        binding_fingerprint=request.binding_fingerprint,
                        approval_id=approval.approval_id if approval else None,
                        comparison_possible=False,
                        unavailable_artifacts=request.missing_artifacts,
                        diagnostics=(
                            ReproductionDiagnostic(
                                code="MODEL_APPROVAL_REVOKED",
                                message=f"Model approval '{approval_name}' is not approved.",
                            ),
                        ),
                    )
                cur_appr_fp = appr_rec.approval_fingerprint
        except (ServiceNotFoundError, ServiceValidationError) as exc:
            return ReproductionResult(
                failure_case_id=request.failure_case_id,
                case_sha256=request.case_sha256,
                status=ReproductionStatus.BLOCKED_STALE,
                executed=False,
                new_run_workflow_id=None,
                new_run_record=None,
                candidate_config_fingerprint=request.candidate_config_fingerprint,
                spec_hashes=request.spec_hashes,
                binding_fingerprint=request.binding_fingerprint,
                approval_id=approval.approval_id if approval else None,
                comparison_possible=False,
                unavailable_artifacts=request.missing_artifacts,
                diagnostics=(
                    ReproductionDiagnostic(
                        code="STATE_ARTIFACT_UNAVAILABLE",
                        message=f"Required current-state artifact could not be loaded: {exc}",
                    ),
                ),
            )

        return reproduce_failure(
            request,
            approval=approval,
            verification_service=self._verification,
            project_root=root,
            current_candidate_config_fingerprint=cur_cand_fp,
            current_spec_id=cur_spec_id,
            current_spec_hashes=cur_spec_hashes,
            current_binding_fingerprint=cur_bind_fp,
            current_approval_fingerprint=cur_appr_fp,
            run_kwargs=run_kwargs,
        )

    def compare_runs(
        self,
        project_root: str | Path,
        failure_case_id: str,
        original_run_name: str,
        new_run_name: str,
        *,
        overwrite: bool = False,
    ) -> FailureComparisonReport:
        """Compare two persisted M4 ``RunRecord`` verification reports."""
        root = self._open_root(project_root)
        case = self.load_failure_case(root, failure_case_id)
        orig_rec = self._verification.load_run(root, original_run_name)
        new_rec = self._verification.load_run(root, new_run_name)

        placeholder = ReproductionResult(
            failure_case_id=case.failure_case_id,
            case_sha256=case.case_sha256,
            status=ReproductionStatus.EXECUTED,
            executed=True,
            new_run_workflow_id=new_rec.workflow_id,
            new_run_record=new_rec,
            candidate_config_fingerprint=new_rec.candidate_config_fingerprint,
            spec_hashes=new_rec.spec_hashes,
            binding_fingerprint=case.binding_fingerprint,
            approval_id=None,
            comparison_possible=(
                orig_rec.verification_report is not None and new_rec.verification_report is not None
            ),
            unavailable_artifacts=case.missing_artifacts,
            diagnostics=(),
        )
        report = compare_failure_runs(
            case,
            orig_rec.verification_report,
            placeholder,
            new_rec.verification_report,
        )
        target = _artifact_path(root, "comparisons", report.comparison_id)
        self._write_json(target, report.to_dict(), overwrite=overwrite)
        return report

    def export_workflow_json(
        self,
        workflow: DiagnosticWorkflow,
        output_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        """Atomically export a ``DiagnosticWorkflow`` as versioned JSON."""
        target = _prepare_export_target(output_path)
        return self._write_json(target, serialize_diagnostic_workflow(workflow), overwrite=overwrite)

    def export_workflow_markdown(
        self,
        workflow: DiagnosticWorkflow,
        output_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> tuple[Path, str]:
        """Atomically export a ``DiagnosticWorkflow`` as advisory Markdown."""
        target = _prepare_export_target(output_path)
        markdown = render_diagnostic_workflow_markdown(workflow)
        try:
            write_atomic_text_file(target, markdown, overwrite=overwrite, suffix=".md")
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        return target, markdown

    def retrieve_advisory_hints(
        self,
        project_root: str | Path,
        failure_case_id: str,
        *,
        query_text: str | None = None,
        framework_tags: tuple[str, ...] = (),
        knowledge_service: Any | None = None,
        limit: int = 5,
    ) -> dict[str, Any]:
        """Optionally retrieve strictly advisory M16 historical hints for M11 workflows.

        Never modifies M4 verdicts, FailureCase records, or DiagnosticWorkflow evidence.
        Fails safely and honestly if knowledge storage is unavailable or corrupted.
        """
        from featureguard.knowledge import (
            ProjectMemoryStore,
            RetrievalQuery,
            SharedKnowledgeStore,
            ValidationOverlayStore,
            default_shared_knowledge_dir,
            retrieve_with_validation,
        )
        from featureguard.services.knowledge_service import KnowledgeService

        try:
            case = self.load_failure_case(project_root, failure_case_id)
            effective_text = (
                query_text
                if query_text is not None
                else " ".join(case.failed_requirement_ids)
            )
            svc = knowledge_service or KnowledgeService()
            query = RetrievalQuery(
                text=effective_text,
                framework_tags=framework_tags,
                limit=limit,
            )
            # If caller supplied a custom/mock service (e.g., failure-injection test), delegate to it
            if knowledge_service is not None:
                res = svc.search(query, scope="both", project_root=project_root)

                def _fmt_basic(hit: Any) -> dict[str, Any]:
                    item = hit.item
                    return {
                        "knowledge_id": item.knowledge_id,
                        "scope": item.scope.value,
                        "category": item.category.value,
                        "title": item.title,
                        "confidence": item.confidence.value,
                        "validation_status": item.validation_status.value,
                        "score": hit.score,
                        "reasons": list(hit.reasons),
                        "recommended_checks": list(item.recommended_checks),
                        "hypothesis_only": True,
                        "label": HISTORICAL_KNOWLEDGE_LABEL,
                    }

                return {
                    "status": "ok",
                    "label": HISTORICAL_KNOWLEDGE_LABEL,
                    "project_local": [_fmt_basic(h) for h in res.project_local],
                    "shared": [_fmt_basic(h) for h in res.shared],
                    "skipped_corrupt_count": res.skipped_corrupt_count,
                    "warnings": list(res.warnings),
                }

            handle = open_project(project_root)
            p_store = ProjectMemoryStore(handle.root_path)
            s_store = SharedKnowledgeStore(default_shared_knowledge_dir())
            vres = retrieve_with_validation(
                query,
                project_store=p_store,
                expected_project_id=handle.metadata.project_id,
                shared_store=s_store,
                project_overlay=ValidationOverlayStore(p_store.base_dir),
                shared_overlay=ValidationOverlayStore(s_store.base_dir),
            )

            def _fmt_val(vh: Any) -> dict[str, Any]:
                item = vh.hit.item
                return {
                    "knowledge_id": item.knowledge_id,
                    "scope": item.scope.value,
                    "category": item.category.value,
                    "title": item.title,
                    "confidence": vh.calibrated_confidence or item.confidence.value,
                    "validation_status": item.validation_status.value,
                    "reliability_state": vh.reliability_state,
                    "applicability_status": vh.applicability_status,
                    "freshness_status": vh.freshness_status,
                    "revalidation_recommended": vh.revalidation_recommended,
                    "score": vh.hit.score,
                    "reasons": list(vh.hit.reasons),
                    "recommended_checks": list(item.recommended_checks),
                    "warnings": list(vh.warnings),
                    "hypothesis_only": True,
                    "label": vh.display_label,
                }

            return {
                "status": "ok",
                "label": HISTORICAL_KNOWLEDGE_LABEL,
                "project_local": [_fmt_val(h) for h in vres.project_local],
                "shared": [_fmt_val(h) for h in vres.shared],
                "skipped_corrupt_count": vres.skipped_corrupt_count,
                "warnings": list(vres.warnings),
            }
        except Exception as exc:
            return {
                "status": "error",
                "label": HISTORICAL_KNOWLEDGE_LABEL,
                "project_local": [],
                "shared": [],
                "skipped_corrupt_count": 0,
                "warnings": [f"Advisory knowledge retrieval failed: {type(exc).__name__}: {exc}"],
            }
