"""Application service for FeatureGuard M18 Verification Coverage (M18.7)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from featureguard.code_intel.pipeline import analyze_codebase_deep
from featureguard.coverage import (
    ASSERTION_META_SCHEMA_VERSION,
    AssertionMetadataSidecar,
    AssertionMetaLimits,
    CoverageLimits,
    CoverageMatrix,
    SufficiencyThresholds,
    build_coverage_matrix,
    deserialize_assertion_meta,
    identify_coverage_gaps,
    prioritize_with_advisory_knowledge,
    serialize_coverage_matrix,
    validate_assertion_meta_ref,
    verify_persisted_assertion_strengths,
)
from featureguard.knowledge import (
    ProjectMemoryStore,
    SharedKnowledgeStore,
    ValidationOverlayStore,
    default_shared_knowledge_dir,
)
from featureguard.project import (
    ArtifactCategory,
    ProjectError,
    ProjectNotFoundError,
    load_artifact,
    open_project,
    resolve_contained_path,
)
from featureguard.services.errors import ServiceNotFoundError, ServiceValidationError
from featureguard.services.requirement_service import RequirementReviewService
from featureguard.services.verification_service import VerificationService


@dataclass(frozen=True)
class CoverageAnalysisResult:
    """Complete read-only M18 coverage analysis output."""

    matrix: CoverageMatrix
    classified_gaps: tuple[dict[str, Any], ...]
    planning: dict[str, Any] | None
    advisory_hints: tuple[dict[str, Any], ...]
    warnings: tuple[str, ...]
    assertion_meta_status: str = "unavailable_not_persisted"

    def to_dict(self) -> dict[str, Any]:
        return {
            "matrix": serialize_coverage_matrix(self.matrix),
            "assertion_meta_status": self.assertion_meta_status,
            "classified_gaps": list(self.classified_gaps),
            "planning": self.planning,
            "historical_knowledge_advisory": list(self.advisory_hints),
            "warnings": list(self.warnings),
            "advisory_only": True,
        }


class CoverageService:
    """Thin service coordinating M18.2–M18.6 coverage analysis over project artifacts.

    Never alters M4 verdicts, executes candidate code, or persists raw bodies/secrets.
    """

    def __init__(
        self,
        *,
        requirement_service: RequirementReviewService | None = None,
        verification_service: VerificationService | None = None,
        shared_knowledge_dir: str | Path | None = None,
    ) -> None:
        self._requirements = requirement_service or RequirementReviewService()
        self._verification = verification_service or VerificationService()
        self._shared_dir = Path(shared_knowledge_dir) if shared_knowledge_dir is not None else None

    def _open_handle(self, project_root: str | Path) -> Any:
        try:
            return open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def analyze(
        self,
        project_root: str | Path,
        *,
        spec_name: str,
        run_name: str,
        source_root: str | Path | None = None,
        include_plan: bool = False,
        use_memory: bool = False,
        framework_tags: tuple[str, ...] = (),
        limits: CoverageLimits | None = None,
        thresholds: SufficiencyThresholds | None = None,
    ) -> CoverageAnalysisResult:
        """Analyze requirement-to-evidence coverage for a persisted spec and run."""
        active_limits = limits or CoverageLimits()
        handle = self._open_handle(project_root)
        root = handle.root_path
        warnings: list[str] = []

        spec = self._requirements.load_spec(root, spec_name)
        record = self._verification.load_run(root, run_name)
        if record.verification_report is None:
            raise ServiceValidationError(
                f"Run '{run_name}' does not contain a persisted M4 VerificationReport."
            )

        persisted_meta: AssertionMetadataSidecar | None = None
        meta_status = "unavailable_not_persisted"
        if record.assertion_meta_ref is not None:
            try:
                safe_ref = validate_assertion_meta_ref(record.assertion_meta_ref)
                meta_path = resolve_contained_path(root, ArtifactCategory.RUNS, safe_ref)
                if not meta_path.is_file():
                    raise ValueError(f"Referenced sidecar '{safe_ref}' is missing.")
                meta_limits = AssertionMetaLimits()
                if meta_path.stat().st_size > meta_limits.max_json_bytes:
                    raise ValueError(f"Sidecar '{safe_ref}' exceeds max_json_bytes.")
                meta_stem = safe_ref[:-5] if safe_ref.endswith(".json") else safe_ref
                payload = load_artifact(
                    root,
                    ArtifactCategory.RUNS,
                    meta_stem,
                    expected_schema_version=ASSERTION_META_SCHEMA_VERSION,
                    max_bytes=meta_limits.max_json_bytes,
                )
                sidecar = deserialize_assertion_meta(payload, limits=meta_limits)
                if (
                    record.assertion_meta_sha256 is None
                    or sidecar.content_sha256() != record.assertion_meta_sha256
                ):
                    raise ValueError("Sidecar content_sha256 does not match RunRecord.assertion_meta_sha256.")
                if sidecar.workflow_id != record.workflow_id:
                    raise ValueError(
                        f"Sidecar workflow_id ({sidecar.workflow_id!r}) != RunRecord.workflow_id ({record.workflow_id!r})."
                    )
                if sidecar.spec_id != spec.spec_id or sidecar.spec_hashes != (
                    spec.original_text_sha256,
                    spec.normalized_text_sha256,
                ):
                    raise ValueError("Sidecar spec_id or spec_hashes do not match loaded specification.")
                verify_persisted_assertion_strengths(sidecar)
                persisted_meta = sidecar
                meta_status = "loaded"
            except (ProjectError, OSError, UnicodeDecodeError, ValueError) as exc:
                meta_status = "rejected"
                warnings.append(
                    f"Assertion metadata sidecar rejected (M4 report remains readable): {exc}"
                )
        else:
            warnings.append(
                "Assertion metadata was not persisted for this run; per-assertion strength unavailable."
            )

        warnings.append(
            "Raw ExecutionTrace records are not persisted separately; scenario execution uses VerificationReport.trace_sequence_ids."
        )

        static_report = None
        if source_root is not None:
            src_path = Path(source_root)
            if not src_path.is_dir():
                raise ServiceValidationError(f"Source directory does not exist: {src_path}")
            deep = analyze_codebase_deep(src_path, spec=spec)
            static_report = deep.evidence_mapping
        else:
            warnings.append("No --source provided; static-path coverage remains UNKNOWN.")

        matrix = build_coverage_matrix(
            spec,
            record.verification_report,
            oracle_mapping=None,
            persisted_assertion_meta=persisted_meta,
            traces=None,
            static_evidence_report=static_report,
            planned_scenarios=None,
            limits=active_limits,
            thresholds=thresholds,
        )
        warnings.extend(matrix.warnings)

        classified = identify_coverage_gaps(matrix, limits=active_limits)
        classified_dicts = tuple(
            {
                "gap": g.gap.to_dict(),
                "certainty": g.certainty.value,
                "missing_metadata": g.missing_metadata,
            }
            for g in classified
        )

        planning_dict: dict[str, Any] | None = None
        hints_list: list[dict[str, Any]] = []
        if include_plan or use_memory:
            p_store = ProjectMemoryStore(root) if use_memory else None
            s_root = (
                self._shared_dir
                if self._shared_dir is not None
                else default_shared_knowledge_dir()
            )
            s_store = SharedKnowledgeStore(s_root) if use_memory else None
            p_ov = ValidationOverlayStore(p_store.base_dir) if p_store is not None else None
            s_ov = ValidationOverlayStore(s_store.base_dir) if s_store is not None else None
            req_titles = {r.requirement_id: r.title for r in spec.requirements}
            q_parts = [
                f"{r.requirement_id} {req_titles.get(r.requirement_id, '')}"
                for r in matrix.requirements
                if r.evidence_sufficiency.value != "sufficient"
            ]
            q_text = " ".join(q_parts).strip()
            plan = prioritize_with_advisory_knowledge(
                (),
                matrix,
                project_store=p_store,
                expected_project_id=handle.metadata.project_id if use_memory else None,
                shared_store=s_store,
                project_overlay=p_ov,
                shared_overlay=s_ov,
                query_text=q_text,
                framework_tags=framework_tags,
                limits=active_limits,
            )
            warnings.extend(plan.warnings)
            planning_dict = {
                "ranked_scenarios": [
                    {
                        "scenario_id": s.scenario_id,
                        "new_claims": s.new_claims,
                        "new_transitions": s.new_transitions,
                        "new_negative_cases": s.new_negative_cases,
                        "new_boundary_cases": s.new_boundary_cases,
                        "new_scenario_paths": s.new_scenario_paths,
                        "total_gain": s.total_gain,
                    }
                    for s in plan.ranked_scenarios
                ],
                "redundancies": [r.to_dict() for r in plan.redundancies],
                "truncated": plan.truncated,
                "advisory_only": True,
            }
            for h in plan.advisory_hints:
                hints_list.append(
                    {
                        "knowledge_id": h.knowledge_id,
                        "title": h.title,
                        "recommended_checks": list(h.recommended_checks),
                        "reliability_state": h.reliability_state,
                        "calibrated_confidence": h.calibrated_confidence,
                        "display_label": h.display_label,
                        "hypothesis_only": True,
                    }
                )

        return CoverageAnalysisResult(
            matrix=matrix,
            classified_gaps=classified_dicts,
            planning=planning_dict,
            advisory_hints=tuple(hints_list),
            warnings=tuple(warnings),
            assertion_meta_status=meta_status,
        )
