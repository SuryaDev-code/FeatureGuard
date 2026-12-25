"""Read-only service comparing two persisted SpecTrace verification runs (M21.2).

Reuses ``VerificationService.load_run``, ``CoverageService.analyze``, and M19
sidecar integrity helpers directly. Never modifies historical runs, sidecars,
specs, bindings, reports, or coverage artifacts; never executes candidate code
or invokes M2 HTTP execution.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from featureguard.coverage import (
    ASSERTION_META_SCHEMA_VERSION,
    AssertionMetadataSidecar,
    AssertionMetaLimits,
    AssertionStrengthDiff,
    CoverageChangeKind,
    CoverageStatus,
    EvidenceSufficiency,
    RequirementCoverageDiff,
    RequirementCoverageReport,
    RequirementVerdictDiff,
    RunComparisonIdentity,
    StrengthTransitionKind,
    VerdictTransitionKind,
    VerificationDiffReport,
    classify_coverage_change,
    classify_strength_transition,
    classify_verdict_transition,
    deserialize_assertion_meta,
    detect_duplicate_ids,
    validate_assertion_meta_ref,
    verify_persisted_assertion_strengths,
)
from featureguard.oracle.models import OracleVerdictKind
from featureguard.project import (
    ArtifactCategory,
    ProjectError,
    ProjectNotFoundError,
    load_artifact,
    open_project,
    resolve_contained_path,
)
from featureguard.services.coverage_service import CoverageService
from featureguard.services.errors import ServiceNotFoundError, ServiceValidationError
from featureguard.services.models import RunRecord
from featureguard.services.verification_service import VerificationService


def _status_from_sufficiency(suff: EvidenceSufficiency) -> CoverageStatus:
    if suff is EvidenceSufficiency.SUFFICIENT:
        return CoverageStatus.COVERED
    if suff is EvidenceSufficiency.PARTIAL:
        return CoverageStatus.PARTIAL
    return CoverageStatus.UNEXERCISED


class VerificationDiffService:
    """Strictly read-only service producing deterministic M21.1 ``VerificationDiffReport``."""

    def __init__(
        self,
        *,
        verification_service: VerificationService | None = None,
        coverage_service: CoverageService | None = None,
    ) -> None:
        self._verification = verification_service or VerificationService()
        self._coverage = coverage_service or CoverageService(
            verification_service=self._verification
        )

    def _open_handle(self, project_root: str | Path) -> Any:
        try:
            return open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def _load_sidecar(
        self,
        root: Path,
        record: RunRecord,
        label: str,
        warnings: list[str],
    ) -> tuple[AssertionMetadataSidecar | None, str]:
        if record.assertion_meta_ref is None:
            warnings.append(f"{label} run has no persisted M19 assertion metadata sidecar.")
            return None, "unavailable_not_persisted"
        try:
            safe_ref = validate_assertion_meta_ref(record.assertion_meta_ref)
            meta_path = resolve_contained_path(root, ArtifactCategory.RUNS, safe_ref)
            if not meta_path.is_file():
                raise ValueError(f"Referenced sidecar '{safe_ref}' is missing.")
            limits = AssertionMetaLimits()
            if meta_path.stat().st_size > limits.max_json_bytes:
                raise ValueError(f"Sidecar '{safe_ref}' exceeds max_json_bytes.")
            stem = safe_ref[:-5] if safe_ref.endswith(".json") else safe_ref
            payload = load_artifact(
                root,
                ArtifactCategory.RUNS,
                stem,
                expected_schema_version=ASSERTION_META_SCHEMA_VERSION,
                max_bytes=limits.max_json_bytes,
            )
            sidecar = deserialize_assertion_meta(payload, limits=limits)
            if (
                record.assertion_meta_sha256 is None
                or sidecar.content_sha256() != record.assertion_meta_sha256
            ):
                raise ValueError(
                    "Sidecar content_sha256 does not match RunRecord.assertion_meta_sha256."
                )
            if sidecar.workflow_id != record.workflow_id:
                raise ValueError(
                    f"Sidecar workflow_id ({sidecar.workflow_id!r}) != "
                    f"RunRecord.workflow_id ({record.workflow_id!r})."
                )
            verify_persisted_assertion_strengths(sidecar)
            return sidecar, "loaded"
        except (ProjectError, OSError, UnicodeDecodeError, ValueError) as exc:
            warnings.append(f"{label} M19 assertion metadata sidecar rejected: {exc}")
            return None, "rejected"

    def diff_runs(
        self,
        project_root: str | Path,
        baseline_run_name: str,
        candidate_run_name: str,
        *,
        spec_name: str | None = None,
    ) -> VerificationDiffReport:
        """Compare two persisted runs strictly read-only and fail closed on incompatibilities."""
        handle = self._open_handle(project_root)
        root = handle.root_path
        warnings: list[str] = []

        baseline = self._verification.load_run(root, baseline_run_name)
        candidate = self._verification.load_run(root, candidate_run_name)

        try:
            identity = RunComparisonIdentity(
                baseline_run_id=baseline.workflow_id,
                candidate_run_id=candidate.workflow_id,
                spec_id=baseline.spec_id or candidate.spec_id,
                baseline_spec_id=baseline.spec_id,
                candidate_spec_id=candidate.spec_id,
                baseline_spec_hashes=baseline.spec_hashes,
                candidate_spec_hashes=candidate.spec_hashes,
            )
        except ValueError as exc:
            raise ServiceValidationError(f"Incompatible runs for comparison: {exc}") from exc

        b_report = baseline.verification_report
        c_report = candidate.verification_report
        inventories_comparable = b_report is not None and c_report is not None
        if not inventories_comparable:
            warnings.append(
                "One or both runs lack a persisted M4 VerificationReport; "
                "missing entries will be marked unavailable rather than new/removed."
            )

        b_req_ids = [r.requirement_id for r in b_report.requirement_results] if b_report else []
        c_req_ids = [r.requirement_id for r in c_report.requirement_results] if c_report else []
        dup_ids: set[str] = set()
        dup_ids.update(detect_duplicate_ids(b_req_ids))
        dup_ids.update(detect_duplicate_ids(c_req_ids))
        if dup_ids:
            inventories_comparable = False
            warnings.append(
                f"Duplicate requirement ID(s) detected: {sorted(dup_ids)}; "
                "marking inventories non-comparable."
            )

        b_verdicts: dict[str, OracleVerdictKind] = (
            {r.requirement_id: r.verdict for r in b_report.requirement_results}
            if b_report
            else {}
        )
        c_verdicts: dict[str, OracleVerdictKind] = (
            {r.requirement_id: r.verdict for r in c_report.requirement_results}
            if c_report
            else {}
        )
        all_req_ids = sorted(set(b_verdicts) | set(c_verdicts))
        verdict_diffs: list[RequirementVerdictDiff] = []
        for req_id in all_req_ids:
            if req_id in dup_ids:
                verdict_diffs.append(
                    RequirementVerdictDiff(
                        requirement_id=req_id,
                        baseline_verdict=b_verdicts.get(req_id),
                        candidate_verdict=c_verdicts.get(req_id),
                        transition=VerdictTransitionKind.UNAVAILABLE,
                        note="Duplicate requirement_id prevented unambiguous comparison.",
                    )
                )
                continue
            bv = b_verdicts.get(req_id)
            cv = c_verdicts.get(req_id)
            trans = classify_verdict_transition(
                bv, cv, inventories_comparable=inventories_comparable
            )
            verdict_diffs.append(
                RequirementVerdictDiff(
                    requirement_id=req_id,
                    baseline_verdict=bv,
                    candidate_verdict=cv,
                    transition=trans,
                )
            )

        # M19 assertion-strength comparison
        b_meta, _b_meta_status = self._load_sidecar(root, baseline, "Baseline", warnings)
        c_meta, _c_meta_status = self._load_sidecar(root, candidate, "Candidate", warnings)
        sidecars_available = b_meta is not None and c_meta is not None

        strength_diffs: list[AssertionStrengthDiff] = []
        b_dup_asrt: set[str] = set()
        c_dup_asrt: set[str] = set()
        if b_meta is not None:
            b_dup_asrt.update(detect_duplicate_ids([a.assertion_id for a in b_meta.assertions]))
        if c_meta is not None:
            c_dup_asrt.update(detect_duplicate_ids([a.assertion_id for a in c_meta.assertions]))
        asrt_dups = b_dup_asrt | c_dup_asrt
        if asrt_dups:
            dup_ids.update(asrt_dups)
            warnings.append(
                f"Duplicate assertion ID(s) detected in M19 sidecars: {sorted(asrt_dups)}."
            )

        b_asrt = {a.assertion_id: a for a in b_meta.assertions} if b_meta else {}
        c_asrt = {a.assertion_id: a for a in c_meta.assertions} if c_meta else {}
        all_asrt_ids = sorted(set(b_asrt) | set(c_asrt))
        for aid in all_asrt_ids:
            ba = b_asrt.get(aid)
            ca = c_asrt.get(aid)
            req_id = (
                (ba.requirement_id if ba else None)
                or (ca.requirement_id if ca else None)
                or "UNSPECIFIED"
            )
            if aid in asrt_dups:
                strength_diffs.append(
                    AssertionStrengthDiff(
                        assertion_id=aid,
                        requirement_id=req_id,
                        baseline_strength=ba.strength if ba else None,
                        candidate_strength=ca.strength if ca else None,
                        transition=StrengthTransitionKind.UNAVAILABLE,
                        note="Duplicate assertion_id prevented unambiguous comparison.",
                    )
                )
                continue
            trans = classify_strength_transition(
                ba.strength if ba else None,
                ca.strength if ca else None,
                sidecars_available=sidecars_available,
                inventories_comparable=inventories_comparable,
            )
            strength_diffs.append(
                AssertionStrengthDiff(
                    assertion_id=aid,
                    requirement_id=req_id,
                    baseline_strength=ba.strength if ba else None,
                    candidate_strength=ca.strength if ca else None,
                    transition=trans,
                )
            )

        # M18 coverage / sufficiency comparison (requires explicit spec_name)
        coverage_available = False
        b_cov: dict[str, RequirementCoverageReport] = {}
        c_cov: dict[str, RequirementCoverageReport] = {}
        if spec_name is not None:
            try:
                b_res = self._coverage.analyze(root, spec_name=spec_name, run_name=baseline_run_name)
                c_res = self._coverage.analyze(root, spec_name=spec_name, run_name=candidate_run_name)
                b_cov = {r.requirement_id: r for r in b_res.matrix.requirements}
                c_cov = {r.requirement_id: r for r in c_res.matrix.requirements}
                coverage_available = True
            except (ServiceNotFoundError, ServiceValidationError) as exc:
                warnings.append(f"M18 coverage comparison unavailable: {exc}")
        else:
            warnings.append(
                "No spec_name provided; M18 coverage comparison marked unavailable."
            )

        cov_req_ids = sorted(set(all_req_ids) | set(b_cov) | set(c_cov))
        coverage_diffs: list[RequirementCoverageDiff] = []
        for req_id in cov_req_ids:
            br = b_cov.get(req_id)
            cr = c_cov.get(req_id)
            b_suff = br.evidence_sufficiency if br else None
            c_suff = cr.evidence_sufficiency if cr else None
            b_stat = _status_from_sufficiency(b_suff) if b_suff is not None else None
            c_stat = _status_from_sufficiency(c_suff) if c_suff is not None else None
            change = (
                classify_coverage_change(
                    b_stat,
                    c_stat,
                    baseline_sufficiency=b_suff,
                    candidate_sufficiency=c_suff,
                    coverage_available=coverage_available,
                )
                if coverage_available
                else CoverageChangeKind.UNAVAILABLE
            )
            coverage_diffs.append(
                RequirementCoverageDiff(
                    requirement_id=req_id,
                    baseline_status=b_stat,
                    candidate_status=c_stat,
                    baseline_sufficiency=b_suff,
                    candidate_sufficiency=c_suff,
                    change=change,
                )
            )

        return VerificationDiffReport(
            identity=identity,
            verdict_diffs=tuple(verdict_diffs),
            strength_diffs=tuple(strength_diffs),
            coverage_diffs=tuple(coverage_diffs),
            sidecars_available=sidecars_available,
            coverage_available=coverage_available,
            inventories_comparable=inventories_comparable,
            duplicate_ids=tuple(sorted(dup_ids)),
            warnings=tuple(warnings),
        )
