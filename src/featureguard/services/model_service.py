"""StateFlow model review, enrichment, and approval service (M8.2)."""

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any

from featureguard.llm.base import LLMError, LLMProvider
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
    write_atomic_json_value,
)
from featureguard.services.errors import (
    ServiceApprovalError,
    ServiceError,
    ServiceExecutionError,
    ServiceNotFoundError,
    ServiceValidationError,
)
from featureguard.services.models import (
    ApprovalServiceResult,
    CandidateModelServiceResult,
    DOMAIN_SERIALIZATION_VERSION,
)
from featureguard.services.requirement_service import RequirementReviewService
from featureguard.services.serialization import (
    deserialize_action_bindings,
    deserialize_approval_record,
    deserialize_enrichment_result,
    deserialize_initial_setup,
    serialize_action_bindings,
    serialize_approval_record,
    serialize_enrichment_result,
    serialize_initial_setup,
)
from featureguard.stateflow import (
    ActionBinding,
    ApprovalVerificationResult,
    BindingApprovalStatus,
    BindingOrigin,
    ElementSupportAssessment,
    InitialStateSetup,
    ModelApprovalRecord,
    SemanticSupportStatus,
    StateFlowEnrichmentError,
    StateModel,
    StateModelBuildResult,
    StateModelEnrichmentResult,
    build_state_model,
    create_approval_record,
    diagnose_approval_record,
    enrich_state_model,
    modify_candidate_model,
    validate_state_model,
)


class ModelReviewService:
    """Application service for StateFlow candidate enrichment, review, and approval."""

    def __init__(
        self,
        requirement_service: RequirementReviewService | None = None,
    ) -> None:
        self._req_service = requirement_service or RequirementReviewService()

    def build_deterministic_model(
        self,
        project_root: str | Path,
        *,
        spec_name: str = "spec",
    ) -> StateModelBuildResult:
        """Build a deterministic StateModel skeleton from a persisted spec."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        spec = self._req_service.load_spec(handle.root_path, spec_name)
        return build_state_model(spec, limits=handle.config.stateflow_limits)

    def enrich_model(
        self,
        project_root: str | Path,
        provider: LLMProvider,
        *,
        spec_name: str = "spec",
        candidate_name: str = "candidate_model",
        temperature: float = 0.0,
        timeout_s: float | None = None,
        overwrite: bool = False,
    ) -> CandidateModelServiceResult:
        """Run AI-assisted StateFlow enrichment and persist the candidate model."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        spec = self._req_service.load_spec(handle.root_path, spec_name)
        try:
            enrichment = enrich_state_model(
                spec,
                provider,
                limits=handle.config.stateflow_limits,
                temperature=temperature,
                timeout_s=timeout_s,
            )
        except StateFlowEnrichmentError as exc:
            raise ServiceValidationError(f"StateFlow enrichment failed: {exc}") from exc
        except LLMError as exc:
            raise ServiceExecutionError(f"LLM provider error during enrichment: {exc}") from exc

        validation = (
            validate_state_model(
                enrichment.model,
                spec=spec,
                limits=handle.config.stateflow_limits,
            )
            if enrichment.model is not None
            else None
        )
        try:
            save_artifact(
                handle.root_path,
                ArtifactCategory.MODELS,
                candidate_name,
                serialize_enrichment_result(enrichment),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return CandidateModelServiceResult(
            candidate_name=candidate_name,
            result=enrichment,
            validation=validation,
        )

    def list_models(self, project_root: str | Path) -> tuple[ArtifactInfo, ...]:
        """List persisted candidate StateModel artifacts."""
        try:
            handle = open_project(project_root)
            return list_artifacts(handle.root_path, ArtifactCategory.MODELS)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def list_approvals(self, project_root: str | Path) -> tuple[ArtifactInfo, ...]:
        """List persisted ModelApprovalRecord artifacts."""
        try:
            handle = open_project(project_root)
            return list_artifacts(handle.root_path, ArtifactCategory.APPROVALS)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def assess_candidate_elements(
        self,
        project_root: str | Path,
        candidate_name: str,
        *,
        reviewer_id: str,
        decisions: Mapping[str, Any],
        spec_name: str = "spec",
        approval_name: str = "approval",
        notes: str = "",
        overwrite: bool = False,
    ) -> ApprovalServiceResult:
        """Apply explicit per-element human decisions and approve candidate if all confirmed."""
        candidate = self.load_candidate(project_root, candidate_name)
        if not candidate.element_assessments:
            raise ServiceApprovalError(
                "Candidate has no element support assessments to review."
            )

        decision_lookup = self._extract_decision_lookup(candidate, decisions)
        decision_map = {
            "confirm": SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
            "reject": SemanticSupportStatus.UNSUPPORTED,
            "unresolved": SemanticSupportStatus.UNRESOLVED,
        }
        updated: list[ElementSupportAssessment] = []
        for assessment in candidate.element_assessments:
            key = f"{assessment.element_kind}:{assessment.element_id}"
            raw_decision = decision_lookup.get(key)
            if not isinstance(raw_decision, str) or raw_decision.strip().lower() not in decision_map:
                raise ServiceApprovalError(
                    f"Missing or invalid explicit reviewer decision for {key!r}; "
                    "expected 'confirm', 'reject', or 'unresolved'."
                )
            new_status = decision_map[raw_decision.strip().lower()]
            updated.append(replace(assessment, semantic_support=new_status))

        return self.approve_candidate(
            project_root,
            candidate_name,
            spec_name=spec_name,
            approval_name=approval_name,
            approved=True,
            reviewer_id=reviewer_id,
            reviewed_assessments=tuple(updated),
            notes=notes,
            overwrite=overwrite,
        )

    @staticmethod
    def _extract_decision_lookup(
        candidate: StateModelEnrichmentResult,
        decisions: Mapping[str, Any],
    ) -> dict[str, str]:
        if not isinstance(decisions, Mapping):
            raise ServiceApprovalError("Assessments payload must be a JSON object.")
        if "assessments" in decisions:
            cand_id = decisions.get("candidate_id")
            if cand_id != candidate.candidate_id:
                raise ServiceApprovalError(
                    f"Assessment template candidate_id {cand_id!r} does not match "
                    f"candidate {candidate.candidate_id!r}."
                )
            cand_ver = decisions.get("candidate_version")
            if cand_ver != candidate.candidate_version:
                raise ServiceApprovalError(
                    f"Assessment template candidate_version {cand_ver!r} does not match "
                    f"candidate version {candidate.candidate_version!r}."
                )
            entries = decisions.get("assessments")
            if not isinstance(entries, list) or not entries:
                raise ServiceApprovalError(
                    "Assessment template 'assessments' must be a non-empty list."
                )
            lookup: dict[str, str] = {}
            for idx, item in enumerate(entries):
                if not isinstance(item, Mapping):
                    raise ServiceApprovalError(
                        f"Assessment template entry [{idx}] must be a JSON object."
                    )
                kind = item.get("element_kind")
                eid = item.get("element_id")
                dec = item.get("decision")
                if not isinstance(kind, str) or not kind.strip():
                    raise ServiceApprovalError(
                        f"Assessment template entry [{idx}] is missing 'element_kind'."
                    )
                if not isinstance(eid, str) or not eid.strip():
                    raise ServiceApprovalError(
                        f"Assessment template entry [{idx}] is missing 'element_id'."
                    )
                if not isinstance(dec, str):
                    raise ServiceApprovalError(
                        f"Assessment template entry [{idx}] must have a string 'decision'."
                    )
                key = f"{kind}:{eid}"
                if key in lookup:
                    raise ServiceApprovalError(
                        f"Duplicate assessment entry for element {key!r}."
                    )
                lookup[key] = dec
            return lookup
        return {str(k): v for k, v in decisions.items() if isinstance(v, str)}

    def load_candidate(
        self,
        project_root: str | Path,
        candidate_name: str = "candidate_model",
    ) -> StateModelEnrichmentResult:
        """Load and deserialize a persisted StateModelEnrichmentResult."""
        try:
            handle = open_project(project_root)
            if not artifact_exists(handle.root_path, ArtifactCategory.MODELS, candidate_name):
                raise ServiceNotFoundError(
                    f"Candidate model {candidate_name!r} not found in project."
                )
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.MODELS,
                candidate_name,
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return deserialize_enrichment_result(payload)

    def modify_candidate(
        self,
        project_root: str | Path,
        candidate_name: str,
        modified_model: StateModel,
        *,
        spec_name: str = "spec",
        modified_assessments: Sequence[ElementSupportAssessment] | None = None,
        output_candidate_name: str | None = None,
        overwrite: bool = False,
    ) -> CandidateModelServiceResult:
        """Modify a candidate model, increment its version, and persist the update."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        prior = self.load_candidate(handle.root_path, candidate_name)
        spec = self._req_service.load_spec(handle.root_path, spec_name)

        assessments_tuple = (
            tuple(modified_assessments) if modified_assessments is not None else None
        )
        try:
            updated = modify_candidate_model(
                prior,
                modified_model,
                spec,
                modified_assessments=assessments_tuple,
                limits=handle.config.stateflow_limits,
            )
        except (StateFlowEnrichmentError, ValueError) as exc:
            raise ServiceValidationError(f"Candidate modification failed: {exc}") from exc

        validation = (
            validate_state_model(
                updated.model,
                spec=spec,
                limits=handle.config.stateflow_limits,
            )
            if updated.model is not None
            else None
        )
        target_name = output_candidate_name or candidate_name
        try:
            save_artifact(
                handle.root_path,
                ArtifactCategory.MODELS,
                target_name,
                serialize_enrichment_result(updated),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return CandidateModelServiceResult(
            candidate_name=target_name,
            result=updated,
            validation=validation,
        )

    def approve_candidate(
        self,
        project_root: str | Path,
        candidate_name: str = "candidate_model",
        *,
        spec_name: str = "spec",
        approval_name: str = "approval",
        approved: bool = True,
        reviewer_id: str,
        reviewed_assessments: Sequence[ElementSupportAssessment] | None = None,
        notes: str = "",
        reviewed_at: datetime | None = None,
        overwrite: bool = False,
    ) -> ApprovalServiceResult:
        """Create, verify, and persist a ModelApprovalRecord for a candidate model."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        candidate = self.load_candidate(handle.root_path, candidate_name)
        spec = self._req_service.load_spec(handle.root_path, spec_name)

        reviewed_tuple = (
            tuple(reviewed_assessments) if reviewed_assessments is not None else None
        )
        try:
            record = create_approval_record(
                candidate,
                spec,
                approved=approved,
                reviewer_id=reviewer_id,
                reviewed_assessments=reviewed_tuple,
                limits=handle.config.stateflow_limits,
                notes=notes,
                reviewed_at=reviewed_at,
            )
        except (StateFlowEnrichmentError, ValueError) as exc:
            raise ServiceApprovalError(f"Approval record creation failed: {exc}") from exc

        reviewed_candidate = (
            replace(candidate, element_assessments=reviewed_tuple)
            if reviewed_tuple is not None
            else candidate
        )
        verification = diagnose_approval_record(
            record,
            reviewed_candidate,
            spec,
            limits=handle.config.stateflow_limits,
        )
        try:
            if reviewed_tuple is not None and verification.is_valid:
                save_artifact(
                    handle.root_path,
                    ArtifactCategory.MODELS,
                    candidate_name,
                    serialize_enrichment_result(reviewed_candidate),
                    schema_version=DOMAIN_SERIALIZATION_VERSION,
                    overwrite=True,
                )
            save_artifact(
                handle.root_path,
                ArtifactCategory.APPROVALS,
                approval_name,
                serialize_approval_record(record),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return ApprovalServiceResult(
            approval_name=approval_name,
            record=record,
            verification=verification,
        )

    def load_approval(
        self,
        project_root: str | Path,
        approval_name: str = "approval",
    ) -> ModelApprovalRecord:
        """Load and deserialize a persisted ModelApprovalRecord."""
        try:
            handle = open_project(project_root)
            if not artifact_exists(handle.root_path, ArtifactCategory.APPROVALS, approval_name):
                raise ServiceNotFoundError(
                    f"Approval record {approval_name!r} not found in project."
                )
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.APPROVALS,
                approval_name,
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return deserialize_approval_record(payload)

    def verify_approval(
        self,
        project_root: str | Path,
        candidate_name: str = "candidate_model",
        approval_name: str = "approval",
        *,
        spec_name: str = "spec",
    ) -> ApprovalVerificationResult:
        """Verify a persisted approval record against a candidate model and spec."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        candidate = self.load_candidate(handle.root_path, candidate_name)
        record = self.load_approval(handle.root_path, approval_name)
        spec = self._req_service.load_spec(handle.root_path, spec_name)
        return diagnose_approval_record(
            record,
            candidate,
            spec,
            limits=handle.config.stateflow_limits,
        )

    def save_bindings(
        self,
        project_root: str | Path,
        action_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding],
        *,
        initial_setup: InitialStateSetup | None = None,
        bindings_name: str = "bindings",
        overwrite: bool = False,
    ) -> Path:
        """Persist secret-safe ActionBindings and optional InitialStateSetup."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        bindings_map: Mapping[str, ActionBinding]
        if isinstance(action_bindings, Mapping):
            bindings_map = action_bindings
        else:
            bindings_map = {b.transition_id: b for b in action_bindings}

        payload: dict[str, object] = {
            "action_bindings": serialize_action_bindings(bindings_map),
            "initial_setup": (
                serialize_initial_setup(initial_setup) if initial_setup is not None else None
            ),
        }
        try:
            return save_artifact(
                handle.root_path,
                ArtifactCategory.BINDINGS,
                bindings_name,
                payload,
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def find_bindings_for_candidate(
        self,
        project_root: str | Path,
        candidate_name: str,
    ) -> list[tuple[str, str]]:
        """Return ``(bindings_name, status)`` for bindings covering a candidate's transitions."""
        try:
            cand = self.load_candidate(project_root, candidate_name)
        except ServiceError:
            return []
        if cand.model is None or not cand.model.transitions:
            return []
        cand_tids = {t.transition_id for t in cand.model.transitions}
        matches: list[tuple[str, str]] = []
        try:
            names = list_artifacts(project_root, ArtifactCategory.BINDINGS)
        except ProjectError:
            return []
        for info in names:
            bname = info.name
            try:
                bmap, _ = self.load_bindings(project_root, bname)
            except ServiceError:
                continue
            if not cand_tids.issubset(bmap.keys()):
                continue
            statuses = {bmap[tid].approval_status.value for tid in cand_tids}
            if statuses == {"approved"}:
                matches.append((bname, "approved"))
            elif "pending_approval" in statuses:
                matches.append((bname, "pending_approval"))
        return matches

    def load_bindings(
        self,
        project_root: str | Path,
        bindings_name: str = "bindings",
    ) -> tuple[dict[str, ActionBinding], InitialStateSetup | None]:
        """Load persisted ActionBindings and optional InitialStateSetup."""
        try:
            handle = open_project(project_root)
            if not artifact_exists(handle.root_path, ArtifactCategory.BINDINGS, bindings_name):
                raise ServiceNotFoundError(
                    f"Bindings artifact {bindings_name!r} not found in project."
                )
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.BINDINGS,
                bindings_name,
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        raw_bindings = payload.get("action_bindings")
        if not isinstance(raw_bindings, Mapping):
            raise ServiceValidationError("Invalid bindings artifact: missing 'action_bindings' mapping.")
        bindings = deserialize_action_bindings(raw_bindings)
        raw_setup = payload.get("initial_setup")
        setup = deserialize_initial_setup(raw_setup) if raw_setup is not None else None
        return bindings, setup

    def import_bindings_payload(
        self,
        project_root: str | Path,
        payload: Mapping[str, object],
        *,
        bindings_name: str = "bindings",
        overwrite: bool = False,
    ) -> tuple[Path, int, bool]:
        """Strictly validate and persist user-authored ActionBindings and optional InitialStateSetup."""
        if not isinstance(payload, Mapping):
            raise ServiceValidationError("Bindings payload must be a JSON object.")
        allowed_keys = {"action_bindings", "initial_setup"}
        extra_keys = set(payload.keys()) - allowed_keys
        if extra_keys:
            raise ServiceValidationError(
                f"Unexpected top-level keys in bindings file: {sorted(extra_keys)}."
            )
        raw_bindings = payload.get("action_bindings")
        if not isinstance(raw_bindings, Mapping):
            raise ServiceValidationError(
                "Bindings file must contain an 'action_bindings' object."
            )
        bindings = deserialize_action_bindings(raw_bindings)
        raw_setup = payload.get("initial_setup")
        setup = deserialize_initial_setup(raw_setup) if raw_setup is not None else None
        saved_path = self.save_bindings(
            project_root,
            bindings,
            initial_setup=setup,
            bindings_name=bindings_name,
            overwrite=overwrite,
        )
        return saved_path, len(bindings), setup is not None

    @staticmethod
    def _prepare_template_target(output_path: str | Path) -> Path:
        if not str(output_path).strip():
            raise ServiceValidationError("Template output path cannot be empty.")
        target = Path(output_path)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ServiceValidationError(
                f"Failed to prepare template directory: {type(exc).__name__}."
            ) from exc
        return target

    def export_bindings_template(
        self,
        project_root: str | Path,
        candidate_name: str,
        output_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        """Generate an unapproved ActionBinding JSON template from a candidate model."""
        target = self._prepare_template_target(output_path)
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        candidate = self.load_candidate(handle.root_path, candidate_name)
        if candidate.model is None:
            raise ServiceValidationError(
                f"Candidate model {candidate_name!r} has no StateModel to generate bindings from."
            )

        bindings_map: dict[str, ActionBinding] = {}
        for transition in sorted(candidate.model.transitions, key=lambda t: t.transition_id):
            bindings_map[transition.transition_id] = ActionBinding(
                transition_id=transition.transition_id,
                method="POST",
                path_template=f"/TODO/{transition.transition_id}",
                origin=BindingOrigin.USER_EXPLICIT,
                approval_status=BindingApprovalStatus.PENDING_APPROVAL,
            )

        payload = {
            "action_bindings": serialize_action_bindings(bindings_map),
            "initial_setup": None,
        }
        try:
            write_atomic_json_value(target, payload, overwrite=overwrite)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return {
            "output_path": str(target),
            "candidate_name": candidate_name,
            "candidate_id": candidate.candidate_id,
            "candidate_version": candidate.candidate_version,
            "transition_count": len(bindings_map),
            "approval_status": BindingApprovalStatus.PENDING_APPROVAL.value,
        }

    def export_assessment_template(
        self,
        project_root: str | Path,
        candidate_name: str,
        output_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        """Export a read-only element assessment template initialized to UNRESOLVED."""
        target = self._prepare_template_target(output_path)
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        candidate = self.load_candidate(handle.root_path, candidate_name)
        if not candidate.element_assessments:
            raise ServiceApprovalError(
                "Candidate has no element support assessments to export."
            )

        att_details: dict[str, dict[str, Any]] = {}
        if candidate.model is not None:
            for tr in candidate.model.transitions:
                for att in tr.constraint_attestations:
                    key = f"{tr.transition_id}:{att.claim_ref}"
                    att_details[key] = {
                        "claim_text": att.claim_text,
                        "rationale": att.rationale,
                        "request_sha256": att.request_sha256,
                        "request": {
                            k: (dict(v) if hasattr(v, "items") else list(v) if isinstance(v, tuple) else v)
                            for k, v in att.request_summary.items()
                        },
                    }

        assessments_out: list[dict[str, Any]] = []
        for assessment in candidate.element_assessments:
            item: dict[str, Any] = {
                "element_kind": assessment.element_kind,
                "element_id": assessment.element_id,
                "decision": SemanticSupportStatus.UNRESOLVED.value,
                "proposal_origin": assessment.proposal_origin.value,
                "source_claims": [
                    {
                        "requirement_id": claim.requirement_id,
                        "claim_ref": claim.claim_ref,
                        "provenance": claim.provenance.value,
                        "clarification_id": claim.clarification_id,
                    }
                    for claim in assessment.source_claims
                ],
                "support_explanation": assessment.support_explanation,
            }
            if assessment.element_kind == "constraint_attestation" and assessment.element_id in att_details:
                item["attestation"] = att_details[assessment.element_id]
            assessments_out.append(item)

        payload = {
            "schema_version": DOMAIN_SERIALIZATION_VERSION,
            "candidate_id": candidate.candidate_id,
            "candidate_version": candidate.candidate_version,
            "assessments": assessments_out,
        }
        try:
            write_atomic_json_value(target, payload, overwrite=overwrite)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return {
            "output_path": str(target),
            "candidate_name": candidate_name,
            "candidate_id": candidate.candidate_id,
            "candidate_version": candidate.candidate_version,
            "element_count": len(candidate.element_assessments),
            "initial_status": SemanticSupportStatus.UNRESOLVED.value,
        }
