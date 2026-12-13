"""Verification orchestration and run history service (M8.2)."""

from collections.abc import Mapping, Sequence
from pathlib import Path

from featureguard.llm.base import LLMProvider
from featureguard.orchestrator import (
    OrchestrationLimits,
    OrchestrationRequest,
    run_verification_workflow,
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
)
from featureguard.services.errors import (
    ServiceExecutionError,
    ServiceNotFoundError,
    ServiceValidationError,
)
from featureguard.services.model_service import ModelReviewService
from featureguard.services.models import DOMAIN_SERIALIZATION_VERSION, RunRecord
from featureguard.services.requirement_service import RequirementReviewService
from featureguard.services.serialization import (
    deserialize_run_record,
    serialize_run_record,
)
from featureguard.stateflow import ActionBinding, InitialStateSetup


class VerificationService:
    """Application service coordinating M6.7 verification workflows and run persistence."""

    def __init__(
        self,
        requirement_service: RequirementReviewService | None = None,
        model_service: ModelReviewService | None = None,
    ) -> None:
        self._req_service = requirement_service or RequirementReviewService()
        self._model_service = model_service or ModelReviewService(self._req_service)

    def run_verification(
        self,
        project_root: str | Path,
        *,
        spec_name: str = "spec",
        candidate_name: str = "candidate_model",
        approval_name: str = "approval",
        bindings_name: str | None = "bindings",
        action_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding] | None = None,
        initial_setup: InitialStateSetup | None = None,
        setup_authorized: bool = False,
        target_base_url: str | None = None,
        allow_private_network: bool | None = None,
        allow_loopback: bool | None = None,
        require_clarifications_resolved: bool | None = None,
        include_diagnostic_scenarios: bool = False,
        candidate_root_path: str | Path | None = None,
        enable_explanation: bool = False,
        explainer_provider: LLMProvider | None = None,
        run_name: str | None = None,
        overwrite: bool = False,
    ) -> RunRecord:
        """Execute unified verification using Path C (approved enrichment candidate)."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        spec = self._req_service.load_spec(handle.root_path, spec_name)
        candidate = self._model_service.load_candidate(handle.root_path, candidate_name)
        approval = self._model_service.load_approval(handle.root_path, approval_name)

        resolved_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding] = ()
        resolved_setup = initial_setup
        if action_bindings is not None:
            resolved_bindings = action_bindings
        elif bindings_name is not None:
            loaded_bindings, loaded_setup = self._model_service.load_bindings(
                handle.root_path, bindings_name
            )
            resolved_bindings = loaded_bindings
            if resolved_setup is None:
                resolved_setup = loaded_setup

        effective_base_url = (
            target_base_url if target_base_url is not None else handle.config.target_base_url
        )
        effective_private = (
            allow_private_network
            if allow_private_network is not None
            else handle.config.allow_private_network
        )
        effective_loopback = (
            allow_loopback if allow_loopback is not None else handle.config.allow_loopback
        )
        effective_clarified = (
            require_clarifications_resolved
            if require_clarifications_resolved is not None
            else False
        )
        effective_candidate_root = candidate_root_path

        limits = OrchestrationLimits(
            stateflow=handle.config.stateflow_limits,
            runner=handle.config.runner_limits,
        )

        try:
            request = OrchestrationRequest(
                spec=spec,
                enrichment_candidate=candidate,
                model_approval_record=approval,
                action_bindings=resolved_bindings,
                initial_setup=resolved_setup,
                setup_authorized=setup_authorized,
                target_base_url=effective_base_url,
                allow_private_network=effective_private,
                allow_loopback=effective_loopback,
                require_clarifications_resolved=effective_clarified,
                include_diagnostic_scenarios=include_diagnostic_scenarios,
                candidate_root_path=effective_candidate_root,
                limits=limits,
                run_id=run_name,
                enable_explanation=enable_explanation,
                explainer_provider=explainer_provider,
            )
            orch_result = run_verification_workflow(request)
        except ValueError as exc:
            raise ServiceValidationError(f"Invalid verification request: {exc}") from exc
        except Exception as exc:
            raise ServiceExecutionError(f"Verification workflow execution failed: {exc}") from exc

        record = RunRecord(
            workflow_id=orch_result.workflow_id,
            project_id=handle.metadata.project_id,
            status=orch_result.status,
            spec_id=orch_result.spec_id,
            spec_hashes=orch_result.spec_hashes,
            candidate_id=candidate.candidate_id,
            candidate_version=candidate.candidate_version,
            approval_fingerprint=approval.approval_fingerprint,
            model_approval_verified=orch_result.model_approval_verified,
            provider_health_summaries=orch_result.provider_health_summaries,
            stage_summaries=orch_result.stage_summaries,
            verification_report=orch_result.verification_report,
            explanation_requested=orch_result.explanation_requested,
            explanation_result=orch_result.explanation_result,
            diagnostics=orch_result.diagnostics,
        )

        target_run_name = run_name or record.workflow_id
        try:
            save_artifact(
                handle.root_path,
                ArtifactCategory.RUNS,
                target_run_name,
                serialize_run_record(record),
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return record

    def load_run(
        self,
        project_root: str | Path,
        run_name: str,
    ) -> RunRecord:
        """Load and deserialize a persisted RunRecord."""
        try:
            handle = open_project(project_root)
            if not artifact_exists(handle.root_path, ArtifactCategory.RUNS, run_name):
                raise ServiceNotFoundError(f"Run record {run_name!r} not found in project.")
            payload = load_artifact(
                handle.root_path,
                ArtifactCategory.RUNS,
                run_name,
                expected_schema_version=DOMAIN_SERIALIZATION_VERSION,
            )
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        return deserialize_run_record(payload)

    def list_runs(self, project_root: str | Path) -> tuple[ArtifactInfo, ...]:
        """List persisted verification run records in a project."""
        try:
            handle = open_project(project_root)
            return list_artifacts(handle.root_path, ArtifactCategory.RUNS)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
