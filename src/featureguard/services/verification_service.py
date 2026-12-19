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
from featureguard.services.candidate_service import CandidateService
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
        candidate_service: CandidateService | None = None,
    ) -> None:
        self._req_service = requirement_service or RequirementReviewService()
        self._model_service = model_service or ModelReviewService(self._req_service)
        self._candidate_service = candidate_service or CandidateService()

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
        env_refs: Mapping[str, str] | None = None,
        non_secret_env_refs: Sequence[str] = (),
        secret_environ: Mapping[str, str] | None = None,
        candidate_config_name: str | None = None,
    ) -> RunRecord:
        """Execute unified verification using Path C (approved enrichment candidate)."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        cand_cfg = (
            self._candidate_service.get_candidate(handle.root_path, candidate_config_name)
            if candidate_config_name is not None
            else None
        )

        effective_spec_name = (
            cand_cfg.spec_name
            if (cand_cfg is not None and cand_cfg.spec_name is not None and spec_name == "spec")
            else spec_name
        )
        spec = self._req_service.load_spec(handle.root_path, effective_spec_name)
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
            target_base_url
            if target_base_url is not None
            else (
                cand_cfg.target_base_url
                if cand_cfg is not None and cand_cfg.target_base_url is not None
                else handle.config.target_base_url
            )
        )
        effective_private = (
            allow_private_network
            if allow_private_network is not None
            else (
                cand_cfg.allow_private_network
                if cand_cfg is not None
                else handle.config.allow_private_network
            )
        )
        effective_loopback = (
            allow_loopback
            if allow_loopback is not None
            else (
                cand_cfg.allow_loopback
                if cand_cfg is not None
                else handle.config.allow_loopback
            )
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

        # Precedence: global secret_env_refs < candidate_config.env_refs < execution env_refs (< binding.env_refs in compiler).
        merged_env_refs: dict[str, str] = dict(handle.resolved_config.secret_env_refs)
        if cand_cfg is not None:
            merged_env_refs.update(cand_cfg.env_refs)
        if env_refs is not None:
            merged_env_refs.update(env_refs)

        # Conservative non-secret classification: candidate non_secret_env_refs cannot downgrade
        # keys declared as secrets at global or execution level.
        merged_non_secret: set[str] = set(non_secret_env_refs)
        if cand_cfg is not None:
            global_keys = set(handle.resolved_config.secret_env_refs.keys())
            exec_secret_keys = set(env_refs.keys()) - merged_non_secret if env_refs else set()
            for item in cand_cfg.non_secret_env_refs:
                if item not in global_keys and item not in exec_secret_keys:
                    merged_non_secret.add(item)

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
                env_refs=merged_env_refs,
                non_secret_env_refs=tuple(sorted(merged_non_secret)),
                secret_environ=secret_environ,
            )
            orch_result = run_verification_workflow(request)
        except ValueError as exc:
            raise ServiceValidationError(f"Invalid verification request: {exc}") from exc
        except Exception as exc:
            raise ServiceExecutionError(f"Verification workflow execution failed: {exc}") from exc

        target_run_name = run_name or orch_result.workflow_id
        meta_ref: str | None = None
        meta_sha256: str | None = None
        meta_path: Path | None = None
        created_new_meta = False
        if (
            orch_result.combined_oracle_mapping is not None
            and orch_result.verification_report is not None
            and orch_result.spec_id is not None
            and orch_result.spec_hashes is not None
        ):
            from featureguard.coverage.assertion_meta import (
                ASSERTION_META_SCHEMA_VERSION,
                build_assertion_meta_sidecar,
                serialize_assertion_meta,
                validate_assertion_meta_ref,
                verify_persisted_assertion_strengths,
            )

            try:
                sidecar = build_assertion_meta_sidecar(
                    run_id=target_run_name,
                    workflow_id=orch_result.workflow_id,
                    spec_id=orch_result.spec_id,
                    spec_hashes=orch_result.spec_hashes,
                    oracle_mapping=orch_result.combined_oracle_mapping,
                    verification_report=orch_result.verification_report,
                    sequence_summaries=orch_result.sequence_summaries,
                )
                verify_persisted_assertion_strengths(sidecar)
                meta_payload = serialize_assertion_meta(sidecar)
                meta_sha256 = sidecar.content_sha256()
                # Immutable digest-addressed sidecar name: never overwrites or deletes a previous run's sidecar
                meta_stem = f"{target_run_name}.{meta_sha256[:12]}.assertion_meta"
                meta_ref = validate_assertion_meta_ref(f"{meta_stem}.json")
                if not artifact_exists(handle.root_path, ArtifactCategory.RUNS, meta_stem):
                    meta_path = save_artifact(
                        handle.root_path,
                        ArtifactCategory.RUNS,
                        meta_stem,
                        meta_payload,
                        schema_version=ASSERTION_META_SCHEMA_VERSION,
                        overwrite=False,
                    )
                    created_new_meta = True
            except (ProjectError, ValueError) as exc:
                raise ServiceValidationError(f"Failed to persist assertion metadata sidecar: {exc}") from exc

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
            candidate_config_name=cand_cfg.candidate_name if cand_cfg is not None else None,
            candidate_config_fingerprint=(
                cand_cfg.config_fingerprint if cand_cfg is not None else None
            ),
            assertion_meta_ref=meta_ref,
            assertion_meta_sha256=meta_sha256,
        )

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
            # Only remove a brand-new sidecar created in this attempt; never delete a pre-existing one
            if created_new_meta and meta_path is not None:
                try:
                    meta_path.unlink(missing_ok=True)
                except OSError:
                    pass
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
        """List persisted verification run records in a project (excluding sidecars)."""
        try:
            handle = open_project(project_root)
            return tuple(
                info
                for info in list_artifacts(handle.root_path, ArtifactCategory.RUNS)
                if not info.name.endswith(".assertion_meta")
            )
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
