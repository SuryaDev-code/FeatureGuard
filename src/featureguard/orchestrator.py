"""Unified verification orchestration for FeatureGuard (M6.7).

Coordinates M1 target safety, M3 requirement intelligence, optional M5 advisory
static code intelligence, M6 StateFlow modeling/generation/compilation, M2
deterministic HTTP execution, and M4 independent Oracle evaluation without
weakening module authority boundaries.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
import hashlib
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any

from featureguard.code_intel.config import ScannerLimits
from featureguard.code_intel.pipeline import analyze_codebase_with_traceability
from featureguard.code_intel.scanner import CodeScanError
from featureguard.explainer import (
    ExplanationResult,
    VerificationExplanation,
    explain_verification_report,
)
from featureguard.llm.base import LLMProvider, ProviderHealthResult, SupportsHealthCheck
from featureguard.models import ExecutionTrace, TestSequence
from featureguard.oracle.evaluator import evaluate_spec
from featureguard.oracle.models import EvaluationContext, VerificationReport
from featureguard.oracle.validator import OracleMappingValidationError
from featureguard.requirements.analyzer import RequirementExtractionError, analyze_requirements
from featureguard.requirements.models import ExpectedBehaviourSpec, RequirementStatus
from featureguard.requirements.validator import (
    GroundingValidationError,
    validate_spec,
    validate_spec_structure,
)
from featureguard.runner.config import RunnerLimits
from featureguard.runner.executor import run_sequence
from featureguard.runner.secrets import (
    ResolvedSecretMap,
    SecretReference,
    SecretReferenceError,
    SecretResolver,
)
from featureguard.safety import TargetURLValidationError, validate_target_url
from featureguard.stateflow.compiler import (
    CompilationBundleResult,
    ExecutionCompilationStatus,
    OracleCompilationStatus,
    compile_scenarios,
)
from featureguard.stateflow.config import StateFlowLimits
from featureguard.stateflow.dependencies import build_dependency_graph
from featureguard.stateflow.enrichment import (
    DEFAULT_MAX_ENRICHMENT_RESPONSE_BYTES,
    ApprovalVerificationStatus,
    CandidateLifecycleState,
    ModelApprovalRecord,
    StateFlowEnrichmentError,
    StateModelEnrichmentResult,
    diagnose_approval_record,
    enrich_state_model,
)
from featureguard.stateflow.generator import (
    generate_scenarios,
    is_authoritative_stateless_transition,
)
from featureguard.stateflow.model_builder import build_state_model
from featureguard.stateflow.models import (
    ActionBinding,
    BindingApprovalStatus,
    DependencyStrength,
    InitialStateSetup,
    StateModel,
)
from featureguard.stateflow.validator import ValidationIssueSeverity, validate_state_model


class WorkflowStatus(StrEnum):
    """Distinct terminal or gate outcomes of a unified verification workflow."""

    COMPLETED = "completed"
    AWAITING_CLARIFICATION = "awaiting_clarification"
    AWAITING_MODEL_ENRICHMENT = "awaiting_model_enrichment"
    ENRICHMENT_FAILED = "enrichment_failed"
    AWAITING_MODEL_REVIEW = "awaiting_model_review"
    AWAITING_MODEL_APPROVAL = "awaiting_model_approval"
    INVALID_MODEL_APPROVAL = "invalid_model_approval"
    STALE_MODEL_APPROVAL = "stale_model_approval"
    NO_AUTHORITATIVE_SCENARIOS = "no_authoritative_scenarios"
    AWAITING_MISSING_BINDINGS = "awaiting_missing_bindings"
    AWAITING_BINDING_APPROVAL = "awaiting_binding_approval"
    AWAITING_BINDING_REPLACEMENT = "awaiting_binding_replacement"
    AWAITING_SETUP_AUTHORIZATION = "awaiting_setup_authorization"
    AWAITING_SETUP_VERIFICATION = "awaiting_setup_verification"
    NO_EXECUTABLE_SEQUENCES = "no_executable_sequences"
    COMPILED_NO_TARGET = "compiled_no_target"
    FAILED = "failed"


class StageStatus(StrEnum):
    """Execution status of an individual orchestration stage."""

    SUCCEEDED = "succeeded"
    SUCCEEDED_WITH_WARNINGS = "succeeded_with_warnings"
    SKIPPED = "skipped"
    BLOCKED = "blocked"
    FAILED = "failed"


class ProviderHealthStatus(StrEnum):
    """Operational health status of an LLMProvider (never a verification verdict)."""

    HEALTHY = "healthy"
    UNSUPPORTED = "unsupported"
    SERVER_UNREACHABLE = "server_unreachable"
    MODEL_UNAVAILABLE = "model_unavailable"
    CHECK_FAILED = "check_failed"


@dataclass(frozen=True)
class ProviderHealthSummary:
    """Secret-safe operational summary of an optional provider health check."""

    operation: str
    provider_type: str
    requested_model: str | None = None
    health_check_supported: bool = False
    status: ProviderHealthStatus = ProviderHealthStatus.UNSUPPORTED
    server_reachable: bool | None = None
    model_available: bool | None = None
    diagnostic_code: str = "PROVIDER_HEALTH_UNSUPPORTED"


@dataclass(frozen=True)
class OrchestrationLimits:
    """Composes existing immutable resource limits across M5, M6, and M2."""

    scanner: ScannerLimits = ScannerLimits()
    stateflow: StateFlowLimits = StateFlowLimits()
    runner: RunnerLimits = RunnerLimits()

    def __post_init__(self) -> None:
        if not isinstance(self.scanner, ScannerLimits):
            raise ValueError("scanner must be a ScannerLimits instance.")
        if not isinstance(self.stateflow, StateFlowLimits):
            raise ValueError("stateflow must be a StateFlowLimits instance.")
        if not isinstance(self.runner, RunnerLimits):
            raise ValueError("runner must be a RunnerLimits instance.")


@dataclass(frozen=True)
class OrchestrationRequest:
    """Validated input contract for a unified FeatureGuard verification workflow."""

    requirements_text: str | None = None
    llm_provider: LLMProvider | None = None
    spec: ExpectedBehaviourSpec | None = None
    spec_id: str | None = None
    target_base_url: str | None = None
    candidate_root_path: str | Path | None = None
    state_model: StateModel | None = None
    action_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding] = ()
    initial_setup: InitialStateSetup | None = None
    setup_authorized: bool = False
    require_clarifications_resolved: bool = False
    allow_private_network: bool = False
    allow_loopback: bool = True
    include_diagnostic_scenarios: bool = False
    limits: OrchestrationLimits | None = None
    run_id: str | None = None
    enrichment_provider: LLMProvider | None = None
    enable_model_enrichment: bool = False
    enrichment_candidate: StateModelEnrichmentResult | None = None
    model_approval_record: ModelApprovalRecord | None = None
    enrichment_max_response_bytes: int | None = None
    enable_explanation: bool = False
    explainer_provider: LLMProvider | None = None
    env_refs: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    non_secret_env_refs: tuple[str, ...] = ()
    secret_environ: Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        if self.spec is None:
            if self.requirements_text is None or not isinstance(self.requirements_text, str) or not self.requirements_text.strip():
                raise ValueError(
                    "Either spec or non-empty requirements_text with llm_provider must be provided."
                )
            if self.llm_provider is None:
                raise ValueError(
                    "llm_provider is required when requirements_text is provided without spec."
                )
        elif not isinstance(self.spec, ExpectedBehaviourSpec):
            raise ValueError("spec must be an ExpectedBehaviourSpec instance.")

        if self.spec_id is not None and (not isinstance(self.spec_id, str) or not self.spec_id.strip()):
            raise ValueError("spec_id must be a non-empty string when provided.")
        if self.target_base_url is not None and (
            not isinstance(self.target_base_url, str) or not self.target_base_url.strip()
        ):
            raise ValueError("target_base_url must be a non-empty string when provided.")
        if self.state_model is not None and not isinstance(self.state_model, StateModel):
            raise ValueError("state_model must be a StateModel instance.")
        if isinstance(self.action_bindings, Mapping):
            object.__setattr__(
                self, "action_bindings", MappingProxyType(dict(self.action_bindings))
            )
        elif isinstance(self.action_bindings, Sequence) and not isinstance(
            self.action_bindings, (str, bytes)
        ):
            object.__setattr__(self, "action_bindings", tuple(self.action_bindings))
        else:
            raise ValueError("action_bindings must be a Mapping or Sequence of ActionBindings.")
        if self.initial_setup is not None and not isinstance(self.initial_setup, InitialStateSetup):
            raise ValueError("initial_setup must be an InitialStateSetup instance.")
        if not isinstance(self.setup_authorized, bool):
            raise ValueError("setup_authorized must be a boolean.")
        if not isinstance(self.require_clarifications_resolved, bool):
            raise ValueError("require_clarifications_resolved must be a boolean.")
        if not isinstance(self.allow_private_network, bool):
            raise ValueError("allow_private_network must be a boolean.")
        if not isinstance(self.allow_loopback, bool):
            raise ValueError("allow_loopback must be a boolean.")
        if not isinstance(self.include_diagnostic_scenarios, bool):
            raise ValueError("include_diagnostic_scenarios must be a boolean.")
        if self.limits is not None and not isinstance(self.limits, OrchestrationLimits):
            raise ValueError("limits must be an OrchestrationLimits instance.")
        if self.run_id is not None and (not isinstance(self.run_id, str) or not self.run_id.strip()):
            raise ValueError("run_id must be a non-empty string when provided.")
        if self.enrichment_provider is not None and not isinstance(
            self.enrichment_provider, LLMProvider
        ):
            raise ValueError("enrichment_provider must implement LLMProvider.")
        if not isinstance(self.enable_model_enrichment, bool):
            raise ValueError("enable_model_enrichment must be a boolean.")
        if self.enrichment_candidate is not None and not isinstance(
            self.enrichment_candidate, StateModelEnrichmentResult
        ):
            raise ValueError("enrichment_candidate must be a StateModelEnrichmentResult instance.")
        if self.model_approval_record is not None and not isinstance(
            self.model_approval_record, ModelApprovalRecord
        ):
            raise ValueError("model_approval_record must be a ModelApprovalRecord instance.")
        if self.state_model is not None and self.enrichment_candidate is not None:
            raise ValueError(
                "state_model and enrichment_candidate cannot both be supplied simultaneously."
            )
        if self.model_approval_record is not None and self.enrichment_candidate is None:
            raise ValueError(
                "model_approval_record requires enrichment_candidate to be supplied."
            )
        if self.enrichment_max_response_bytes is not None and (
            isinstance(self.enrichment_max_response_bytes, bool)
            or not isinstance(self.enrichment_max_response_bytes, int)
            or self.enrichment_max_response_bytes <= 0
        ):
            raise ValueError("enrichment_max_response_bytes must be a positive integer.")
        if not isinstance(self.enable_explanation, bool):
            raise ValueError("enable_explanation must be a boolean.")
        if not isinstance(self.env_refs, Mapping):
            raise ValueError("env_refs must be a Mapping of placeholder names to 'env:VAR_NAME'.")
        frozen_env_refs: dict[str, str] = {}
        for k, v in self.env_refs.items():
            if not isinstance(k, str) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
                raise ValueError(f"Invalid env_refs placeholder key {k!r}.")
            SecretReference.parse(v)
            frozen_env_refs[k] = v
        object.__setattr__(self, "env_refs", MappingProxyType(frozen_env_refs))
        if not isinstance(self.non_secret_env_refs, (tuple, list)):
            raise ValueError("non_secret_env_refs must be a tuple or list of strings.")
        norm_non_secret: list[str] = []
        for item in self.non_secret_env_refs:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("non_secret_env_refs entries must be non-empty strings.")
            norm_non_secret.append(item)
        object.__setattr__(self, "non_secret_env_refs", tuple(norm_non_secret))
        if self.secret_environ is not None and not isinstance(self.secret_environ, Mapping):
            raise ValueError("secret_environ must be a Mapping or None.")
            raise ValueError("enable_explanation must be a boolean.")
        if self.explainer_provider is not None and not isinstance(
            self.explainer_provider, LLMProvider
        ):
            raise ValueError("explainer_provider must implement LLMProvider.")


@dataclass(frozen=True)
class OrchestrationDiagnostic:
    """Immutable, secret-safe diagnostic preserving original module codes."""

    code: str
    severity: ValidationIssueSeverity
    module: str
    target_id: str | None = None
    requirement_id: str | None = None
    scenario_id: str | None = None
    message: str = ""


@dataclass(frozen=True)
class StageSummary:
    """Summary of one orchestration stage."""

    stage: str
    status: StageStatus
    message: str
    issue_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class CodeIntelSummary:
    """Advisory summary of M5 static code analysis."""

    root_label: str
    file_count: int
    symbol_count: int
    schema_count: int
    route_count: int
    dependency_count: int
    traceability_link_count: int
    truncated: bool
    snapshot_consistent: bool
    issue_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class StateFlowSummary:
    """Summary of M6 StateModel, dependency graph, and scenario generation."""

    model_id: str
    is_structurally_valid: bool
    is_fully_authoritative: bool
    dependency_count: int
    proven_enabling_count: int
    authoritative_scenario_ids: tuple[str, ...] = ()
    diagnostic_scenario_ids: tuple[str, ...] = ()
    truncated: bool = False


@dataclass(frozen=True)
class CompilationSummary:
    """Summary of M6 STRICT_BUNDLE compilation."""

    compilation_id: str
    ready_sequence_ids: tuple[str, ...] = ()
    blocked_scenarios: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    oracle_statuses: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "blocked_scenarios", MappingProxyType(dict(self.blocked_scenarios))
        )
        object.__setattr__(
            self, "oracle_statuses", MappingProxyType(dict(self.oracle_statuses))
        )


@dataclass(frozen=True)
class ExecutionSummary:
    """Summary of M2 HTTP sequence execution (without duplicating full payloads)."""

    executed_sequence_ids: tuple[str, ...] = ()
    aborted_sequence_ids: tuple[str, ...] = ()
    step_observation_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "step_observation_counts",
            MappingProxyType(dict(self.step_observation_counts)),
        )


@dataclass(frozen=True)
class OrchestrationResult:
    """Immutable unified output of run_verification_workflow."""

    workflow_id: str
    status: WorkflowStatus
    spec_id: str | None = None
    spec_hashes: tuple[str, str] | None = None
    stage_summaries: tuple[StageSummary, ...] = ()
    code_intel_summary: CodeIntelSummary | None = None
    stateflow_summary: StateFlowSummary | None = None
    compilation_summary: CompilationSummary | None = None
    execution_summary: ExecutionSummary | None = None
    verification_report: VerificationReport | None = None
    diagnostics: tuple[OrchestrationDiagnostic, ...] = ()
    enrichment_result: StateModelEnrichmentResult | None = None
    model_approval_verified: bool | None = None
    provider_health_summaries: tuple[ProviderHealthSummary, ...] = ()
    spec: ExpectedBehaviourSpec | None = None
    explanation_requested: bool = False
    explanation_result: ExplanationResult | None = None
    explanation: VerificationExplanation | None = None
    combined_oracle_mapping: Any | None = None
    sequence_summaries: tuple[Any, ...] = ()


def _iter_bindings(
    action_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding],
) -> list[ActionBinding]:
    if isinstance(action_bindings, Mapping):
        return [b for b in action_bindings.values() if isinstance(b, ActionBinding)]
    return [b for b in action_bindings if isinstance(b, ActionBinding)]


def _compute_workflow_id(
    request: OrchestrationRequest,
    spec: ExpectedBehaviourSpec | None,
    model: StateModel | None,
    limits: OrchestrationLimits,
) -> str:
    """Compute a deterministic, secret-safe workflow ID."""
    if request.run_id is not None:
        return request.run_id

    parts: list[str] = []
    if spec is not None:
        parts.extend([spec.spec_id, spec.original_text_sha256, spec.normalized_text_sha256])
    else:
        parts.append("no-spec")

    if model is not None:
        parts.append(model.model_id)
        parts.extend(sorted(t.transition_id for t in model.transitions))
        parts.extend(sorted(v.var_id for v in model.variables))
    else:
        parts.append("no-model")

    # Include only non-sensitive binding structure (never header/query/body values)
    for b in sorted(_iter_bindings(request.action_bindings), key=lambda x: x.transition_id):
        parts.append(
            f"{b.transition_id}:{b.origin.value}:{b.approval_status.value}:"
            f"{b.method}:{b.path_template}:{','.join(sorted(b.query_params.keys()))}:"
            f"{','.join(sorted(b.headers.keys()))}:{','.join(f'{k}={v}' for k, v in sorted(b.extract_vars.items()))}"
        )

    parts.extend(
        [
            f"setup_auth={request.setup_authorized}",
            f"clar_gate={request.require_clarifications_resolved}",
            f"diag={request.include_diagnostic_scenarios}",
            f"enrich={request.enable_model_enrichment}",
            f"limits={limits.scanner.max_files}:{limits.stateflow.max_scenarios}:{limits.runner.max_steps_per_sequence}",
        ]
    )
    if request.enrichment_candidate is not None:
        parts.append(
            f"cand={request.enrichment_candidate.candidate_id}:v{request.enrichment_candidate.candidate_version}:"
            f"{request.enrichment_candidate.approval_fingerprint or 'none'}"
        )
    if request.model_approval_record is not None:
        parts.append(f"approval={request.model_approval_record.approval_fingerprint}")
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:12]
    return f"WF-{digest}"


def _binding_map_for_lookup(
    action_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding],
) -> dict[str, ActionBinding]:
    if isinstance(action_bindings, Mapping):
        return {k: v for k, v in action_bindings.items() if isinstance(v, ActionBinding)}
    return {b.transition_id: b for b in action_bindings if isinstance(b, ActionBinding)}


def _classify_strict_bundle_block(
    bundle: CompilationBundleResult,
    action_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding],
) -> WorkflowStatus:
    exec_statuses = {r.execution.status for r in bundle.scenario_results}
    oracle_statuses = {r.oracle.status for r in bundle.scenario_results}

    if ExecutionCompilationStatus.BLOCKED_UNAPPROVED_SETUP in exec_statuses:
        return WorkflowStatus.AWAITING_SETUP_AUTHORIZATION
    if ExecutionCompilationStatus.BLOCKED_MISSING_BINDING in exec_statuses:
        return WorkflowStatus.AWAITING_MISSING_BINDINGS
    if ExecutionCompilationStatus.BLOCKED_UNAPPROVED_BINDING in exec_statuses:
        b_map = _binding_map_for_lookup(action_bindings)
        blocked_tids = [
            d.target_id
            for r in bundle.scenario_results
            for d in r.execution.diagnostics
            if d.code == "UNAPPROVED_ACTION_BINDING"
        ]
        if any(
            tid in b_map and b_map[tid].approval_status is BindingApprovalStatus.REJECTED
            for tid in blocked_tids
        ):
            return WorkflowStatus.AWAITING_BINDING_REPLACEMENT
        return WorkflowStatus.AWAITING_BINDING_APPROVAL
    if OracleCompilationStatus.BLOCKED_UNVERIFIED_SETUP in oracle_statuses:
        return WorkflowStatus.AWAITING_SETUP_VERIFICATION
    if any(d.code == "COMBINED_ORACLE_MAPPING_INVALID" for d in bundle.diagnostics):
        return WorkflowStatus.FAILED
    return WorkflowStatus.NO_EXECUTABLE_SEQUENCES


def _build_compilation_summary(bundle: CompilationBundleResult) -> CompilationSummary:
    ready_seq_ids = tuple(
        r.execution.sequence.sequence_id
        for r in bundle.scenario_results
        if r.execution.sequence is not None
        and r.execution.status is ExecutionCompilationStatus.READY
    )
    blocked = {
        r.scenario_id: r.execution.status.value
        for r in bundle.scenario_results
        if r.execution.status is not ExecutionCompilationStatus.READY
    }
    oracle_statuses = {
        r.scenario_id: r.oracle.status.value for r in bundle.scenario_results
    }
    return CompilationSummary(
        compilation_id=bundle.compilation_id,
        ready_sequence_ids=ready_seq_ids,
        blocked_scenarios=blocked,
        oracle_statuses=oracle_statuses,
    )


def _check_provider_health(
    provider: LLMProvider,
    operation: str,
    cache: dict[int, tuple[LLMProvider, ProviderHealthSummary, bool, str]],
) -> tuple[ProviderHealthSummary, bool, str]:
    """Run optional SupportsHealthCheck safely, caching per distinct provider instance."""
    key = id(provider)
    if key in cache and cache[key][0] is provider:
        _, cached_summary, cached_proceed, cached_msg = cache[key]
        reused = ProviderHealthSummary(
            operation=operation,
            provider_type=cached_summary.provider_type,
            requested_model=cached_summary.requested_model,
            health_check_supported=cached_summary.health_check_supported,
            status=cached_summary.status,
            server_reachable=cached_summary.server_reachable,
            model_available=cached_summary.model_available,
            diagnostic_code=cached_summary.diagnostic_code,
        )
        return reused, cached_proceed, cached_msg

    provider_type = type(provider).__name__
    if not isinstance(provider, SupportsHealthCheck):
        summary = ProviderHealthSummary(
            operation=operation,
            provider_type=provider_type,
            requested_model=None,
            health_check_supported=False,
            status=ProviderHealthStatus.UNSUPPORTED,
            server_reachable=None,
            model_available=None,
            diagnostic_code="PROVIDER_HEALTH_UNSUPPORTED",
        )
        msg = f"Provider {provider_type} does not implement SupportsHealthCheck; health unknown."
        cache[key] = (provider, summary, True, msg)
        return summary, True, msg

    try:
        health = provider.check_health()
    except Exception as exc:
        summary = ProviderHealthSummary(
            operation=operation,
            provider_type=provider_type,
            requested_model=None,
            health_check_supported=True,
            status=ProviderHealthStatus.CHECK_FAILED,
            server_reachable=None,
            model_available=None,
            diagnostic_code="PROVIDER_HEALTH_CHECK_FAILED",
        )
        msg = f"Provider health check raised {type(exc).__name__}."
        cache[key] = (provider, summary, False, msg)
        return summary, False, msg

    if (
        not isinstance(health, ProviderHealthResult)
        or not isinstance(health.provider, str)
        or not isinstance(health.model, str)
        or not isinstance(health.server_reachable, bool)
        or not isinstance(health.model_available, bool)
    ):
        summary = ProviderHealthSummary(
            operation=operation,
            provider_type=provider_type,
            requested_model=None,
            health_check_supported=True,
            status=ProviderHealthStatus.CHECK_FAILED,
            server_reachable=None,
            model_available=None,
            diagnostic_code="PROVIDER_HEALTH_MALFORMED",
        )
        msg = "Provider health check returned a malformed result."
        cache[key] = (provider, summary, False, msg)
        return summary, False, msg

    p_label = health.provider.strip() or provider_type
    m_label = health.model.strip() or None
    if not health.server_reachable:
        summary = ProviderHealthSummary(
            operation=operation,
            provider_type=p_label,
            requested_model=m_label,
            health_check_supported=True,
            status=ProviderHealthStatus.SERVER_UNREACHABLE,
            server_reachable=False,
            model_available=False,
            diagnostic_code="PROVIDER_SERVER_UNREACHABLE",
        )
        msg = f"Provider service {p_label!r} is unreachable."
        cache[key] = (provider, summary, False, msg)
        return summary, False, msg

    if not health.model_available:
        summary = ProviderHealthSummary(
            operation=operation,
            provider_type=p_label,
            requested_model=m_label,
            health_check_supported=True,
            status=ProviderHealthStatus.MODEL_UNAVAILABLE,
            server_reachable=True,
            model_available=False,
            diagnostic_code="PROVIDER_MODEL_UNAVAILABLE",
        )
        msg = f"Requested model {m_label!r} is unavailable on provider {p_label!r}."
        cache[key] = (provider, summary, False, msg)
        return summary, False, msg

    summary = ProviderHealthSummary(
        operation=operation,
        provider_type=p_label,
        requested_model=m_label,
        health_check_supported=True,
        status=ProviderHealthStatus.HEALTHY,
        server_reachable=True,
        model_available=True,
        diagnostic_code="PROVIDER_HEALTH_OK",
    )
    msg = f"Provider {p_label!r} and model {m_label!r} are healthy."
    cache[key] = (provider, summary, True, msg)
    return summary, True, msg


def run_verification_workflow(
    request: OrchestrationRequest,
) -> OrchestrationResult:
    """Execute the deterministic end-to-end FeatureGuard verification workflow."""
    if not isinstance(request, OrchestrationRequest):
        raise ValueError("request must be an OrchestrationRequest instance.")

    limits = request.limits if request.limits is not None else OrchestrationLimits()
    stages: list[StageSummary] = []
    diags: list[OrchestrationDiagnostic] = []
    health_summaries: list[ProviderHealthSummary] = []
    health_cache: dict[int, tuple[LLMProvider, ProviderHealthSummary, bool, str]] = {}

    # 1. Validate target URL upfront when provided (never leak credentials in diagnostics)
    if request.target_base_url is not None:
        try:
            validate_target_url(
                request.target_base_url,
                allow_private_network=request.allow_private_network,
                allow_loopback=request.allow_loopback,
            )
            stages.append(
                StageSummary("target_validation", StageStatus.SUCCEEDED, "Target URL validated.")
            )
        except TargetURLValidationError as exc:
            diags.append(
                OrchestrationDiagnostic(
                    "TARGET_URL_INVALID",
                    ValidationIssueSeverity.ERROR,
                    "orchestrator",
                    message=str(exc),
                )
            )
            stages.append(
                StageSummary(
                    "target_validation",
                    StageStatus.FAILED,
                    "Target URL failed safety validation.",
                    ("TARGET_URL_INVALID",),
                )
            )
            wf_id = _compute_workflow_id(request, request.spec, request.state_model, limits)
            return OrchestrationResult(
                workflow_id=wf_id,
                status=WorkflowStatus.FAILED,
                stage_summaries=tuple(stages),
                diagnostics=tuple(diags),
            )
    else:
        stages.append(
            StageSummary("target_validation", StageStatus.SKIPPED, "No target_base_url supplied.")
        )

    # 2. M3 Requirement Intelligence
    spec: ExpectedBehaviourSpec
    try:
        if request.spec is not None:
            if request.requirements_text is not None:
                validate_spec(request.spec, request.requirements_text)
            else:
                validate_spec_structure(request.spec)
            spec = request.spec
        else:
            assert request.requirements_text is not None
            assert request.llm_provider is not None
            req_health, req_proceed, req_health_msg = _check_provider_health(
                request.llm_provider, "requirements", health_cache
            )
            health_summaries.append(req_health)
            if not req_proceed:
                diags.append(
                    OrchestrationDiagnostic(
                        req_health.diagnostic_code,
                        ValidationIssueSeverity.ERROR,
                        "requirements",
                        message=req_health_msg,
                    )
                )
                stages.append(
                    StageSummary(
                        "requirements",
                        StageStatus.FAILED,
                        req_health_msg,
                        (req_health.diagnostic_code,),
                    )
                )
                wf_id = _compute_workflow_id(request, request.spec, request.state_model, limits)
                return OrchestrationResult(
                    workflow_id=wf_id,
                    status=WorkflowStatus.FAILED,
                    stage_summaries=tuple(stages),
                    diagnostics=tuple(diags),
                    provider_health_summaries=tuple(health_summaries),
                )
            spec = analyze_requirements(
                request.requirements_text,
                request.llm_provider,
                spec_id=request.spec_id,
            )
        stages.append(
            StageSummary(
                "requirements",
                StageStatus.SUCCEEDED,
                f"Validated ExpectedBehaviourSpec {spec.spec_id} with {len(spec.requirements)} requirements.",
            )
        )
    except (RequirementExtractionError, GroundingValidationError, ValueError) as exc:
        diags.append(
            OrchestrationDiagnostic(
                "REQUIREMENT_ANALYSIS_FAILED",
                ValidationIssueSeverity.ERROR,
                "requirements",
                message=str(exc),
            )
        )
        stages.append(
            StageSummary(
                "requirements",
                StageStatus.FAILED,
                "Requirement extraction or validation failed.",
                ("REQUIREMENT_ANALYSIS_FAILED",),
            )
        )
        wf_id = _compute_workflow_id(request, request.spec, request.state_model, limits)
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.FAILED,
            stage_summaries=tuple(stages),
            diagnostics=tuple(diags),
            provider_health_summaries=tuple(health_summaries),
        )
    except Exception as exc:
        diags.append(
            OrchestrationDiagnostic(
                "REQUIREMENT_ANALYSIS_UNEXPECTED_ERROR",
                ValidationIssueSeverity.ERROR,
                "requirements",
                message=f"Unexpected {type(exc).__name__} during requirement analysis.",
            )
        )
        stages.append(
            StageSummary(
                "requirements",
                StageStatus.FAILED,
                "Unexpected error during requirement analysis.",
                ("REQUIREMENT_ANALYSIS_UNEXPECTED_ERROR",),
            )
        )
        wf_id = _compute_workflow_id(request, request.spec, request.state_model, limits)
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.FAILED,
            stage_summaries=tuple(stages),
            diagnostics=tuple(diags),
        )

    spec_hashes = (spec.original_text_sha256, spec.normalized_text_sha256)
    wf_id = _compute_workflow_id(request, spec, request.state_model, limits)

    # 3. Clarification gate
    unresolved_reqs = [
        r.requirement_id
        for r in spec.requirements
        if r.status in {RequirementStatus.NEEDS_CLARIFICATION, RequirementStatus.CONFLICTING}
    ]
    if request.require_clarifications_resolved and (spec.clarification_questions or unresolved_reqs):
        for req_id in unresolved_reqs:
            diags.append(
                OrchestrationDiagnostic(
                    "CLARIFICATION_REQUIRED",
                    ValidationIssueSeverity.WARNING,
                    "requirements",
                    target_id=req_id,
                    requirement_id=req_id,
                    message=f"Requirement {req_id} requires clarification before evaluation.",
                )
            )
        stages.append(
            StageSummary(
                "clarification_gate",
                StageStatus.BLOCKED,
                "Specification has unresolved clarification questions.",
                ("CLARIFICATION_REQUIRED",),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.AWAITING_CLARIFICATION,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            diagnostics=tuple(diags),
            provider_health_summaries=tuple(health_summaries),
            spec=spec,
        )

    # 4. Optional M5 Static Code Intelligence (advisory only)
    code_summary: CodeIntelSummary | None = None
    if request.candidate_root_path is not None:
        try:
            code_res = analyze_codebase_with_traceability(
                request.candidate_root_path,
                spec=spec,
                limits=limits.scanner,
            )
            ev = code_res.evidence
            issue_codes = tuple(i.code for i in ev.issues)
            code_summary = CodeIntelSummary(
                root_label=ev.root_label,
                file_count=len(ev.files),
                symbol_count=len(ev.symbols),
                schema_count=len(ev.schemas),
                route_count=len(ev.routes),
                dependency_count=len(ev.dependencies),
                traceability_link_count=len(code_res.traceability_links),
                truncated=ev.truncated,
                snapshot_consistent=ev.snapshot_consistent,
                issue_codes=issue_codes,
            )
            stages.append(
                StageSummary(
                    "code_intel",
                    StageStatus.SUCCEEDED_WITH_WARNINGS if issue_codes else StageStatus.SUCCEEDED,
                    "Advisory static code analysis completed.",
                    issue_codes,
                )
            )
        except (CodeScanError, ValueError) as exc:
            diags.append(
                OrchestrationDiagnostic(
                    "CODE_INTEL_FAILED",
                    ValidationIssueSeverity.WARNING,
                    "code_intel",
                    message=str(exc),
                )
            )
            stages.append(
                StageSummary(
                    "code_intel",
                    StageStatus.FAILED,
                    "Advisory static code analysis failed; continuing without code evidence.",
                    ("CODE_INTEL_FAILED",),
                )
            )
        except Exception as exc:
            diags.append(
                OrchestrationDiagnostic(
                    "CODE_INTEL_UNEXPECTED_ERROR",
                    ValidationIssueSeverity.WARNING,
                    "code_intel",
                    message=f"Unexpected {type(exc).__name__} during advisory static code analysis.",
                )
            )
            stages.append(
                StageSummary(
                    "code_intel",
                    StageStatus.FAILED,
                    "Advisory static code analysis failed unexpectedly; continuing without code evidence.",
                    ("CODE_INTEL_UNEXPECTED_ERROR",),
                )
            )
    else:
        stages.append(
            StageSummary("code_intel", StageStatus.SKIPPED, "No candidate_root_path supplied.")
        )

    # 5. Stage 5A: StateModel Selection, Enrichment Proposal, or Approval Gate
    # Path A: Trusted legacy caller-supplied StateModel (not for AI-generated models).
    # Path B: Explicit opt-in AI enrichment proposal (always halts for human review).
    # Path C: Supplied AI-enriched candidate + ModelApprovalRecord (verified via diagnose_approval_record).
    model: StateModel
    enrichment_result_out: StateModelEnrichmentResult | None = None
    approval_verified_out: bool | None = None

    if request.enrichment_candidate is not None:
        cand = request.enrichment_candidate
        enrichment_result_out = cand
        diag_res = diagnose_approval_record(
            request.model_approval_record,
            cand,
            spec,
            limits=limits.stateflow,
        )
        if not diag_res.is_valid:
            approval_verified_out = False
            if diag_res.status is ApprovalVerificationStatus.MISSING_RECORD:
                if cand.lifecycle_state in {
                    CandidateLifecycleState.INVALIDATED,
                    CandidateLifecycleState.REJECTED,
                    CandidateLifecycleState.MODIFIED,
                } or cand.model is None:
                    app_status = WorkflowStatus.INVALID_MODEL_APPROVAL
                else:
                    app_status = WorkflowStatus.AWAITING_MODEL_APPROVAL
            elif diag_res.status in {
                ApprovalVerificationStatus.CANDIDATE_ID_MISMATCH,
                ApprovalVerificationStatus.CANDIDATE_VERSION_MISMATCH,
                ApprovalVerificationStatus.PARENT_CANDIDATE_MISMATCH,
                ApprovalVerificationStatus.SPEC_MISMATCH,
                ApprovalVerificationStatus.LIMITS_MISMATCH,
                ApprovalVerificationStatus.MODEL_HASH_MISMATCH,
                ApprovalVerificationStatus.ASSESSMENT_HASH_MISMATCH,
                ApprovalVerificationStatus.VERSION_MISMATCH,
            }:
                app_status = WorkflowStatus.STALE_MODEL_APPROVAL
            else:
                app_status = WorkflowStatus.INVALID_MODEL_APPROVAL

            diags.append(
                OrchestrationDiagnostic(
                    diag_res.diagnostic_code,
                    ValidationIssueSeverity.ERROR,
                    "stateflow_approval",
                    target_id=cand.candidate_id,
                    message=diag_res.message,
                )
            )
            stages.append(
                StageSummary(
                    "model_approval_gate",
                    StageStatus.BLOCKED,
                    diag_res.message or f"Model approval failed ({diag_res.status.value}).",
                    (diag_res.diagnostic_code,),
                )
            )
            return OrchestrationResult(
                workflow_id=wf_id,
                status=app_status,
                spec_id=spec.spec_id,
                spec_hashes=spec_hashes,
                stage_summaries=tuple(stages),
                code_intel_summary=code_summary,
                diagnostics=tuple(diags),
                enrichment_result=enrichment_result_out,
                model_approval_verified=approval_verified_out,
            )

        assert cand.model is not None
        approval_verified_out = True
        model = cand.model
        model_val = validate_state_model(model, spec=spec, limits=limits.stateflow)
        for iss in model_val.issues:
            diags.append(
                OrchestrationDiagnostic(
                    iss.code,
                    iss.severity,
                    "stateflow",
                    target_id=iss.element_id,
                    message=iss.message,
                )
            )
        stages.append(
            StageSummary(
                "model_approval_gate",
                StageStatus.SUCCEEDED,
                f"Verified ModelApprovalRecord for candidate {cand.candidate_id} v{cand.candidate_version}.",
            )
        )
    elif request.state_model is not None:
        # Path A: Trusted legacy caller-supplied StateModel interface
        model = request.state_model
        model_val = validate_state_model(model, spec=spec, limits=limits.stateflow)
        for iss in model_val.issues:
            diags.append(
                OrchestrationDiagnostic(
                    iss.code,
                    iss.severity,
                    "stateflow",
                    target_id=iss.element_id,
                    message=iss.message,
                )
            )
    elif request.enable_model_enrichment:
        # Path B: Explicit opt-in AI enrichment proposal (never auto-approved)
        active_enrichment_provider = (
            request.enrichment_provider
            if request.enrichment_provider is not None
            else request.llm_provider
        )
        if active_enrichment_provider is None:
            diags.append(
                OrchestrationDiagnostic(
                    "ENRICHMENT_PROVIDER_MISSING",
                    ValidationIssueSeverity.ERROR,
                    "stateflow_enrichment",
                    message="enable_model_enrichment=True requires enrichment_provider or llm_provider.",
                )
            )
            stages.append(
                StageSummary(
                    "state_model_enrichment",
                    StageStatus.FAILED,
                    "No LLMProvider available for StateModel enrichment.",
                    ("ENRICHMENT_PROVIDER_MISSING",),
                )
            )
            return OrchestrationResult(
                workflow_id=wf_id,
                status=WorkflowStatus.ENRICHMENT_FAILED,
                spec_id=spec.spec_id,
                spec_hashes=spec_hashes,
                stage_summaries=tuple(stages),
                code_intel_summary=code_summary,
                diagnostics=tuple(diags),
            )

        enr_health, enr_proceed, enr_health_msg = _check_provider_health(
            active_enrichment_provider, "stateflow_enrichment", health_cache
        )
        health_summaries.append(enr_health)
        if not enr_proceed:
            diags.append(
                OrchestrationDiagnostic(
                    enr_health.diagnostic_code,
                    ValidationIssueSeverity.ERROR,
                    "stateflow_enrichment",
                    message=enr_health_msg,
                )
            )
            stages.append(
                StageSummary(
                    "state_model_enrichment",
                    StageStatus.FAILED,
                    enr_health_msg,
                    (enr_health.diagnostic_code,),
                )
            )
            return OrchestrationResult(
                workflow_id=wf_id,
                status=WorkflowStatus.ENRICHMENT_FAILED,
                spec_id=spec.spec_id,
                spec_hashes=spec_hashes,
                stage_summaries=tuple(stages),
                code_intel_summary=code_summary,
                diagnostics=tuple(diags),
                provider_health_summaries=tuple(health_summaries),
            )

        max_resp = (
            request.enrichment_max_response_bytes
            if request.enrichment_max_response_bytes is not None
            else DEFAULT_MAX_ENRICHMENT_RESPONSE_BYTES
        )
        try:
            enr_res = enrich_state_model(
                spec,
                active_enrichment_provider,
                limits=limits.stateflow,
                max_response_bytes=max_resp,
            )
        except StateFlowEnrichmentError as exc:
            diags.append(
                OrchestrationDiagnostic(
                    "ENRICHMENT_CONFIG_OR_INPUT_ERROR",
                    ValidationIssueSeverity.ERROR,
                    "stateflow_enrichment",
                    message=str(exc),
                )
            )
            stages.append(
                StageSummary(
                    "state_model_enrichment",
                    StageStatus.FAILED,
                    "StateModel enrichment failed before or during invocation.",
                    ("ENRICHMENT_CONFIG_OR_INPUT_ERROR",),
                )
            )
            return OrchestrationResult(
                workflow_id=wf_id,
                status=WorkflowStatus.ENRICHMENT_FAILED,
                spec_id=spec.spec_id,
                spec_hashes=spec_hashes,
                stage_summaries=tuple(stages),
                code_intel_summary=code_summary,
                diagnostics=tuple(diags),
                provider_health_summaries=tuple(health_summaries),
            )

        enrichment_result_out = enr_res
        if (
            enr_res.lifecycle_state is CandidateLifecycleState.INVALIDATED
            or enr_res.model is None
        ):
            for err_msg in enr_res.diagnostics:
                diags.append(
                    OrchestrationDiagnostic(
                        "ENRICHMENT_FAILED",
                        ValidationIssueSeverity.ERROR,
                        "stateflow_enrichment",
                        target_id=enr_res.candidate_id,
                        message=err_msg,
                    )
                )
            stages.append(
                StageSummary(
                    "state_model_enrichment",
                    StageStatus.FAILED,
                    "AI StateModel enrichment failed closed.",
                    ("ENRICHMENT_FAILED",),
                )
            )
            return OrchestrationResult(
                workflow_id=wf_id,
                status=WorkflowStatus.ENRICHMENT_FAILED,
                spec_id=spec.spec_id,
                spec_hashes=spec_hashes,
                stage_summaries=tuple(stages),
                code_intel_summary=code_summary,
                diagnostics=tuple(diags),
                enrichment_result=enrichment_result_out,
                provider_health_summaries=tuple(health_summaries),
            )

        stages.append(
            StageSummary(
                "state_model_enrichment",
                StageStatus.BLOCKED,
                f"Proposed candidate {enr_res.candidate_id} awaiting human review.",
                ("AWAITING_MODEL_REVIEW",),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.AWAITING_MODEL_REVIEW,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            diagnostics=tuple(diags),
            enrichment_result=enrichment_result_out,
            provider_health_summaries=tuple(health_summaries),
            spec=spec,
        )
    else:
        build_res = build_state_model(spec, limits=limits.stateflow)
        for b_iss in build_res.build_issues:
            diags.append(
                OrchestrationDiagnostic(
                    b_iss.code,
                    b_iss.severity,
                    "stateflow",
                    target_id=b_iss.requirement_id,
                    requirement_id=b_iss.requirement_id,
                    message=b_iss.message,
                )
            )
        if build_res.model is None or build_res.validation is None:
            stages.append(
                StageSummary("state_model", StageStatus.FAILED, "StateModel construction failed.")
            )
            return OrchestrationResult(
                workflow_id=wf_id,
                status=WorkflowStatus.FAILED,
                spec_id=spec.spec_id,
                spec_hashes=spec_hashes,
                stage_summaries=tuple(stages),
                code_intel_summary=code_summary,
                diagnostics=tuple(diags),
            )
        model = build_res.model
        model_val = build_res.validation

    wf_id = _compute_workflow_id(request, spec, model, limits)
    if not model_val.is_valid:
        stages.append(
            StageSummary(
                "state_model",
                StageStatus.FAILED,
                "StateModel failed validation.",
                tuple(i.code for i in model_val.issues),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.FAILED,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=StateFlowSummary(
                model_id=model.model_id,
                is_structurally_valid=False,
                is_fully_authoritative=model_val.is_fully_authoritative,
                dependency_count=0,
                proven_enabling_count=0,
            ),
            diagnostics=tuple(diags),
        )

    has_stateless_authoritative = (
        not model.variables
        and any(is_authoritative_stateless_transition(tr) for tr in model.transitions)
    )
    if not model.variables and not has_stateless_authoritative:
        diags.append(
            OrchestrationDiagnostic(
                "SKELETON_MODEL_NO_TYPED_STATE",
                ValidationIssueSeverity.INFO,
                "stateflow",
                target_id=model.model_id,
                message="StateModel has no typed variables; typed StateModel enrichment is required.",
            )
        )
        stages.append(
            StageSummary(
                "state_model",
                StageStatus.BLOCKED,
                "Skeleton StateModel has no typed variables.",
                ("SKELETON_MODEL_NO_TYPED_STATE",),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.AWAITING_MODEL_ENRICHMENT,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=StateFlowSummary(
                model_id=model.model_id,
                is_structurally_valid=True,
                is_fully_authoritative=model_val.is_fully_authoritative,
                dependency_count=0,
                proven_enabling_count=0,
            ),
            diagnostics=tuple(diags),
            provider_health_summaries=tuple(health_summaries),
            spec=spec,
        )

    stages.append(
        StageSummary("state_model", StageStatus.SUCCEEDED, f"Validated StateModel {model.model_id}.")
    )

    # 6. M6 Dependency Graph & Scenario Generation
    graph = build_dependency_graph(
        model,
        spec=spec,
        initial_setup=request.initial_setup,
        limits=limits.stateflow,
    )
    for g_iss in graph.issues:
        diags.append(
            OrchestrationDiagnostic(
                g_iss.code,
                g_iss.severity,
                "stateflow",
                target_id=g_iss.element_id,
                message=g_iss.message,
            )
        )
    if not graph.is_valid:
        stages.append(
            StageSummary(
                "scenario_generation",
                StageStatus.FAILED,
                "Dependency graph failed validation.",
                tuple(i.code for i in graph.issues),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.FAILED,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=StateFlowSummary(
                model_id=model.model_id,
                is_structurally_valid=True,
                is_fully_authoritative=model_val.is_fully_authoritative,
                dependency_count=len(graph.edges),
                proven_enabling_count=sum(
                    1 for e in graph.edges if e.strength is DependencyStrength.PROVEN_ENABLING
                ),
                truncated=graph.truncated,
            ),
            diagnostics=tuple(diags),
        )

    gen = generate_scenarios(
        model,
        graph,
        spec=spec,
        initial_setup=request.initial_setup,
        limits=limits.stateflow,
        include_diagnostic=request.include_diagnostic_scenarios,
    )
    for s_iss in gen.issues:
        diags.append(
            OrchestrationDiagnostic(
                s_iss.code,
                s_iss.severity,
                "stateflow",
                target_id=s_iss.element_id,
                message=s_iss.message,
            )
        )

    sf_summary = StateFlowSummary(
        model_id=model.model_id,
        is_structurally_valid=True,
        is_fully_authoritative=model_val.is_fully_authoritative,
        dependency_count=len(graph.edges),
        proven_enabling_count=sum(
            1 for e in graph.edges if e.strength is DependencyStrength.PROVEN_ENABLING
        ),
        authoritative_scenario_ids=tuple(s.scenario_id for s in gen.scenarios),
        diagnostic_scenario_ids=tuple(s.scenario_id for s in gen.diagnostic_scenarios),
        truncated=graph.truncated or gen.truncated,
    )

    if not gen.is_valid:
        stages.append(
            StageSummary(
                "scenario_generation",
                StageStatus.FAILED,
                "Scenario generation failed.",
                tuple(i.code for i in gen.issues),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.FAILED,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=sf_summary,
            diagnostics=tuple(diags),
        )

    if not gen.scenarios:
        stages.append(
            StageSummary(
                "scenario_generation",
                StageStatus.BLOCKED,
                "No authoritative scenarios were generated.",
                tuple(i.code for i in gen.issues),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.NO_AUTHORITATIVE_SCENARIOS,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=sf_summary,
            diagnostics=tuple(diags),
        )

    stages.append(
        StageSummary(
            "scenario_generation",
            StageStatus.SUCCEEDED,
            f"Generated {len(gen.scenarios)} authoritative scenarios.",
        )
    )

    # 7. M6 Scenario Compilation (STRICT_BUNDLE only)
    verified_reviewer = (
        request.model_approval_record.reviewer_id
        if (approval_verified_out is True and request.model_approval_record is not None)
        else None
    )
    bundle = compile_scenarios(
        gen.scenarios,
        model,
        spec,
        request.action_bindings,
        initial_setup=request.initial_setup,
        setup_authorized=request.setup_authorized,
        limits=limits.stateflow,
        env_refs=request.env_refs,
        non_secret_env_refs=request.non_secret_env_refs,
        attested_reviewer_id=verified_reviewer,
    )
    for c_diag in bundle.diagnostics:
        diags.append(
            OrchestrationDiagnostic(
                c_diag.code,
                c_diag.severity,
                "compiler",
                target_id=c_diag.target_id,
                message=c_diag.message,
            )
        )
    for sc_res in bundle.scenario_results:
        for sc_diag in (*sc_res.execution.diagnostics, *sc_res.oracle.diagnostics):
            diags.append(
                OrchestrationDiagnostic(
                    sc_diag.code,
                    sc_diag.severity,
                    "compiler",
                    target_id=sc_diag.target_id,
                    scenario_id=sc_res.scenario_id,
                    message=sc_diag.message,
                )
            )

    comp_summary = _build_compilation_summary(bundle)
    all_ready = (
        bundle.is_valid
        and bundle.combined_oracle_mapping is not None
        and bool(bundle.sequences)
        and all(
            r.execution.status is ExecutionCompilationStatus.READY
            and r.oracle.mapping is not None
            for r in bundle.scenario_results
        )
    )
    if not all_ready:
        blocked_status = _classify_strict_bundle_block(bundle, request.action_bindings)
        stages.append(
            StageSummary(
                "compilation",
                StageStatus.BLOCKED,
                f"STRICT_BUNDLE halted compilation with status {blocked_status.value}.",
                tuple(sorted({d.code for d in diags if d.module == "compiler"})),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=blocked_status,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=sf_summary,
            compilation_summary=comp_summary,
            diagnostics=tuple(diags),
            enrichment_result=enrichment_result_out,
            model_approval_verified=approval_verified_out,
        )

    stages.append(
        StageSummary(
            "compilation",
            StageStatus.SUCCEEDED,
            f"Compiled {len(bundle.sequences)} TestSequences under STRICT_BUNDLE.",
        )
    )

    # 8. Target URL presence gate
    if request.target_base_url is None:
        stages.append(
            StageSummary("execution", StageStatus.SKIPPED, "No target_base_url supplied.")
        )
        stages.append(
            StageSummary("oracle", StageStatus.SKIPPED, "No execution traces to evaluate.")
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.COMPILED_NO_TARGET,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=sf_summary,
            compilation_summary=comp_summary,
            diagnostics=tuple(diags),
            enrichment_result=enrichment_result_out,
            model_approval_verified=approval_verified_out,
        )

    # 9. M2 Deterministic HTTP Execution (resolve required env references only at execution boundary)
    runtime_secrets: ResolvedSecretMap | None = None
    if bundle.required_env_refs:
        try:
            runtime_secrets = SecretResolver(environ=request.secret_environ).resolve(
                bundle.required_env_refs
            )
        except SecretReferenceError as exc:
            diags.append(
                OrchestrationDiagnostic(
                    "SECRET_RESOLUTION_FAILED",
                    ValidationIssueSeverity.ERROR,
                    "runner",
                    message=str(exc),
                )
            )
            stages.append(
                StageSummary(
                    "execution",
                    StageStatus.FAILED,
                    "Failed to resolve required environment references before HTTP execution.",
                    ("SECRET_RESOLUTION_FAILED",),
                )
            )
            return OrchestrationResult(
                workflow_id=wf_id,
                status=WorkflowStatus.FAILED,
                spec_id=spec.spec_id,
                spec_hashes=spec_hashes,
                stage_summaries=tuple(stages),
                code_intel_summary=code_summary,
                stateflow_summary=sf_summary,
                compilation_summary=comp_summary,
                diagnostics=tuple(diags),
                enrichment_result=enrichment_result_out,
                model_approval_verified=approval_verified_out,
            )

    traces: dict[str, ExecutionTrace] = {}
    aborted_ids: list[str] = []
    obs_counts: dict[str, int] = {}
    try:
        for seq_id in sorted(bundle.sequences):
            seq: TestSequence = bundle.sequences[seq_id]
            trace = run_sequence(
                request.target_base_url,
                seq,
                limits=limits.runner,
                allow_private_network=request.allow_private_network,
                allow_loopback=request.allow_loopback,
                runtime_secrets=runtime_secrets,
            )
            traces[seq_id] = trace
            obs_counts[seq_id] = len(trace.observations)
            if trace.aborted:
                aborted_ids.append(seq_id)
    except Exception as exc:
        diags.append(
            OrchestrationDiagnostic(
                "EXECUTION_UNEXPECTED_ERROR",
                ValidationIssueSeverity.ERROR,
                "runner",
                message=f"Unexpected {type(exc).__name__} during HTTP sequence execution.",
            )
        )
        stages.append(
            StageSummary(
                "execution",
                StageStatus.FAILED,
                "Unexpected error during HTTP sequence execution.",
                ("EXECUTION_UNEXPECTED_ERROR",),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.FAILED,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=sf_summary,
            compilation_summary=comp_summary,
            diagnostics=tuple(diags),
        )
    finally:
        if runtime_secrets is not None:
            runtime_secrets.clear()

    exec_summary = ExecutionSummary(
        executed_sequence_ids=tuple(sorted(traces.keys())),
        aborted_sequence_ids=tuple(aborted_ids),
        step_observation_counts=obs_counts,
    )
    stages.append(
        StageSummary(
            "execution",
            StageStatus.SUCCEEDED_WITH_WARNINGS if aborted_ids else StageStatus.SUCCEEDED,
            f"Executed {len(traces)} sequences ({len(aborted_ids)} aborted).",
        )
    )

    # 10. M4 Independent Oracle Evaluation (sole PASS/FAIL/INSUFFICIENT_EVIDENCE authority)
    assert bundle.combined_oracle_mapping is not None
    try:
        report = evaluate_spec(
            spec,
            bundle.combined_oracle_mapping,
            bundle.sequences,
            traces,
            context=EvaluationContext(run_id=wf_id),
        )
    except (OracleMappingValidationError, ValueError) as exc:
        diags.append(
            OrchestrationDiagnostic(
                "ORACLE_EVALUATION_FAILED",
                ValidationIssueSeverity.ERROR,
                "oracle",
                message=str(exc),
            )
        )
        stages.append(
            StageSummary(
                "oracle",
                StageStatus.FAILED,
                "Oracle evaluation failed.",
                ("ORACLE_EVALUATION_FAILED",),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.FAILED,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=sf_summary,
            compilation_summary=comp_summary,
            execution_summary=exec_summary,
            diagnostics=tuple(diags),
        )
    except Exception as exc:
        diags.append(
            OrchestrationDiagnostic(
                "ORACLE_EVALUATION_UNEXPECTED_ERROR",
                ValidationIssueSeverity.ERROR,
                "oracle",
                message=f"Unexpected {type(exc).__name__} during Oracle evaluation.",
            )
        )
        stages.append(
            StageSummary(
                "oracle",
                StageStatus.FAILED,
                "Unexpected error during Oracle evaluation.",
                ("ORACLE_EVALUATION_UNEXPECTED_ERROR",),
            )
        )
        return OrchestrationResult(
            workflow_id=wf_id,
            status=WorkflowStatus.FAILED,
            spec_id=spec.spec_id,
            spec_hashes=spec_hashes,
            stage_summaries=tuple(stages),
            code_intel_summary=code_summary,
            stateflow_summary=sf_summary,
            compilation_summary=comp_summary,
            execution_summary=exec_summary,
            diagnostics=tuple(diags),
        )

    stages.append(
        StageSummary(
            "oracle",
            StageStatus.SUCCEEDED,
            f"Oracle overall verdict: {report.overall_verdict.value}.",
        )
    )

    # 11. Optional Read-Only M7.5B Verification Result Explainer (never alters M4 report)
    explanation_res_out: ExplanationResult | None = None
    explanation_out: VerificationExplanation | None = None
    if request.enable_explanation:
        active_explainer = (
            request.explainer_provider
            if request.explainer_provider is not None
            else request.llm_provider
        )
        if active_explainer is None:
            explanation_res_out = ExplanationResult(
                succeeded=False,
                diagnostic_code="EXPLAINER_PROVIDER_MISSING",
                message="enable_explanation=True requires explainer_provider or llm_provider.",
            )
            diags.append(
                OrchestrationDiagnostic(
                    "EXPLAINER_PROVIDER_MISSING",
                    ValidationIssueSeverity.WARNING,
                    "explainer",
                    message=explanation_res_out.message,
                )
            )
            stages.append(
                StageSummary(
                    "explainer",
                    StageStatus.SUCCEEDED_WITH_WARNINGS,
                    explanation_res_out.message,
                    ("EXPLAINER_PROVIDER_MISSING",),
                )
            )
        else:
            exp_health, exp_proceed, exp_health_msg = _check_provider_health(
                active_explainer, "explainer", health_cache
            )
            health_summaries.append(exp_health)
            if not exp_proceed:
                explanation_res_out = ExplanationResult(
                    succeeded=False,
                    diagnostic_code=exp_health.diagnostic_code,
                    message=exp_health_msg,
                )
                diags.append(
                    OrchestrationDiagnostic(
                        exp_health.diagnostic_code,
                        ValidationIssueSeverity.WARNING,
                        "explainer",
                        message=exp_health_msg,
                    )
                )
                stages.append(
                    StageSummary(
                        "explainer",
                        StageStatus.SUCCEEDED_WITH_WARNINGS,
                        exp_health_msg,
                        (exp_health.diagnostic_code,),
                    )
                )
            else:
                safe_diag_strs = tuple(f"{d.code}: {d.message}" for d in diags)
                explanation_res_out = explain_verification_report(
                    wf_id,
                    report,
                    active_explainer,
                    aborted_sequence_ids=tuple(aborted_ids),
                    safe_diagnostics=safe_diag_strs,
                )
                explanation_out = explanation_res_out.explanation
                if explanation_res_out.succeeded:
                    stages.append(
                        StageSummary(
                            "explainer",
                            StageStatus.SUCCEEDED,
                            "Read-only verification explanation generated and validated.",
                        )
                    )
                else:
                    diags.append(
                        OrchestrationDiagnostic(
                            explanation_res_out.diagnostic_code,
                            ValidationIssueSeverity.WARNING,
                            "explainer",
                            message=explanation_res_out.message,
                        )
                    )
                    stages.append(
                        StageSummary(
                            "explainer",
                            StageStatus.SUCCEEDED_WITH_WARNINGS,
                            explanation_res_out.message,
                            (explanation_res_out.diagnostic_code,),
                        )
                    )

    from featureguard.coverage.assertion_meta import SequenceExecutionSummary

    seq_summaries = tuple(
        SequenceExecutionSummary(
            sequence_id=seq.sequence_id,
            step_ids=tuple(s.step_id for s in seq.steps),
            observed_step_ids=(
                tuple(o.step_id for o in traces[seq.sequence_id].observations)
                if seq.sequence_id in traces
                else ()
            ),
            aborted=(bool(traces[seq.sequence_id].aborted) if seq.sequence_id in traces else False),
            complete=(
                seq.sequence_id in traces
                and not traces[seq.sequence_id].aborted
                and len(traces[seq.sequence_id].observations) == len(seq.steps)
            ),
        )
        for seq in sorted(bundle.sequences.values(), key=lambda x: x.sequence_id)
    )

    return OrchestrationResult(
        workflow_id=wf_id,
        status=WorkflowStatus.COMPLETED,
        spec_id=spec.spec_id,
        spec_hashes=spec_hashes,
        stage_summaries=tuple(stages),
        code_intel_summary=code_summary,
        stateflow_summary=sf_summary,
        compilation_summary=comp_summary,
        execution_summary=exec_summary,
        verification_report=report,
        diagnostics=tuple(diags),
        enrichment_result=enrichment_result_out,
        model_approval_verified=approval_verified_out,
        provider_health_summaries=tuple(health_summaries),
        spec=spec,
        explanation_requested=request.enable_explanation,
        explanation_result=explanation_res_out,
        explanation=explanation_out,
        combined_oracle_mapping=bundle.combined_oracle_mapping,
        sequence_summaries=seq_summaries,
    )
