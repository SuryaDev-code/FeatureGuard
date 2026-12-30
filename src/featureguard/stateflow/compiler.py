"""Deterministic StateFlow scenario compiler to M2 TestSequence and M4 OracleMapping (M6.6B).

Translates validated authoritative StateFlow scenarios into M2 execution plans
and M4 independent Oracle verification mappings without calling LLMs, sending
HTTP requests, inventing defaults, or auto-approving pending bindings.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
import hashlib
import re
from types import MappingProxyType
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from featureguard.models import TestSequence, TestStep
from featureguard.oracle.models import (
    AssertionKind,
    AttestedCondition,
    OracleAssertion,
    OracleMapping,
    RequirementBinding,
    SequenceStepScope,
)
from featureguard.oracle.validator import (
    OracleMappingValidationError,
    validate_oracle_mapping,
)
from featureguard.requirements.models import (
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    ProvenanceKind,
)
from featureguard.runner.secrets import MalformedSecretReferenceError, SecretReference
from featureguard.runner.variables import VariableError, extract_variable
from featureguard.stateflow.canonical import compute_bound_request_sha256
from featureguard.stateflow.config import StateFlowLimits
from featureguard.stateflow.models import (
    ActionBinding,
    BindingApprovalStatus,
    InitialStateSetup,
    JsonValue,
    ObservationExpectation,
    ScenarioCategory,
    SetupStepBinding,
    StateModel,
    StateTransition,
    TriBool,
    ValidatedScenario,
)
from featureguard.stateflow.simulator import create_initial_state
from featureguard.stateflow.validator import (
    ValidationIssueSeverity,
    validate_state_model,
)


_AUTHORITATIVE_PROVENANCES = frozenset({ProvenanceKind.EXPLICIT, ProvenanceKind.CLARIFIED})
_ALLOWED_RUNNER_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_PLACEHOLDER_RE = re.compile(r"\{\{\s*((?:env:)?[A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_RAW_MUSTACHE_RE = re.compile(r"\{\{(.*?)\}\}")
_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENCODED_CONTROL_OR_BACKSLASH_RE = re.compile(r"%(?:0[0-9a-f]|1[0-9a-f]|7f|5c)", re.IGNORECASE)
_TODO_SEGMENT_RE = re.compile(r"(?:^|/)TODO(?:/|$)")
_SINGLE_BRACE_RE = re.compile(r"(?<!\{)\{[^{}\s]+\}(?!\})")


class ExecutionCompilationStatus(StrEnum):
    """Status of compiling a ValidatedScenario into an M2 TestSequence."""

    READY = "ready"
    BLOCKED_UNAPPROVED_BINDING = "blocked_unapproved_binding"
    BLOCKED_MISSING_BINDING = "blocked_missing_binding"
    BLOCKED_UNAPPROVED_SETUP = "blocked_unapproved_setup"
    BLOCKED_UNRESOLVED_VARIABLE = "blocked_unresolved_variable"
    BLOCKED_NON_AUTHORITATIVE_SCENARIO = "blocked_non_authoritative_scenario"
    INVALID_INPUT = "invalid_input"


class OracleCompilationStatus(StrEnum):
    """Status of compiling a ValidatedScenario into an M4 OracleMapping."""

    READY = "ready"
    PARTIAL_NON_EVALUABLE = "partial_non_evaluable"
    NO_AUTHORITATIVE_ASSERTIONS = "no_authoritative_assertions"
    BLOCKED_NON_AUTHORITATIVE_SCENARIO = "blocked_non_authoritative_scenario"
    BLOCKED_UNVERIFIED_SETUP = "blocked_unverified_setup"
    VALIDATION_FAILED = "validation_failed"


@dataclass(frozen=True)
class CompilationDiagnostic:
    """Structured diagnostic emitted during execution or Oracle compilation."""

    code: str
    severity: ValidationIssueSeverity
    stage: str
    target_id: str
    message: str


@dataclass(frozen=True)
class StepTraceLink:
    """Cross-artifact link connecting a compiled TestStep to setup or StateFlow transition."""

    step_id: str
    step_index: int
    transition_id: str | None
    setup_step_id: str | None
    requirement_id: str | None
    is_setup: bool


@dataclass(frozen=True)
class ExecutionArtifact:
    """Immutable result of execution compilation for one scenario."""

    scenario_id: str
    status: ExecutionCompilationStatus
    sequence: TestSequence | None = None
    step_links: tuple[StepTraceLink, ...] = ()
    diagnostics: tuple[CompilationDiagnostic, ...] = ()
    required_env_refs: Mapping[str, SecretReference] = field(
        default_factory=lambda: MappingProxyType({})
    )


@dataclass(frozen=True)
class OracleArtifact:
    """Immutable result of Oracle compilation for one scenario."""

    scenario_id: str
    status: OracleCompilationStatus
    mapping: OracleMapping | None = None
    asserted_claim_refs: tuple[str, ...] = ()
    non_evaluable_claim_refs: tuple[str, ...] = ()
    diagnostics: tuple[CompilationDiagnostic, ...] = ()


@dataclass(frozen=True)
class ScenarioCompilationResult:
    """Separate execution and Oracle compilation outputs for one ValidatedScenario."""

    scenario_id: str
    execution: ExecutionArtifact
    oracle: OracleArtifact


@dataclass(frozen=True)
class CompilationBundleResult:
    """Immutable bundle result for compiling one or more ValidatedScenarios."""

    compilation_id: str
    spec_id: str
    model_id: str
    scenario_results: tuple[ScenarioCompilationResult, ...] = ()
    sequences: Mapping[str, TestSequence] = field(
        default_factory=lambda: MappingProxyType({})
    )
    combined_oracle_mapping: OracleMapping | None = None
    diagnostics: tuple[CompilationDiagnostic, ...] = ()
    is_valid: bool = True
    required_env_refs: Mapping[str, SecretReference] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "sequences", MappingProxyType(dict(self.sequences)))


def _short_hash(payload: str, length: int = 12) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:length]


def _unfreeze_json(value: JsonValue) -> Any:
    """Convert frozen JsonValue containers into plain Python dict/list for M2."""
    if isinstance(value, Mapping):
        return {k: _unfreeze_json(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_unfreeze_json(item) for item in value]
    return value


def _encode_query_value_preserving_placeholders(value: str) -> str:
    """URL-encode static query text while keeping {{var_name}} placeholders intact."""
    parts: list[str] = []
    pos = 0
    for match in _PLACEHOLDER_RE.finditer(value):
        if match.start() > pos:
            parts.append(quote(value[pos : match.start()], safe=""))
        parts.append(f"{{{{{match.group(1)}}}}}")
        pos = match.end()
    if pos < len(value):
        parts.append(quote(value[pos:], safe=""))
    return "".join(parts)


def _build_step_path(path_template: str, query_params: Mapping[str, str]) -> str:
    if not query_params:
        return path_template
    encoded_pairs = [
        f"{quote(k, safe='')}={_encode_query_value_preserving_placeholders(v)}"
        for k, v in sorted(query_params.items())
    ]
    sep = "&" if "?" in path_template else "?"
    return f"{path_template}{sep}{'&'.join(encoded_pairs)}"


def _validate_relative_path(step_path: str) -> str | None:
    """Mirror M2 relative-path safety rules before runtime execution."""
    if not isinstance(step_path, str) or not step_path.strip():
        return "Step path must be a non-empty string."
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in step_path):
        return "Step path must not contain control characters."
    cleaned = step_path.strip()
    if any(ch.isspace() for ch in cleaned):
        return "Step path must not contain whitespace."
    if "\\" in cleaned:
        return "Step path must not contain backslashes."
    if _ENCODED_CONTROL_OR_BACKSLASH_RE.search(cleaned):
        return "Step path must not contain percent-encoded control characters or backslashes."
    if cleaned.startswith("//"):
        return "Step path must not be scheme-relative ('//')."

    # Replace placeholders with safe token for URL parsing/traversal check
    scrubbed = _PLACEHOLDER_RE.sub("var", cleaned)
    if _SINGLE_BRACE_RE.search(scrubbed):
        return (
            "Step path or query contains unresolved single-brace '{name}' placeholder; "
            "use '{{name}}' or '{{env:NAME}}' instead."
        )
    parsed = urlsplit(scrubbed)
    if parsed.scheme or parsed.netloc:
        return "Step path must be relative and must not override scheme or host."
    rel_path = parsed.path or "/"
    if _TODO_SEGMENT_RE.search(rel_path):
        return "Step path contains unresolved '/TODO/' placeholder segment."
    raw_segments = rel_path.split("/")
    decoded_segments = unquote(rel_path).replace("\\", "/").split("/")
    if any(unquote(seg) == ".." for seg in raw_segments) or any(
        seg == ".." for seg in decoded_segments
    ):
        return "Step path must not contain '..' traversal segments."
    return None


def _collect_placeholders(
    path: str,
    headers: Mapping[str, str],
    body: Any,
) -> list[str]:
    found: list[str] = []

    def _scan_text(text: str) -> None:
        for match in _PLACEHOLDER_RE.finditer(text):
            found.append(match.group(1))

    def _scan_body(val: Any) -> None:
        if isinstance(val, str):
            _scan_text(val)
        elif isinstance(val, dict):
            for v in val.values():
                _scan_body(v)
        elif isinstance(val, list):
            for item in val:
                _scan_body(item)

    _scan_text(path)
    for h_val in headers.values():
        _scan_text(h_val)
    _scan_body(body)
    return found


def _find_malformed_env_placeholders(
    path: str,
    headers: Mapping[str, str],
    body: Any,
) -> list[str]:
    bad: list[str] = []

    def _scan_text(text: str) -> None:
        for match in _RAW_MUSTACHE_RE.finditer(text):
            inner = match.group(1).strip()
            if (inner.startswith("env:") or ":" in inner) and not _PLACEHOLDER_RE.fullmatch(
                match.group(0)
            ):
                bad.append(inner)

    def _scan_body(val: Any) -> None:
        if isinstance(val, str):
            _scan_text(val)
        elif isinstance(val, dict):
            for v in val.values():
                _scan_body(v)
        elif isinstance(val, list):
            for item in val:
                _scan_body(item)

    _scan_text(path)
    for h_val in headers.values():
        _scan_text(h_val)
    _scan_body(body)
    return bad


def _validate_env_refs_mapping(
    env_refs: Mapping[str, str] | None,
    non_secret_env_refs: Sequence[str] = (),
) -> tuple[dict[str, SecretReference], set[str], list[CompilationDiagnostic]]:
    parsed: dict[str, SecretReference] = {}
    non_secret_set = set(non_secret_env_refs)
    diags: list[CompilationDiagnostic] = []
    if env_refs is None:
        return parsed, non_secret_set, diags
    if not isinstance(env_refs, Mapping):
        diags.append(
            CompilationDiagnostic(
                "INVALID_ENV_REFERENCE",
                ValidationIssueSeverity.ERROR,
                "execution",
                "env_refs",
                "env_refs must be a mapping of placeholder names to 'env:VAR_NAME'.",
            )
        )
        return parsed, non_secret_set, diags
    for key, raw_ref in env_refs.items():
        if not isinstance(key, str) or not _VAR_NAME_RE.match(key):
            diags.append(
                CompilationDiagnostic(
                    "INVALID_ENV_REFERENCE",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    str(key),
                    f"Invalid env_refs placeholder key {key!r}.",
                )
            )
            continue
        try:
            parsed[key] = SecretReference.parse(raw_ref, is_secret=(key not in non_secret_set))
        except MalformedSecretReferenceError as exc:
            diags.append(
                CompilationDiagnostic(
                    "INVALID_ENV_REFERENCE",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    key,
                    str(exc),
                )
            )
    return parsed, non_secret_set, diags


def _resolve_step_placeholders(
    step_id: str,
    scenario_id: str,
    seq_id: str,
    path: str,
    headers: Mapping[str, str],
    body: Any,
    available_vars: set[str],
    exec_env_refs: Mapping[str, SecretReference],
    binding: ActionBinding | None,
    non_secret_set: set[str],
    required_env_refs: dict[str, SecretReference],
    diags: list[CompilationDiagnostic],
) -> ExecutionArtifact | None:
    malformed = _find_malformed_env_placeholders(path, headers, body)
    if malformed:
        diags.append(
            CompilationDiagnostic(
                "INVALID_ENV_REFERENCE",
                ValidationIssueSeverity.ERROR,
                "execution",
                step_id,
                f"Step {step_id!r} contains malformed environment reference {malformed[0]!r}.",
            )
        )
        return ExecutionArtifact(
            scenario_id=scenario_id,
            status=ExecutionCompilationStatus.INVALID_INPUT,
            diagnostics=tuple(diags),
        )

    binding_env_refs: dict[str, SecretReference] = {}
    binding_non_secret: set[str] = set()
    if binding is not None:
        binding_non_secret = set(binding.non_secret_env_refs)
        for k, v in binding.env_refs.items():
            exec_ref = exec_env_refs.get(k)
            # Conservative classification: binding.non_secret_env_refs cannot downgrade an execution-level secret.
            allow_non_secret = (
                k in binding_non_secret or k in non_secret_set
            ) and not (exec_ref is not None and exec_ref.is_secret)
            binding_env_refs[k] = SecretReference.parse(
                v, is_secret=not allow_non_secret
            )

    for ph in _collect_placeholders(path, headers, body):
        if ph.startswith("env:"):
            try:
                is_sec = ph not in non_secret_set and ph not in binding_non_secret
                ref = SecretReference.parse(ph, is_secret=is_sec)
            except MalformedSecretReferenceError as exc:
                diags.append(
                    CompilationDiagnostic(
                        "INVALID_ENV_REFERENCE",
                        ValidationIssueSeverity.ERROR,
                        "execution",
                        step_id,
                        str(exc),
                    )
                )
                return ExecutionArtifact(
                    scenario_id=scenario_id,
                    status=ExecutionCompilationStatus.INVALID_INPUT,
                    diagnostics=tuple(diags),
                )
            existing = required_env_refs.get(ph)
            if existing is not None and existing.is_secret and not ref.is_secret:
                ref = existing
            required_env_refs[ph] = ref
            continue

        declared_ref = binding_env_refs.get(ph) or exec_env_refs.get(ph)
        if ph in available_vars and declared_ref is not None:
            diags.append(
                CompilationDiagnostic(
                    "AMBIGUOUS_PLACEHOLDER_DECLARATION",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    step_id,
                    f"Placeholder {{{{{ph}}}}} is both extracted at runtime and declared in env_refs.",
                )
            )
            return ExecutionArtifact(
                scenario_id=scenario_id,
                status=ExecutionCompilationStatus.INVALID_INPUT,
                diagnostics=tuple(diags),
            )
        if ph in available_vars:
            continue
        if declared_ref is not None:
            existing = required_env_refs.get(ph)
            if existing is not None and existing.raw_ref != declared_ref.raw_ref:
                diags.append(
                    CompilationDiagnostic(
                        "CONFLICTING_ENV_REFERENCE",
                        ValidationIssueSeverity.ERROR,
                        "execution",
                        step_id,
                        f"Placeholder {{{{{ph}}}}} maps to conflicting env references ({existing.raw_ref!r} vs {declared_ref.raw_ref!r}).",
                    )
                )
                return ExecutionArtifact(
                    scenario_id=scenario_id,
                    status=ExecutionCompilationStatus.INVALID_INPUT,
                    diagnostics=tuple(diags),
                )
            if existing is not None and existing.is_secret and not declared_ref.is_secret:
                declared_ref = existing
            required_env_refs[ph] = declared_ref
            continue

        diags.append(
            CompilationDiagnostic(
                "UNRESOLVED_VARIABLE",
                ValidationIssueSeverity.ERROR,
                "execution",
                step_id,
                f"Step {step_id!r} references variable {{{{{ph}}}}} not extracted by any earlier step or declared in env_refs.",
            )
        )
        return ExecutionArtifact(
            scenario_id=scenario_id,
            status=ExecutionCompilationStatus.BLOCKED_UNRESOLVED_VARIABLE,
            diagnostics=tuple(diags),
        )
    return None


def _validate_extract_vars(extract_vars: Mapping[str, str]) -> str | None:
    for var_name, expr in extract_vars.items():
        if not _VAR_NAME_RE.match(var_name):
            return f"Invalid extracted variable name {var_name!r}."
        if not isinstance(expr, str) or not expr.strip():
            return f"Extraction expression for {var_name!r} must be a non-empty string."
        cleaned = expr.strip()
        if cleaned.lower().startswith("header:"):
            if not cleaned[7:].strip():
                return f"Header extraction for {var_name!r} must name a header."
        else:
            # Validate path syntax via M2 extract_variable on an empty dict
            try:
                extract_variable(cleaned, {})
            except VariableError as exc:
                msg = str(exc)
                if "Invalid JSON extraction path" in msg:
                    return msg
    return None


def _index_bindings(
    action_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding],
) -> tuple[dict[str, ActionBinding], list[CompilationDiagnostic]]:
    diags: list[CompilationDiagnostic] = []
    indexed: dict[str, ActionBinding] = {}
    if isinstance(action_bindings, Mapping):
        for key, binding in action_bindings.items():
            if not isinstance(binding, ActionBinding):
                diags.append(
                    CompilationDiagnostic(
                        "INVALID_ACTION_BINDING",
                        ValidationIssueSeverity.ERROR,
                        "validation",
                        str(key),
                        "ActionBinding mapping contains non-ActionBinding value.",
                    )
                )
                continue
            if key != binding.transition_id:
                diags.append(
                    CompilationDiagnostic(
                        "CONFLICTING_ACTION_BINDING",
                        ValidationIssueSeverity.ERROR,
                        "validation",
                        binding.transition_id,
                        f"Binding key {key!r} does not match transition_id {binding.transition_id!r}.",
                    )
                )
                continue
            indexed[key] = binding
    else:
        for binding in action_bindings:
            if not isinstance(binding, ActionBinding):
                diags.append(
                    CompilationDiagnostic(
                        "INVALID_ACTION_BINDING",
                        ValidationIssueSeverity.ERROR,
                        "validation",
                        "unknown",
                        "ActionBinding sequence contains non-ActionBinding value.",
                    )
                )
                continue
            if binding.transition_id in indexed:
                diags.append(
                    CompilationDiagnostic(
                        "DUPLICATE_ACTION_BINDING",
                        ValidationIssueSeverity.ERROR,
                        "validation",
                        binding.transition_id,
                        f"Duplicate ActionBinding for transition {binding.transition_id!r}.",
                    )
                )
                continue
            indexed[binding.transition_id] = binding
    return indexed, diags


def _validate_setup_inputs(
    model: StateModel,
    initial_setup: InitialStateSetup | None,
) -> list[CompilationDiagnostic]:
    diags: list[CompilationDiagnostic] = []
    if initial_setup is None:
        return diags
    if not isinstance(initial_setup, InitialStateSetup):
        return [
            CompilationDiagnostic(
                "INVALID_INITIAL_SETUP",
                ValidationIssueSeverity.ERROR,
                "validation",
                "initial_setup",
                "initial_setup must be an InitialStateSetup instance.",
            )
        ]
    try:
        create_initial_state(model, initial_setup)
    except ValueError as exc:
        diags.append(
            CompilationDiagnostic(
                "INVALID_INITIAL_SETUP",
                ValidationIssueSeverity.ERROR,
                "validation",
                initial_setup.setup_id,
                str(exc),
            )
        )
    seen_setup_ids: set[str] = set()
    for s_step in initial_setup.setup_steps:
        if s_step.setup_step_id in seen_setup_ids:
            diags.append(
                CompilationDiagnostic(
                    "DUPLICATE_SETUP_STEP_ID",
                    ValidationIssueSeverity.ERROR,
                    "validation",
                    s_step.setup_step_id,
                    f"Duplicate setup_step_id {s_step.setup_step_id!r}.",
                )
            )
        seen_setup_ids.add(s_step.setup_step_id)
    return diags


def _compile_execution(
    scenario: ValidatedScenario,
    tr_by_id: Mapping[str, StateTransition],
    binding_map: Mapping[str, ActionBinding],
    initial_setup: InitialStateSetup | None,
    setup_authorized: bool,
    *,
    exec_env_refs: Mapping[str, SecretReference] | None = None,
    non_secret_set: set[str] | None = None,
) -> tuple[ExecutionArtifact, str]:
    diags: list[CompilationDiagnostic] = []
    active_exec_env_refs = exec_env_refs or {}
    active_non_secret = non_secret_set or set()
    required_env_refs: dict[str, SecretReference] = {}

    if not scenario.authoritative:
        diags.append(
            CompilationDiagnostic(
                "NON_AUTHORITATIVE_SCENARIO",
                ValidationIssueSeverity.ERROR,
                "authority",
                scenario.scenario_id,
                "Non-authoritative or diagnostic scenarios cannot compile into authoritative execution artifacts.",
            )
        )
        return (
            ExecutionArtifact(
                scenario_id=scenario.scenario_id,
                status=ExecutionCompilationStatus.BLOCKED_NON_AUTHORITATIVE_SCENARIO,
                diagnostics=tuple(diags),
            ),
            "",
        )

    setup_steps: tuple[SetupStepBinding, ...] = (
        initial_setup.setup_steps if initial_setup is not None else ()
    )
    if setup_steps and not setup_authorized:
        diags.append(
            CompilationDiagnostic(
                "SETUP_NOT_AUTHORIZED",
                ValidationIssueSeverity.ERROR,
                "authority",
                initial_setup.setup_id if initial_setup is not None else "initial_setup",
                "InitialStateSetup contains setup_steps but setup_authorized is False.",
            )
        )
        return (
            ExecutionArtifact(
                scenario_id=scenario.scenario_id,
                status=ExecutionCompilationStatus.BLOCKED_UNAPPROVED_SETUP,
                diagnostics=tuple(diags),
            ),
            "",
        )

    # Check all required bindings exist and are explicitly APPROVED before building steps
    for sc_step in scenario.steps:
        binding = binding_map.get(sc_step.transition_id)
        if binding is None:
            diags.append(
                CompilationDiagnostic(
                    "MISSING_ACTION_BINDING",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    sc_step.transition_id,
                    f"No ActionBinding supplied for transition {sc_step.transition_id!r}.",
                )
            )
            return (
                ExecutionArtifact(
                    scenario_id=scenario.scenario_id,
                    status=ExecutionCompilationStatus.BLOCKED_MISSING_BINDING,
                    diagnostics=tuple(diags),
                ),
                "",
            )
        if binding.approval_status is not BindingApprovalStatus.APPROVED:
            diags.append(
                CompilationDiagnostic(
                    "UNAPPROVED_ACTION_BINDING",
                    ValidationIssueSeverity.ERROR,
                    "authority",
                    binding.transition_id,
                    f"ActionBinding for {binding.transition_id!r} has status "
                    f"{binding.approval_status.value!r}; APPROVED is required.",
                )
            )
            return (
                ExecutionArtifact(
                    scenario_id=scenario.scenario_id,
                    status=ExecutionCompilationStatus.BLOCKED_UNAPPROVED_BINDING,
                    diagnostics=tuple(diags),
                ),
                "",
            )
        if binding.state_observe_step is not None:
            obs_err = _validate_relative_path(binding.state_observe_step.path)
            if obs_err is not None:
                diags.append(
                    CompilationDiagnostic(
                        "INVALID_STEP_PATH",
                        ValidationIssueSeverity.ERROR,
                        "execution",
                        f"{binding.transition_id}:observe:{binding.state_observe_step.setup_step_id}",
                        obs_err,
                    )
                )
                return (
                    ExecutionArtifact(
                        scenario_id=scenario.scenario_id,
                        status=ExecutionCompilationStatus.INVALID_INPUT,
                        diagnostics=tuple(diags),
                    ),
                    "",
                )

    if initial_setup is not None and initial_setup.observe_steps:
        for obs_step in initial_setup.observe_steps:
            obs_err = _validate_relative_path(obs_step.path)
            if obs_err is not None:
                diags.append(
                    CompilationDiagnostic(
                        "INVALID_STEP_PATH",
                        ValidationIssueSeverity.ERROR,
                        "execution",
                        f"observe:{obs_step.setup_step_id}",
                        obs_err,
                    )
                )
                return (
                    ExecutionArtifact(
                        scenario_id=scenario.scenario_id,
                        status=ExecutionCompilationStatus.INVALID_INPUT,
                        diagnostics=tuple(diags),
                    ),
                    "",
                )

    t_ids_str = "->".join(s.transition_id for s in scenario.steps)
    s_ids_str = "->".join(s.setup_step_id for s in setup_steps)
    seq_id = f"SEQ-{scenario.scenario_id}-{_short_hash(f'{t_ids_str}|{s_ids_str}', 8)}"

    compiled_steps: list[TestStep] = []
    step_links: list[StepTraceLink] = []
    available_vars: set[str] = set()
    step_idx = 0

    # 1. Setup steps (always precede feature steps)
    for s_step in setup_steps:
        step_id = f"STEP-SETUP-{step_idx:02d}-{s_step.setup_step_id}"
        if s_step.method not in _ALLOWED_RUNNER_METHODS:
            diags.append(
                CompilationDiagnostic(
                    "UNSUPPORTED_HTTP_METHOD",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    step_id,
                    f"Setup step method {s_step.method!r} is not supported by M2 Runner.",
                )
            )
            return (
                ExecutionArtifact(
                    scenario_id=scenario.scenario_id,
                    status=ExecutionCompilationStatus.INVALID_INPUT,
                    diagnostics=tuple(diags),
                ),
                seq_id,
            )
        path_err = _validate_relative_path(s_step.path)
        if path_err is not None:
            diags.append(
                CompilationDiagnostic(
                    "INVALID_STEP_PATH",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    step_id,
                    path_err,
                )
            )
            return (
                ExecutionArtifact(
                    scenario_id=scenario.scenario_id,
                    status=ExecutionCompilationStatus.INVALID_INPUT,
                    diagnostics=tuple(diags),
                ),
                seq_id,
            )

        body_obj = _unfreeze_json(s_step.body)
        headers_dict = dict(s_step.headers)
        ph_err = _resolve_step_placeholders(
            step_id,
            scenario.scenario_id,
            seq_id,
            s_step.path,
            headers_dict,
            body_obj,
            available_vars,
            active_exec_env_refs,
            None,
            active_non_secret,
            required_env_refs,
            diags,
        )
        if ph_err is not None:
            return ph_err, seq_id

        ext_err = _validate_extract_vars(s_step.extract_vars)
        if ext_err is not None:
            diags.append(
                CompilationDiagnostic(
                    "INVALID_EXTRACTION_SPEC",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    step_id,
                    ext_err,
                )
            )
            return (
                ExecutionArtifact(
                    scenario_id=scenario.scenario_id,
                    status=ExecutionCompilationStatus.INVALID_INPUT,
                    diagnostics=tuple(diags),
                ),
                seq_id,
            )

        auth_status_checks = [
            obs
            for obs in s_step.verification_checks
            if obs.kind is AssertionKind.HTTP_STATUS
            and obs.source_claim is not None
            and obs.source_claim.provenance in _AUTHORITATIVE_PROVENANCES
            and isinstance(obs.expected, int)
            and not isinstance(obs.expected, bool)
        ]
        if auth_status_checks:
            expected_status = int(auth_status_checks[0].expected)  # type: ignore[arg-type]
        else:
            expected_status = 200
            diags.append(
                CompilationDiagnostic(
                    "RUNNER_DEFAULT_STATUS_PLACEHOLDER",
                    ValidationIssueSeverity.INFO,
                    "execution",
                    step_id,
                    "TestStep.expected_status=200 is an M2 compatibility placeholder, "
                    "not a requirement-derived expectation or M4 Oracle assertion.",
                )
            )

        compiled_steps.append(
            TestStep(
                step_id=step_id,
                method=s_step.method,
                path=s_step.path,
                headers=headers_dict,
                body=body_obj,
                extract_vars=dict(s_step.extract_vars),
                expected_status=expected_status,
            )
        )
        step_links.append(
            StepTraceLink(
                step_id=step_id,
                step_index=step_idx,
                transition_id=None,
                setup_step_id=s_step.setup_step_id,
                requirement_id=None,
                is_setup=True,
            )
        )
        available_vars.update(s_step.extract_vars.keys())
        step_idx += 1

    # 2. Feature steps
    for sc_idx, sc_step in enumerate(scenario.steps):
        tr = tr_by_id[sc_step.transition_id]
        binding = binding_map[sc_step.transition_id]
        step_id = f"STEP-{step_idx:02d}-{tr.transition_id}"
        is_repeated_followup = (
            scenario.category is ScenarioCategory.REPEATED_ACTION and sc_idx > 0
        )

        if binding.method not in _ALLOWED_RUNNER_METHODS:
            diags.append(
                CompilationDiagnostic(
                    "UNSUPPORTED_HTTP_METHOD",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    step_id,
                    f"ActionBinding method {binding.method!r} is not supported by M2 Runner.",
                )
            )
            return (
                ExecutionArtifact(
                    scenario_id=scenario.scenario_id,
                    status=ExecutionCompilationStatus.INVALID_INPUT,
                    diagnostics=tuple(diags),
                ),
                seq_id,
            )

        for qk, qv in binding.query_params.items():
            for qpart in (qk, qv):
                if _SINGLE_BRACE_RE.search(_PLACEHOLDER_RE.sub("var", str(qpart))):
                    diags.append(
                        CompilationDiagnostic(
                            "INVALID_STEP_PATH",
                            ValidationIssueSeverity.ERROR,
                            "execution",
                            step_id,
                            f"Query parameter {qk!r} contains unresolved single-brace '{{name}}' placeholder; "
                            "use '{{name}}' or '{{env:NAME}}' instead.",
                        )
                    )
                    return (
                        ExecutionArtifact(
                            scenario_id=scenario.scenario_id,
                            status=ExecutionCompilationStatus.INVALID_INPUT,
                            diagnostics=tuple(diags),
                        ),
                        seq_id,
                    )

        full_path = _build_step_path(binding.path_template, binding.query_params)
        path_err = _validate_relative_path(full_path)
        if path_err is not None:
            diags.append(
                CompilationDiagnostic(
                    "INVALID_STEP_PATH",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    step_id,
                    path_err,
                )
            )
            return (
                ExecutionArtifact(
                    scenario_id=scenario.scenario_id,
                    status=ExecutionCompilationStatus.INVALID_INPUT,
                    diagnostics=tuple(diags),
                ),
                seq_id,
            )

        body_obj = _unfreeze_json(binding.body_template)
        headers_dict = dict(binding.headers)
        ph_err = _resolve_step_placeholders(
            step_id,
            scenario.scenario_id,
            seq_id,
            full_path,
            headers_dict,
            body_obj,
            available_vars,
            active_exec_env_refs,
            binding,
            active_non_secret,
            required_env_refs,
            diags,
        )
        if ph_err is not None:
            return ph_err, seq_id

        ext_err = _validate_extract_vars(binding.extract_vars)
        if ext_err is not None:
            diags.append(
                CompilationDiagnostic(
                    "INVALID_EXTRACTION_SPEC",
                    ValidationIssueSeverity.ERROR,
                    "execution",
                    step_id,
                    ext_err,
                )
            )
            return (
                ExecutionArtifact(
                    scenario_id=scenario.scenario_id,
                    status=ExecutionCompilationStatus.INVALID_INPUT,
                    diagnostics=tuple(diags),
                ),
                seq_id,
            )

        auth_statuses = [
            es
            for es in tr.expected_statuses
            if es.source_claim.provenance in _AUTHORITATIVE_PROVENANCES
            and (
                not is_repeated_followup
                or es.source_claim.claim_ref.startswith("constraints[")
            )
        ]
        if sc_step.precondition_eval is TriBool.TRUE and auth_statuses:
            expected_status = auth_statuses[0].status_code
        else:
            expected_status = 200
            diags.append(
                CompilationDiagnostic(
                    "RUNNER_DEFAULT_STATUS_PLACEHOLDER",
                    ValidationIssueSeverity.INFO,
                    "execution",
                    step_id,
                    "TestStep.expected_status=200 is an M2 compatibility placeholder, "
                    "not a requirement-derived expectation or M4 Oracle assertion.",
                )
            )

        compiled_steps.append(
            TestStep(
                step_id=step_id,
                method=binding.method,
                path=full_path,
                headers=headers_dict,
                body=body_obj,
                extract_vars=dict(binding.extract_vars),
                expected_status=expected_status,
            )
        )
        step_links.append(
            StepTraceLink(
                step_id=step_id,
                step_index=step_idx,
                transition_id=tr.transition_id,
                setup_step_id=None,
                requirement_id=tr.action_claim.requirement_id,
                is_setup=False,
            )
        )
        available_vars.update(binding.extract_vars.keys())
        step_idx += 1

    sequence = TestSequence(
        sequence_id=seq_id,
        name=f"{scenario.category.value}:{scenario.scenario_id}",
        steps=compiled_steps,
    )
    return (
        ExecutionArtifact(
            scenario_id=scenario.scenario_id,
            status=ExecutionCompilationStatus.READY,
            sequence=sequence,
            step_links=tuple(step_links),
            diagnostics=tuple(diags),
            required_env_refs=MappingProxyType(required_env_refs),
        ),
        seq_id,
    )


def _assertion_id(
    seq_id: str,
    step_id: str,
    req_id: str | None,
    claim_ref: str,
    kind: AssertionKind,
    json_path: str | None,
    var_name: str | None,
    expected: Any,
) -> str:
    payload = "|".join(
        [
            seq_id,
            step_id,
            req_id or "GLOBAL",
            claim_ref,
            kind.value,
            json_path or "",
            var_name or "",
            repr(expected),
        ]
    )
    return f"AST-{_short_hash(payload, 12)}"


def _observation_to_oracle_assertion(
    obs: ObservationExpectation,
    *,
    seq_id: str,
    step_id: str,
    req_id: str,
    claim_ref: str,
    invariant_id: str | None = None,
) -> OracleAssertion:
    expected_val = _unfreeze_json(obs.expected)
    return OracleAssertion(
        assertion_id=_assertion_id(
            seq_id,
            step_id,
            req_id,
            claim_ref,
            obs.kind,
            obs.json_path,
            obs.var_name,
            expected_val,
        ),
        claim_ref=claim_ref,
        sequence_id=seq_id,
        step_id=step_id,
        kind=obs.kind,
        requirement_id=req_id,
        invariant_id=invariant_id,
        json_path=obs.json_path,
        var_name=obs.var_name,
        expected=expected_val,
    )


def _compile_oracle(
    scenario: ValidatedScenario,
    tr_by_id: Mapping[str, StateTransition],
    spec: ExpectedBehaviourSpec,
    execution: ExecutionArtifact,
    initial_setup: InitialStateSetup | None,
    *,
    is_stateless_single_step: bool = False,
    binding_map: Mapping[str, ActionBinding] | None = None,
    attested_reviewer_id: str | None = None,
    env_refs: Mapping[str, str] | None = None,
    non_secret_env_refs: Sequence[str] = (),
) -> OracleArtifact:
    diags: list[CompilationDiagnostic] = []
    if not scenario.authoritative:
        diags.append(
            CompilationDiagnostic(
                "NON_AUTHORITATIVE_SCENARIO",
                ValidationIssueSeverity.ERROR,
                "authority",
                scenario.scenario_id,
                "Non-authoritative or diagnostic scenarios cannot produce authoritative OracleMappings.",
            )
        )
        return OracleArtifact(
            scenario_id=scenario.scenario_id,
            status=OracleCompilationStatus.BLOCKED_NON_AUTHORITATIVE_SCENARIO,
            diagnostics=tuple(diags),
        )

    if execution.sequence is None:
        diags.append(
            CompilationDiagnostic(
                "EXECUTION_SEQUENCE_UNAVAILABLE",
                ValidationIssueSeverity.WARNING,
                "oracle",
                scenario.scenario_id,
                "OracleMapping cannot be bound because execution sequence did not compile.",
            )
        )
        return OracleArtifact(
            scenario_id=scenario.scenario_id,
            status=OracleCompilationStatus.VALIDATION_FAILED,
            diagnostics=tuple(diags),
        )

    seq = execution.sequence
    seq_id = seq.sequence_id
    setup_links = [lk for lk in execution.step_links if lk.is_setup]
    target_links = [lk for lk in execution.step_links if not lk.is_setup]
    setup_step_ids = tuple(lk.step_id for lk in setup_links)
    setup_by_id = (
        {s.setup_step_id: s for s in initial_setup.setup_steps}
        if initial_setup is not None
        else {}
    )

    # Setup verification check: never invent default 200 or extracted-var assertions
    setup_assertions_template: list[tuple[str, ObservationExpectation]] = []
    for lk in setup_links:
        assert lk.setup_step_id is not None
        s_step = setup_by_id[lk.setup_step_id]
        auth_checks = [
            obs
            for obs in s_step.verification_checks
            if obs.source_claim is not None
            and obs.source_claim.provenance in _AUTHORITATIVE_PROVENANCES
        ]
        if not auth_checks:
            diags.append(
                CompilationDiagnostic(
                    "UNVERIFIED_SETUP_STEP",
                    ValidationIssueSeverity.ERROR,
                    "oracle",
                    lk.step_id,
                    f"Setup step {s_step.setup_step_id!r} lacks authoritative verification_checks; "
                    "compiler will not invent a default assertion.",
                )
            )
            return OracleArtifact(
                scenario_id=scenario.scenario_id,
                status=OracleCompilationStatus.BLOCKED_UNVERIFIED_SETUP,
                diagnostics=tuple(diags),
            )
        for obs in auth_checks:
            setup_assertions_template.append((lk.step_id, obs))

    req_by_id = {r.requirement_id: r for r in spec.requirements}
    # Group target links by requirement_id in deterministic first-seen order
    req_order: list[str] = []
    links_by_req: dict[str, list[StepTraceLink]] = {}
    for lk in target_links:
        assert lk.requirement_id is not None
        if lk.requirement_id not in links_by_req:
            req_order.append(lk.requirement_id)
            links_by_req[lk.requirement_id] = []
        links_by_req[lk.requirement_id].append(lk)

    sc_step_by_idx = {idx: st for idx, st in enumerate(scenario.steps)}
    setup_count = len(setup_links)

    bindings: list[RequirementBinding] = []
    all_asserted_refs: list[str] = []
    all_non_eval_refs: list[str] = []

    for req_id in req_order:
        req = req_by_id[req_id]
        req_links = links_by_req[req_id]
        scope = SequenceStepScope(
            sequence_id=seq_id,
            target_step_ids=tuple(lk.step_id for lk in req_links),
            setup_step_ids=setup_step_ids,
        )

        # Build setup assertions for this RequirementBinding
        req_setup_assertions: list[OracleAssertion] = []
        seen_setup_keys: set[tuple[Any, ...]] = set()
        for step_id, obs in setup_assertions_template:
            assert obs.source_claim is not None
            claim_ref = (
                obs.source_claim.claim_ref
                if obs.source_claim.claim_ref.startswith("preconditions[")
                else "setup"
            )
            assertion = _observation_to_oracle_assertion(
                obs,
                seq_id=seq_id,
                step_id=step_id,
                req_id=req_id,
                claim_ref=claim_ref,
            )
            key = (
                assertion.claim_ref,
                assertion.sequence_id,
                assertion.step_id,
                assertion.kind,
                assertion.json_path,
                assertion.var_name,
            )
            if key not in seen_setup_keys:
                seen_setup_keys.add(key)
                req_setup_assertions.append(assertion)

        # Build target assertions for this RequirementBinding
        req_target_assertions: list[OracleAssertion] = []
        seen_target_keys: set[tuple[Any, ...]] = set()
        asserted_refs_for_req: set[str] = set()

        for lk in req_links:
            assert lk.transition_id is not None
            tr = tr_by_id[lk.transition_id]
            sc_step = sc_step_by_idx[lk.step_index - setup_count]

            if sc_step.precondition_eval is not TriBool.TRUE:
                continue

            # 1. Expected checks from ScenarioStep
            for obs in sc_step.expected_checks:
                if (
                    obs.source_claim is None
                    or obs.source_claim.provenance not in _AUTHORITATIVE_PROVENANCES
                    or obs.source_claim.requirement_id != req_id
                ):
                    continue
                claim_ref = obs.source_claim.claim_ref
                inv_id: str | None = None
                if claim_ref.startswith("invariants["):
                    idx = int(claim_ref[len("invariants[") : -1])
                    inv = req.invariants[idx]
                    if (
                        inv.provenance not in _AUTHORITATIVE_PROVENANCES
                        or inv.evaluability is not EvaluabilityKind.STRUCTURED_CANDIDATE
                    ):
                        continue
                    inv_id = inv.invariant_id

                assertion = _observation_to_oracle_assertion(
                    obs,
                    seq_id=seq_id,
                    step_id=lk.step_id,
                    req_id=req_id,
                    claim_ref=claim_ref,
                    invariant_id=inv_id,
                )
                key = (
                    assertion.claim_ref,
                    assertion.sequence_id,
                    assertion.step_id,
                    assertion.kind,
                    assertion.json_path,
                    assertion.var_name,
                )
                if key not in seen_target_keys:
                    seen_target_keys.add(key)
                    req_target_assertions.append(assertion)
                    asserted_refs_for_req.add(claim_ref)

            # 2. Authoritative ExpectedStatusSpecs
            is_repeated_followup = (
                scenario.category is ScenarioCategory.REPEATED_ACTION
                and (lk.step_index - setup_count) > 0
            )
            for es in tr.expected_statuses:
                if (
                    es.source_claim.provenance not in _AUTHORITATIVE_PROVENANCES
                    or es.source_claim.requirement_id != req_id
                    or (
                        is_repeated_followup
                        and not es.source_claim.claim_ref.startswith("constraints[")
                    )
                ):
                    continue
                claim_ref = es.source_claim.claim_ref
                assertion = OracleAssertion(
                    assertion_id=_assertion_id(
                        seq_id,
                        lk.step_id,
                        req_id,
                        claim_ref,
                        AssertionKind.HTTP_STATUS,
                        None,
                        None,
                        es.status_code,
                    ),
                    claim_ref=claim_ref,
                    sequence_id=seq_id,
                    step_id=lk.step_id,
                    kind=AssertionKind.HTTP_STATUS,
                    requirement_id=req_id,
                    expected=es.status_code,
                )
                key = (
                    assertion.claim_ref,
                    assertion.sequence_id,
                    assertion.step_id,
                    assertion.kind,
                    assertion.json_path,
                    assertion.var_name,
                )
                if key not in seen_target_keys:
                    seen_target_keys.add(key)
                    req_target_assertions.append(assertion)
                    asserted_refs_for_req.add(claim_ref)

        # Classify all authoritative expected_outcomes, constraints (and preconditions for stateless single-step)
        required_refs = [
            f"expected_outcomes[{idx}]"
            for idx, c in enumerate(req.expected_outcomes)
            if c.provenance in _AUTHORITATIVE_PROVENANCES
        ] + [
            f"constraints[{idx}]"
            for idx, c in enumerate(req.constraints)
            if c.provenance in _AUTHORITATIVE_PROVENANCES
        ]
        if is_stateless_single_step:
            required_refs.extend(
                f"preconditions[{idx}]"
                for idx, c in enumerate(req.preconditions)
                if c.provenance in _AUTHORITATIVE_PROVENANCES
            )

        setup_asserted_refs = {a.claim_ref for a in req_setup_assertions}
        req_attested: list[AttestedCondition] = []
        attested_refs_for_req: set[str] = set()
        if binding_map is not None:
            for lk in req_links:
                tr = tr_by_id[lk.transition_id]
                if not tr.constraint_attestations:
                    continue
                b_obj = binding_map.get(lk.transition_id)
                if b_obj is None:
                    continue
                actual_req_sha = compute_bound_request_sha256(
                    b_obj,
                    initial_setup,
                    env_refs=env_refs,
                    non_secret_env_refs=non_secret_env_refs,
                )
                for att in tr.constraint_attestations:
                    if att.source_claim.requirement_id != req_id:
                        continue
                    if not attested_reviewer_id or not attested_reviewer_id.strip():
                        diags.append(
                            CompilationDiagnostic(
                                "ATTESTATION_UNAPPROVED",
                                ValidationIssueSeverity.WARNING,
                                "oracle",
                                att.claim_ref,
                                f"Attestation for {req_id}.{att.claim_ref} ignored: model approval reviewer is not verified.",
                            )
                        )
                        continue
                    if actual_req_sha != att.request_sha256:
                        diags.append(
                            CompilationDiagnostic(
                                "ATTESTATION_REQUEST_MISMATCH",
                                ValidationIssueSeverity.WARNING,
                                "oracle",
                                att.claim_ref,
                                f"Attestation for {req_id}.{att.claim_ref} ignored: bound request or setup differs from the approved attestation.",
                            )
                        )
                        continue
                    if att.claim_ref not in attested_refs_for_req:
                        attested_refs_for_req.add(att.claim_ref)
                        req_attested.append(
                            AttestedCondition(
                                claim_ref=att.claim_ref,
                                requirement_id=req_id,
                                reviewer_id=attested_reviewer_id.strip(),
                                request_sha256=att.request_sha256,
                                claim_text=att.claim_text,
                                rationale=att.rationale,
                            )
                        )

        covered_by_assertions_or_att = set(asserted_refs_for_req) | attested_refs_for_req
        if is_stateless_single_step:
            covered_by_assertions_or_att |= setup_asserted_refs
        non_eval_refs = tuple(r for r in required_refs if r not in covered_by_assertions_or_att)

        all_asserted_refs.extend(sorted(asserted_refs_for_req))
        all_non_eval_refs.extend(non_eval_refs)

        bindings.append(
            RequirementBinding(
                requirement_id=req_id,
                scopes=(scope,),
                setup_assertions=tuple(req_setup_assertions),
                target_assertions=tuple(req_target_assertions),
                non_evaluable_claim_refs=non_eval_refs,
                attested_conditions=tuple(req_attested),
                require_precondition_coverage=is_stateless_single_step,
            )
        )

    mapping = OracleMapping(spec_id=spec.spec_id, bindings=tuple(bindings))
    try:
        validate_oracle_mapping(mapping, spec, {seq_id: seq})
    except OracleMappingValidationError as exc:
        diags.append(
            CompilationDiagnostic(
                "ORACLE_MAPPING_VALIDATION_FAILED",
                ValidationIssueSeverity.ERROR,
                "oracle",
                seq_id,
                str(exc),
            )
        )
        return OracleArtifact(
            scenario_id=scenario.scenario_id,
            status=OracleCompilationStatus.VALIDATION_FAILED,
            asserted_claim_refs=tuple(all_asserted_refs),
            non_evaluable_claim_refs=tuple(all_non_eval_refs),
            diagnostics=tuple(diags),
        )

    has_target_assertions = any(b.target_assertions for b in mapping.bindings)
    if not has_target_assertions:
        status = OracleCompilationStatus.NO_AUTHORITATIVE_ASSERTIONS
        diags.append(
            CompilationDiagnostic(
                "NO_AUTHORITATIVE_ASSERTIONS",
                ValidationIssueSeverity.INFO,
                "oracle",
                seq_id,
                "No authoritative target assertions could be compiled; claims marked non-evaluable.",
            )
        )
    elif all_non_eval_refs:
        status = OracleCompilationStatus.PARTIAL_NON_EVALUABLE
        diags.append(
            CompilationDiagnostic(
                "PARTIAL_NON_EVALUABLE_CLAIMS",
                ValidationIssueSeverity.INFO,
                "oracle",
                seq_id,
                "Some authoritative requirement claims lack typed expectations and were marked non-evaluable.",
            )
        )
    else:
        status = OracleCompilationStatus.READY

    return OracleArtifact(
        scenario_id=scenario.scenario_id,
        status=status,
        mapping=mapping,
        asserted_claim_refs=tuple(all_asserted_refs),
        non_evaluable_claim_refs=tuple(all_non_eval_refs),
        diagnostics=tuple(diags),
    )


def _validate_scenario_against_model_and_spec(
    scenario: ValidatedScenario,
    model: StateModel,
    spec: ExpectedBehaviourSpec,
) -> list[CompilationDiagnostic]:
    diags: list[CompilationDiagnostic] = []
    if not isinstance(scenario, ValidatedScenario):
        return [
            CompilationDiagnostic(
                "INVALID_SCENARIO",
                ValidationIssueSeverity.ERROR,
                "validation",
                "unknown",
                "scenario must be a ValidatedScenario instance.",
            )
        ]
    tr_by_id = {t.transition_id: t for t in model.transitions}
    req_ids = {r.requirement_id for r in spec.requirements}
    for sc_step in scenario.steps:
        tr = tr_by_id.get(sc_step.transition_id)
        if tr is None:
            diags.append(
                CompilationDiagnostic(
                    "UNKNOWN_SCENARIO_TRANSITION",
                    ValidationIssueSeverity.ERROR,
                    "validation",
                    sc_step.transition_id,
                    f"Scenario {scenario.scenario_id!r} references transition "
                    f"{sc_step.transition_id!r} missing from StateModel {model.model_id!r}.",
                )
            )
            continue
        if tr.action_claim.requirement_id not in req_ids:
            diags.append(
                CompilationDiagnostic(
                    "UNKNOWN_SCENARIO_REQUIREMENT",
                    ValidationIssueSeverity.ERROR,
                    "validation",
                    tr.action_claim.requirement_id,
                    f"Transition {tr.transition_id!r} references requirement "
                    f"{tr.action_claim.requirement_id!r} missing from spec {spec.spec_id!r}.",
                )
            )
    return diags


def compile_scenario(
    scenario: ValidatedScenario,
    model: StateModel,
    spec: ExpectedBehaviourSpec,
    action_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding],
    *,
    initial_setup: InitialStateSetup | None = None,
    setup_authorized: bool = False,
    limits: StateFlowLimits | None = None,
    env_refs: Mapping[str, str] | None = None,
    non_secret_env_refs: Sequence[str] = (),
    attested_reviewer_id: str | None = None,
) -> ScenarioCompilationResult:
    """Compile a single ValidatedScenario into separate M2 execution and M4 Oracle artifacts."""
    if not isinstance(model, StateModel):
        raise ValueError("model must be a StateModel instance.")
    if not isinstance(spec, ExpectedBehaviourSpec):
        raise ValueError("spec must be an ExpectedBehaviourSpec instance.")
    active_limits = limits if limits is not None else StateFlowLimits()
    if not isinstance(active_limits, StateFlowLimits):
        raise ValueError("limits must be a StateFlowLimits instance.")

    pre_diags: list[CompilationDiagnostic] = []
    if model.spec_id != spec.spec_id:
        pre_diags.append(
            CompilationDiagnostic(
                "MODEL_SPEC_MISMATCH",
                ValidationIssueSeverity.ERROR,
                "validation",
                model.model_id,
                f"StateModel.spec_id {model.spec_id!r} does not match spec.spec_id {spec.spec_id!r}.",
            )
        )

    validation = validate_state_model(model, spec=spec, limits=active_limits)
    if not validation.is_valid:
        for iss in validation.issues:
            if iss.severity is ValidationIssueSeverity.ERROR:
                pre_diags.append(
                    CompilationDiagnostic(
                        iss.code, iss.severity, "validation", iss.element_id, iss.message
                    )
                )

    binding_map, bind_diags = _index_bindings(action_bindings)
    pre_diags.extend(bind_diags)
    pre_diags.extend(_validate_setup_inputs(model, initial_setup))
    pre_diags.extend(_validate_scenario_against_model_and_spec(scenario, model, spec))
    exec_env_refs, non_secret_set, env_diags = _validate_env_refs_mapping(
        env_refs, non_secret_env_refs
    )
    pre_diags.extend(env_diags)

    sc_id = scenario.scenario_id if isinstance(scenario, ValidatedScenario) else "unknown"
    if pre_diags:
        return ScenarioCompilationResult(
            scenario_id=sc_id,
            execution=ExecutionArtifact(
                scenario_id=sc_id,
                status=ExecutionCompilationStatus.INVALID_INPUT,
                diagnostics=tuple(pre_diags),
            ),
            oracle=OracleArtifact(
                scenario_id=sc_id,
                status=OracleCompilationStatus.VALIDATION_FAILED,
                diagnostics=tuple(pre_diags),
            ),
        )

    tr_by_id = {t.transition_id: t for t in model.transitions}
    execution, _ = _compile_execution(
        scenario,
        tr_by_id,
        binding_map,
        initial_setup,
        setup_authorized,
        exec_env_refs=exec_env_refs,
        non_secret_set=non_secret_set,
    )
    is_stateless_single_step = (not model.variables) and (len(scenario.steps) == 1)
    oracle = _compile_oracle(
        scenario,
        tr_by_id,
        spec,
        execution,
        initial_setup,
        is_stateless_single_step=is_stateless_single_step,
        binding_map=binding_map,
        attested_reviewer_id=attested_reviewer_id,
        env_refs=env_refs,
        non_secret_env_refs=non_secret_env_refs,
    )
    return ScenarioCompilationResult(scenario_id=sc_id, execution=execution, oracle=oracle)


def _merge_oracle_mappings(
    spec: ExpectedBehaviourSpec,
    artifacts: Sequence[OracleArtifact],
    sequences: Mapping[str, TestSequence],
) -> tuple[OracleMapping | None, list[CompilationDiagnostic]]:
    diags: list[CompilationDiagnostic] = []
    valid_mappings = [a.mapping for a in artifacts if a.mapping is not None]
    if not valid_mappings:
        return None, diags

    req_order: list[str] = []
    merged_scopes: dict[str, list[SequenceStepScope]] = {}
    merged_setup: dict[str, list[OracleAssertion]] = {}
    merged_target: dict[str, list[OracleAssertion]] = {}
    merged_asserted_refs: dict[str, set[str]] = {}
    merged_non_eval_candidates: dict[str, list[str]] = {}
    merged_attested: dict[str, list[AttestedCondition]] = {}
    merged_attested_refs: dict[str, set[str]] = {}
    merged_req_precond: dict[str, bool] = {}

    for mapping in valid_mappings:
        for b in mapping.bindings:
            if b.requirement_id not in merged_scopes:
                req_order.append(b.requirement_id)
                merged_scopes[b.requirement_id] = []
                merged_setup[b.requirement_id] = []
                merged_target[b.requirement_id] = []
                merged_asserted_refs[b.requirement_id] = set()
                merged_non_eval_candidates[b.requirement_id] = []
                merged_attested[b.requirement_id] = []
                merged_attested_refs[b.requirement_id] = set()
                merged_req_precond[b.requirement_id] = False
            merged_scopes[b.requirement_id].extend(b.scopes)
            merged_setup[b.requirement_id].extend(b.setup_assertions)
            merged_target[b.requirement_id].extend(b.target_assertions)
            if b.require_precondition_coverage:
                merged_req_precond[b.requirement_id] = True
            for a in b.target_assertions:
                merged_asserted_refs[b.requirement_id].add(a.claim_ref)
            for att in b.attested_conditions:
                if att.claim_ref not in merged_attested_refs[b.requirement_id]:
                    merged_attested_refs[b.requirement_id].add(att.claim_ref)
                    merged_attested[b.requirement_id].append(att)
            for ref in b.non_evaluable_claim_refs:
                if ref not in merged_non_eval_candidates[b.requirement_id]:
                    merged_non_eval_candidates[b.requirement_id].append(ref)

    merged_bindings: list[RequirementBinding] = []
    for req_id in req_order:
        final_non_eval = tuple(
            ref
            for ref in merged_non_eval_candidates[req_id]
            if ref not in merged_asserted_refs[req_id]
            and ref not in merged_attested_refs[req_id]
        )
        merged_bindings.append(
            RequirementBinding(
                requirement_id=req_id,
                scopes=tuple(merged_scopes[req_id]),
                setup_assertions=tuple(merged_setup[req_id]),
                target_assertions=tuple(merged_target[req_id]),
                non_evaluable_claim_refs=final_non_eval,
                attested_conditions=tuple(merged_attested[req_id]),
                require_precondition_coverage=merged_req_precond[req_id],
            )
        )

    combined = OracleMapping(spec_id=spec.spec_id, bindings=tuple(merged_bindings))
    try:
        validate_oracle_mapping(combined, spec, sequences)
    except OracleMappingValidationError as exc:
        diags.append(
            CompilationDiagnostic(
                "COMBINED_ORACLE_MAPPING_INVALID",
                ValidationIssueSeverity.ERROR,
                "oracle",
                spec.spec_id,
                str(exc),
            )
        )
        return None, diags
    return combined, diags


def compile_scenarios(
    scenarios: Sequence[ValidatedScenario],
    model: StateModel,
    spec: ExpectedBehaviourSpec,
    action_bindings: Mapping[str, ActionBinding] | Sequence[ActionBinding],
    *,
    initial_setup: InitialStateSetup | None = None,
    setup_authorized: bool = False,
    limits: StateFlowLimits | None = None,
    env_refs: Mapping[str, str] | None = None,
    non_secret_env_refs: Sequence[str] = (),
    attested_reviewer_id: str | None = None,
) -> CompilationBundleResult:
    """Deterministically compile a sequence of ValidatedScenarios into a CompilationBundleResult."""
    if not isinstance(model, StateModel):
        raise ValueError("model must be a StateModel instance.")
    if not isinstance(spec, ExpectedBehaviourSpec):
        raise ValueError("spec must be an ExpectedBehaviourSpec instance.")
    active_limits = limits if limits is not None else StateFlowLimits()
    if not isinstance(active_limits, StateFlowLimits):
        raise ValueError("limits must be a StateFlowLimits instance.")

    binding_map, bind_diags = _index_bindings(action_bindings)
    sc_ids = sorted(s.scenario_id for s in scenarios if isinstance(s, ValidatedScenario))
    bind_ids = sorted(binding_map.keys())
    comp_id = f"CMP-{_short_hash('|'.join([spec.spec_id, model.model_id, *sc_ids, *bind_ids]))}"

    results: list[ScenarioCompilationResult] = []
    sequences: dict[str, TestSequence] = {}
    bundle_diags: list[CompilationDiagnostic] = list(bind_diags)
    seen_scenario_ids: set[str] = set()

    for scenario in scenarios:
        if isinstance(scenario, ValidatedScenario):
            if scenario.scenario_id in seen_scenario_ids:
                bundle_diags.append(
                    CompilationDiagnostic(
                        "DUPLICATE_SCENARIO_ID",
                        ValidationIssueSeverity.ERROR,
                        "validation",
                        scenario.scenario_id,
                        f"Duplicate scenario_id {scenario.scenario_id!r} in compile_scenarios input.",
                    )
                )
                continue
            seen_scenario_ids.add(scenario.scenario_id)
        res = compile_scenario(
            scenario,
            model,
            spec,
            action_bindings,
            initial_setup=initial_setup,
            setup_authorized=setup_authorized,
            limits=active_limits,
            env_refs=env_refs,
            non_secret_env_refs=non_secret_env_refs,
            attested_reviewer_id=attested_reviewer_id,
        )
        results.append(res)
        if res.execution.sequence is not None:
            sequences[res.execution.sequence.sequence_id] = res.execution.sequence

    combined_required_env_refs: dict[str, SecretReference] = {}
    for res in results:
        for k, ref in res.execution.required_env_refs.items():
            existing = combined_required_env_refs.get(k)
            if existing is not None and existing.raw_ref != ref.raw_ref:
                bundle_diags.append(
                    CompilationDiagnostic(
                        "CONFLICTING_ENV_REFERENCE",
                        ValidationIssueSeverity.ERROR,
                        "execution",
                        k,
                        f"Placeholder {{{{{k}}}}} maps to conflicting env references across scenarios ({existing.raw_ref!r} vs {ref.raw_ref!r}).",
                    )
                )
            else:
                if existing is not None and existing.is_secret and not ref.is_secret:
                    ref = existing
                combined_required_env_refs[k] = ref

    secret_var_names = {
        r.env_var_name for r in combined_required_env_refs.values() if r.is_secret
    }
    for k, ref in list(combined_required_env_refs.items()):
        if not ref.is_secret and ref.env_var_name in secret_var_names:
            combined_required_env_refs[k] = SecretReference(
                raw_ref=ref.raw_ref,
                env_var_name=ref.env_var_name,
                scheme=ref.scheme,
                is_secret=True,
            )

    combined_mapping, merge_diags = _merge_oracle_mappings(
        spec, [r.oracle for r in results], sequences
    )
    bundle_diags.extend(merge_diags)

    has_error = any(d.severity is ValidationIssueSeverity.ERROR for d in bundle_diags) or any(
        d.severity is ValidationIssueSeverity.ERROR
        for r in results
        for d in (*r.execution.diagnostics, *r.oracle.diagnostics)
    )
    return CompilationBundleResult(
        compilation_id=comp_id,
        spec_id=spec.spec_id,
        model_id=model.model_id,
        scenario_results=tuple(results),
        sequences=sequences,
        combined_oracle_mapping=combined_mapping,
        diagnostics=tuple(bundle_diags),
        is_valid=not has_error,
        required_env_refs=MappingProxyType(combined_required_env_refs),
    )
