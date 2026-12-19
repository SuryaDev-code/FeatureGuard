"""Deterministic, advisory requirement-to-code evidence mapping (M10.6).

Brings together M3 ``ExpectedBehaviourSpec``, M10.2 ``CodebaseIndex``,
M10.3 ``CallGraph``, M10.4 ``DataFlowGraph``, and M10.5 ``ExecutionPathReport``
(plus optional M5 ``TraceabilityLink`` records and read-only M4
``VerificationReport`` references) into provenance-preserving 4-tier assessments.

Static code intelligence NEVER declares a requirement ``IMPLEMENTED`` and NEVER
produces ``EvidenceTier.RUNTIME_CONFIRMED`` on its own. M4 remains the sole
authority for verification verdicts.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import asdict, dataclass, is_dataclass
from enum import Enum, StrEnum
from typing import Any

from featureguard.code_intel.call_graph import (
    CallGraph,
    CallRelationshipKind,
    ResolutionClassification,
)
from featureguard.code_intel.config import EvidenceMappingLimits
from featureguard.code_intel.data_flow import (
    DataFlowGraph,
    DataFlowNodeKind,
    StateEffectKind,
)
from featureguard.code_intel.exec_paths import ExecutionPathReport
from featureguard.code_intel.index import CodebaseIndex, IndexedSymbol
from featureguard.code_intel.models import (
    CodeLocation,
    EvidenceOrigin,
    ScanIssueSeverity,
    TraceabilityLink,
)
from featureguard.oracle.models import (
    ImplementationStatus,
    OracleVerdictKind,
    RequirementVerificationResult,
    VerificationReport,
)
from featureguard.requirements.models import (
    AtomicRequirement,
    ExpectedBehaviourSpec,
    RequirementStatus,
)

EVIDENCE_MAPPER_VERSION = "1.0"

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOP_WORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "can",
        "for",
        "from",
        "have",
        "http",
        "if",
        "in",
        "is",
        "it",
        "must",
        "not",
        "of",
        "on",
        "or",
        "receiving",
        "return",
        "that",
        "the",
        "their",
        "this",
        "to",
        "user",
        "with",
    }
)
_MUTATION_INTENT_TOKENS = frozenset(
    {"create", "register", "update", "delete", "remove", "modify", "save", "add", "cancel", "edit"}
)
_VALIDATION_INTENT_TOKENS = frozenset(
    {
        "valid",
        "invalid",
        "duplicate",
        "unique",
        "reject",
        "rejected",
        "existing",
        "authenticated",
        "auth",
        "credentials",
        "non",
        "blank",
        "required",
        "least",
        "401",
        "404",
        "409",
        "422",
    }
)


class EvidenceTier(StrEnum):
    """Four-tier advisory evidence hierarchy (static analysis capped at Tier 3)."""

    NONE = "none"
    RELEVANT_LOCATION_FOUND = "relevant_location_found"
    PLAUSIBLE_PATH_IDENTIFIED = "plausible_path_identified"
    CONDITION_STRUCTURALLY_REPRESENTED = "condition_structurally_represented"
    RUNTIME_CONFIRMED = "runtime_confirmed"


_STATIC_TIER_ORDER = {
    EvidenceTier.NONE: 0,
    EvidenceTier.RELEVANT_LOCATION_FOUND: 1,
    EvidenceTier.PLAUSIBLE_PATH_IDENTIFIED: 2,
    EvidenceTier.CONDITION_STRUCTURALLY_REPRESENTED: 3,
}


class EvidenceCategory(StrEnum):
    """Category of an individual source-backed evidence finding."""

    ROUTE = "route"
    SYMBOL = "symbol"
    SCHEMA = "schema"
    CALL_RELATIONSHIP = "call_relationship"
    DEPENDENCY_INJECTION = "dependency_injection"
    DATA_FLOW = "data_flow"
    VALIDATION_CONDITION = "validation_condition"
    STATE_READ = "state_read"
    STATE_MUTATION = "state_mutation"
    EXECUTION_PATH = "execution_path"
    TRACEABILITY_LINK = "traceability_link"
    RUNTIME_OBSERVATION = "runtime_observation"


class EvidenceGapKind(StrEnum):
    """Kind of missing, uncertain, or unverified evidence for a requirement."""

    NO_CODE_LOCATION = "no_code_location"
    UNRESOLVED_RELATIONSHIP = "unresolved_relationship"
    MISSING_VALIDATION = "missing_validation"
    MISSING_STATE_MUTATION = "missing_state_mutation"
    INCOMPLETE_EXECUTION_PATH = "incomplete_execution_path"
    DYNAMIC_CALL_UNCERTAINTY = "dynamic_call_uncertainty"
    UPSTREAM_TRUNCATED = "upstream_truncated"
    AMBIGUOUS_REQUIREMENT = "ambiguous_requirement"
    RUNTIME_EVIDENCE_UNAVAILABLE = "runtime_evidence_unavailable"
    RUNTIME_VERIFICATION_FAILED = "runtime_verification_failed"


@dataclass(frozen=True)
class RuntimeVerdictReference:
    """Read-only reference to an authoritative M4 requirement verification outcome."""

    report_id: str
    requirement_id: str
    verdict: OracleVerdictKind
    implementation_status: ImplementationStatus
    passed_assertion_ids: tuple[str, ...] = ()
    failed_assertion_ids: tuple[str, ...] = ()
    inconclusive_assertion_ids: tuple[str, ...] = ()
    reason: str = ""


@dataclass(frozen=True)
class EvidenceItem:
    """Individual source-backed evidence item linking a requirement to code."""

    evidence_id: str
    category: EvidenceCategory
    tier: EvidenceTier
    module_name: str
    relative_path: str
    location: CodeLocation | None
    symbol_id: str | None
    supporting_graph_ids: tuple[str, ...]
    explanation: str
    origin: EvidenceOrigin
    classification: ResolutionClassification
    limitations: str = ""


@dataclass(frozen=True)
class EvidenceGap:
    """Explicitly recorded missing, incomplete, or unverified evidence gap."""

    gap_id: str
    kind: EvidenceGapKind
    message: str
    clarification_needed: str = ""
    supporting_symbol_id: str | None = None


@dataclass(frozen=True)
class EvidenceMappingDiagnostic:
    """Structured diagnostic emitted during requirement-to-code evidence mapping."""

    diagnostic_id: str
    severity: ScanIssueSeverity
    code: str
    message: str
    requirement_id: str = ""


@dataclass(frozen=True)
class RequirementEvidenceAssessment:
    """Advisory, provenance-preserving evidence assessment for one requirement."""

    assessment_id: str
    requirement_id: str
    title: str
    requirement_text: str
    requirement_status: RequirementStatus
    highest_static_tier: EvidenceTier
    runtime_verdict_ref: RuntimeVerdictReference | None
    evidence_items: tuple[EvidenceItem, ...]
    gaps: tuple[EvidenceGap, ...]
    relevant_symbol_ids: tuple[str, ...]
    supporting_call_edge_ids: tuple[str, ...]
    supporting_data_flow_node_ids: tuple[str, ...]
    supporting_execution_path_ids: tuple[str, ...]
    diagnostics: tuple[EvidenceMappingDiagnostic, ...]
    uncertainty_explanation: str
    advisory: bool = True
    is_complete: bool = True
    truncated: bool = False
    assessment_sha256: str = ""


@dataclass(frozen=True)
class EvidenceMappingReport:
    """Complete deterministic, bounded M10.6 evidence mapping report."""

    schema_version: str
    spec_id: str
    index_sha256: str
    graph_sha256: str
    data_flow_sha256: str
    exec_paths_sha256: str
    limits: EvidenceMappingLimits
    assessments: tuple[RequirementEvidenceAssessment, ...]
    counts_by_static_tier: dict[str, int]
    diagnostics: tuple[EvidenceMappingDiagnostic, ...]
    is_complete: bool
    truncated: bool
    report_sha256: str

    def assessment_for_requirement(
        self, requirement_id: str
    ) -> RequirementEvidenceAssessment | None:
        """Return the ``RequirementEvidenceAssessment`` for ``requirement_id``, if present."""
        for assessment in self.assessments:
            if assessment.requirement_id == requirement_id:
                return assessment
        return None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this report."""
        return _to_json_compatible(self)


def _to_json_compatible(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        return {k: _to_json_compatible(v) for k, v in asdict(obj).items()}
    if isinstance(obj, (list, tuple)):
        return [_to_json_compatible(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): _to_json_compatible(v) for k, v in obj.items()}
    return obj


def _compute_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _tokenize(text: str) -> set[str]:
    return {tok for tok in _TOKEN_RE.findall(text.lower()) if tok not in _STOP_WORDS and len(tok) >= 2}


def _requirement_text(req: AtomicRequirement) -> str:
    parts = [req.title, req.action.text]
    parts.extend(c.text for c in req.expected_outcomes)
    parts.extend(c.text for c in req.constraints)
    parts.extend(c.text for c in req.preconditions)
    return " ".join(p for p in parts if p)


def _build_runtime_ref(
    verification_report: VerificationReport | None,
    requirement_id: str,
) -> RuntimeVerdictReference | None:
    if verification_report is None:
        return None
    req_res: RequirementVerificationResult | None = next(
        (r for r in verification_report.requirement_results if r.requirement_id == requirement_id),
        None,
    )
    if req_res is None:
        return None

    all_assertions = list(req_res.setup_assertion_results) + list(req_res.target_assertion_results)
    passed = tuple(
        sorted(a.assertion_id for a in all_assertions if a.verdict == OracleVerdictKind.PASS)
    )
    failed = tuple(
        sorted(a.assertion_id for a in all_assertions if a.verdict == OracleVerdictKind.FAIL)
    )
    inconclusive = tuple(
        sorted(
            a.assertion_id
            for a in all_assertions
            if a.verdict
            not in {OracleVerdictKind.PASS, OracleVerdictKind.FAIL}
        )
    )
    return RuntimeVerdictReference(
        report_id=verification_report.report_id,
        requirement_id=req_res.requirement_id,
        verdict=req_res.verdict,
        implementation_status=req_res.implementation_status,
        passed_assertion_ids=passed,
        failed_assertion_ids=failed,
        inconclusive_assertion_ids=inconclusive,
        reason=f"M4 verdict '{req_res.verdict.value}' (status '{req_res.implementation_status.value}').",
    )


_ACTION_VERB_GROUPS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "create": (frozenset({"create", "register", "add", "signup", "login"}), frozenset({"POST"})),
    "read": (frozenset({"retrieve", "get", "fetch", "list", "read", "view", "lookup"}), frozenset({"GET"})),
    "update": (frozenset({"update", "edit", "modify", "change", "patch"}), frozenset({"PUT", "PATCH"})),
    "delete": (frozenset({"delete", "remove", "cancel", "destroy"}), frozenset({"DELETE"})),
}


def _detect_action_groups(tokens: set[str]) -> set[str]:
    return {group for group, (verbs, _) in _ACTION_VERB_GROUPS.items() if tokens & verbs}


def _max_static_tier(current: EvidenceTier, candidate: EvidenceTier) -> EvidenceTier:
    if candidate == EvidenceTier.RUNTIME_CONFIRMED:
        # Static mapping must NEVER emit RUNTIME_CONFIRMED
        return current
    if _STATIC_TIER_ORDER.get(candidate, 0) > _STATIC_TIER_ORDER.get(current, 0):
        return candidate
    return current


def _expand_call_neighborhood(
    seed_symbol_ids: list[str],
    call_graph: CallGraph,
    *,
    max_depth: int,
    max_related: int,
) -> tuple[set[str], list[str], bool]:
    """Deterministically expand resolved CallGraph relationships around seed symbols."""
    visited: set[str] = set(seed_symbol_ids)
    queue: deque[tuple[str, int]] = deque((sid, 0) for sid in seed_symbol_ids)
    edge_ids: list[str] = []
    saw_unresolved = False

    while queue and len(visited) < max_related:
        curr_id, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for edge in call_graph.outgoing_edges(curr_id):
            if edge.classification == ResolutionClassification.UNRESOLVED_DYNAMIC:
                saw_unresolved = True
                continue
            if edge.relationship_kind in {
                CallRelationshipKind.FRAMEWORK_ROUTE_BINDING,
                CallRelationshipKind.ROUTER_REGISTRATION,
            }:
                continue
            if edge.callee_symbol_id is not None:
                edge_ids.append(edge.edge_id)
                if edge.callee_symbol_id not in visited and len(visited) < max_related:
                    visited.add(edge.callee_symbol_id)
                    queue.append((edge.callee_symbol_id, depth + 1))

    return visited, sorted(set(edge_ids)), saw_unresolved


def map_requirements_to_code_evidence(
    spec: ExpectedBehaviourSpec,
    index: CodebaseIndex,
    call_graph: CallGraph,
    data_flow: DataFlowGraph,
    exec_paths: ExecutionPathReport,
    *,
    traceability_links: tuple[TraceabilityLink, ...] = (),
    verification_report: VerificationReport | None = None,
    mapping_limits: EvidenceMappingLimits | None = None,
) -> EvidenceMappingReport:
    """Map M3 requirements to bounded, provenance-preserving M10.2–M10.5 evidence.

    Static analysis is strictly advisory and capped at
    ``EvidenceTier.CONDITION_STRUCTURALLY_REPRESENTED``. M4 ``VerificationReport``
    outcomes are referenced read-only and never overridden.
    """
    if not isinstance(spec, ExpectedBehaviourSpec):
        raise ValueError("spec must be an ExpectedBehaviourSpec instance.")
    if not isinstance(index, CodebaseIndex):
        raise ValueError("index must be a CodebaseIndex instance.")
    if not isinstance(call_graph, CallGraph):
        raise ValueError("call_graph must be a CallGraph instance.")
    if not isinstance(data_flow, DataFlowGraph):
        raise ValueError("data_flow must be a DataFlowGraph instance.")
    if not isinstance(exec_paths, ExecutionPathReport):
        raise ValueError("exec_paths must be an ExecutionPathReport instance.")

    limits = mapping_limits if mapping_limits is not None else EvidenceMappingLimits()
    if not isinstance(limits, EvidenceMappingLimits):
        raise ValueError("mapping_limits must be an EvidenceMappingLimits instance.")

    truncated = (
        index.truncated or call_graph.truncated or data_flow.truncated or exec_paths.truncated
    )
    overall_complete = (
        index.snapshot_consistent
        and call_graph.is_complete
        and data_flow.is_complete
        and exec_paths.is_complete
        and not truncated
    )

    sym_by_id: dict[str, IndexedSymbol] = {s.symbol_id: s for s in index.symbols}
    routes_by_handler = {rt.handler_symbol_id: rt for rt in index.routes}
    trace_by_req: dict[str, list[TraceabilityLink]] = {}
    for link in traceability_links:
        trace_by_req.setdefault(link.requirement_id, []).append(link)

    assessments: list[RequirementEvidenceAssessment] = []
    global_diags: list[EvidenceMappingDiagnostic] = []

    reqs_to_process = list(spec.requirements)
    if len(reqs_to_process) > limits.max_requirements:
        truncated = True
        overall_complete = False
        reqs_to_process = reqs_to_process[: limits.max_requirements]
        global_diags.append(
            EvidenceMappingDiagnostic(
                diagnostic_id=f"emdiag:REQ_LIMIT:{len(global_diags)}",
                severity=ScanIssueSeverity.WARNING,
                code="MAX_REQUIREMENTS_EXCEEDED",
                message=f"Requirement limit ({limits.max_requirements}) reached; remaining requirements skipped.",
            )
        )

    for req in reqs_to_process:
        req_text = _requirement_text(req)
        req_tokens = _tokenize(req_text)
        items: list[EvidenceItem] = []
        gaps: list[EvidenceGap] = []
        diags: list[EvidenceMappingDiagnostic] = []
        highest_tier = EvidenceTier.NONE
        req_truncated = truncated
        req_complete = overall_complete

        if req.status != RequirementStatus.CLEAR:
            req_complete = False
            gaps.append(
                EvidenceGap(
                    gap_id=f"gap:{req.requirement_id}:AMBIGUOUS_REQUIREMENT:0",
                    kind=EvidenceGapKind.AMBIGUOUS_REQUIREMENT,
                    message=f"Requirement '{req.requirement_id}' has status '{req.status.value}'.",
                    clarification_needed=(
                        req.ambiguities[0].question_for_user
                        if req.ambiguities
                        else "Clarify requirement details before relying on mapped evidence."
                    ),
                )
            )
            diags.append(
                EvidenceMappingDiagnostic(
                    diagnostic_id=f"emdiag:{req.requirement_id}:AMBIGUOUS:{len(diags)}",
                    severity=ScanIssueSeverity.WARNING,
                    code="AMBIGUOUS_REQUIREMENT",
                    message=f"Requirement '{req.requirement_id}' is not CLEAR ({req.status.value}).",
                    requirement_id=req.requirement_id,
                )
            )

        if truncated:
            gaps.append(
                EvidenceGap(
                    gap_id=f"gap:{req.requirement_id}:UPSTREAM_TRUNCATED:{len(gaps)}",
                    kind=EvidenceGapKind.UPSTREAM_TRUNCATED,
                    message="One or more upstream M10 analyses were truncated or incomplete.",
                )
            )

        # A. Candidate Discovery (M5 traceability + indexed routes, symbols, schemas)
        ranked_symbols: list[tuple[int, str, IndexedSymbol, str]] = []
        seen_seed_ids: set[str] = set()

        for link in trace_by_req.get(req.requirement_id, []):
            matched_sym = next(
                (
                    s
                    for s in index.symbols
                    if s.symbol_id == link.target_id or s.name == link.target_id
                ),
                None,
            )
            if matched_sym is not None and matched_sym.symbol_id not in seen_seed_ids:
                seen_seed_ids.add(matched_sym.symbol_id)
                ranked_symbols.append(
                    (100, matched_sym.qualified_name, matched_sym, f"M5 traceability link ({link.match_strength.value})")
                )
            reasons = "; ".join(link.match_reasons) if link.match_reasons else link.match_strength.value
            items.append(
                EvidenceItem(
                    evidence_id=f"evi:{req.requirement_id}:trace:{len(items)}",
                    category=EvidenceCategory.TRACEABILITY_LINK,
                    tier=EvidenceTier.RELEVANT_LOCATION_FOUND,
                    module_name=matched_sym.module_name if matched_sym else "",
                    relative_path=matched_sym.location.relative_path if matched_sym else "",
                    location=matched_sym.location if matched_sym else None,
                    symbol_id=matched_sym.symbol_id if matched_sym else None,
                    supporting_graph_ids=(link.target_id,),
                    explanation=f"M5 traceability link matched {link.target_kind} '{link.target_id}' ({reasons}).",
                    origin=link.origin,
                    classification=ResolutionClassification.INFERRED_STRUCTURAL,
                )
            )
            highest_tier = _max_static_tier(highest_tier, EvidenceTier.RELEVANT_LOCATION_FOUND)

        req_action_groups = _detect_action_groups(req_tokens)
        for sym in index.symbols:
            if sym.symbol_id in seen_seed_ids:
                continue
            sym_tokens = _tokenize(sym.name.replace("_", " ")) | _tokenize(
                sym.qualified_name.replace("_", " ").replace(".", " ")
            )
            route = routes_by_handler.get(sym.symbol_id)
            if route is not None:
                sym_tokens |= _tokenize(route.path.replace("/", " ").replace("_", " "))
            overlap = req_tokens & sym_tokens
            if overlap:
                sym_action_groups = _detect_action_groups(sym_tokens)
                if route is not None:
                    for grp, (_, http_methods) in _ACTION_VERB_GROUPS.items():
                        if route.http_method.upper() in http_methods:
                            sym_action_groups.add(grp)

                action_matched = bool(req_action_groups & sym_action_groups)
                # Exclude CRUD sibling handlers/methods whose action verb explicitly conflicts
                if req_action_groups and sym_action_groups and not action_matched:
                    continue

                score = len(overlap) + (2 if route is not None else 0) + (4 if action_matched else 0)
                seen_seed_ids.add(sym.symbol_id)
                reason_bits = [f"token match: {', '.join(sorted(overlap))}"]
                if action_matched:
                    reason_bits.append(f"action group: {', '.join(sorted(req_action_groups & sym_action_groups))}")
                ranked_symbols.append(
                    (score, sym.qualified_name, sym, "; ".join(reason_bits))
                )

        # Deterministic ranking: higher overlap score first, then qualified_name
        ranked_symbols.sort(key=lambda t: (-t[0], t[1]))
        if len(ranked_symbols) > limits.max_candidates_per_claim:
            req_truncated = True
            req_complete = False
            ranked_symbols = ranked_symbols[: limits.max_candidates_per_claim]

        seed_ids = [t[2].symbol_id for t in ranked_symbols]
        for _, _, sym, match_reason in ranked_symbols:
            route = routes_by_handler.get(sym.symbol_id)
            items.append(
                EvidenceItem(
                    evidence_id=f"evi:{req.requirement_id}:sym:{len(items)}",
                    category=EvidenceCategory.ROUTE if route is not None else EvidenceCategory.SYMBOL,
                    tier=EvidenceTier.RELEVANT_LOCATION_FOUND,
                    module_name=sym.module_name,
                    relative_path=sym.location.relative_path,
                    location=sym.location,
                    symbol_id=sym.symbol_id,
                    supporting_graph_ids=(route.route_id,) if route is not None else (),
                    explanation=(
                        f"Matched {('route ' + route.http_method + ' ' + route.path) if route else 'symbol ' + sym.qualified_name} "
                        f"({match_reason})."
                    ),
                    origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
                    classification=ResolutionClassification.INFERRED_STRUCTURAL,
                )
            )
            highest_tier = _max_static_tier(highest_tier, EvidenceTier.RELEVANT_LOCATION_FOUND)

        # Match relevant Pydantic/dataclass schemas
        for schema in index.schemas:
            sc_tokens = _tokenize(schema.name)
            for f in schema.fields:
                sc_tokens |= _tokenize(f.name)
            overlap = req_tokens & sc_tokens
            if len(overlap) >= 2 and len(items) < limits.max_evidence_items_per_claim:
                items.append(
                    EvidenceItem(
                        evidence_id=f"evi:{req.requirement_id}:schema:{len(items)}",
                        category=EvidenceCategory.SCHEMA,
                        tier=EvidenceTier.RELEVANT_LOCATION_FOUND,
                        module_name=schema.module_name,
                        relative_path=schema.location.relative_path,
                        location=schema.location,
                        symbol_id=schema.symbol_id,
                        supporting_graph_ids=(schema.schema_id,),
                        explanation=f"Schema '{schema.name}' overlaps terms: {', '.join(sorted(overlap))}.",
                        origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
                        classification=ResolutionClassification.INFERRED_STRUCTURAL,
                    )
                )
                highest_tier = _max_static_tier(highest_tier, EvidenceTier.RELEVANT_LOCATION_FOUND)

        if not seed_ids and not items:
            gaps.append(
                EvidenceGap(
                    gap_id=f"gap:{req.requirement_id}:NO_CODE_LOCATION:{len(gaps)}",
                    kind=EvidenceGapKind.NO_CODE_LOCATION,
                    message=f"No relevant routes, symbols, or schemas located for '{req.requirement_id}'.",
                )
            )

        # B. Relationship Expansion (M10.3 CallGraph)
        expanded_ids, supporting_call_edges, saw_unresolved_call = _expand_call_neighborhood(
            seed_ids,
            call_graph,
            max_depth=limits.max_expansion_depth,
            max_related=limits.max_related_elements,
        )
        if supporting_call_edges:
            highest_tier = _max_static_tier(highest_tier, EvidenceTier.PLAUSIBLE_PATH_IDENTIFIED)
            for edge_id in supporting_call_edges[:4]:
                if len(items) >= limits.max_evidence_items_per_claim:
                    req_truncated = True
                    req_complete = False
                    break
                edge = next((e for e in call_graph.edges if e.edge_id == edge_id), None)
                if edge is None:
                    continue
                cat = (
                    EvidenceCategory.DEPENDENCY_INJECTION
                    if edge.relationship_kind == CallRelationshipKind.DEPENDENCY_INJECTION
                    else EvidenceCategory.CALL_RELATIONSHIP
                )
                items.append(
                    EvidenceItem(
                        evidence_id=f"evi:{req.requirement_id}:call:{len(items)}",
                        category=cat,
                        tier=EvidenceTier.PLAUSIBLE_PATH_IDENTIFIED,
                        module_name=edge.source_module,
                        relative_path=edge.call_site.relative_path,
                        location=edge.call_site,
                        symbol_id=edge.callee_symbol_id or edge.caller_symbol_id,
                        supporting_graph_ids=(edge.edge_id,),
                        explanation=edge.resolution_explanation,
                        origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
                        classification=edge.classification,
                    )
                )

        if saw_unresolved_call:
            gaps.append(
                EvidenceGap(
                    gap_id=f"gap:{req.requirement_id}:DYNAMIC_CALL:{len(gaps)}",
                    kind=EvidenceGapKind.DYNAMIC_CALL_UNCERTAINTY,
                    message="One or more downstream call sites could not be statically resolved.",
                )
            )

        # C. Data-Flow Correlation (M10.4 DataFlowGraph)
        df_node_ids: list[str] = []
        found_validation = False
        found_mutation = False
        found_read = False
        for sid in sorted(expanded_ids):
            for dfn in data_flow.nodes_in_symbol(sid):
                if dfn.state_effect == StateEffectKind.STATE_MUTATION:
                    found_mutation = True
                    df_node_ids.append(dfn.node_id)
                elif dfn.state_effect == StateEffectKind.STATE_READ:
                    found_read = True
                    df_node_ids.append(dfn.node_id)
                elif dfn.kind == DataFlowNodeKind.VALIDATION:
                    found_validation = True
                    df_node_ids.append(dfn.node_id)

        df_node_ids = sorted(set(df_node_ids))[: limits.max_related_elements]
        if found_mutation or found_validation:
            highest_tier = _max_static_tier(
                highest_tier, EvidenceTier.CONDITION_STRUCTURALLY_REPRESENTED
            )
            if len(items) < limits.max_evidence_items_per_claim:
                items.append(
                    EvidenceItem(
                        evidence_id=f"evi:{req.requirement_id}:df:{len(items)}",
                        category=(
                            EvidenceCategory.STATE_MUTATION
                            if found_mutation
                            else EvidenceCategory.VALIDATION_CONDITION
                        ),
                        tier=EvidenceTier.CONDITION_STRUCTURALLY_REPRESENTED,
                        module_name=sym_by_id[seed_ids[0]].module_name if seed_ids else "",
                        relative_path=sym_by_id[seed_ids[0]].location.relative_path if seed_ids else "",
                        location=sym_by_id[seed_ids[0]].location if seed_ids else None,
                        symbol_id=seed_ids[0] if seed_ids else None,
                        supporting_graph_ids=tuple(df_node_ids[:8]),
                        explanation=(
                            f"Correlated data-flow operations in call neighborhood: "
                            f"mutations={found_mutation}, reads={found_read}, validations={found_validation}."
                        ),
                        origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
                        classification=ResolutionClassification.INFERRED_STRUCTURAL,
                        limitations="Static structural presence does not prove runtime correctness.",
                    )
                )
        elif found_read and len(items) < limits.max_evidence_items_per_claim:
            items.append(
                EvidenceItem(
                    evidence_id=f"evi:{req.requirement_id}:df_read:{len(items)}",
                    category=EvidenceCategory.STATE_READ,
                    tier=EvidenceTier.PLAUSIBLE_PATH_IDENTIFIED,
                    module_name=sym_by_id[seed_ids[0]].module_name if seed_ids else "",
                    relative_path=sym_by_id[seed_ids[0]].location.relative_path if seed_ids else "",
                    location=sym_by_id[seed_ids[0]].location if seed_ids else None,
                    symbol_id=seed_ids[0] if seed_ids else None,
                    supporting_graph_ids=tuple(df_node_ids[:8]),
                    explanation="Read-only state operation(s) located; no state mutation detected in expanded scope.",
                    origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
                    classification=ResolutionClassification.INFERRED_STRUCTURAL,
                )
            )

        if (req_tokens & _MUTATION_INTENT_TOKENS) and not found_mutation and seed_ids:
            gaps.append(
                EvidenceGap(
                    gap_id=f"gap:{req.requirement_id}:MISSING_MUTATION:{len(gaps)}",
                    kind=EvidenceGapKind.MISSING_STATE_MUTATION,
                    message=(
                        "Requirement implies state modification, but no STATE_MUTATION operation "
                        "was located in the expanded call neighborhood."
                    ),
                )
            )
        if (req_tokens & _VALIDATION_INTENT_TOKENS) and not found_validation and seed_ids:
            gaps.append(
                EvidenceGap(
                    gap_id=f"gap:{req.requirement_id}:MISSING_VALIDATION:{len(gaps)}",
                    kind=EvidenceGapKind.MISSING_VALIDATION,
                    message=(
                        "Requirement mentions validation/rejection criteria, but no VALIDATION "
                        "node was located in the expanded call neighborhood."
                    ),
                )
            )

        # D. Execution-Path Correlation (M10.5 ExecutionPathReport)
        ep_ids: list[str] = []
        for sid in seed_ids:
            summary = exec_paths.summary_for_symbol(sid)
            if summary is None:
                continue
            ep_ids.extend(p.path_id for p in summary.paths[:8])
            if not summary.is_complete:
                gaps.append(
                    EvidenceGap(
                        gap_id=f"gap:{req.requirement_id}:INCOMPLETE_PATH:{len(gaps)}",
                        kind=EvidenceGapKind.INCOMPLETE_EXECUTION_PATH,
                        message=f"Execution-path summary for '{summary.entry_qualified_name}' is incomplete.",
                        supporting_symbol_id=sid,
                    )
                )
            if summary.raises or summary.state_mutations:
                highest_tier = _max_static_tier(
                    highest_tier, EvidenceTier.CONDITION_STRUCTURALLY_REPRESENTED
                )
            if len(items) < limits.max_evidence_items_per_claim:
                items.append(
                    EvidenceItem(
                        evidence_id=f"evi:{req.requirement_id}:ep:{len(items)}",
                        category=EvidenceCategory.EXECUTION_PATH,
                        tier=(
                            EvidenceTier.CONDITION_STRUCTURALLY_REPRESENTED
                            if (summary.raises or summary.state_mutations)
                            else EvidenceTier.PLAUSIBLE_PATH_IDENTIFIED
                        ),
                        module_name=sym_by_id[sid].module_name,
                        relative_path=summary.relative_path,
                        location=summary.location,
                        symbol_id=sid,
                        supporting_graph_ids=(summary.summary_id,),
                        explanation=(
                            f"Execution-path summary for '{summary.entry_qualified_name}' has "
                            f"{len(summary.paths)} representative path(s), "
                            f"{len(summary.raises)} raise(s), {len(summary.state_mutations)} mutation(s)."
                        ),
                        origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
                        classification=ResolutionClassification.INFERRED_STRUCTURAL,
                        limitations="Structurally possible paths are not runtime-observed paths.",
                    )
                )

        # E. Runtime Evidence Boundary (Read-only M4 VerificationReport reference)
        runtime_ref = _build_runtime_ref(verification_report, req.requirement_id)
        if runtime_ref is None:
            gaps.append(
                EvidenceGap(
                    gap_id=f"gap:{req.requirement_id}:RUNTIME_UNAVAILABLE:{len(gaps)}",
                    kind=EvidenceGapKind.RUNTIME_EVIDENCE_UNAVAILABLE,
                    message="Independent M4 runtime verification evidence is not attached.",
                )
            )
        elif runtime_ref.verdict == OracleVerdictKind.FAIL:
            gaps.append(
                EvidenceGap(
                    gap_id=f"gap:{req.requirement_id}:RUNTIME_FAILED:{len(gaps)}",
                    kind=EvidenceGapKind.RUNTIME_VERIFICATION_FAILED,
                    message=f"Authoritative M4 verdict is FAIL ({len(runtime_ref.failed_assertion_ids)} failed assertion(s)).",
                )
            )

        uncertainty_parts = [
            "Static analysis is strictly advisory and capped below RUNTIME_CONFIRMED.",
        ]
        if gaps:
            uncertainty_parts.append(f"{len(gaps)} evidence gap(s) recorded.")
        if runtime_ref is not None:
            uncertainty_parts.append(runtime_ref.reason)
        else:
            uncertainty_parts.append("No M4 runtime verdict attached.")

        assessment_payload = _to_json_compatible(
            {
                "requirement_id": req.requirement_id,
                "title": req.title,
                "requirement_text": req_text,
                "requirement_status": req.status,
                "highest_static_tier": highest_tier,
                "runtime_verdict_ref": runtime_ref,
                "evidence_items": tuple(items),
                "gaps": tuple(gaps),
                "relevant_symbol_ids": tuple(sorted(expanded_ids)),
                "supporting_call_edge_ids": tuple(supporting_call_edges),
                "supporting_data_flow_node_ids": tuple(df_node_ids),
                "supporting_execution_path_ids": tuple(sorted(set(ep_ids))),
                "diagnostics": tuple(diags),
                "is_complete": req_complete,
                "truncated": req_truncated,
            }
        )
        assessment_sha256 = _compute_sha256(assessment_payload)

        assessments.append(
            RequirementEvidenceAssessment(
                assessment_id=f"rea:{spec.spec_id}:{req.requirement_id}",
                requirement_id=req.requirement_id,
                title=req.title,
                requirement_text=req_text,
                requirement_status=req.status,
                highest_static_tier=highest_tier,
                runtime_verdict_ref=runtime_ref,
                evidence_items=tuple(items),
                gaps=tuple(gaps),
                relevant_symbol_ids=tuple(sorted(expanded_ids)),
                supporting_call_edge_ids=tuple(supporting_call_edges),
                supporting_data_flow_node_ids=tuple(df_node_ids),
                supporting_execution_path_ids=tuple(sorted(set(ep_ids))),
                diagnostics=tuple(diags),
                uncertainty_explanation=" ".join(uncertainty_parts),
                advisory=True,
                is_complete=req_complete,
                truncated=req_truncated,
                assessment_sha256=assessment_sha256,
            )
        )
        global_diags.extend(diags)

    assessments.sort(key=lambda a: a.requirement_id)
    global_diags.sort(key=lambda d: (d.requirement_id, d.code, d.message))

    counts_by_tier: dict[str, int] = {tier.value: 0 for tier in EvidenceTier}
    for a in assessments:
        counts_by_tier[a.highest_static_tier.value] = (
            counts_by_tier.get(a.highest_static_tier.value, 0) + 1
        )

    preliminary = _to_json_compatible(
        {
            "schema_version": EVIDENCE_MAPPER_VERSION,
            "spec_id": spec.spec_id,
            "index_sha256": index.index_sha256,
            "graph_sha256": call_graph.graph_sha256,
            "data_flow_sha256": data_flow.data_flow_sha256,
            "exec_paths_sha256": exec_paths.report_sha256,
            "limits": limits,
            "assessments": tuple(assessments),
            "counts_by_static_tier": counts_by_tier,
            "diagnostics": tuple(global_diags),
            "is_complete": overall_complete,
            "truncated": truncated,
        }
    )
    report_sha256 = _compute_sha256(preliminary)

    return EvidenceMappingReport(
        schema_version=EVIDENCE_MAPPER_VERSION,
        spec_id=spec.spec_id,
        index_sha256=index.index_sha256,
        graph_sha256=call_graph.graph_sha256,
        data_flow_sha256=data_flow.data_flow_sha256,
        exec_paths_sha256=exec_paths.report_sha256,
        limits=limits,
        assessments=tuple(assessments),
        counts_by_static_tier=counts_by_tier,
        diagnostics=tuple(global_diags),
        is_complete=overall_complete,
        truncated=truncated,
        report_sha256=report_sha256,
    )
