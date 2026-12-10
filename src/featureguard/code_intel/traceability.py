"""Deterministic, advisory requirement-to-code traceability (M5.4).

Produces non-authoritative navigation hypotheses (TraceabilityLink) without
modifying ExpectedBehaviourSpec, promoting provenance, or assigning verdicts.
"""

import re

from featureguard.code_intel.models import (
    CodeEvidence,
    EvidenceOrigin,
    MatchStrength,
    RouteEvidence,
    SchemaEvidence,
    SymbolEvidence,
    SymbolKind,
    TraceabilityLink,
)
from featureguard.requirements.models import AtomicRequirement, ExpectedBehaviourSpec


_WORD_RE = re.compile(r"[A-Za-z0-9]+")
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "must",
        "should",
        "will",
        "can",
        "are",
        "was",
        "were",
        "into",
        "onto",
        "http",
        "https",
        "json",
        "api",
        "app",
        "user",
        "users",
        "system",
        "data",
        "status",
        "code",
        "request",
        "response",
        "return",
        "returns",
        "receive",
        "receives",
        "endpoint",
        "route",
        "handler",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "create",
        "created",
        "list",
        "read",
        "update",
        "updated",
        "deleted",
        "add",
        "edit",
        "fetch",
        "retrieve",
        "submit",
        "check",
        "model",
        "models",
        "schema",
        "schemas",
        "item",
        "items",
        "record",
        "records",
        "object",
        "objects",
        "value",
        "values",
        "field",
        "fields",
        "detail",
        "details",
        "self",
        "cls",
        "none",
        "true",
        "false",
        "str",
        "int",
        "bool",
        "float",
        "dict",
        "list",
    }
)

_METHOD_HINTS: tuple[tuple[frozenset[str], str], ...] = (
    (frozenset({"create", "submit", "add", "register", "login", "place", "upload"}), "POST"),
    (frozenset({"get", "read", "list", "view", "fetch", "retrieve", "search", "check"}), "GET"),
    (frozenset({"update", "edit", "replace"}), "PUT"),
    (frozenset({"patch", "modify"}), "PATCH"),
    (frozenset({"delete", "remove", "cancel"}), "DELETE"),
)

_STRENGTH_ORDER = {
    MatchStrength.STRONG: 0,
    MatchStrength.MODERATE: 1,
    MatchStrength.WEAK: 2,
}


_INVARIANT_SINGULARS = frozenset({"news", "series", "species", "lens"})
_IRREGULAR_PLURALS = {
    "analyses": "analysis",
}


def _canonicalize_token(word: str) -> str:
    """Conservatively canonicalize regular plural nouns without corrupting singulars.

    Unsupported irregular plurals are left as-is rather than guessed.
    """
    if word in _INVARIANT_SINGULARS or word in _STOPWORDS:
        return word
    if word in _IRREGULAR_PLURALS:
        return _IRREGULAR_PLURALS[word]
    if word.endswith("sses") and len(word) > 5:
        return word[:-2]
    if word.endswith("tuses") and len(word) > 6:
        return word[:-2]
    if word.endswith("ies") and len(word) > 4:
        return f"{word[:-3]}y"
    if word.endswith(("ss", "is", "us", "as", "os")):
        return word
    if len(word) > 4 and word.endswith("s"):
        return word[:-1]
    return word


def _tokenize(text: str) -> set[str]:
    if not text:
        return set()
    split_camel = _CAMEL_BOUNDARY_RE.sub(" ", text)
    tokens: set[str] = set()
    for raw in _WORD_RE.findall(split_camel):
        word = raw.lower()
        if len(word) < 3 or word in _STOPWORDS or word.isdigit():
            continue
        canonical = _canonicalize_token(word)
        if canonical in _STOPWORDS:
            continue
        tokens.add(canonical)
    return tokens


def _requirement_signals(req: AtomicRequirement) -> tuple[set[str], set[str]]:
    parts = [req.title, req.action.text]
    if req.actor is not None:
        parts.append(req.actor.text)
    parts.extend(o.text for o in req.expected_outcomes)
    parts.extend(c.text for c in req.constraints)

    tokens: set[str] = set()
    for part in parts:
        tokens.update(_tokenize(part))

    action_words = {
        w.lower()
        for w in _WORD_RE.findall(_CAMEL_BOUNDARY_RE.sub(" ", f"{req.title} {req.action.text}"))
    }
    method_hints: set[str] = set()
    for keywords, http_method in _METHOD_HINTS:
        if action_words & keywords:
            method_hints.add(http_method)
    return tokens, method_hints


def _schema_tokens_for_route(
    route: RouteEvidence,
    schemas_by_name: dict[str, SchemaEvidence],
) -> set[str]:
    tokens: set[str] = set()
    names = list(route.request_schema_names)
    if route.response_schema_name:
        names.append(route.response_schema_name.split(".")[-1])
    for name in names:
        tokens.update(_tokenize(name))
        schema = schemas_by_name.get(name)
        if schema is not None:
            for fld in schema.fields:
                tokens.update(_tokenize(fld.name))
    return tokens


def _match_route(
    req_id: str,
    req_tokens: set[str],
    req_methods: set[str],
    route: RouteEvidence,
    schemas_by_name: dict[str, SchemaEvidence],
) -> TraceabilityLink | None:
    path_tokens = set() if route.path == "<dynamic>" else _tokenize(route.path)
    handler_tokens = _tokenize(route.handler_qualified_name.split(".")[-1])
    schema_tokens = _schema_tokens_for_route(route, schemas_by_name)

    path_overlap = sorted(req_tokens & path_tokens)
    handler_overlap = sorted(req_tokens & handler_tokens)
    schema_overlap = sorted(req_tokens & schema_tokens)
    all_overlap = sorted(set(path_overlap) | set(handler_overlap) | set(schema_overlap))
    if not all_overlap:
        return None

    method_matched = route.http_method in req_methods
    reasons: list[str] = []
    if path_overlap:
        reasons.append(f"path_tokens:{','.join(path_overlap)}")
    if handler_overlap:
        reasons.append(f"handler_tokens:{','.join(handler_overlap)}")
    if schema_overlap:
        reasons.append(f"schema_tokens:{','.join(schema_overlap)}")
    if method_matched:
        reasons.append(f"http_method_hint:{route.http_method}")

    # Repeated appearance of the same token across path/handler/schema counts as one
    # distinct domain token. STRONG requires >=2 distinct domain tokens plus either
    # an aligned HTTP method hint or a distinct matched schema token.
    has_distinct_schema = bool(set(schema_overlap) - set(path_overlap) - set(handler_overlap))
    if len(all_overlap) >= 2 and (method_matched or has_distinct_schema):
        strength = MatchStrength.STRONG
    elif len(all_overlap) >= 2 or (len(all_overlap) == 1 and method_matched):
        strength = MatchStrength.MODERATE
    else:
        strength = MatchStrength.WEAK

    return TraceabilityLink(
        requirement_id=req_id,
        target_kind="route",
        target_id=route.route_id,
        match_strength=strength,
        match_reasons=tuple(reasons),
        origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
    )


def _match_symbol(
    req_id: str,
    req_tokens: set[str],
    symbol: SymbolEvidence,
) -> TraceabilityLink | None:
    name_tokens = _tokenize(symbol.name)
    sig_tokens = _tokenize(symbol.signature)
    overlap = sorted(req_tokens & (name_tokens | sig_tokens))
    if not overlap:
        return None

    reasons = [f"symbol_tokens:{','.join(overlap)}"]
    strength = MatchStrength.MODERATE if len(overlap) >= 2 else MatchStrength.WEAK
    return TraceabilityLink(
        requirement_id=req_id,
        target_kind="symbol",
        target_id=symbol.symbol_id,
        match_strength=strength,
        match_reasons=tuple(reasons),
        origin=EvidenceOrigin.INFERRED_RELATIONSHIP,
    )


def suggest_traceability(
    spec: ExpectedBehaviourSpec,
    evidence: CodeEvidence,
) -> tuple[TraceabilityLink, ...]:
    """Generate advisory TraceabilityLinks from ExpectedBehaviourSpec and CodeEvidence."""
    schemas_by_name = {sch.name: sch for sch in evidence.schemas}
    route_handlers = {rt.handler_qualified_name for rt in evidence.routes}
    candidate_symbols = [
        sym
        for sym in evidence.symbols
        if sym.kind is not SymbolKind.MODULE and sym.qualified_name not in route_handlers
    ]

    links: list[TraceabilityLink] = []
    for req in spec.requirements:
        req_tokens, req_methods = _requirement_signals(req)
        if not req_tokens:
            continue

        req_links: list[TraceabilityLink] = []
        for route in evidence.routes:
            link = _match_route(
                req.requirement_id, req_tokens, req_methods, route, schemas_by_name
            )
            if link is not None:
                req_links.append(link)

        for sym in candidate_symbols:
            link = _match_symbol(req.requirement_id, req_tokens, sym)
            if link is not None:
                req_links.append(link)

        req_links.sort(key=lambda lnk: (_STRENGTH_ORDER[lnk.match_strength], lnk.target_kind, lnk.target_id))
        links.extend(req_links)

    return tuple(links)
