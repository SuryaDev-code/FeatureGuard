"""Deterministic retrieval and transparent ranking for FeatureGuard M16.4.

Safety & Authority Invariants:
    - Returned items are strictly advisory context (``RETRIEVED KNOWLEDGE``),
      never ``CURRENT PROJECT EVIDENCE`` or M4 verification verdicts.
    - ``PROJECT_LOCAL`` and ``SHARED_GLOBAL`` results are always returned in
      separate tuples; provenance is never merged across scopes.
    - High confidence or approval status alone never makes an irrelevant item
      match a non-empty query.
    - Retrieval is strictly read-only and never mutates stored records.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import re

from featureguard.knowledge.config import KnowledgeLimits
from featureguard.knowledge.models import (
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeValidationStatus,
    MemoryScope,
)
from featureguard.knowledge.storage import (
    KnowledgeStorageError,
    ProjectMemoryStore,
    SharedKnowledgeStore,
)

RETRIEVED_KNOWLEDGE_LABEL = "RETRIEVED KNOWLEDGE (Advisory — Not Current Project Evidence)"

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_+-]*")
_STOP_WORDS = frozenset({"a", "an", "and", "are", "for", "in", "is", "of", "on", "or", "the", "to", "with"})

_CONFIDENCE_RANK: dict[KnowledgeConfidence, int] = {
    KnowledgeConfidence.LOW: 0,
    KnowledgeConfidence.MEDIUM: 1,
    KnowledgeConfidence.HIGH: 2,
}

_STATUS_RANK: dict[KnowledgeValidationStatus, int] = {
    KnowledgeValidationStatus.REVOKED: -2,
    KnowledgeValidationStatus.DEPRECATED: -1,
    KnowledgeValidationStatus.CANDIDATE_UNREVIEWED: 0,
    KnowledgeValidationStatus.VALIDATED_DETERMINISTIC: 1,
    KnowledgeValidationStatus.HUMAN_APPROVED: 2,
}

_INELIGIBLE_STATUSES = frozenset(
    {
        KnowledgeValidationStatus.REVOKED,
        KnowledgeValidationStatus.DEPRECATED,
    }
)


def _tokenize(text: str) -> tuple[str, ...]:
    seen: list[str] = []
    for tok in _TOKEN_RE.findall(text.lower()):
        if tok in _STOP_WORDS or len(tok) < 2:
            continue
        if tok not in seen:
            seen.append(tok)
    return tuple(seen)


@dataclass(frozen=True)
class RetrievalQuery:
    """Validated query parameters for deterministic knowledge retrieval."""

    text: str = ""
    framework_tags: tuple[str, ...] = ()
    categories: tuple[KnowledgeCategory, ...] = ()
    min_confidence: KnowledgeConfidence | None = None
    validation_statuses: tuple[KnowledgeValidationStatus, ...] = ()
    include_ineligible: bool = False
    include_related: bool = False
    limit: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.text, str):
            raise ValueError("query text must be a string.")
        if not isinstance(self.framework_tags, tuple):
            raise ValueError("framework_tags must be a tuple of strings.")
        for tag in self.framework_tags:
            if not isinstance(tag, str) or not tag.strip():
                raise ValueError("framework_tags entries must be non-empty strings.")
        if not isinstance(self.categories, tuple):
            raise ValueError("categories must be a tuple of KnowledgeCategory.")
        for cat in self.categories:
            if not isinstance(cat, KnowledgeCategory):
                raise ValueError("categories entries must be KnowledgeCategory.")
        if self.min_confidence is not None and not isinstance(self.min_confidence, KnowledgeConfidence):
            raise ValueError("min_confidence must be a KnowledgeConfidence or None.")
        if not isinstance(self.validation_statuses, tuple):
            raise ValueError("validation_statuses must be a tuple of KnowledgeValidationStatus.")
        for st in self.validation_statuses:
            if not isinstance(st, KnowledgeValidationStatus):
                raise ValueError("validation_statuses entries must be KnowledgeValidationStatus.")
        if self.limit is not None:
            if isinstance(self.limit, bool) or not isinstance(self.limit, int) or self.limit <= 0:
                raise ValueError("limit must be a positive integer.")


@dataclass(frozen=True)
class RetrievedKnowledge:
    """Single advisory retrieval hit with transparent score and reasons."""

    item: KnowledgeItem
    score: int
    reasons: tuple[str, ...]
    related_ids: tuple[str, ...] = ()
    label: str = RETRIEVED_KNOWLEDGE_LABEL


@dataclass(frozen=True)
class RetrievalResult:
    """Scope-separated deterministic retrieval output."""

    project_local: tuple[RetrievedKnowledge, ...] = ()
    shared: tuple[RetrievedKnowledge, ...] = ()
    skipped_corrupt_count: int = 0
    total_candidates_scanned: int = 0
    truncated: bool = False
    warnings: tuple[str, ...] = ()


def _collect_superseded_ids(items: Sequence[KnowledgeItem]) -> frozenset[str]:
    return frozenset(i.supersedes_id for i in items if i.supersedes_id)


def _score_item(item: KnowledgeItem, query: RetrievalQuery) -> tuple[int, tuple[str, ...]]:
    """Compute transparent deterministic integer relevance score.

    Weights:
        - Exact phrase match in title: +6
        - Exact phrase match in summary or recommended_checks: +4
        - Keyword token match in title: +2 per token
        - Keyword token match in pattern_tags: +2 per token
        - Keyword token match in summary: +1 per token
        - Keyword token match in recommended_checks: +1 per token
        - Framework filter match: +3 per matched tag
        - Category filter match: +2
    High confidence / approval status alone adds 0 relevance points.
    """
    score = 0
    reasons: list[str] = []

    req_frameworks = {t.strip().lower() for t in query.framework_tags}
    item_frameworks = {t.strip().lower() for t in item.framework_tags}
    if req_frameworks:
        matched_fw = sorted(req_frameworks & item_frameworks)
        if not matched_fw:
            return 0, ()
        score += 3 * len(matched_fw)
        reasons.append(f"framework_match:{','.join(matched_fw)}")

    if query.categories:
        if item.category not in query.categories:
            return 0, ()
        score += 2
        reasons.append(f"category_match:{item.category.value}")

    if query.min_confidence is not None:
        if _CONFIDENCE_RANK[item.confidence] < _CONFIDENCE_RANK[query.min_confidence]:
            return 0, ()

    if query.validation_statuses:
        if item.validation_status not in query.validation_statuses:
            return 0, ()

    phrase = " ".join(query.text.strip().lower().split())
    if phrase:
        title_l = item.title.lower()
        summary_l = item.summary.lower()
        checks_l = " ".join(item.recommended_checks).lower()
        tags_l = " ".join(item.pattern_tags).lower()

        text_matched = False
        if len(phrase) >= 3:
            if phrase in title_l:
                score += 6
                reasons.append("exact_phrase:title")
                text_matched = True
            if phrase in summary_l or phrase in checks_l:
                score += 4
                reasons.append("exact_phrase:body")
                text_matched = True

        tokens = _tokenize(phrase)
        title_tokens = set(_tokenize(title_l))
        tag_tokens = set(_tokenize(tags_l))
        summary_tokens = set(_tokenize(summary_l))
        check_tokens = set(_tokenize(checks_l))

        for tok in tokens:
            if tok in title_tokens:
                score += 2
                reasons.append(f"token_title:{tok}")
                text_matched = True
            if tok in tag_tokens:
                score += 2
                reasons.append(f"token_tag:{tok}")
                text_matched = True
            if tok in summary_tokens:
                score += 1
                reasons.append(f"token_summary:{tok}")
                text_matched = True
            if tok in check_tokens:
                score += 1
                reasons.append(f"token_check:{tok}")
                text_matched = True

        # Non-empty text query requires actual text relevance; metadata/confidence alone cannot match
        if not text_matched:
            return 0, ()

    return score, tuple(reasons)


def _rank_and_bound(
    items: Sequence[KnowledgeItem],
    query: RetrievalQuery,
    *,
    max_limit: int,
) -> tuple[tuple[RetrievedKnowledge, ...], bool]:
    scored: list[RetrievedKnowledge] = []
    for item in items:
        score, reasons = _score_item(item, query)
        if query.text.strip() and score == 0:
            continue
        if (query.framework_tags or query.categories) and score == 0:
            continue
        rel_ids: tuple[str, ...] = ()
        if query.include_related:
            rel_ids = tuple(sorted({r.target_id for r in item.relationships}))
        scored.append(
            RetrievedKnowledge(
                item=item,
                score=score,
                reasons=reasons or ("browse_all",),
                related_ids=rel_ids,
            )
        )

    scored.sort(
        key=lambda hit: (
            -hit.score,
            -_STATUS_RANK[hit.item.validation_status],
            -_CONFIDENCE_RANK[hit.item.confidence],
            hit.item.knowledge_id,
        )
    )
    eff_limit = min(query.limit, max_limit) if query.limit is not None else max_limit
    truncated = len(scored) > eff_limit
    return tuple(scored[:eff_limit]), truncated


def _load_project_items(
    store: ProjectMemoryStore,
    *,
    expected_project_id: str | None,
) -> tuple[list[KnowledgeItem], int, list[str]]:
    items: list[KnowledgeItem] = []
    corrupt = 0
    warnings: list[str] = []
    for kid in store.list_items():
        try:
            item = store.load_item(kid)
        except (FileNotFoundError, KnowledgeStorageError):
            corrupt += 1
            warnings.append(f"Skipped corrupt/unreadable project-local record '{kid}'.")
            continue
        if item.scope is not MemoryScope.PROJECT_LOCAL:
            corrupt += 1
            warnings.append(f"Skipped non-local record '{kid}' in ProjectMemoryStore.")
            continue
        if expected_project_id is not None and item.provenance.project_id != expected_project_id:
            warnings.append(f"Excluded record '{kid}' due to project_id mismatch.")
            continue
        items.append(item)
    return items, corrupt, warnings


def _load_shared_items(store: SharedKnowledgeStore) -> tuple[list[KnowledgeItem], int, list[str]]:
    items: list[KnowledgeItem] = []
    corrupt = 0
    warnings: list[str] = []
    for kid in store.list_items():
        try:
            item = store.load_item(kid)
        except (FileNotFoundError, KnowledgeStorageError):
            corrupt += 1
            warnings.append(f"Skipped corrupt/unreadable shared record '{kid}'.")
            continue
        if item.scope is not MemoryScope.SHARED_GLOBAL or item.provenance.project_id is not None:
            corrupt += 1
            warnings.append(f"Excluded unsafe shared record '{kid}' with invalid scope/provenance.")
            continue
        items.append(item)
    return items, corrupt, warnings


def retrieve_project_memory(
    store: ProjectMemoryStore,
    query: RetrievalQuery | None = None,
    *,
    expected_project_id: str | None = None,
    limits: KnowledgeLimits | None = None,
) -> RetrievalResult:
    """Retrieve advisory ``PROJECT_LOCAL`` knowledge strictly from ``store``."""
    active_query = query or RetrievalQuery()
    active_limits = limits or KnowledgeLimits()
    raw_items, corrupt, warnings = _load_project_items(
        store,
        expected_project_id=expected_project_id,
    )
    superseded = _collect_superseded_ids(raw_items)
    eligible = [
        i
        for i in raw_items
        if active_query.include_ineligible
        or (i.validation_status not in _INELIGIBLE_STATUSES and i.knowledge_id not in superseded)
    ]
    hits, truncated = _rank_and_bound(
        eligible,
        active_query,
        max_limit=active_limits.max_retrieval_results,
    )
    return RetrievalResult(
        project_local=hits,
        shared=(),
        skipped_corrupt_count=corrupt,
        total_candidates_scanned=len(raw_items),
        truncated=truncated,
        warnings=tuple(warnings),
    )


def retrieve_shared_knowledge(
    store: SharedKnowledgeStore,
    query: RetrievalQuery | None = None,
    *,
    limits: KnowledgeLimits | None = None,
) -> RetrievalResult:
    """Retrieve only ``HUMAN_APPROVED``, non-revoked/non-superseded shared knowledge."""
    active_query = query or RetrievalQuery()
    active_limits = limits or KnowledgeLimits()
    raw_items, corrupt, warnings = _load_shared_items(store)
    superseded = _collect_superseded_ids(raw_items)
    eligible = [
        i
        for i in raw_items
        if i.validation_status is KnowledgeValidationStatus.HUMAN_APPROVED
        and i.knowledge_id not in superseded
        and i.provenance.project_id is None
    ]
    hits, truncated = _rank_and_bound(
        eligible,
        active_query,
        max_limit=active_limits.max_retrieval_results,
    )
    return RetrievalResult(
        project_local=(),
        shared=hits,
        skipped_corrupt_count=corrupt,
        total_candidates_scanned=len(raw_items),
        truncated=truncated,
        warnings=tuple(warnings),
    )


def retrieve_knowledge(
    query: RetrievalQuery | None = None,
    *,
    project_store: ProjectMemoryStore | None = None,
    expected_project_id: str | None = None,
    shared_store: SharedKnowledgeStore | None = None,
    limits: KnowledgeLimits | None = None,
) -> RetrievalResult:
    """Perform scope-separated retrieval across Project Memory and Shared KB."""
    active_query = query or RetrievalQuery()
    active_limits = limits or KnowledgeLimits()

    local_hits: tuple[RetrievedKnowledge, ...] = ()
    shared_hits: tuple[RetrievedKnowledge, ...] = ()
    corrupt = 0
    scanned = 0
    truncated = False
    warnings: list[str] = []

    if project_store is not None:
        lr = retrieve_project_memory(
            project_store,
            active_query,
            expected_project_id=expected_project_id,
            limits=active_limits,
        )
        local_hits = lr.project_local
        corrupt += lr.skipped_corrupt_count
        scanned += lr.total_candidates_scanned
        truncated = truncated or lr.truncated
        warnings.extend(lr.warnings)

    if shared_store is not None:
        sr = retrieve_shared_knowledge(
            shared_store,
            active_query,
            limits=active_limits,
        )
        shared_hits = sr.shared
        corrupt += sr.skipped_corrupt_count
        scanned += sr.total_candidates_scanned
        truncated = truncated or sr.truncated
        warnings.extend(sr.warnings)

    return RetrievalResult(
        project_local=local_hits,
        shared=shared_hits,
        skipped_corrupt_count=corrupt,
        total_candidates_scanned=scanned,
        truncated=truncated,
        warnings=tuple(warnings),
    )
