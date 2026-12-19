"""Deterministic experience capture, extraction, and human-gated promotion (M16.3)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re
from typing import Any

from featureguard.knowledge.config import KnowledgeLimits
from featureguard.knowledge.models import (
    KNOWLEDGE_SCHEMA_VERSION,
    ExperienceRecord,
    KnowledgeCategory,
    KnowledgeConfidence,
    KnowledgeItem,
    KnowledgeProvenance,
    KnowledgeRelationship,
    KnowledgeRelationshipKind,
    KnowledgeRevision,
    KnowledgeSource,
    KnowledgeValidationStatus,
    MemoryScope,
)
from featureguard.knowledge.sanitizer import validate_knowledge_item_for_sharing
from featureguard.knowledge.storage import ProjectMemoryStore, SharedKnowledgeStore


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slug(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "-", value.strip().lower()).strip("-")
    return cleaned[:24] or "item"


def _short_sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True)
class PromotionApproval:
    """Explicit human approval binding promotion to one exact knowledge item fingerprint."""

    knowledge_id: str
    content_sha256: str
    approved_by: str
    approved: bool
    reason: str

    def __post_init__(self) -> None:
        if not self.knowledge_id.strip():
            raise ValueError("knowledge_id must be non-empty.")
        if not self.content_sha256.strip():
            raise ValueError("content_sha256 must be non-empty.")
        if not self.approved_by.strip():
            raise ValueError("approved_by must be non-empty.")
        if not isinstance(self.approved, bool):
            raise ValueError("approved must be a boolean.")
        if not self.reason.strip():
            raise ValueError("reason must be non-empty.")


class KnowledgePromotionError(ValueError):
    """Raised when promotion lacks valid explicit approval or mismatches content."""


def capture_experience(
    *,
    project_id: str,
    run_record: Any | None = None,
    failure_case: Any | None = None,
    localization_report: Any | None = None,
    deep_analysis: Any | None = None,
    previous_experience_id: str | None = None,
    recorded_at: str | None = None,
) -> ExperienceRecord:
    """Deterministically capture a compact, secret-free ``ExperienceRecord``.

    Never duplicates raw execution traces or candidate source files.
    """
    spec_hashes: set[str] = set()
    cand_fp: str | None = None
    pipeline_sha: str | None = None
    frameworks: set[str] = set()
    route_count = 0
    symbol_count = 0
    verdict_counts: dict[str, int] = {}
    gap_kinds: set[str] = set()
    defect_sigs: set[str] = set()
    strategies: set[str] = set()

    if run_record is not None:
        for h in getattr(run_record, "spec_hashes", ()) or ():
            spec_hashes.add(str(h))
        cand_fp = getattr(run_record, "candidate_config_fingerprint", None)
        vr = getattr(run_record, "verification_report", None)
        if vr is not None:
            for rr in getattr(vr, "requirement_results", ()) or ():
                vk = getattr(getattr(rr, "verdict", None), "value", None)
                if vk:
                    verdict_counts[vk] = verdict_counts.get(vk, 0) + 1
                if vk == "pass":
                    strategies.add("m4-runtime-assertion-verification")

    if failure_case is not None:
        for h in getattr(failure_case, "spec_hashes", ()) or ():
            spec_hashes.add(str(h))
        if cand_fp is None:
            cand_fp = getattr(failure_case, "candidate_config_fingerprint", None)
        if getattr(failure_case, "failed_requirement_ids", ()):
            defect_sigs.add("runtime-requirement-failure")

    if localization_report is not None:
        for assess in getattr(localization_report, "assessments", ()) or ():
            for gap in getattr(assess, "gaps", ()) or ():
                kind = getattr(getattr(gap, "kind", None), "value", None)
                if kind:
                    gap_kinds.add(str(kind))
                    if kind == "missing_state_mutation":
                        defect_sigs.add("missing-state-mutation")
                        strategies.add("post-delete-get-404")
                    elif kind == "missing_validation":
                        defect_sigs.add("missing-validation-rejection")
                        strategies.add("negative-input-422-check")

    if deep_analysis is not None:
        pipeline_sha = getattr(deep_analysis, "pipeline_sha256", None)
        idx = getattr(deep_analysis, "codebase_index", None)
        if idx is not None:
            routes = tuple(getattr(idx, "routes", ()) or ())
            symbols = tuple(getattr(idx, "symbols", ()) or ())
            route_count = len(routes)
            symbol_count = len(symbols)
            for rt in routes:
                fw = getattr(getattr(rt, "framework", None), "value", None)
                if fw:
                    frameworks.add(str(fw).lower())
            if any("<locals>" in str(getattr(s, "qualified_name", "")) for s in symbols):
                strategies.add("use-m10-deep-for-factory-routes")
        if getattr(deep_analysis, "truncated", False):
            gap_kinds.add("upstream_truncated")
        if not getattr(deep_analysis, "is_complete", True):
            gap_kinds.add("incomplete_static_resolution")

    if verdict_counts.get("fail", 0) > 0:
        strategies.add("setup-assertion-gating")

    canonical_base = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "project_id": project_id,
        "spec_hashes": sorted(spec_hashes),
        "candidate_config_fingerprint": cand_fp,
        "pipeline_sha256": pipeline_sha,
        "detected_frameworks": sorted(frameworks),
        "route_count": route_count,
        "symbol_count": symbol_count,
        "observed_verdict_counts": dict(sorted(verdict_counts.items())),
        "gap_kinds": sorted(gap_kinds),
        "defect_signatures": sorted(defect_sigs),
        "successful_strategies": sorted(strategies),
        "previous_experience_id": previous_experience_id,
    }
    exp_id = f"exp-{_slug(project_id)}-{_short_sha(str(sorted(canonical_base.items())))}"
    canonical_payload = dict(canonical_base)
    canonical_payload["experience_id"] = exp_id
    record_sha = ExperienceRecord.compute_sha256(canonical_payload)

    return ExperienceRecord(
        experience_id=exp_id,
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        project_id=project_id,
        recorded_at=recorded_at or _utc_now(),
        spec_hashes=tuple(sorted(spec_hashes)),
        candidate_config_fingerprint=cand_fp,
        pipeline_sha256=pipeline_sha,
        detected_frameworks=tuple(sorted(frameworks)),
        route_count=route_count,
        symbol_count=symbol_count,
        observed_verdict_counts=dict(sorted(verdict_counts.items())),
        gap_kinds=tuple(sorted(gap_kinds)),
        defect_signatures=tuple(sorted(defect_sigs)),
        successful_strategies=tuple(sorted(strategies)),
        previous_experience_id=previous_experience_id,
        record_sha256=record_sha,
    )


def _build_local_item(
    experience: ExperienceRecord,
    *,
    rule_key: str,
    category: KnowledgeCategory,
    title: str,
    summary: str,
    pattern_tags: tuple[str, ...],
    recommended_checks: tuple[str, ...],
    limitations: tuple[str, ...],
    recorded_at: str,
) -> KnowledgeItem:
    src = KnowledgeSource(
        source_kind="experience_record",
        artifact_id=experience.experience_id,
        artifact_sha256=experience.record_sha256,
        recorded_at=recorded_at,
    )
    origin_sha = ExperienceRecord.compute_sha256(
        {"source": src.to_dict(), "rule_key": rule_key}
    )
    prov = KnowledgeProvenance(
        project_id=experience.project_id,
        framework_tags=experience.detected_frameworks,
        sources=(src,),
        origin_sha256=origin_sha,
    )
    kid = f"ki-{_slug(rule_key)}-{origin_sha[:10]}"
    rel = KnowledgeRelationship(
        rel_kind=KnowledgeRelationshipKind.DERIVED_FROM,
        source_id=kid,
        target_id=experience.experience_id,
    )
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": kid,
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "category": category.value,
        "title": title,
        "summary": summary,
        "pattern_tags": list(pattern_tags),
        "framework_tags": list(experience.detected_frameworks),
        "recommended_checks": list(recommended_checks),
        "limitations": list(limitations),
        # Deterministic single observation always starts LOW (never HIGH automatically).
        "confidence": KnowledgeConfidence.LOW.value,
        "validation_status": KnowledgeValidationStatus.VALIDATED_DETERMINISTIC.value,
        "provenance": prov.to_dict(),
        "revision": 1,
        "supersedes_id": None,
        "relationships": [rel.to_dict()],
        "advisory_only": True,
    }
    return KnowledgeItem(
        knowledge_id=kid,
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=MemoryScope.PROJECT_LOCAL,
        category=category,
        title=title,
        summary=summary,
        pattern_tags=pattern_tags,
        framework_tags=experience.detected_frameworks,
        recommended_checks=recommended_checks,
        limitations=limitations,
        confidence=KnowledgeConfidence.LOW,
        validation_status=KnowledgeValidationStatus.VALIDATED_DETERMINISTIC,
        provenance=prov,
        revision=1,
        supersedes_id=None,
        relationships=(rel,),
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )


def extract_knowledge_items(
    experience: ExperienceRecord,
    *,
    recorded_at: str | None = None,
) -> tuple[KnowledgeItem, ...]:
    """Deterministically extract advisory ``PROJECT_LOCAL`` knowledge items."""
    ts = recorded_at or experience.recorded_at
    items: list[KnowledgeItem] = []

    if experience.detected_frameworks:
        fws = ", ".join(experience.detected_frameworks)
        items.append(
            _build_local_item(
                experience,
                rule_key="framework-pattern",
                category=KnowledgeCategory.FRAMEWORK_PATTERN,
                title=f"Detected REST framework pattern: {fws}",
                summary=f"Static index observed framework tags ({fws}) across {experience.route_count} route(s).",
                pattern_tags=("framework", *experience.detected_frameworks),
                recommended_checks=("Use M10 deep analysis for factory-scoped route discovery.",),
                limitations=("Advisory observation from one project session only.",),
                recorded_at=ts,
            )
        )

    if "missing-state-mutation" in experience.defect_signatures:
        items.append(
            _build_local_item(
                experience,
                rule_key="delete-missing-state-mutation",
                category=KnowledgeCategory.DEFECT_PATTERN,
                title="DELETE handler lacks observable state mutation",
                summary="Static analysis flagged missing state mutation for a modifying requirement.",
                pattern_tags=("delete", "state_mutation", "defect"),
                recommended_checks=("Follow DELETE 204 with a subsequent GET expecting 404.",),
                limitations=("Static gap is advisory; confirm at runtime via M4 Oracle.",),
                recorded_at=ts,
            )
        )

    if "missing-validation-rejection" in experience.defect_signatures:
        items.append(
            _build_local_item(
                experience,
                rule_key="missing-validation-rejection",
                category=KnowledgeCategory.DEFECT_PATTERN,
                title="Validation requirement lacks explicit guard checks",
                summary="Diagnostic localization noted missing validation nodes for a rejection requirement.",
                pattern_tags=("validation", "negative_input", "defect"),
                recommended_checks=("Send invalid boundary payloads and assert HTTP 422 rejection.",),
                limitations=("Advisory observation; verify actual HTTP response via M4.",),
                recorded_at=ts,
            )
        )

    if "upstream_truncated" in experience.gap_kinds or "incomplete_static_resolution" in experience.gap_kinds:
        items.append(
            _build_local_item(
                experience,
                rule_key="static-analysis-limitation",
                category=KnowledgeCategory.STATIC_ANALYSIS_LIMITATION,
                title="Static analysis reported incomplete or truncated evidence",
                summary="Unresolved dynamic/stdlib calls or resource bounds limited static coverage.",
                pattern_tags=("static_analysis", "limitation", *experience.gap_kinds),
                recommended_checks=("Inspect diagnostic gaps and rely on M4 runtime observations.",),
                limitations=("Incomplete static analysis never implies runtime failure.",),
                recorded_at=ts,
            )
        )

    if "use-m10-deep-for-factory-routes" in experience.successful_strategies:
        items.append(
            _build_local_item(
                experience,
                rule_key="factory-route-discovery-strategy",
                category=KnowledgeCategory.VERIFICATION_STRATEGY,
                title="Factory-scoped routes require M10 deep analysis",
                summary="Application defines nested handlers inside a factory function.",
                pattern_tags=("factory_app", "m10_deep", "strategy"),
                recommended_checks=("Run deep code analysis instead of shallow M5 route scanning.",),
                limitations=("Advisory strategy; does not establish runtime behaviour.",),
                recorded_at=ts,
            )
        )

    if "post-delete-get-404" in experience.successful_strategies:
        items.append(
            _build_local_item(
                experience,
                rule_key="post-delete-get-404-strategy",
                category=KnowledgeCategory.API_RELATIONSHIP,
                title="Verify resource deletion with follow-up GET 404",
                summary="Pairing DELETE 204 with subsequent GET 404 exposes no-op deletion defects.",
                pattern_tags=("crud", "delete", "idempotency"),
                recommended_checks=("Create resource, DELETE expecting 204, then GET expecting 404.",),
                limitations=("Single-project strategy; adapt endpoints per target API.",),
                recorded_at=ts,
            )
        )

    return tuple(items)


def promote_to_shared(
    item: KnowledgeItem,
    *,
    approval: PromotionApproval,
    shared_store: SharedKnowledgeStore,
    forbidden_project_terms: Sequence[str] = (),
    limits: KnowledgeLimits | None = None,
    recorded_at: str | None = None,
) -> KnowledgeItem:
    """Explicitly promote an approved, sanitized copy into ``SharedKnowledgeStore``.

    The original ``PROJECT_LOCAL`` item is never mutated or deleted.
    """
    if item.scope is not MemoryScope.PROJECT_LOCAL:
        raise KnowledgePromotionError("Only PROJECT_LOCAL items can be promoted to shared storage.")
    if (
        not approval.approved
        or approval.knowledge_id != item.knowledge_id
        or approval.content_sha256 != item.content_sha256
    ):
        raise KnowledgePromotionError(
            "Explicit PromotionApproval matching the exact knowledge_id and content_sha256 is required."
        )

    # Strict allowlist check BEFORE creating or storing shared record
    validate_knowledge_item_for_sharing(
        item,
        forbidden_project_terms=forbidden_project_terms,
        limits=limits,
    )

    ts = recorded_at or _utc_now()
    # Strip project_id while preserving verifiable origin_sha256 provenance
    shared_prov = KnowledgeProvenance(
        project_id=None,
        framework_tags=item.provenance.framework_tags,
        sources=item.provenance.sources,
        origin_sha256=item.provenance.origin_sha256,
    )
    shared_id = f"sh-{item.knowledge_id.removeprefix('ki-')}"
    payload = {
        "schema_version": KNOWLEDGE_SCHEMA_VERSION,
        "knowledge_id": shared_id,
        "scope": MemoryScope.SHARED_GLOBAL.value,
        "category": item.category.value,
        "title": item.title,
        "summary": item.summary,
        "pattern_tags": list(item.pattern_tags),
        "framework_tags": list(item.framework_tags),
        "recommended_checks": list(item.recommended_checks),
        "limitations": list(item.limitations),
        "confidence": item.confidence.value,
        "validation_status": KnowledgeValidationStatus.HUMAN_APPROVED.value,
        "provenance": shared_prov.to_dict(),
        "revision": 1,
        "supersedes_id": None,
        "relationships": [r.to_dict() for r in item.relationships],
        "advisory_only": True,
    }
    shared_item = KnowledgeItem(
        knowledge_id=shared_id,
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=MemoryScope.SHARED_GLOBAL,
        category=item.category,
        title=item.title,
        summary=item.summary,
        pattern_tags=item.pattern_tags,
        framework_tags=item.framework_tags,
        recommended_checks=item.recommended_checks,
        limitations=item.limitations,
        confidence=item.confidence,
        validation_status=KnowledgeValidationStatus.HUMAN_APPROVED,
        provenance=shared_prov,
        revision=1,
        supersedes_id=None,
        relationships=item.relationships,
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )
    shared_store.save_item(shared_item, overwrite=False)
    shared_store.save_revision(
        KnowledgeRevision(
            revision_id=f"rev-{_slug(shared_id)}-1-{_short_sha(ts + approval.approved_by)}",
            schema_version=KNOWLEDGE_SCHEMA_VERSION,
            knowledge_id=shared_id,
            revision=1,
            action="promote",
            previous_status=item.validation_status,
            new_status=KnowledgeValidationStatus.HUMAN_APPROVED,
            reason=approval.reason,
            actor=approval.approved_by,
            recorded_at=ts,
        )
    )
    return shared_item


def _transition_item_status(
    item: KnowledgeItem,
    *,
    store: ProjectMemoryStore | SharedKnowledgeStore,
    new_status: KnowledgeValidationStatus,
    action: str,
    actor: str,
    reason: str,
    recorded_at: str | None = None,
) -> KnowledgeItem:
    ts = recorded_at or _utc_now()
    new_rev = item.revision + 1
    payload = item.canonical_payload()
    payload["validation_status"] = new_status.value
    payload["revision"] = new_rev
    updated = KnowledgeItem(
        knowledge_id=item.knowledge_id,
        schema_version=KNOWLEDGE_SCHEMA_VERSION,
        scope=item.scope,
        category=item.category,
        title=item.title,
        summary=item.summary,
        pattern_tags=item.pattern_tags,
        framework_tags=item.framework_tags,
        recommended_checks=item.recommended_checks,
        limitations=item.limitations,
        confidence=item.confidence,
        validation_status=new_status,
        provenance=item.provenance,
        revision=new_rev,
        supersedes_id=item.supersedes_id,
        relationships=item.relationships,
        content_sha256=KnowledgeItem.compute_sha256(payload),
        advisory_only=True,
    )
    store.save_item(updated, overwrite=True)
    store.save_revision(
        KnowledgeRevision(
            revision_id=f"rev-{_slug(item.knowledge_id)}-{new_rev}-{_short_sha(ts + actor + action)}",
            schema_version=KNOWLEDGE_SCHEMA_VERSION,
            knowledge_id=item.knowledge_id,
            revision=new_rev,
            action=action,
            previous_status=item.validation_status,
            new_status=new_status,
            reason=reason,
            actor=actor,
            recorded_at=ts,
        )
    )
    return updated


def revoke_knowledge_item(
    item: KnowledgeItem,
    *,
    store: ProjectMemoryStore | SharedKnowledgeStore,
    actor: str,
    reason: str,
    recorded_at: str | None = None,
) -> KnowledgeItem:
    """Reversibly mark a knowledge item ``REVOKED`` and append an immutable revision."""
    return _transition_item_status(
        item,
        store=store,
        new_status=KnowledgeValidationStatus.REVOKED,
        action="revoke",
        actor=actor,
        reason=reason,
        recorded_at=recorded_at,
    )


def deprecate_knowledge_item(
    item: KnowledgeItem,
    *,
    store: ProjectMemoryStore | SharedKnowledgeStore,
    actor: str,
    reason: str,
    recorded_at: str | None = None,
) -> KnowledgeItem:
    """Reversibly mark a knowledge item ``DEPRECATED`` and append an immutable revision."""
    return _transition_item_status(
        item,
        store=store,
        new_status=KnowledgeValidationStatus.DEPRECATED,
        action="deprecate",
        actor=actor,
        reason=reason,
        recorded_at=recorded_at,
    )
