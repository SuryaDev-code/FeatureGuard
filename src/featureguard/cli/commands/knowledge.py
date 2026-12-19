"""Thin CLI handlers for ``featureguard knowledge`` (M16.5)."""

from __future__ import annotations

import argparse
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.knowledge import (
    RETRIEVED_KNOWLEDGE_LABEL,
    CurrentEnvironmentContext,
    KnowledgeCategory,
    KnowledgeConfidence,
    MemoryScope,
    PromotionApproval,
    RetrievalQuery,
    ReviewActionKind,
    serialize_knowledge_item,
)
from featureguard.services.knowledge_service import KnowledgeService
from featureguard.services.knowledge_validation_service import KnowledgeValidationService


def _parse_scope(raw: str) -> MemoryScope:
    norm = raw.strip().lower()
    if norm in {"project", "project_local"}:
        return MemoryScope.PROJECT_LOCAL
    if norm in {"shared", "shared_global"}:
        return MemoryScope.SHARED_GLOBAL
    raise CLIError(f"Invalid scope {raw!r}; expected 'project' or 'shared'.", ExitCode.INVALID_USAGE)


def _proj_path(args: argparse.Namespace, cwd: Path | None, *, required: bool = True) -> Path | None:
    return resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=required,
        cwd=cwd,
    )


def handle_knowledge_list(
    args: argparse.Namespace,
    *,
    knowledge_service: KnowledgeService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    scope = _parse_scope(args.scope)
    if scope is MemoryScope.PROJECT_LOCAL:
        proj = _proj_path(args, cwd, required=True)
        assert proj is not None
        items = knowledge_service.list_project_items(proj)
    else:
        items = knowledge_service.list_shared_items()

    if output.json_mode:
        output.emit_json(
            {
                "scope": scope.value,
                "advisory_notice": RETRIEVED_KNOWLEDGE_LABEL,
                "items": [serialize_knowledge_item(i) for i in items],
            }
        )
    else:
        label = "PROJECT-LOCAL" if scope is MemoryScope.PROJECT_LOCAL else "SHARED"
        output.heading(f"{label} Knowledge ({len(items)})")
        output.status_line("info", RETRIEVED_KNOWLEDGE_LABEL)
        for item in items:
            output.field(
                item.knowledge_id,
                f"[{item.category.value} | {item.validation_status.value} | {item.confidence.value}] {item.title}",
            )
    return int(ExitCode.OK)


def handle_knowledge_search(
    args: argparse.Namespace,
    *,
    knowledge_service: KnowledgeService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    scope = args.scope.strip().lower()
    proj = _proj_path(args, cwd, required=(scope != "shared"))
    fw_tags = tuple(t.strip() for t in (args.framework or "").split(",") if t.strip())
    cats = (KnowledgeCategory(args.category),) if args.category else ()
    min_conf = KnowledgeConfidence(args.min_confidence) if args.min_confidence else None
    query = RetrievalQuery(
        text=args.query_text or "",
        framework_tags=fw_tags,
        categories=cats,
        min_confidence=min_conf,
        include_related=bool(args.include_related),
        limit=args.limit,
    )
    res = knowledge_service.search(query, scope=scope, project_root=proj)
    if output.json_mode:
        output.emit_json(
            {
                "advisory_notice": RETRIEVED_KNOWLEDGE_LABEL,
                "project_local": [
                    {
                        "score": h.score,
                        "reasons": list(h.reasons),
                        "related_ids": list(h.related_ids),
                        "item": serialize_knowledge_item(h.item),
                    }
                    for h in res.project_local
                ],
                "shared": [
                    {
                        "score": h.score,
                        "reasons": list(h.reasons),
                        "related_ids": list(h.related_ids),
                        "item": serialize_knowledge_item(h.item),
                    }
                    for h in res.shared
                ],
                "skipped_corrupt_count": res.skipped_corrupt_count,
                "truncated": res.truncated,
                "warnings": list(res.warnings),
            }
        )
    else:
        output.heading("Knowledge Search (Advisory)")
        output.status_line("info", RETRIEVED_KNOWLEDGE_LABEL)
        output.heading(f"PROJECT-LOCAL ({len(res.project_local)})")
        for h in res.project_local:
            output.field(h.item.knowledge_id, f"score={h.score} [{h.item.confidence.value}] {h.item.title}")
        output.heading(f"SHARED ({len(res.shared)})")
        for h in res.shared:
            output.field(h.item.knowledge_id, f"score={h.score} [{h.item.confidence.value}] {h.item.title}")
    return int(ExitCode.OK)


def handle_knowledge_show(
    args: argparse.Namespace,
    *,
    knowledge_service: KnowledgeService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    scope = _parse_scope(args.scope)
    proj = _proj_path(args, cwd, required=(scope is MemoryScope.PROJECT_LOCAL))
    item = knowledge_service.show_item(args.knowledge_id, scope=scope, project_root=proj)
    if output.json_mode:
        output.emit_json(
            {
                "advisory_notice": RETRIEVED_KNOWLEDGE_LABEL,
                "item": serialize_knowledge_item(item),
            }
        )
    else:
        output.heading(f"Knowledge Item {item.knowledge_id}")
        output.status_line("info", RETRIEVED_KNOWLEDGE_LABEL)
        output.field("Scope", item.scope.value)
        output.field("Category", item.category.value)
        output.field("Title", item.title)
        output.field("Summary", item.summary)
        output.field("Status", item.validation_status.value)
        output.field("Confidence", item.confidence.value)
        output.field("SHA-256", item.content_sha256)
        output.field("Revision", item.revision)
    return int(ExitCode.OK)


def handle_knowledge_candidates(
    args: argparse.Namespace,
    *,
    knowledge_service: KnowledgeService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    proj = _proj_path(args, cwd, required=True)
    assert proj is not None
    items = knowledge_service.list_promotion_candidates(proj)
    if output.json_mode:
        output.emit_json(
            {
                "advisory_notice": RETRIEVED_KNOWLEDGE_LABEL,
                "candidates": [serialize_knowledge_item(i) for i in items],
            }
        )
    else:
        output.heading(f"Shared Promotion Candidates ({len(items)})")
        for item in items:
            output.field(item.knowledge_id, f"sha256={item.content_sha256} | {item.title}")
    return int(ExitCode.OK)


def handle_knowledge_promote(
    args: argparse.Namespace,
    *,
    knowledge_service: KnowledgeService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    if not getattr(args, "confirm", False):
        raise CLIError(
            "Promotion to shared storage requires explicit --confirm.",
            ExitCode.INVALID_USAGE,
            hint="Inspect the item with 'featureguard knowledge show', then rerun with --confirm.",
        )
    proj = _proj_path(args, cwd, required=True)
    assert proj is not None
    approval = PromotionApproval(
        knowledge_id=args.knowledge_id,
        content_sha256=args.content_sha256,
        approved_by=args.approved_by,
        approved=True,
        reason=args.reason,
    )
    shared = knowledge_service.promote(proj, args.knowledge_id, approval=approval)
    if output.json_mode:
        output.emit_json({"status": "promoted", "shared_item": serialize_knowledge_item(shared)})
    else:
        output.heading("Knowledge Promoted to SHARED")
        output.field("Shared ID", shared.knowledge_id)
        output.field("Status", shared.validation_status.value)
        output.field("SHA-256", shared.content_sha256)
    return int(ExitCode.OK)


def handle_knowledge_history(
    args: argparse.Namespace,
    *,
    knowledge_service: KnowledgeService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    scope = _parse_scope(args.scope)
    proj = _proj_path(args, cwd, required=(scope is MemoryScope.PROJECT_LOCAL))
    revs = knowledge_service.history(args.knowledge_id, scope=scope, project_root=proj)
    if output.json_mode:
        output.emit_json({"knowledge_id": args.knowledge_id, "revisions": [r.to_dict() for r in revs]})
    else:
        output.heading(f"Revision History: {args.knowledge_id}")
        for rev in revs:
            output.field(f"r{rev.revision}", f"{rev.action} -> {rev.new_status.value} by {rev.actor} ({rev.reason})")
    return int(ExitCode.OK)


def handle_knowledge_revoke(
    args: argparse.Namespace,
    *,
    knowledge_service: KnowledgeService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    if not getattr(args, "confirm", False):
        raise CLIError("Revoking knowledge requires explicit --confirm.", ExitCode.INVALID_USAGE)
    scope = _parse_scope(args.scope)
    proj = _proj_path(args, cwd, required=(scope is MemoryScope.PROJECT_LOCAL))
    updated = knowledge_service.revoke(
        args.knowledge_id,
        scope=scope,
        actor=args.actor,
        reason=args.reason,
        project_root=proj,
    )
    if output.json_mode:
        output.emit_json({"status": "revoked", "item": serialize_knowledge_item(updated)})
    else:
        output.field(updated.knowledge_id, f"revoked (revision {updated.revision})")
    return int(ExitCode.OK)


def handle_knowledge_deprecate(
    args: argparse.Namespace,
    *,
    knowledge_service: KnowledgeService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    if not getattr(args, "confirm", False):
        raise CLIError("Deprecating knowledge requires explicit --confirm.", ExitCode.INVALID_USAGE)
    scope = _parse_scope(args.scope)
    proj = _proj_path(args, cwd, required=(scope is MemoryScope.PROJECT_LOCAL))
    updated = knowledge_service.deprecate(
        args.knowledge_id,
        scope=scope,
        actor=args.actor,
        reason=args.reason,
        project_root=proj,
    )
    if output.json_mode:
        output.emit_json({"status": "deprecated", "item": serialize_knowledge_item(updated)})
    else:
        output.field(updated.knowledge_id, f"deprecated (revision {updated.revision})")
    return int(ExitCode.OK)


def handle_knowledge_validate(
    args: argparse.Namespace,
    *,
    validation_service: KnowledgeValidationService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    subcmd = getattr(args, "validate_command", None)
    scope = _parse_scope(getattr(args, "scope", "project"))
    proj = _proj_path(args, cwd, required=(scope is MemoryScope.PROJECT_LOCAL))

    if subcmd == "show":
        assess = validation_service.show_assessment(args.knowledge_id, scope=scope, project_root=proj)
        if output.json_mode:
            output.emit_json(assess.to_dict())
        else:
            output.heading(f"Validation Assessment: {assess.knowledge_id}")
            output.field("Reliability State", assess.reliability_state.value)
            output.field("Calibrated Confidence", assess.confidence_breakdown.calibrated_confidence.value)
            output.field("Independent Support", assess.confidence_breakdown.independent_supporting_runs)
            output.field("Distinct Origins", assess.confidence_breakdown.distinct_project_origins)
            output.field("Disputed", assess.confidence_breakdown.is_disputed)
            output.field("Stale", assess.confidence_breakdown.is_stale)
        return int(ExitCode.OK)

    if subcmd == "assess":
        assess = validation_service.assess(
            args.knowledge_id,
            scope=scope,
            project_root=proj,
            is_stale=bool(getattr(args, "is_stale", False)),
            is_incompatible=bool(getattr(args, "is_incompatible", False)),
            revalidation_suggested=bool(getattr(args, "revalidation_suggested", False)),
        )
        if output.json_mode:
            output.emit_json(assess.to_dict())
        else:
            output.heading(f"Assessment Saved: {assess.knowledge_id}")
            output.field("Assessment ID", assess.assessment_id)
            output.field("Reliability State", assess.reliability_state.value)
            output.field("Confidence", assess.confidence_breakdown.calibrated_confidence.value)
        return int(ExitCode.OK)

    if subcmd == "observations":
        obs = validation_service.list_observations(args.knowledge_id, scope=scope, project_root=proj)
        if output.json_mode:
            output.emit_json({"knowledge_id": args.knowledge_id, "observations": [o.to_dict() for o in obs]})
        else:
            output.heading(f"Validation Observations: {args.knowledge_id} ({len(obs)})")
            for o in obs:
                output.field(o.observation_id, f"[{o.source_kind.value} | {o.outcome.value}] {o.summary}")
        return int(ExitCode.OK)

    if subcmd == "contradictions":
        ctrs = validation_service.detect_and_list_contradictions(args.knowledge_id, scope=scope, project_root=proj)
        if output.json_mode:
            output.emit_json({"knowledge_id": args.knowledge_id, "contradictions": [c.to_dict() for c in ctrs]})
        else:
            output.heading(f"Contradictions: {args.knowledge_id} ({len(ctrs)})")
            for c in ctrs:
                output.field(c.contradiction_id, f"[{c.kind.value} | resolved={c.resolved}] {c.explanation}")
        return int(ExitCode.OK)

    if subcmd in {"resolve", "reopen"}:
        if not getattr(args, "confirm", False):
            raise CLIError(
                f"Contradiction {subcmd} requires explicit --confirm.",
                ExitCode.INVALID_USAGE,
            )
        if subcmd == "resolve":
            rec = validation_service.resolve_contradiction(
                args.contradiction_id,
                knowledge_id=args.knowledge_id,
                scope=scope,
                reviewer_id=args.reviewer,
                reason=args.reason,
                project_root=proj,
            )
        else:
            rec = validation_service.reopen_contradiction(
                args.contradiction_id,
                knowledge_id=args.knowledge_id,
                scope=scope,
                reviewer_id=args.reviewer,
                reason=args.reason,
                project_root=proj,
            )
        if output.json_mode:
            output.emit_json(rec.to_dict())
        else:
            output.field(rec.contradiction_id, f"resolved={rec.resolved} ({rec.resolution_note})")
        return int(ExitCode.OK)

    if subcmd == "freshness":
        cfg_tags = tuple(t.strip() for t in (args.config_tags or "").split(",") if t.strip())
        cur = CurrentEnvironmentContext(
            framework=args.framework,
            framework_version=args.framework_version,
            python_minor=args.python_minor,
            api_behavior_tag=args.api_tag,
            config_tags=cfg_tags,
        )
        res = validation_service.evaluate_freshness(
            args.knowledge_id,
            cur,
            scope=scope,
            project_root=proj,
            superseded_by_id=args.superseded_by,
        )
        if output.json_mode:
            output.emit_json(
                {
                    "knowledge_id": res.knowledge_id,
                    "applicability_status": res.applicability_status.value,
                    "freshness_status": res.freshness_status.value,
                    "matched_fields": list(res.matched_fields),
                    "mismatched_fields": list(res.mismatched_fields),
                    "unknown_fields": list(res.unknown_fields),
                    "revalidation_recommended": res.revalidation_recommended,
                    "explanation": list(res.explanation),
                }
            )
        else:
            output.heading(f"Freshness & Applicability: {res.knowledge_id}")
            output.field("Applicability", res.applicability_status.value)
            output.field("Freshness", res.freshness_status.value)
            output.field("Revalidation Recommended", res.revalidation_recommended)
        return int(ExitCode.OK)

    if subcmd == "review":
        if not getattr(args, "confirm", False):
            raise CLIError("Human validation review requires explicit --confirm.", ExitCode.INVALID_USAGE)
        dec = validation_service.record_review(
            args.knowledge_id,
            action=ReviewActionKind(args.action),
            scope=scope,
            reviewer_id=args.reviewer,
            reason=args.reason,
            project_root=proj,
            content_sha256=getattr(args, "content_sha256", None),
        )
        if output.json_mode:
            output.emit_json(dec.to_dict())
        else:
            output.field(dec.review_id, f"{dec.action.value}: {dec.previous_state.value} -> {dec.new_state.value}")
        return int(ExitCode.OK)

    if subcmd == "history":
        revs = validation_service.history(args.knowledge_id, scope=scope, project_root=proj)
        if output.json_mode:
            output.emit_json({"knowledge_id": args.knowledge_id, "reviews": [r.to_dict() for r in revs]})
        else:
            output.heading(f"Validation Review History: {args.knowledge_id} ({len(revs)})")
            for r in revs:
                output.field(r.review_id, f"{r.action.value} by {r.reviewer_id}: {r.previous_state.value} -> {r.new_state.value}")
        return int(ExitCode.OK)

    raise CLIError(
        "Missing validate subcommand. Expected 'show', 'assess', 'observations', 'contradictions', 'resolve', 'reopen', 'freshness', 'review', or 'history'.",
        ExitCode.INVALID_USAGE,
    )
