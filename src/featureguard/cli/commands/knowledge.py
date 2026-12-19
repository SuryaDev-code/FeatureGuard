"""Thin CLI handlers for ``featureguard knowledge`` (M16.5)."""

from __future__ import annotations

import argparse
from pathlib import Path

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.knowledge import (
    RETRIEVED_KNOWLEDGE_LABEL,
    KnowledgeCategory,
    KnowledgeConfidence,
    MemoryScope,
    PromotionApproval,
    RetrievalQuery,
    serialize_knowledge_item,
)
from featureguard.services.knowledge_service import KnowledgeService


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
