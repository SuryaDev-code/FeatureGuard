"""Thin CLI handlers for ``featureguard contract`` (M20.7B).

Wraps ``ContractService`` offline without network access, candidate execution,
auto-approval, or mutation of existing requirements, bindings, runs, or M4 verdicts.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.contracts import DraftGenerationLimits, serialize_contract
from featureguard.contracts.import_bundle import (
    ContractImportStalenessStatus,
    serialize_import_bundle,
)
from featureguard.contracts.review import serialize_review_record
from featureguard.services import ContractService


def _resolve_file(raw: str, cwd: Path | None) -> Path:
    p = Path(raw)
    return p if (p.is_absolute() or cwd is None) else (cwd / p)


def _find_matching_contract_name(
    contract_service: ContractService,
    project_root: Path,
    draft_set: dict[str, Any],
    explicit_name: str | None,
) -> str:
    if explicit_name:
        return explicit_name
    target_id = draft_set.get("contract_id")
    target_sha = draft_set.get("contract_sha256")
    for info in contract_service.list_contracts(project_root):
        try:
            c = contract_service.load_contract(project_root, info.name)
        except Exception:
            continue
        if c.contract_id == target_id and c.content_sha256() == target_sha:
            return info.name
    raise CLIError(
        "Could not uniquely locate matching persisted contract for this draft set.",
        ExitCode.NOT_FOUND,
        hint="Pass --contract <contract_name> explicitly.",
    )


def handle_contract(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    sub = getattr(args, "contract_command", None)
    if sub == "inspect":
        return _handle_inspect(args, contract_service=contract_service, output=output, cwd=cwd)
    if sub == "list":
        return _handle_list(args, contract_service=contract_service, output=output, cwd=cwd)
    if sub == "show":
        return _handle_show(args, contract_service=contract_service, output=output, cwd=cwd)
    if sub == "drafts":
        dsub = getattr(args, "contract_drafts_command", None)
        if dsub == "generate":
            return _handle_drafts_generate(args, contract_service=contract_service, output=output, cwd=cwd)
        if dsub == "show":
            return _handle_drafts_show(args, contract_service=contract_service, output=output, cwd=cwd)
        if dsub == "review":
            return _handle_drafts_review(args, contract_service=contract_service, output=output, cwd=cwd)
        output.error("Missing contract drafts subcommand. Expected 'generate', 'show', or 'review'.")
        return int(ExitCode.INVALID_USAGE)
    if sub == "export-bindings":
        return _handle_export_bindings(args, contract_service=contract_service, output=output, cwd=cwd)
    if sub == "import-approved":
        return _handle_import_approved(args, contract_service=contract_service, output=output, cwd=cwd)
    if sub == "imports":
        isub = getattr(args, "contract_imports_command", None)
        if isub == "check":
            return _handle_imports_check(args, contract_service=contract_service, output=output, cwd=cwd)
        output.error("Missing contract imports subcommand. Expected 'check'.")
        return int(ExitCode.INVALID_USAGE)

    output.error(
        "Missing contract subcommand. Expected 'inspect', 'list', 'show', 'drafts', 'export-bindings', 'import-approved', or 'imports'."
    )
    return int(ExitCode.INVALID_USAGE)


def _handle_inspect(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    file_path = _resolve_file(args.file_path, cwd)
    save_as: str | None = getattr(args, "save_as", None)
    overwrite = bool(getattr(args, "overwrite", False))
    contract = contract_service.inspect_file(file_path, format_hint=getattr(args, "fmt", None))

    saved_path: Path | None = None
    if save_as is not None:
        proj = resolve_project_path(
            getattr(args, "global_project_path", None),
            getattr(args, "sub_project_path", None),
            required=True,
            cwd=cwd,
        )
        assert proj is not None
        saved_path = contract_service.save_contract(
            proj, contract, name=save_as, overwrite=overwrite
        )

    if output.json_mode:
        payload = serialize_contract(contract)
        payload["saved_as"] = save_as
        payload["advisory_only"] = True
        output.emit_json(payload)
    else:
        output.heading(f"OpenAPI Contract: {contract.title} ({contract.version})")
        output.field("Contract ID", contract.contract_id)
        output.field("OpenAPI Version", contract.openapi_version)
        output.field("Format", contract.source_format)
        output.field("Operations", len(contract.operations))
        output.field("Schemas", len(contract.schemas))
        output.field("Security Schemes", len(contract.security_schemes))
        output.field("Issues", len(contract.issues))
        output.field("SHA-256", contract.content_sha256())
        if saved_path is not None:
            output.field("Saved Artifact", save_as)
    return int(ExitCode.OK)


def _handle_list(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None
    items = contract_service.list_contracts(proj)
    if output.json_mode:
        output.emit_json(
            {"artifacts": [{"name": a.name, "size_bytes": a.size_bytes} for a in items]}
        )
    else:
        output.heading(f"Workspace Artifacts / Contracts ({len(items)})")
        for a in items:
            output.field(a.name, f"{a.size_bytes} bytes")
    return int(ExitCode.OK)


def _handle_show(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None
    contract = contract_service.load_contract(proj, args.contract_name)
    if output.json_mode:
        output.emit_json(serialize_contract(contract))
    else:
        output.heading(f"Contract: {args.contract_name}")
        output.field("Contract ID", contract.contract_id)
        output.field("OpenAPI Version", contract.openapi_version)
        output.field("Title / Version", f"{contract.title} ({contract.version})")
        output.field("SHA-256", contract.content_sha256())
        output.heading(f"Operations ({len(contract.operations)})")
        for op in contract.operations:
            output.field(op.operation_id, f"{op.method} {op.path}")
        output.heading(f"Issues ({len(contract.issues)})")
        for iss in contract.issues:
            output.field(iss.code, f"[{iss.severity.value}] {iss.message}")
    return int(ExitCode.OK)


def _handle_drafts_generate(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None
    save_as = getattr(args, "save_as", None) or f"{args.contract_name}_drafts"
    max_per_op = getattr(args, "max_drafts_per_op", None)
    max_total = getattr(args, "max_total", None)
    limits = None
    if max_per_op is not None or max_total is not None:
        base = DraftGenerationLimits()
        limits = DraftGenerationLimits(
            max_drafts_per_operation=max_per_op if max_per_op is not None else base.max_drafts_per_operation,
            max_total_drafts=max_total if max_total is not None else base.max_total_drafts,
        )

    res, _saved = contract_service.generate_and_save_drafts(
        proj,
        args.contract_name,
        draft_set_name=save_as,
        limits=limits,
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    if output.json_mode:
        payload = res.to_dict()
        payload["saved_as"] = save_as
        output.emit_json(payload)
    else:
        output.heading(f"Drafts Generated: {save_as} (pending_approval)")
        output.field("Contract ID", res.contract_id)
        output.field("Payload Drafts", len(res.payload_drafts))
        output.field("Assertion Drafts", len(res.assertion_drafts))
        output.field("Binding Templates", len(res.binding_templates))
        output.field("Truncated", res.truncated)
        output.status_line("info", "All drafts are advisory and pending explicit human approval.")
    return int(ExitCode.OK)


def _handle_drafts_show(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None
    ds = contract_service.load_draft_set(proj, args.draft_set_name)
    if output.json_mode:
        output.emit_json(ds)
    else:
        output.heading(f"Draft Set: {args.draft_set_name} (advisory_only={ds.get('advisory_only')})")
        output.field("Contract ID", ds.get("contract_id"))
        output.field("Contract SHA-256", ds.get("contract_sha256"))
        output.field("Payload Drafts", len(ds.get("payload_drafts", [])))
        output.field("Assertion Drafts", len(ds.get("assertion_drafts", [])))
        output.field("Binding Templates", len(ds.get("binding_templates", [])))
        for p in ds.get("payload_drafts", [])[:20]:
            output.field(p["draft_id"], f"[{p['category']} | {p['approval_status']}] {p['constraint']}")
        for a in ds.get("assertion_drafts", [])[:20]:
            output.field(a["draft_id"], f"[{a['assertion_kind']} | {a['approval_status']}] {a['description']}")
        for w in ds.get("warnings", []):
            output.status_line("warn", w)
    return int(ExitCode.OK)


def _handle_drafts_review(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None

    export_path = getattr(args, "export_template", None)
    if export_path is not None:
        target = _resolve_file(export_path, cwd)
        tmpl = contract_service.export_review_template(
            proj,
            args.draft_set_name,
            output_path=target,
            overwrite=bool(getattr(args, "overwrite", False)),
        )
        if output.json_mode:
            output.emit_json(tmpl)
        else:
            output.heading(f"Review Template Exported: {target.name}")
            output.field("Draft Set", args.draft_set_name)
            output.field("Unresolved Entries", len(tmpl["decisions"]))
            output.status_line("info", "Replace every 'unresolved' decision with explicit 'approve' or 'reject'.")
        return int(ExitCode.OK)

    reviewer = getattr(args, "reviewer", None)
    decisions_file = getattr(args, "decisions_file", None)
    confirm = bool(getattr(args, "confirm", False))
    if not confirm:
        raise CLIError(
            "Recording contract draft review requires explicit --confirm.",
            ExitCode.INVALID_USAGE,
            hint="Inspect drafts, review every decision, then rerun with --confirm.",
        )
    if not reviewer or not decisions_file:
        raise CLIError(
            "Expected either --export-template <json> or both --reviewer <id> and --decisions-file <json>.",
            ExitCode.INVALID_USAGE,
        )

    dpath = _resolve_file(decisions_file, cwd)
    if not dpath.is_file():
        raise CLIError(f"Decisions file not found: {dpath.name!r}.", ExitCode.NOT_FOUND)
    try:
        raw_obj = json.loads(dpath.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CLIError(f"Invalid decisions JSON file: {exc}", ExitCode.INVALID_USAGE) from exc
    decisions = raw_obj.get("decisions") if isinstance(raw_obj, dict) else raw_obj

    ds = contract_service.load_draft_set(proj, args.draft_set_name)
    contract_name = _find_matching_contract_name(
        contract_service, proj, ds, getattr(args, "contract_name", None)
    )
    review_name = getattr(args, "save_as", None) or f"{args.draft_set_name}_review"

    record, _saved = contract_service.record_review(
        proj,
        contract_name,
        args.draft_set_name,
        review_name=review_name,
        reviewer_id=reviewer,
        decisions=decisions,
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    if output.json_mode:
        payload = serialize_review_record(record)
        payload["saved_as"] = review_name
        output.emit_json(payload)
    else:
        output.heading(f"Contract Draft Review Saved: {review_name}")
        output.field("Reviewer (Attribution Only)", record.reviewer_id)
        output.field("Approved", len(record.approved_draft_ids()))
        output.field("Rejected", len(record.rejected_draft_ids()))
        output.field("Review SHA-256", record.content_sha256())
    return int(ExitCode.OK)


def _handle_export_bindings(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None

    ds = contract_service.load_draft_set(proj, args.draft_set_name)
    contract_name = _find_matching_contract_name(
        contract_service, proj, ds, getattr(args, "contract_name", None)
    )
    review = contract_service.load_review(
        proj,
        args.review_name,
        verify_against_contract=contract_name,
        verify_against_draft_set=args.draft_set_name,
    )
    approved_set = set(review.approved_draft_ids())
    approved_payloads = [p for p in ds.get("payload_drafts", []) if p.get("draft_id") in approved_set]
    approved_assertions = [a for a in ds.get("assertion_drafts", []) if a.get("draft_id") in approved_set]

    out_path = _resolve_file(args.out_path, cwd)
    export_payload = {
        "schema_version": "1.0",
        "advisory_only": True,
        "auto_imported": False,
        "contract_id": review.contract_id,
        "contract_sha256": review.contract_sha256,
        "draft_set_name": args.draft_set_name,
        "draft_set_sha256": review.draft_set_sha256,
        "review_id": review.review_id,
        "review_sha256": review.content_sha256(),
        "reviewer_id": review.reviewer_id,
        "approved_payload_drafts": approved_payloads,
        "approved_assertion_drafts": approved_assertions,
        "binding_templates": list(ds.get("binding_templates", [])),
    }
    contract_service.write_approved_export(
        out_path, export_payload, overwrite=bool(getattr(args, "overwrite", False))
    )

    if output.json_mode:
        output.emit_json(
            {
                "status": "exported",
                "output_file": out_path.name,
                "approved_payloads": len(approved_payloads),
                "approved_assertions": len(approved_assertions),
                "auto_imported": False,
            }
        )
    else:
        output.heading(f"Approved Drafts Exported: {out_path.name}")
        output.field("Approved Payload Drafts", len(approved_payloads))
        output.field("Approved Assertion Drafts", len(approved_assertions))
        output.status_line("info", "Not auto-imported into bindings/. Review and import manually.")
    return int(ExitCode.OK)


def _handle_import_approved(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    if not bool(getattr(args, "confirm", False)):
        raise CLIError(
            "Importing approved contract drafts requires explicit --confirm.",
            ExitCode.INVALID_USAGE,
            hint="Verify the review record and contract, then rerun with --confirm.",
        )
    reviewer = getattr(args, "reviewer", None)
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise CLIError(
            "--reviewer must be a non-empty attribution identifier.",
            ExitCode.INVALID_USAGE,
        )

    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None

    ds = contract_service.load_draft_set(proj, args.draft_set_name)
    contract_name = _find_matching_contract_name(
        contract_service, proj, ds, getattr(args, "contract_name", None)
    )
    import_name = getattr(args, "save_as", None) or f"{args.draft_set_name}_import"

    bundle, _saved = contract_service.import_approved_drafts(
        proj,
        contract_name,
        args.draft_set_name,
        review_name=args.review_name,
        importer_id=reviewer.strip(),
        import_name=import_name,
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    if output.json_mode:
        payload = serialize_import_bundle(bundle)
        payload["saved_as"] = import_name
        output.emit_json(payload)
    else:
        output.heading(f"Approved Import Bundle Saved: {import_name}")
        output.field("Import ID", bundle.import_id)
        output.field("Contract ID", bundle.contract_id)
        output.field("Contract SHA-256", bundle.contract_sha256)
        output.field("Review ID", bundle.review_id)
        output.field("Review SHA-256", bundle.review_sha256)
        output.field("Reviewer / Importer", f"{bundle.reviewer_id} / {bundle.importer_id}")
        output.field("Approved Payload Drafts", len(bundle.approved_payload_drafts))
        output.field("Approved Assertion Drafts", len(bundle.approved_assertion_drafts))
        output.field("Bundle SHA-256", bundle.content_sha256())
        output.status_line(
            "info",
            "Non-executable intermediate bundle saved in artifacts/. requirements/ and bindings/ untouched.",
        )
    return int(ExitCode.OK)


def _handle_imports_check(
    args: argparse.Namespace,
    *,
    contract_service: ContractService,
    output: OutputWriter,
    cwd: Path | None,
) -> int:
    proj = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert proj is not None

    result = contract_service.check_import_staleness(
        proj,
        args.import_name,
        contract_name=getattr(args, "contract_name", None),
    )
    if output.json_mode:
        output.emit_json(result.to_dict())
    else:
        output.heading(f"Import Bundle Staleness Check: {result.import_name}")
        output.field("Status", result.status.value.upper())
        if result.import_id:
            output.field("Import ID", result.import_id)
        if result.contract_name:
            output.field("Contract", result.contract_name)
        if result.contract_id:
            output.field("Contract ID", result.contract_id)
        if result.recorded_contract_sha256:
            output.field("Recorded SHA-256", result.recorded_contract_sha256)
        if result.current_contract_sha256:
            output.field("Current SHA-256", result.current_contract_sha256)
        level = "ok" if result.status is ContractImportStalenessStatus.CURRENT else "warn"
        output.status_line(level, result.message)
        if result.recommended_action:
            output.status_line("info", f"Next action: {result.recommended_action}")
    return int(ExitCode.OK)
