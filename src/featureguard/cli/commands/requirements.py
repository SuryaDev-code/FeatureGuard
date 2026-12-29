"""Handlers for `featureguard requirements` commands (M8.4)."""

import argparse
from collections.abc import Callable
import json
from pathlib import Path
import sys
from typing import Any, TextIO

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.guidance import GuidanceStep, serialize_guidance
from featureguard.cli.output import OutputWriter
from featureguard.services import ProjectService, RequirementReviewService

_SOURCE_SUFFIX = "_source"


def _read_requirements_text(
    file_path: str | None,
    *,
    stdin: TextIO,
    output: OutputWriter,
) -> str:
    if file_path is not None:
        raw_path = Path(file_path)
        if not raw_path.exists() or not raw_path.is_file():
            raise CLIError(f"Requirements file not found: {file_path}", ExitCode.INVALID_USAGE)
        try:
            text = raw_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise CLIError(
                f"Requirements file must be valid UTF-8: {file_path}",
                ExitCode.INVALID_USAGE,
            ) from exc
        if not text.strip():
            raise CLIError("Requirements file is empty.", ExitCode.INVALID_USAGE)
        return text

    if not output.json_mode:
        output.line("Enter requirement text (end with EOF / Ctrl+Z then Enter on Windows):")
    text = stdin.read()
    if not text or not text.strip():
        raise CLIError("Requirement text cannot be empty.", ExitCode.INVALID_USAGE)
    return text


def handle_requirements_analyze(
    args: argparse.Namespace,
    *,
    project_service: ProjectService,
    requirement_service: RequirementReviewService,
    output: OutputWriter,
    provider_factory: Callable[[], Any] | None = None,
    stdin: TextIO | None = None,
    cwd: Path | None = None,
) -> int:
    """Analyze natural-language requirements and persist ExpectedBehaviourSpec."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    in_stream = stdin if stdin is not None else sys.stdin
    original_text = _read_requirements_text(
        getattr(args, "file_path", None),
        stdin=in_stream,
        output=output,
    )

    model_override = getattr(args, "model", None)
    provider = (
        provider_factory()
        if provider_factory is not None
        else project_service.build_local_provider(project_path, model=model_override)
    )
    if provider_factory is None:
        resolved = project_service.open_project(project_path).resolved_config
        active_model = model_override or resolved.model
        output.stderr_line(
            f"[INFO] Waiting for local model '{active_model}' (timeout {resolved.ollama_timeout_s:g}s)..."
        )

    spec_name = getattr(args, "spec_name", "spec") or "spec"
    spec_id = getattr(args, "spec_id", None)
    overwrite = bool(getattr(args, "overwrite", False))

    result = requirement_service.analyze_requirements(
        project_path,
        original_text,
        provider,
        spec_name=spec_name,
        spec_id=spec_id,
        overwrite=overwrite,
    )

    if result.clarification_needed:
        amb_count = sum(len(req.ambiguities) for req in result.spec.requirements)
        analyze_steps = [
            GuidanceStep(
                priority="attention",
                message=f"{amb_count} clarification(s) require human review.",
                command=f"featureguard requirements review {result.spec_name} --export-template clarifications.json",
                reason="Resolve open ambiguities before modeling.",
            )
        ]
    else:
        analyze_steps = [
            GuidanceStep(
                priority="info",
                message="No pending clarifications; generate a StateFlow model next.",
                command=f"featureguard model generate {result.spec_name} --ai",
            )
        ]

    if output.json_mode:
        meta_dict = None
        if result.metadata is not None:
            meta_dict = {
                "prompt_version": result.metadata.prompt_version,
                "schema_version": result.metadata.schema_version,
                "providers": list(result.metadata.providers),
                "models": list(result.metadata.models),
                "repair_attempts_used": result.metadata.repair_attempts_used,
                "section_count": result.metadata.section_count,
                "validated": result.metadata.validated,
            }
        output.emit_json(
            {
                "spec_name": result.spec_name,
                "spec_id": result.spec.spec_id,
                "original_text_sha256": result.spec.original_text_sha256,
                "normalized_text_sha256": result.spec.normalized_text_sha256,
                "requirement_count": len(result.spec.requirements),
                "clarification_needed": result.clarification_needed,
                "unresolved_requirement_ids": list(result.unresolved_requirement_ids),
                "metadata": meta_dict,
                "next_steps": serialize_guidance(analyze_steps),
            }
        )
    else:
        output.heading("Requirements Analyzed")
        output.status_line("ok", f"Saved specification '{result.spec_name}' ({result.spec.spec_id}).")
        output.field("Specification ID", result.spec.spec_id)
        output.field("Requirements Extracted", len(result.spec.requirements))
        output.field("Original Text SHA-256", result.spec.original_text_sha256)
        if result.metadata is not None:
            output.field("Prompt Version", result.metadata.prompt_version)
            output.field("Schema Version", result.metadata.schema_version)
            output.field("Models", ", ".join(result.metadata.models) or "unknown")
        if result.clarification_needed:
            output.heading("Unresolved Ambiguities")
            for req in result.spec.requirements:
                for flag in req.ambiguities:
                    output.status_line(
                        "warn",
                        f"{req.requirement_id} [{flag.code}]: {flag.question_for_user}",
                    )
        else:
            output.status_line("ok", "All extracted requirements are clear.")
        output.emit_guidance(analyze_steps)

    return int(ExitCode.OK)


def handle_requirements_list(
    args: argparse.Namespace,
    *,
    requirement_service: RequirementReviewService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """List persisted requirement specifications and clarification status."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    artifacts = requirement_service.list_specs(project_path)
    entries: list[dict[str, Any]] = []
    for item in artifacts:
        if item.name.endswith(_SOURCE_SUFFIX):
            continue
        try:
            spec = requirement_service.load_spec(project_path, item.name)
            unresolved = [
                r.requirement_id
                for r in spec.requirements
                if r.status.value != "clear" or bool(r.ambiguities)
            ]
            entries.append(
                {
                    "spec_name": item.name,
                    "spec_id": spec.spec_id,
                    "original_text_sha256": spec.original_text_sha256,
                    "requirement_count": len(spec.requirements),
                    "clarification_needed": bool(unresolved),
                    "clarifications_applied": len(spec.clarifications_applied),
                    "valid": True,
                }
            )
        except Exception as exc:
            entries.append(
                {
                    "spec_name": item.name,
                    "spec_id": None,
                    "original_text_sha256": None,
                    "requirement_count": 0,
                    "clarification_needed": None,
                    "clarifications_applied": 0,
                    "valid": False,
                    "error": str(exc),
                }
            )

    if output.json_mode:
        output.emit_json({"specifications": entries})
    else:
        output.heading("Saved Requirement Specifications")
        if not entries:
            output.status_line("info", "No requirement specifications found.")
        for entry in entries:
            if not entry["valid"]:
                output.status_line("fail", f"{entry['spec_name']}: invalid ({entry['error']})")
                continue
            clar_label = "needs_clarification" if entry["clarification_needed"] else "clear"
            output.status_line(
                "warn" if entry["clarification_needed"] else "ok",
                f"{entry['spec_name']} ({entry['spec_id']}) - "
                f"reqs={entry['requirement_count']}, status={clar_label}, "
                f"clarifications={entry['clarifications_applied']}, "
                f"sha256={entry['original_text_sha256'][:12]}...",
            )

    return int(ExitCode.OK)


def _format_claim(claim: Any) -> dict[str, Any]:
    span_dict = None
    if claim.source_span is not None:
        span_dict = {
            "line_start": claim.source_span.line_start,
            "line_end": claim.source_span.line_end,
            "excerpt": claim.source_span.excerpt,
        }
    return {
        "text": claim.text,
        "provenance": claim.provenance.value,
        "clarification_id": claim.clarification_id,
        "source_span": span_dict,
    }


def handle_requirements_show(
    args: argparse.Namespace,
    *,
    requirement_service: RequirementReviewService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Display detailed requirements, provenance, invariants, and clarifications."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    spec_name: str = args.spec_name
    spec = requirement_service.load_spec(project_path, spec_name)

    if output.json_mode:
        output.emit_json(
            {
                "spec_name": spec_name,
                "spec_id": spec.spec_id,
                "original_text_sha256": spec.original_text_sha256,
                "normalized_text_sha256": spec.normalized_text_sha256,
                "requirements": [
                    {
                        "requirement_id": req.requirement_id,
                        "title": req.title,
                        "status": req.status.value,
                        "actor": _format_claim(req.actor) if req.actor is not None else None,
                        "preconditions": [_format_claim(c) for c in req.preconditions],
                        "action": _format_claim(req.action),
                        "expected_outcomes": [_format_claim(c) for c in req.expected_outcomes],
                        "constraints": [_format_claim(c) for c in req.constraints],
                        "invariants": [
                            {
                                "invariant_id": inv.invariant_id,
                                "description": inv.description,
                                "provenance": inv.provenance.value,
                                "evaluability": inv.evaluability.value,
                                "structured_condition": inv.structured_condition,
                            }
                            for inv in req.invariants
                        ],
                        "ambiguities": [
                            {
                                "code": flag.code,
                                "message": flag.message,
                                "question_for_user": flag.question_for_user,
                            }
                            for flag in req.ambiguities
                        ],
                    }
                    for req in spec.requirements
                ],
                "global_invariants": [
                    {
                        "invariant_id": inv.invariant_id,
                        "description": inv.description,
                        "provenance": inv.provenance.value,
                        "evaluability": inv.evaluability.value,
                        "structured_condition": inv.structured_condition,
                    }
                    for inv in spec.global_invariants
                ],
                "clarifications_applied": [
                    {
                        "clarification_id": clr.clarification_id,
                        "requirement_id": clr.requirement_id,
                        "question": clr.question,
                        "answer": clr.answer,
                        "answered_at": clr.answered_at.isoformat(),
                    }
                    for clr in spec.clarifications_applied
                ],
            }
        )
    else:
        output.heading(f"Specification: {spec.spec_id} ({spec_name})")
        output.field("Original SHA-256", spec.original_text_sha256)
        output.field("Normalized SHA-256", spec.normalized_text_sha256)
        for req in spec.requirements:
            output.heading(f"{req.requirement_id}: {req.title} [{req.status.value}]")
            if req.actor is not None:
                output.field("Actor", f"[{req.actor.provenance.value.upper()}] {req.actor.text}")
            output.field("Action", f"[{req.action.provenance.value.upper()}] {req.action.text}")
            for idx, pre in enumerate(req.preconditions):
                output.field(f"Precondition[{idx}]", f"[{pre.provenance.value.upper()}] {pre.text}")
            for idx, out_c in enumerate(req.expected_outcomes):
                output.field(f"Outcome[{idx}]", f"[{out_c.provenance.value.upper()}] {out_c.text}")
            for idx, con in enumerate(req.constraints):
                output.field(f"Constraint[{idx}]", f"[{con.provenance.value.upper()}] {con.text}")
            for inv in req.invariants:
                cond = f" ({inv.structured_condition})" if inv.structured_condition else ""
                output.field(
                    f"Invariant {inv.invariant_id}",
                    f"[{inv.provenance.value.upper()} | {inv.evaluability.value}] {inv.description}{cond}",
                )
            for flag in req.ambiguities:
                output.status_line("warn", f"Ambiguity {flag.code}: {flag.question_for_user}")
        if spec.global_invariants:
            output.heading("Global Invariants")
            for inv in spec.global_invariants:
                cond = f" ({inv.structured_condition})" if inv.structured_condition else ""
                output.field(
                    inv.invariant_id,
                    f"[{inv.provenance.value.upper()} | {inv.evaluability.value}] {inv.description}{cond}",
                )
        if spec.clarifications_applied:
            output.heading("Clarifications Applied")
            for clr in spec.clarifications_applied:
                output.field(
                    f"{clr.clarification_id} ({clr.requirement_id})",
                    f"Q: {clr.question} -> A: {clr.answer}",
                )

    return int(ExitCode.OK)


def handle_requirements_review(
    args: argparse.Namespace,
    *,
    requirement_service: RequirementReviewService,
    output: OutputWriter,
    stdin: TextIO | None = None,
    cwd: Path | None = None,
) -> int:
    """Inspect open ambiguities and apply user clarifications via RequirementReviewService."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    spec_name: str = args.spec_name
    export_template = getattr(args, "export_template", None)
    answer_file = getattr(args, "answer_file", None)
    overwrite = bool(getattr(args, "overwrite", False))

    if export_template is not None and answer_file is not None:
        raise CLIError(
            "--export-template cannot be combined with --answer-file.",
            ExitCode.INVALID_USAGE,
        )

    if export_template is not None:
        raw_out = Path(export_template)
        out_path = raw_out if (raw_out.is_absolute() or cwd is None) else (cwd / raw_out)
        result = requirement_service.export_clarification_template(
            project_path,
            out_path,
            spec_name=spec_name,
            overwrite=overwrite,
        )
        if not result["exported"]:
            if output.json_mode:
                output.emit_json(
                    {
                        "status": "no_pending_ambiguities",
                        "spec_name": spec_name,
                        "ambiguity_count": 0,
                        "exported": False,
                    }
                )
            else:
                output.heading("Clarification Template")
                output.status_line(
                    "info",
                    f"No pending ambiguities in specification '{spec_name}'. No template file created.",
                )
            return int(ExitCode.OK)

        if output.json_mode:
            output.emit_json({"status": "exported", **result})
        else:
            output.heading("Clarification Template Exported")
            output.status_line(
                "ok",
                f"Wrote {result['ambiguity_count']} pending clarification item(s) for '{spec_name}' to {result['output_path']}.",
            )
            output.status_line(
                "info",
                "Fill in 'answer' fields and set 'resolved': true, then submit with: "
                f"featureguard requirements review {spec_name} --answer-file {result['output_path']}",
            )
        return int(ExitCode.OK)

    ambiguities = requirement_service.list_open_ambiguities(project_path, spec_name=spec_name)
    if not ambiguities:
        if output.json_mode:
            output.emit_json(
                {
                    "spec_name": spec_name,
                    "clarification_needed": False,
                    "applied_count": 0,
                }
            )
        else:
            output.status_line("ok", f"No open ambiguities in '{spec_name}'.")
        return int(ExitCode.OK)

    items: list[dict[str, Any]]
    if answer_file is not None:
        raw_path = Path(answer_file)
        if not raw_path.exists() or not raw_path.is_file():
            raise CLIError(
                f"Clarification answer file not found: {answer_file}",
                ExitCode.INVALID_USAGE,
                hint="Check the path or generate a template with 'featureguard requirements review --export-template clarifications.json'.",
            )
        try:
            loaded = json.loads(raw_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CLIError(
                f"Invalid clarification JSON file: {exc}",
                ExitCode.INVALID_USAGE,
                hint="Check UTF-8 encoding and JSON syntax, or regenerate the template with '--export-template'.",
            ) from exc
        if not isinstance(loaded, list):
            raise CLIError(
                "Clarification answer file must contain a JSON array.",
                ExitCode.INVALID_USAGE,
                hint="Generate a valid array template with 'featureguard requirements review --export-template clarifications.json'.",
            )
        items = loaded
    else:
        if output.json_mode:
            raise CLIError(
                "--answer-file is required when running `requirements review` with --json.",
                ExitCode.INVALID_USAGE,
                hint="Export a template with '--export-template clarifications.json', fill in answers, and pass '--answer-file clarifications.json'.",
            )
        in_stream = stdin if stdin is not None else sys.stdin
        items = []
        output.heading(f"Open Ambiguities in {spec_name}")
        for idx, amb in enumerate(ambiguities, start=1):
            output.line(f"[{idx}] {amb['requirement_id']} ({amb['code']}): {amb['question_for_user']}")
            output.line("    Enter clarification answer (or leave blank to skip):")
            answer = in_stream.readline()
            if not answer or not answer.strip():
                continue
            output.line(
                "    Target field [expected_outcomes/constraints/preconditions/actor/action] "
                "(default: expected_outcomes):"
            )
            field_raw = in_stream.readline().strip() or "expected_outcomes"
            items.append(
                {
                    "clarification_id": f"CLR-{idx:03d}",
                    "requirement_id": amb["requirement_id"],
                    "question": amb["question_for_user"],
                    "answer": answer.strip(),
                    "target_field": field_raw,
                }
            )
        if not items:
            raise CLIError("No clarification answers were provided.", ExitCode.INVALID_USAGE)

    out_spec_name = getattr(args, "output_spec_name", None) or spec_name
    overwrite = bool(getattr(args, "overwrite", False))
    updated = requirement_service.apply_clarification_dicts(
        project_path,
        items,
        spec_name=spec_name,
        output_spec_name=out_spec_name,
        overwrite=overwrite,
    )

    if updated.clarification_needed:
        review_steps = [
            GuidanceStep(
                priority="attention",
                message=(
                    f"{len(updated.unresolved_requirement_ids)} requirement(s) still have "
                    "unresolved clarifications."
                ),
                command=f"featureguard requirements show {updated.spec_name}",
            )
        ]
    else:
        review_steps = [
            GuidanceStep(
                priority="info",
                message="Clarifications applied and no open ambiguities remain.",
                command=f"featureguard model generate {updated.spec_name} --ai",
            )
        ]

    if output.json_mode:
        output.emit_json(
            {
                "spec_name": updated.spec_name,
                "spec_id": updated.spec.spec_id,
                "clarification_needed": updated.clarification_needed,
                "unresolved_requirement_ids": list(updated.unresolved_requirement_ids),
                "clarifications_applied": len(updated.spec.clarifications_applied),
                "next_steps": serialize_guidance(review_steps),
            }
        )
    else:
        output.heading("Clarifications Applied")
        output.status_line("ok", f"Updated specification saved as '{updated.spec_name}'.")
        output.field("Clarifications Applied", len(updated.spec.clarifications_applied))
        output.field("Clarification Needed", updated.clarification_needed)
        output.emit_guidance(review_steps)

    return int(ExitCode.OK)
