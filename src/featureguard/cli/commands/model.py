"""Handlers for `featureguard model` commands (M8.4)."""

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
from featureguard.services import ModelReviewService, ProjectService


def handle_model_generate(
    args: argparse.Namespace,
    *,
    project_service: ProjectService,
    model_service: ModelReviewService,
    output: OutputWriter,
    provider_factory: Callable[[], Any] | None = None,
    cwd: Path | None = None,
) -> int:
    """Generate either a deterministic StateModel skeleton or an AI-enriched candidate."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    spec_name: str = args.spec_name
    use_ai = bool(getattr(args, "ai", False))

    if not use_ai:
        build_res = model_service.build_deterministic_model(project_path, spec_name=spec_name)
        if build_res.is_structurally_valid:
            det_steps = [
                GuidanceStep(
                    priority="info",
                    message="Deterministic StateModel skeleton built.",
                    command=f"featureguard model generate {spec_name} --ai",
                    reason="Run AI enrichment to propose typed conditions/mutations, or author ActionBindings.",
                )
            ]
        else:
            det_steps = [
                GuidanceStep(
                    priority="attention",
                    message="Deterministic StateModel has structural or non-authoritative claim issues.",
                    command=f"featureguard requirements show {spec_name}",
                )
            ]
        if output.json_mode:
            output.emit_json(
                {
                    "mode": "deterministic",
                    "spec_name": spec_name,
                    "model_id": build_res.model.model_id if build_res.model is not None else None,
                    "is_structurally_valid": build_res.is_structurally_valid,
                    "is_fully_authoritative": build_res.is_fully_authoritative,
                    "entity_count": len(build_res.model.entities) if build_res.model else 0,
                    "transition_count": len(build_res.model.transitions) if build_res.model else 0,
                    "invariant_count": len(build_res.model.invariants) if build_res.model else 0,
                    "build_issues": [
                        {
                            "code": issue.code,
                            "severity": issue.severity.value,
                            "requirement_id": issue.requirement_id,
                            "claim_ref": issue.claim_ref,
                            "message": issue.message,
                        }
                        for issue in build_res.build_issues
                    ],
                    "next_steps": serialize_guidance(det_steps),
                }
            )
        else:
            output.heading("Deterministic Model (Non-AI)")
            output.status_line("ok", f"Built deterministic StateModel from '{spec_name}'.")
            if build_res.model is not None:
                output.field("Model ID", build_res.model.model_id)
                output.field("Entities", len(build_res.model.entities))
                output.field("Transitions", len(build_res.model.transitions))
                output.field("Invariants", len(build_res.model.invariants))
            output.field("Structurally Valid", build_res.is_structurally_valid)
            output.field("Fully Authoritative", build_res.is_fully_authoritative)
            if build_res.build_issues:
                output.heading("Model Building Issues / Non-Authoritative Claims")
                for issue in build_res.build_issues:
                    output.status_line(
                        "warn" if issue.severity.value != "error" else "fail",
                        f"[{issue.code}] {issue.requirement_id or ''}: {issue.message}",
                    )
            output.emit_guidance(det_steps)
        return int(ExitCode.OK)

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
    candidate_name = getattr(args, "candidate_name", "candidate_model") or "candidate_model"
    overwrite = bool(getattr(args, "overwrite", False))

    cand_res = model_service.enrich_model(
        project_path,
        provider,
        spec_name=spec_name,
        candidate_name=candidate_name,
        overwrite=overwrite,
    )
    enr = cand_res.result

    if enr.lifecycle_state.value == "invalidated":
        cand_steps = [
            GuidanceStep(
                priority="attention",
                message=(
                    f"Candidate '{cand_res.candidate_name}' is invalidated "
                    "and cannot be approved or verified."
                ),
                command=f"featureguard model inspect {cand_res.candidate_name}",
            ),
            GuidanceStep(
                priority="info",
                message="Review the diagnostics and generate a new candidate model.",
                command=f"featureguard model generate {spec_name} --ai --overwrite",
            ),
        ]
    else:
        cand_steps = [
            GuidanceStep(
                priority="attention",
                message=(
                    f"Candidate '{cand_res.candidate_name}' is unapproved "
                    f"(lifecycle={enr.lifecycle_state.value}) and cannot be verified yet."
                ),
                command=f"featureguard model inspect {cand_res.candidate_name}",
            ),
            GuidanceStep(
                priority="info",
                message="Export an assessment template for explicit human review.",
                command=f"featureguard model approve {cand_res.candidate_name} --export-template assessments.json",
            ),
        ]

    if output.json_mode:
        output.emit_json(
            {
                "mode": "ai_enriched",
                "candidate_name": cand_res.candidate_name,
                "candidate_id": enr.candidate_id,
                "candidate_version": enr.candidate_version,
                "lifecycle_state": enr.lifecycle_state.value,
                "approved": False,
                "is_structurally_valid": (
                    cand_res.validation.is_valid if cand_res.validation is not None else False
                ),
                "gaps": [
                    {
                        "requirement_id": g.requirement_id,
                        "claim_ref": g.claim_ref,
                        "code": g.code,
                        "reason": g.reason,
                    }
                    for g in enr.gaps
                ],
                "diagnostics": list(enr.diagnostics),
                "next_steps": serialize_guidance(cand_steps),
            }
        )
    else:
        output.heading("AI-Enriched Candidate Model (UNAPPROVED)")
        output.status_line(
            "warn",
            f"Saved unapproved AI candidate '{cand_res.candidate_name}' "
            f"(lifecycle={enr.lifecycle_state.value}). Explicit human approval is required.",
        )
        output.field("Candidate ID", enr.candidate_id)
        output.field("Candidate Version", enr.candidate_version)
        output.field("Lifecycle State", enr.lifecycle_state.value)
        if cand_res.validation is not None:
            output.field("Structurally Valid", cand_res.validation.is_valid)
        if enr.gaps:
            output.heading("Unsupported / Unmapped Claims (Gaps)")
            for gap in enr.gaps:
                output.status_line("warn", f"{gap.requirement_id} ({gap.claim_ref}): {gap.reason}")
        if enr.diagnostics:
            output.heading("Enrichment Diagnostics")
            for diag in enr.diagnostics:
                output.status_line("warn", diag)
        output.emit_guidance(cand_steps)

    return int(ExitCode.OK)


def handle_model_inspect(
    args: argparse.Namespace,
    *,
    model_service: ModelReviewService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Inspect a persisted candidate StateModel, provenance, assessments, and approval state."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    candidate_name: str = args.candidate_name
    spec_name: str = getattr(args, "spec_name", "spec") or "spec"
    approval_name: str | None = getattr(args, "approval_name", None)

    enr = model_service.load_candidate(project_path, candidate_name)
    approval_status: dict[str, Any] = {"checked": False, "is_valid": False, "status": "none"}
    target_approval = approval_name or "approval"
    try:
        ver = model_service.verify_approval(
            project_path,
            candidate_name,
            target_approval,
            spec_name=spec_name,
        )
        approval_status = {
            "checked": True,
            "approval_name": target_approval,
            "is_valid": ver.is_valid,
            "status": ver.status.value,
            "diagnostic_code": ver.diagnostic_code,
            "message": ver.message,
        }
    except Exception:
        if approval_name is not None:
            raise

    model = enr.model
    if output.json_mode:
        output.emit_json(
            {
                "candidate_name": candidate_name,
                "candidate_id": enr.candidate_id,
                "candidate_version": enr.candidate_version,
                "parent_candidate_id": enr.parent_candidate_id,
                "lifecycle_state": enr.lifecycle_state.value,
                "approval": approval_status,
                "entities": (
                    [
                        {
                            "entity_id": e.entity_id,
                            "name": e.name,
                            "source_claims": [
                                f"{c.requirement_id}:{c.claim_ref} ({c.provenance.value})"
                                for c in e.source_claims
                            ],
                        }
                        for e in model.entities
                    ]
                    if model is not None
                    else []
                ),
                "variables": (
                    [
                        {
                            "var_id": v.var_id,
                            "entity_name": v.entity_name,
                            "name": v.name,
                            "var_type": v.var_type.value,
                        }
                        for v in model.variables
                    ]
                    if model is not None
                    else []
                ),
                "transitions": (
                    [
                        {
                            "transition_id": t.transition_id,
                            "name": t.name,
                            "entity_name": t.entity_name,
                            "preconditions": [
                                f"{p.var_id} {p.operator.value} {p.expected_value}"
                                for p in t.preconditions
                            ],
                            "mutations": [
                                f"{m.var_id} {m.operation.value} {m.operand}"
                                for m in t.mutations
                            ],
                        }
                        for t in model.transitions
                    ]
                    if model is not None
                    else []
                ),
                "invariants": (
                    [
                        {
                            "invariant_id": inv.invariant_id,
                            "description": inv.description,
                        }
                        for inv in model.invariants
                    ]
                    if model is not None
                    else []
                ),
                "element_assessments": [
                    {
                        "element_kind": a.element_kind,
                        "element_id": a.element_id,
                        "proposal_origin": a.proposal_origin.value,
                        "semantic_support": a.semantic_support.value,
                        "support_explanation": a.support_explanation,
                    }
                    for a in enr.element_assessments
                ],
                "diagnostics": list(enr.diagnostics),
            }
        )
    else:
        output.heading(f"Candidate: {enr.candidate_id} ({candidate_name})")
        output.field("Candidate Version", enr.candidate_version)
        output.field("Parent Candidate", enr.parent_candidate_id or "(none)")
        output.field("Lifecycle", enr.lifecycle_state.value)
        output.field(
            "Approval State",
            f"{approval_status['status']} (valid={approval_status['is_valid']})",
        )

        if model is not None:
            output.heading("Entities")
            for e in model.entities:
                output.field(e.entity_id, e.name)
            output.heading("State Variables")
            for v in model.variables:
                output.field(v.var_id, f"{v.entity_name}.{v.name} ({v.var_type.value})")
            output.heading("Transitions")
            for t in model.transitions:
                output.line(f"  {t.transition_id}: {t.name} (entity={t.entity_name})")
                for p in t.preconditions:
                    output.line(f"    Precondition: {p.var_id} {p.operator.value} {p.expected_value!r}")
                for m in t.mutations:
                    output.line(f"    Mutation: {m.var_id} {m.operation.value} {m.operand!r}")
            if model.invariants:
                output.heading("Invariants")
                for inv in model.invariants:
                    output.field(inv.invariant_id, inv.description)

        output.heading("Semantic Support Assessments")
        for a in enr.element_assessments:
            level = "ok" if a.semantic_support.value == "human_confirmed_supported" else "warn"
            output.status_line(
                level,
                f"{a.element_kind}:{a.element_id} | origin={a.proposal_origin.value} | "
                f"support={a.semantic_support.value}",
            )

        if enr.diagnostics:
            output.heading("Validation / Enrichment Issues")
            for diag in enr.diagnostics:
                output.status_line("warn", diag)

    return int(ExitCode.OK)


def handle_model_approve(
    args: argparse.Namespace,
    *,
    model_service: ModelReviewService,
    output: OutputWriter,
    stdin: TextIO | None = None,
    cwd: Path | None = None,
) -> int:
    """Explicitly review every element assessment and create a ModelApprovalRecord."""
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    candidate_name: str = args.candidate_name
    overwrite = bool(getattr(args, "overwrite", False))
    export_template: str | None = getattr(args, "export_template", None)

    if export_template is not None:
        raw_out = Path(export_template)
        out_path = raw_out if (raw_out.is_absolute() or cwd is None) else (cwd / raw_out)
        result = model_service.export_assessment_template(
            project_path,
            candidate_name,
            out_path,
            overwrite=overwrite,
        )
        if output.json_mode:
            output.emit_json({"status": "exported", **result})
        else:
            output.heading("Assessment Template Exported")
            output.status_line(
                "ok",
                f"Wrote {result['element_count']} unresolved assessment(s) for '{candidate_name}' to {result['output_path']}.",
            )
            output.field("Candidate ID", result["candidate_id"])
            output.field("Candidate Version", result["candidate_version"])
            output.field("Initial Status", result["initial_status"])
            output.status_line(
                "info",
                "Review each element ('confirm'|'reject'|'unresolved') and submit with: "
                f"featureguard model approve {candidate_name} --reviewer <id> --assessments-file {result['output_path']}",
            )
        return int(ExitCode.OK)

    reviewer_id: str | None = getattr(args, "reviewer", None)
    if not isinstance(reviewer_id, str) or not reviewer_id.strip():
        raise CLIError(
            "--reviewer must be a non-empty identifier.",
            ExitCode.INVALID_USAGE,
            hint="Pass --reviewer <id> to record approval, or use --export-template <file> to export an unresolved template first.",
        )

    spec_name: str = getattr(args, "spec_name", "spec") or "spec"
    approval_name: str = getattr(args, "approval_name", "approval") or "approval"
    notes: str = getattr(args, "notes", "") or ""
    assessments_file: str | None = getattr(args, "assessments_file", None)

    enr = model_service.load_candidate(project_path, candidate_name)
    decisions: dict[str, object] = {}

    if assessments_file is not None:
        raw_path = Path(assessments_file)
        if not raw_path.exists() or not raw_path.is_file():
            raise CLIError(
                f"Assessments file not found: {assessments_file}",
                ExitCode.INVALID_USAGE,
                hint="Export a fresh template with 'featureguard model approve <candidate> --export-template assessments.json'.",
            )
        try:
            loaded = json.loads(raw_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CLIError(
                f"Invalid assessments JSON file: {exc}",
                ExitCode.INVALID_USAGE,
                hint="Check JSON syntax or regenerate the template with '--export-template'.",
            ) from exc
        if not isinstance(loaded, dict):
            raise CLIError(
                "Assessments file must be a JSON object mapping '<kind>:<id>' to 'confirm'|'reject'|'unresolved' "
                "or a structured assessment template.",
                ExitCode.INVALID_USAGE,
            )
        decisions = loaded
    else:
        if output.json_mode:
            raise CLIError(
                "--assessments-file is required when running `model approve` with --json.",
                ExitCode.INVALID_USAGE,
            )
        in_stream = stdin if stdin is not None else sys.stdin
        output.heading(f"Reviewing Candidate {enr.candidate_id} (v{enr.candidate_version})")
        for a in enr.element_assessments:
            key = f"{a.element_kind}:{a.element_id}"
            output.line(
                f"\nElement: {key}\n"
                f"  Proposal Origin: {a.proposal_origin.value}\n"
                f"  Current Support: {a.semantic_support.value}\n"
                f"  Explanation: {a.support_explanation or '(none)'}"
            )
            output.line("  Decision ([c]onfirm / [r]eject / [u]nresolved):")
            raw = in_stream.readline().strip().lower()
            choice_map = {
                "c": "confirm",
                "confirm": "confirm",
                "r": "reject",
                "reject": "reject",
                "u": "unresolved",
                "unresolved": "unresolved",
            }
            if raw not in choice_map:
                raise CLIError(
                    f"Explicit per-element decision required for {key}; got {raw!r}.",
                    ExitCode.INVALID_USAGE,
                )
            decisions[key] = choice_map[raw]

        output.line("\nConfirm final approval for this candidate? Type 'yes' to proceed:")
        confirm_line = in_stream.readline().strip().lower()
        if confirm_line != "yes":
            raise CLIError("Approval cancelled: explicit 'yes' confirmation not given.", ExitCode.INVALID_USAGE)

    approval_res = model_service.assess_candidate_elements(
        project_path,
        candidate_name,
        reviewer_id=reviewer_id.strip(),
        decisions=decisions,
        spec_name=spec_name,
        approval_name=approval_name,
        notes=notes,
        overwrite=overwrite,
    )

    is_fully_approved = bool(approval_res.verification.is_valid)
    if is_fully_approved:
        existing_bindings = model_service.find_bindings_for_candidate(project_path, candidate_name)
        approved_matches = [n for n, st in existing_bindings if st == "approved"]
        pending_matches = [n for n, st in existing_bindings if st == "pending_approval"]
        if approved_matches:
            bname = approved_matches[0]
            approve_steps = [
                GuidanceStep(
                    priority="info",
                    message=f"Candidate approved; approved bindings '{bname}' already exist.",
                    command=f"featureguard verify --candidate {candidate_name} --bindings {bname} --target <url>",
                )
            ]
        elif pending_matches:
            bname = pending_matches[0]
            approve_steps = [
                GuidanceStep(
                    priority="info",
                    message=(
                        f"Candidate approved; pending bindings '{bname}' already exist. "
                        "Approve and import them before running verify."
                    ),
                    command=f"featureguard bindings show {bname}",
                )
            ]
        else:
            approve_steps = [
                GuidanceStep(
                    priority="info",
                    message="Candidate approved; generate an ActionBinding template for its transitions next.",
                    command=f"featureguard bindings init --candidate {candidate_name} --out bindings.json",
                )
            ]
    else:
        approve_steps = [
            GuidanceStep(
                priority="blocked",
                message=(
                    f"Candidate approval is incomplete or invalid "
                    f"(status={approval_res.verification.status.value})."
                ),
                command=f"featureguard model inspect {candidate_name} --approval-name {approval_name}",
                reason="All elements must be confirmed by a human reviewer before verification.",
            )
        ]

    if output.json_mode:
        output.emit_json(
            {
                "approval_name": approval_res.approval_name,
                "candidate_id": approval_res.record.candidate_id,
                "candidate_version": approval_res.record.candidate_version,
                "approval_fingerprint": approval_res.record.approval_fingerprint,
                "reviewer_id": approval_res.record.reviewer_id,
                "is_valid": approval_res.verification.is_valid,
                "status": approval_res.verification.status.value,
                "next_steps": serialize_guidance(approve_steps),
            }
        )
    else:
        output.heading(
            "Candidate Approved" if is_fully_approved else "Candidate Review Recorded (Not Approved)"
        )
        output.status_line(
            "ok" if is_fully_approved else "warn",
            f"Saved approval '{approval_res.approval_name}'.",
        )
        output.field("Candidate ID", approval_res.record.candidate_id)
        output.field("Candidate Version", approval_res.record.candidate_version)
        output.field("Reviewer", approval_res.record.reviewer_id)
        output.field("Approval Fingerprint", approval_res.record.approval_fingerprint)
        output.field("Verification Status", approval_res.verification.status.value)
        output.emit_guidance(approve_steps)

    return int(ExitCode.OK)
