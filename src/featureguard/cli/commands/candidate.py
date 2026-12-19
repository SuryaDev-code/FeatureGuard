"""Handlers for `featureguard candidate` commands (M9.6C)."""

import argparse
from pathlib import Path
from typing import Any

from featureguard.cli.commands.project import resolve_project_path
from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.output import OutputWriter
from featureguard.services import CandidateService


def _parse_env_assignments(items: list[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in items or ():
        if "=" not in raw:
            raise CLIError(
                f"Invalid --env argument {raw!r}; expected KEY=env:VAR_NAME.",
                ExitCode.INVALID_USAGE,
                hint="Example: --env api_token=env:FEATUREGUARD_TEST_TOKEN",
            )
        key, val = raw.split("=", 1)
        if not key.strip() or not val.strip():
            raise CLIError(
                f"Invalid --env argument {raw!r}; expected KEY=env:VAR_NAME.",
                ExitCode.INVALID_USAGE,
            )
        if key in parsed:
            raise CLIError(
                f"Duplicate --env key {key!r} in command arguments.",
                ExitCode.INVALID_USAGE,
            )
        parsed[key.strip()] = val.strip()
    return parsed


def _candidate_to_json(cfg: Any) -> dict[str, Any]:
    return {
        "candidate_name": cfg.candidate_name,
        "description": cfg.description,
        "target_base_url": cfg.target_base_url,
        "allow_loopback": cfg.allow_loopback,
        "allow_private_network": cfg.allow_private_network,
        "spec_name": cfg.spec_name,
        "env_refs": {k: cfg.env_refs[k] for k in sorted(cfg.env_refs)},
        "non_secret_env_refs": list(cfg.non_secret_env_refs),
        "schema_version": cfg.schema_version,
        "config_fingerprint": cfg.config_fingerprint,
        "created_at": cfg.created_at.isoformat(),
        "updated_at": cfg.updated_at.isoformat(),
    }


def handle_candidate_create(
    args: argparse.Namespace,
    *,
    candidate_service: CandidateService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    env_refs = _parse_env_assignments(getattr(args, "env_items", None))
    cfg, saved_path = candidate_service.create_candidate(
        project_path,
        args.name,
        description=getattr(args, "description", "") or "",
        target_base_url=getattr(args, "target_url", None),
        allow_loopback=bool(getattr(args, "allow_loopback", True)),
        allow_private_network=bool(getattr(args, "allow_private_network", False)),
        spec_name=getattr(args, "spec_name", None),
        env_refs=env_refs,
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    if output.json_mode:
        payload = _candidate_to_json(cfg)
        payload["path"] = str(saved_path)
        payload["status"] = "created"
        output.emit_json(payload)
    else:
        output.heading(f"Candidate Created: {cfg.candidate_name}")
        output.field("Target URL", cfg.target_base_url or "<unset>")
        output.field("Spec", cfg.spec_name or "<unset>")
        output.field("Fingerprint", cfg.config_fingerprint)
        output.field("Path", saved_path)
    return int(ExitCode.OK)


def handle_candidate_list(
    args: argparse.Namespace,
    *,
    candidate_service: CandidateService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    items = candidate_service.list_candidates(project_path)
    if output.json_mode:
        output.emit_json(
            {
                "count": len(items),
                "candidates": [_candidate_to_json(c) for c in items],
            }
        )
    else:
        output.heading("Candidate Configurations")
        if not items:
            output.status_line("info", "No candidate configurations found.")
        else:
            for c in items:
                output.line(
                    f"- {c.candidate_name} | target={c.target_base_url or '<unset>'} "
                    f"| spec={c.spec_name or '<unset>'} | env_refs={len(c.env_refs)}"
                )
    return int(ExitCode.OK)


def handle_candidate_show(
    args: argparse.Namespace,
    *,
    candidate_service: CandidateService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    cfg = candidate_service.get_candidate(project_path, args.name)
    if output.json_mode:
        output.emit_json(_candidate_to_json(cfg))
    else:
        output.heading(f"Candidate: {cfg.candidate_name}")
        output.field("Description", cfg.description or "<none>")
        output.field("Target URL", cfg.target_base_url or "<unset>")
        output.field("Allow Loopback", cfg.allow_loopback)
        output.field("Allow Private Network", cfg.allow_private_network)
        output.field("Spec", cfg.spec_name or "<unset>")
        output.field("Env Refs", dict(cfg.env_refs) or "<none>")
        output.field("Non-Secret Env Refs", list(cfg.non_secret_env_refs) or "<none>")
        output.field("Fingerprint", cfg.config_fingerprint)
    return int(ExitCode.OK)


def handle_candidate_set_env(
    args: argparse.Namespace,
    *,
    candidate_service: CandidateService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    parsed = _parse_env_assignments([args.env_assignment])
    key, env_ref = next(iter(parsed.items()))
    cfg = candidate_service.set_env_reference(
        project_path,
        args.name,
        key,
        env_ref,
        non_secret=bool(getattr(args, "non_secret", False)),
    )
    if output.json_mode:
        payload = _candidate_to_json(cfg)
        payload["status"] = "updated"
        output.emit_json(payload)
    else:
        output.status_line("ok", f"Set {key}={env_ref} on candidate '{cfg.candidate_name}'.")
        output.field("Fingerprint", cfg.config_fingerprint)
    return int(ExitCode.OK)


def handle_candidate_unset_env(
    args: argparse.Namespace,
    *,
    candidate_service: CandidateService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    cfg = candidate_service.unset_env_reference(project_path, args.name, args.key)
    if output.json_mode:
        payload = _candidate_to_json(cfg)
        payload["status"] = "updated"
        output.emit_json(payload)
    else:
        output.status_line("ok", f"Removed env reference '{args.key}' from candidate '{cfg.candidate_name}'.")
        output.field("Fingerprint", cfg.config_fingerprint)
    return int(ExitCode.OK)


def handle_candidate_link_spec(
    args: argparse.Namespace,
    *,
    candidate_service: CandidateService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    cfg = candidate_service.link_specification(project_path, args.name, args.spec_name)
    if output.json_mode:
        payload = _candidate_to_json(cfg)
        payload["status"] = "linked"
        output.emit_json(payload)
    else:
        output.status_line("ok", f"Linked specification '{args.spec_name}' to candidate '{cfg.candidate_name}'.")
        output.field("Fingerprint", cfg.config_fingerprint)
    return int(ExitCode.OK)


def handle_candidate_validate(
    args: argparse.Namespace,
    *,
    candidate_service: CandidateService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    res = candidate_service.validate_candidate(
        project_path,
        args.name,
        check_env=bool(getattr(args, "check_env", False)),
    )
    if output.json_mode:
        output.emit_json(
            {
                "candidate_name": res.candidate_name,
                "is_valid": res.is_valid,
                "config_fingerprint": res.config_fingerprint,
                "spec_linked": res.spec_linked,
                "spec_exists": res.spec_exists,
                "env_checked": res.env_checked,
                "env_statuses": [
                    {"key": k, "env_var_name": var, "status": st}
                    for k, var, st in res.env_statuses
                ],
                "issues": list(res.issues),
            }
        )
    else:
        output.heading(f"Candidate Validation: {res.candidate_name}")
        output.status_line("ok" if res.is_valid else "error", f"Valid: {res.is_valid}")
        for k, var, st in res.env_statuses:
            output.line(f"  - {k} (env:{var}): {st}")
        for iss in res.issues:
            output.status_line("error", iss)

    return int(ExitCode.OK if res.is_valid else ExitCode.VALIDATION_FAILED)


def handle_candidate_export(
    args: argparse.Namespace,
    *,
    candidate_service: CandidateService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    out_path = candidate_service.export_candidate(
        project_path,
        args.name,
        args.output_path,
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    if output.json_mode:
        output.emit_json({"status": "exported", "candidate_name": args.name, "path": str(out_path)})
    else:
        output.status_line("ok", f"Exported candidate '{args.name}' to {out_path}.")
    return int(ExitCode.OK)


def handle_candidate_import(
    args: argparse.Namespace,
    *,
    candidate_service: CandidateService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    project_path = resolve_project_path(
        getattr(args, "global_project_path", None),
        getattr(args, "sub_project_path", None),
        required=True,
        cwd=cwd,
    )
    assert project_path is not None

    cfg, saved_path = candidate_service.import_candidate(
        project_path,
        args.file_path,
        name=getattr(args, "name", None),
        overwrite=bool(getattr(args, "overwrite", False)),
    )
    if output.json_mode:
        payload = _candidate_to_json(cfg)
        payload["status"] = "imported"
        payload["path"] = str(saved_path)
        output.emit_json(payload)
    else:
        output.status_line("ok", f"Imported candidate '{cfg.candidate_name}' to {saved_path}.")
        output.field("Fingerprint", cfg.config_fingerprint)
    return int(ExitCode.OK)
