"""Handler for `featureguard init` (M8.3)."""

import argparse
from pathlib import Path

from featureguard.cli.errors import CLIError, ExitCode
from featureguard.cli.guidance import GuidanceStep, serialize_guidance
from featureguard.cli.output import OutputWriter
from featureguard.services import ProjectService


def handle_init(
    args: argparse.Namespace,
    *,
    project_service: ProjectService,
    output: OutputWriter,
    cwd: Path | None = None,
) -> int:
    """Create a new FeatureGuard project via ProjectService."""
    name: str = args.name
    if not isinstance(name, str) or not name.strip():
        raise CLIError("Project name must be a non-empty string.", ExitCode.INVALID_USAGE)

    cleaned_name = name.strip()
    description: str | None = getattr(args, "description", None)
    if description is not None and not description.strip():
        raise CLIError("--description cannot be empty when provided.", ExitCode.INVALID_USAGE)

    raw_target = getattr(args, "target_path", None)
    if raw_target is not None:
        if not str(raw_target).strip():
            raise CLIError("--path must be a non-empty path.", ExitCode.INVALID_USAGE)
        target_path = Path(raw_target)
    else:
        base_dir = cwd if cwd is not None else Path.cwd()
        target_path = base_dir / cleaned_name

    handle = project_service.create_project(target_path, cleaned_name)
    steps = [
        GuidanceStep(
            priority="info",
            message="Verify workspace and local environment.",
            command=f"featureguard --project-path {handle.root_path} doctor",
        ),
        GuidanceStep(
            priority="info",
            message="Analyze a UTF-8 requirements file once prepared.",
            command=f"featureguard --project-path {handle.root_path} requirements analyze --file <reqs.txt>",
        ),
    ]

    if output.json_mode:
        payload: dict[str, object] = {
            "status": "created",
            "project_id": handle.metadata.project_id,
            "project_name": handle.metadata.project_name,
            "root_path": str(handle.root_path),
            "schema_version": handle.metadata.schema_version,
            "featureguard_version": handle.metadata.featureguard_version,
            "next_steps": serialize_guidance(steps),
        }
        if description is not None:
            payload["description"] = description.strip()
        output.emit_json(payload)
    else:
        output.heading("Project Initialized")
        output.status_line("ok", f"Created FeatureGuard project '{handle.metadata.project_name}'.")
        output.field("Project ID", handle.metadata.project_id)
        output.field("Location", handle.root_path)
        output.field("Schema Version", handle.metadata.schema_version)
        output.field("Compatibility Version (Schema)", handle.metadata.featureguard_version)
        if description is not None:
            output.field("Description", description.strip())
        output.emit_guidance(steps)

    return int(ExitCode.OK)
