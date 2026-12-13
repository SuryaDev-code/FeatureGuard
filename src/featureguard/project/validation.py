"""Deterministic project workspace validation (M8.1)."""

import os
from pathlib import Path
import stat

from featureguard.project.config import parse_project_manifest
from featureguard.project.errors import ProjectConfigError, ProjectPathSecurityError, ProjectStorageError
from featureguard.project.models import (
    PROJECT_MANIFEST_FILENAME,
    REQUIRED_PROJECT_DIRS,
    ProjectValidationIssue,
    ProjectValidationResult,
)
from featureguard.project.storage import (
    _reparse_kind,
    read_strict_json_file,
    validate_project_root_dir,
)


def validate_project(project_root: str | Path) -> ProjectValidationResult:
    """Validate project root, manifest, schema version, config, and directory structure.

    Never silently repairs corrupted projects.
    """
    issues: list[ProjectValidationIssue] = []
    try:
        root_resolved = validate_project_root_dir(project_root, must_exist=True)
    except ProjectPathSecurityError as exc:
        issues.append(
            ProjectValidationIssue("INVALID_PROJECT_ROOT", "error", str(project_root), str(exc))
        )
        return ProjectValidationResult(is_valid=False, issues=tuple(issues))

    manifest_path = root_resolved / PROJECT_MANIFEST_FILENAME
    if not os.path.lexists(manifest_path):
        issues.append(
            ProjectValidationIssue(
                "MISSING_MANIFEST",
                "error",
                PROJECT_MANIFEST_FILENAME,
                f"Missing {PROJECT_MANIFEST_FILENAME} in project root.",
            )
        )
        return ProjectValidationResult(is_valid=False, issues=tuple(issues))

    project_id: str | None = None
    schema_version: str | None = None
    try:
        raw_manifest = read_strict_json_file(manifest_path)
        meta, _ = parse_project_manifest(raw_manifest)
        project_id = meta.project_id
        schema_version = meta.schema_version
    except (ProjectStorageError, ProjectConfigError, ValueError) as exc:
        issues.append(
            ProjectValidationIssue(
                "INVALID_MANIFEST",
                "error",
                PROJECT_MANIFEST_FILENAME,
                str(exc),
            )
        )

    for dirname in REQUIRED_PROJECT_DIRS:
        sub = root_resolved / dirname
        if not os.path.lexists(sub):
            issues.append(
                ProjectValidationIssue(
                    "MISSING_DIRECTORY",
                    "error",
                    dirname,
                    f"Required project directory {dirname!r} is missing.",
                )
            )
            continue
        st = os.lstat(sub)
        if _reparse_kind(st) is not None or not stat.S_ISDIR(st.st_mode):
            issues.append(
                ProjectValidationIssue(
                    "UNSAFE_DIRECTORY",
                    "error",
                    dirname,
                    f"Project directory {dirname!r} must be a real directory (not a symlink/file).",
                )
            )

    return ProjectValidationResult(
        is_valid=not any(i.severity == "error" for i in issues),
        project_id=project_id,
        schema_version=schema_version,
        issues=tuple(issues),
    )
