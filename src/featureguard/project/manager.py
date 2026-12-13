"""Project workspace creation, opening, and metadata inspection (M8.1)."""

from collections.abc import Mapping
import hashlib
import os
from pathlib import Path
import re

from featureguard.project.config import (
    load_global_user_config,
    parse_project_manifest,
    resolve_project_config,
    serialize_project_manifest,
)
from featureguard.project.errors import (
    ProjectAlreadyExistsError,
    ProjectNotFoundError,
    ProjectPathSecurityError,
    ProjectValidationError,
)
from featureguard.project.models import (
    FEATUREGUARD_COMPAT_VERSION,
    PROJECT_MANIFEST_FILENAME,
    PROJECT_SCHEMA_VERSION,
    REQUIRED_PROJECT_DIRS,
    ProjectConfig,
    ProjectHandle,
    ProjectInfo,
    ProjectMetadata,
)
from featureguard.project.storage import (
    read_strict_json_file,
    validate_project_root_dir,
    write_atomic_json_file,
)
from featureguard.project.validation import validate_project


_SAFE_ID_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _generate_project_id(project_name: str) -> str:
    slug = _SAFE_ID_CHARS_RE.sub("-", project_name.strip().lower()).strip("-") or "project"
    slug = slug[:32]
    digest = hashlib.sha256(project_name.encode("utf-8")).hexdigest()[:8]
    return f"proj-{slug}-{digest}"


def create_project(
    root_path: str | Path,
    project_name: str,
    *,
    config: ProjectConfig | None = None,
    global_config_path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> ProjectHandle:
    """Create a new FeatureGuard project workspace, cleaning up safely on failure."""
    if not isinstance(project_name, str) or not project_name.strip():
        raise ProjectValidationError("project_name must be a non-empty string.")
    cleaned_name = project_name.strip()

    proj_cfg = config if config is not None else ProjectConfig(project_name=cleaned_name)
    if not isinstance(proj_cfg, ProjectConfig):
        raise ProjectValidationError("config must be a ProjectConfig instance.")
    if proj_cfg.project_name != cleaned_name:
        raise ProjectValidationError(
            "config.project_name must match project_name."
        )

    raw_root = Path(root_path)
    if os.path.lexists(raw_root):
        resolved_existing = validate_project_root_dir(raw_root, must_exist=True)
        if os.path.lexists(resolved_existing / PROJECT_MANIFEST_FILENAME):
            raise ProjectAlreadyExistsError(
                f"Directory {resolved_existing} already contains a FeatureGuard project."
            )
        root_created_by_us = False
        root_dir = resolved_existing
    else:
        root_dir = validate_project_root_dir(raw_root, must_exist=False)
        root_created_by_us = True

    created_dirs: list[Path] = []
    manifest_path = root_dir / PROJECT_MANIFEST_FILENAME
    manifest_written = False

    try:
        if root_created_by_us:
            root_dir.mkdir(parents=True, exist_ok=False)
            created_dirs.append(root_dir)

        for dirname in REQUIRED_PROJECT_DIRS:
            sub = root_dir / dirname
            if not sub.exists():
                sub.mkdir(exist_ok=False)
                created_dirs.append(sub)

        metadata = ProjectMetadata(
            project_id=_generate_project_id(cleaned_name),
            project_name=cleaned_name,
            schema_version=PROJECT_SCHEMA_VERSION,
            featureguard_version=FEATUREGUARD_COMPAT_VERSION,
        )
        manifest_payload = serialize_project_manifest(metadata, proj_cfg)
        write_atomic_json_file(manifest_path, manifest_payload, overwrite=False)
        manifest_written = True

        global_cfg = load_global_user_config(global_config_path, env=env)
        resolved_cfg = resolve_project_config(proj_cfg, global_cfg)
        return ProjectHandle(
            root_path=root_dir,
            metadata=metadata,
            config=proj_cfg,
            resolved_config=resolved_cfg,
        )
    except Exception:
        if manifest_written and manifest_path.exists():
            try:
                manifest_path.unlink()
            except OSError:
                pass
        for d in reversed(created_dirs):
            try:
                d.rmdir()
            except OSError:
                pass
        raise


def open_project(
    root_path: str | Path,
    *,
    global_config_path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> ProjectHandle:
    """Open and deterministically validate an existing FeatureGuard project workspace."""
    try:
        root_resolved = validate_project_root_dir(root_path, must_exist=True)
    except ProjectPathSecurityError as exc:
        raise ProjectNotFoundError(str(exc)) from exc

    manifest_path = root_resolved / PROJECT_MANIFEST_FILENAME
    if not os.path.lexists(manifest_path):
        raise ProjectNotFoundError(
            f"No FeatureGuard project found at {root_resolved} (missing {PROJECT_MANIFEST_FILENAME})."
        )

    validation = validate_project(root_resolved)
    if not validation.is_valid:
        codes = ", ".join(i.code for i in validation.issues)
        raise ProjectValidationError(
            f"Project at {root_resolved} failed validation ({codes})."
        )

    raw_manifest = read_strict_json_file(manifest_path)
    metadata, proj_cfg = parse_project_manifest(raw_manifest)
    global_cfg = load_global_user_config(global_config_path, env=env)
    resolved_cfg = resolve_project_config(proj_cfg, global_cfg)
    return ProjectHandle(
        root_path=root_resolved,
        metadata=metadata,
        config=proj_cfg,
        resolved_config=resolved_cfg,
    )


def get_project_info(project: ProjectHandle | str | Path) -> ProjectInfo:
    """Return secret-safe project metadata summary for an open handle or project path."""
    handle = project if isinstance(project, ProjectHandle) else open_project(project)
    return ProjectInfo(
        project_id=handle.metadata.project_id,
        project_name=handle.metadata.project_name,
        root_path=str(handle.root_path),
        schema_version=handle.metadata.schema_version,
        featureguard_version=handle.metadata.featureguard_version,
        created_at=handle.metadata.created_at,
        provider=handle.resolved_config.provider,
        model=handle.resolved_config.model,
        target_base_url=handle.resolved_config.target_base_url,
        report_dir=handle.resolved_config.report_dir,
    )
