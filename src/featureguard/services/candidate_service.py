"""Candidate configuration management service (M9.6C)."""

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
import os
from pathlib import Path
import stat

from featureguard.project import (
    ArtifactCategory,
    CandidateConfig,
    ProjectError,
    ProjectNotFoundError,
    artifact_exists,
    compute_candidate_fingerprint,
    open_project,
    read_strict_json_file,
    validate_safe_relative_name,
    write_atomic_json_file,
)
from featureguard.project.errors import ProjectPathSecurityError
from featureguard.project.storage import _reparse_kind
from featureguard.runner.secrets import (
    EmptySecretReferenceError,
    MissingSecretReferenceError,
    SecretReference,
    SecretReferenceError,
    SecretResolver,
)
from featureguard.services.errors import (
    ServiceNotFoundError,
    ServiceSerializationError,
    ServiceValidationError,
)
from featureguard.services.models import CandidateValidationResult
from featureguard.services.serialization import (
    deserialize_candidate_config,
    serialize_candidate_config,
)


_CANDIDATES_DIR = "candidates"
_UNSET = object()


def _ensure_safe_dir(path: Path, *, create: bool) -> Path:
    if path.exists() or os.path.lexists(path):
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise ProjectPathSecurityError(
                f"Cannot inspect candidates directory: {type(exc).__name__}."
            ) from exc
        reparse = _reparse_kind(st)
        if reparse is not None:
            raise ProjectPathSecurityError(f"Candidates directory must not be a {reparse}.")
        if not stat.S_ISDIR(st.st_mode):
            raise ProjectPathSecurityError("Candidates path must be a directory.")
        return path.resolve(strict=True)
    if not create:
        return path
    path.mkdir(parents=False, exist_ok=False)
    return path.resolve(strict=True)


def _ensure_safe_file(path: Path) -> None:
    if os.path.lexists(path):
        st = os.lstat(path)
        reparse = _reparse_kind(st)
        if reparse is not None:
            raise ProjectPathSecurityError(f"Candidate file must not be a {reparse}.")
        if not stat.S_ISREG(st.st_mode):
            raise ProjectPathSecurityError("Candidate path must be a regular file.")


class CandidateService:
    """Application service managing secret-free CandidateConfig profiles."""

    @staticmethod
    def _candidate_path(project_root: Path, candidate_name: str, *, create_dir: bool) -> Path:
        safe_name = validate_safe_relative_name(candidate_name, label="candidate name")
        if safe_name.endswith(".json"):
            raise ServiceValidationError("candidate_name must not end with '.json'.")
        c_dir = _ensure_safe_dir(project_root / _CANDIDATES_DIR, create=create_dir)
        target = c_dir / f"{safe_name}.json"
        _ensure_safe_file(target)
        return target

    @staticmethod
    def _open(project_root: str | Path):
        try:
            return open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def create_candidate(
        self,
        project_root: str | Path,
        candidate_name: str,
        *,
        description: str = "",
        target_base_url: str | None = None,
        allow_loopback: bool = True,
        allow_private_network: bool = False,
        spec_name: str | None = None,
        env_refs: Mapping[str, str] | None = None,
        non_secret_env_refs: Sequence[str] = (),
        overwrite: bool = False,
    ) -> tuple[CandidateConfig, Path]:
        """Create and atomically persist a new CandidateConfig."""
        handle = self._open(project_root)
        try:
            target = self._candidate_path(handle.root_path, candidate_name, create_dir=True)
            if spec_name is not None and not artifact_exists(
                handle.root_path, ArtifactCategory.REQUIREMENTS, spec_name
            ):
                raise ServiceNotFoundError(f"Specification {spec_name!r} was not found in project.")
            now = datetime.now(timezone.utc)
            cfg = CandidateConfig(
                candidate_name=candidate_name,
                description=description,
                target_base_url=target_base_url,
                allow_loopback=allow_loopback,
                allow_private_network=allow_private_network,
                spec_name=spec_name,
                env_refs=dict(env_refs) if env_refs is not None else {},
                non_secret_env_refs=tuple(non_secret_env_refs),
                created_at=now,
                updated_at=now,
            )
            write_atomic_json_file(target, serialize_candidate_config(cfg), overwrite=overwrite)
            return cfg, target
        except (ProjectError, ValueError) as exc:
            raise ServiceValidationError(str(exc)) from exc

    def get_candidate(self, project_root: str | Path, candidate_name: str) -> CandidateConfig:
        """Load and validate a persisted CandidateConfig."""
        handle = self._open(project_root)
        try:
            target = self._candidate_path(handle.root_path, candidate_name, create_dir=False)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        if not target.exists():
            raise ServiceNotFoundError(f"Candidate configuration {candidate_name!r} not found.")
        try:
            raw = read_strict_json_file(target)
            return deserialize_candidate_config(raw)
        except (ProjectError, ServiceSerializationError) as exc:
            raise ServiceValidationError(f"Corrupt or invalid candidate {candidate_name!r}: {exc}") from exc

    def list_candidates(self, project_root: str | Path) -> tuple[CandidateConfig, ...]:
        """List all persisted CandidateConfig profiles in deterministic name order."""
        handle = self._open(project_root)
        c_dir = handle.root_path / _CANDIDATES_DIR
        if not c_dir.exists() and not os.path.lexists(c_dir):
            return ()
        try:
            resolved_dir = _ensure_safe_dir(c_dir, create=False)
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc
        items: list[CandidateConfig] = []
        for entry in sorted(resolved_dir.iterdir(), key=lambda p: p.name):
            if entry.suffix != ".json":
                continue
            _ensure_safe_file(entry)
            raw = read_strict_json_file(entry)
            items.append(deserialize_candidate_config(raw))
        return tuple(items)

    def update_candidate(
        self,
        project_root: str | Path,
        candidate_name: str,
        *,
        description: str | object = _UNSET,
        target_base_url: str | None | object = _UNSET,
        allow_loopback: bool | object = _UNSET,
        allow_private_network: bool | object = _UNSET,
        spec_name: str | None | object = _UNSET,
    ) -> CandidateConfig:
        """Update mutable metadata/network/spec settings on an existing CandidateConfig."""
        handle = self._open(project_root)
        existing = self.get_candidate(handle.root_path, candidate_name)
        new_desc = existing.description if description is _UNSET else description
        new_url = existing.target_base_url if target_base_url is _UNSET else target_base_url
        new_loop = existing.allow_loopback if allow_loopback is _UNSET else allow_loopback
        new_priv = (
            existing.allow_private_network
            if allow_private_network is _UNSET
            else allow_private_network
        )
        new_spec = existing.spec_name if spec_name is _UNSET else spec_name
        if new_spec is not None and not artifact_exists(
            handle.root_path, ArtifactCategory.REQUIREMENTS, str(new_spec)
        ):
            raise ServiceNotFoundError(f"Specification {new_spec!r} was not found in project.")
        try:
            updated = CandidateConfig(
                candidate_name=existing.candidate_name,
                description=new_desc,  # type: ignore[arg-type]
                target_base_url=new_url,  # type: ignore[arg-type]
                allow_loopback=new_loop,  # type: ignore[arg-type]
                allow_private_network=new_priv,  # type: ignore[arg-type]
                spec_name=new_spec,  # type: ignore[arg-type]
                env_refs=existing.env_refs,
                non_secret_env_refs=existing.non_secret_env_refs,
                schema_version=existing.schema_version,
                created_at=existing.created_at,
                updated_at=datetime.now(timezone.utc),
            )
            target = self._candidate_path(handle.root_path, candidate_name, create_dir=True)
            write_atomic_json_file(target, serialize_candidate_config(updated), overwrite=True)
            return updated
        except (ProjectError, ValueError) as exc:
            raise ServiceValidationError(str(exc)) from exc

    def set_env_reference(
        self,
        project_root: str | Path,
        candidate_name: str,
        key: str,
        env_ref: str,
        *,
        non_secret: bool = False,
    ) -> CandidateConfig:
        """Set or update a logical environment-variable reference on a CandidateConfig."""
        handle = self._open(project_root)
        existing = self.get_candidate(handle.root_path, candidate_name)
        if non_secret and key in handle.resolved_config.secret_env_refs:
            raise ServiceValidationError(
                f"Cannot mark {key!r} as non-secret: it is declared as a secret in global configuration."
            )
        try:
            parsed_ref = SecretReference.parse(env_ref, is_secret=not non_secret)
            new_refs = dict(existing.env_refs)
            new_refs[key] = parsed_ref.raw_ref
            non_sec = set(existing.non_secret_env_refs)
            if non_secret:
                non_sec.add(key)
            else:
                non_sec.discard(key)
            updated = replace(
                existing,
                env_refs=new_refs,
                non_secret_env_refs=tuple(sorted(non_sec)),
                updated_at=datetime.now(timezone.utc),
                config_fingerprint=compute_candidate_fingerprint(
                    candidate_name=existing.candidate_name,
                    description=existing.description,
                    target_base_url=existing.target_base_url,
                    allow_loopback=existing.allow_loopback,
                    allow_private_network=existing.allow_private_network,
                    spec_name=existing.spec_name,
                    env_refs=new_refs,
                    non_secret_env_refs=tuple(sorted(non_sec)),
                    schema_version=existing.schema_version,
                ),
            )
            target = self._candidate_path(handle.root_path, candidate_name, create_dir=True)
            write_atomic_json_file(target, serialize_candidate_config(updated), overwrite=True)
            return updated
        except (ProjectError, ValueError) as exc:
            raise ServiceValidationError(str(exc)) from exc

    def unset_env_reference(
        self,
        project_root: str | Path,
        candidate_name: str,
        key: str,
    ) -> CandidateConfig:
        """Remove a logical environment-variable reference from a CandidateConfig."""
        handle = self._open(project_root)
        existing = self.get_candidate(handle.root_path, candidate_name)
        if key not in existing.env_refs:
            raise ServiceNotFoundError(
                f"Environment reference key {key!r} is not configured on candidate {candidate_name!r}."
            )
        new_refs = {k: v for k, v in existing.env_refs.items() if k != key}
        non_sec = tuple(sorted(k for k in existing.non_secret_env_refs if k != key))
        try:
            updated = CandidateConfig(
                candidate_name=existing.candidate_name,
                description=existing.description,
                target_base_url=existing.target_base_url,
                allow_loopback=existing.allow_loopback,
                allow_private_network=existing.allow_private_network,
                spec_name=existing.spec_name,
                env_refs=new_refs,
                non_secret_env_refs=non_sec,
                schema_version=existing.schema_version,
                created_at=existing.created_at,
                updated_at=datetime.now(timezone.utc),
            )
            target = self._candidate_path(handle.root_path, candidate_name, create_dir=True)
            write_atomic_json_file(target, serialize_candidate_config(updated), overwrite=True)
            return updated
        except (ProjectError, ValueError) as exc:
            raise ServiceValidationError(str(exc)) from exc

    def link_specification(
        self,
        project_root: str | Path,
        candidate_name: str,
        spec_name: str,
    ) -> CandidateConfig:
        """Associate an existing requirement specification with a CandidateConfig."""
        return self.update_candidate(project_root, candidate_name, spec_name=spec_name)

    def validate_candidate(
        self,
        project_root: str | Path,
        candidate_name: str,
        *,
        check_env: bool = False,
        environ: Mapping[str, str] | None = None,
    ) -> CandidateValidationResult:
        """Validate a CandidateConfig statically and, if requested, check env vars safely."""
        handle = self._open(project_root)
        cfg = self.get_candidate(handle.root_path, candidate_name)
        issues: list[str] = []

        spec_linked = cfg.spec_name is not None
        spec_exists: bool | None = None
        if cfg.spec_name is not None:
            spec_exists = artifact_exists(
                handle.root_path, ArtifactCategory.REQUIREMENTS, cfg.spec_name
            )
            if not spec_exists:
                issues.append(f"Linked specification {cfg.spec_name!r} does not exist in project.")

        env_statuses: list[tuple[str, str, str]] = []
        if not check_env:
            for k, raw_ref in sorted(cfg.env_refs.items()):
                ref = SecretReference.parse(raw_ref)
                env_statuses.append((k, ref.env_var_name, "unchecked"))
        else:
            resolver = SecretResolver(environ=environ)
            for k, raw_ref in sorted(cfg.env_refs.items()):
                ref = SecretReference.parse(
                    raw_ref, is_secret=(k not in cfg.non_secret_env_refs)
                )
                resolved_map = None
                try:
                    resolved_map = resolver.resolve({k: ref})
                    env_statuses.append((k, ref.env_var_name, "ok"))
                except MissingSecretReferenceError:
                    env_statuses.append((k, ref.env_var_name, "missing"))
                    issues.append(f"Missing environment variable {ref.env_var_name!r} for {k!r}.")
                except EmptySecretReferenceError:
                    env_statuses.append((k, ref.env_var_name, "empty"))
                    issues.append(f"Empty environment variable {ref.env_var_name!r} for {k!r}.")
                except SecretReferenceError as exc:
                    env_statuses.append((k, ref.env_var_name, "invalid"))
                    issues.append(str(exc))
                finally:
                    if resolved_map is not None:
                        resolved_map.clear()

        return CandidateValidationResult(
            candidate_name=cfg.candidate_name,
            is_valid=not issues,
            config_fingerprint=cfg.config_fingerprint,
            spec_linked=spec_linked,
            spec_exists=spec_exists,
            env_checked=check_env,
            env_statuses=tuple(env_statuses),
            issues=tuple(issues),
        )

    def export_candidate(
        self,
        project_root: str | Path,
        candidate_name: str,
        output_path: str | Path,
        *,
        overwrite: bool = False,
    ) -> Path:
        """Export a sanitized CandidateConfig JSON file (never contains secret values)."""
        cfg = self.get_candidate(project_root, candidate_name)
        raw_out = Path(output_path)
        if os.path.lexists(raw_out):
            st = os.lstat(raw_out)
            reparse = _reparse_kind(st)
            if reparse is not None:
                raise ServiceValidationError(f"Export target must not be a {reparse}.")
        try:
            write_atomic_json_file(raw_out, serialize_candidate_config(cfg), overwrite=overwrite)
            return raw_out.resolve()
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def import_candidate(
        self,
        project_root: str | Path,
        file_path: str | Path,
        *,
        name: str | None = None,
        overwrite: bool = False,
    ) -> tuple[CandidateConfig, Path]:
        """Strictly validate and import a CandidateConfig JSON file into the project."""
        handle = self._open(project_root)
        raw_in = Path(file_path)
        if not raw_in.exists():
            raise ServiceNotFoundError(f"Candidate file not found: {file_path}")
        if os.path.lexists(raw_in) and _reparse_kind(os.lstat(raw_in)) is not None:
            raise ServiceValidationError("Import file must not be a symlink or junction.")
        try:
            raw_json = read_strict_json_file(raw_in)
            cfg = deserialize_candidate_config(raw_json)
            if name is not None and name != cfg.candidate_name:
                cfg = CandidateConfig(
                    candidate_name=name,
                    description=cfg.description,
                    target_base_url=cfg.target_base_url,
                    allow_loopback=cfg.allow_loopback,
                    allow_private_network=cfg.allow_private_network,
                    spec_name=cfg.spec_name,
                    env_refs=cfg.env_refs,
                    non_secret_env_refs=cfg.non_secret_env_refs,
                    schema_version=cfg.schema_version,
                    created_at=cfg.created_at,
                    updated_at=datetime.now(timezone.utc),
                )
            target = self._candidate_path(handle.root_path, cfg.candidate_name, create_dir=True)
            write_atomic_json_file(target, serialize_candidate_config(cfg), overwrite=overwrite)
            return cfg, target
        except (ProjectError, ServiceSerializationError, ValueError) as exc:
            raise ServiceValidationError(f"Failed to import candidate configuration: {exc}") from exc
