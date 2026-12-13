"""Unit tests for M8.1 project workspace, configuration, persistence, and path security."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from featureguard.config import LogLevel
from featureguard.project import (
    PROJECT_MANIFEST_FILENAME,
    ArtifactCategory,
    ProjectAlreadyExistsError,
    ProjectConfig,
    ProjectConfigError,
    ProjectPathSecurityError,
    ProjectStorageError,
    ProjectValidationError,
    artifact_exists,
    create_project,
    get_project_info,
    list_artifacts,
    load_artifact,
    load_global_user_config,
    open_project,
    parse_global_user_config,
    parse_project_manifest,
    parse_strict_json_bytes,
    read_strict_json_file,
    resolve_contained_path,
    resolve_project_config,
    save_artifact,
    validate_project,
    write_atomic_json_file,
)


class TestProjectLifecycle(unittest.TestCase):
    def test_create_open_inspect_validate_and_reject_existing_or_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proj_dir = Path(tmpdir) / "MyApp"
            handle = create_project(proj_dir, "MyApp")
            self.assertEqual(handle.metadata.project_name, "MyApp")
            self.assertTrue((proj_dir / PROJECT_MANIFEST_FILENAME).is_file())
            for cat in ArtifactCategory:
                self.assertTrue((proj_dir / cat.value).is_dir())

            # Re-open and inspect
            reopened = open_project(proj_dir)
            self.assertEqual(reopened.metadata.project_id, handle.metadata.project_id)
            info = get_project_info(reopened)
            self.assertEqual(info.project_name, "MyApp")
            self.assertEqual(info.provider, "ollama")
            self.assertTrue(validate_project(proj_dir).is_valid)

            # Reject creating over an existing project
            with self.assertRaises(ProjectAlreadyExistsError):
                create_project(proj_dir, "MyApp")

            # Reject missing required directory without silent repair
            (proj_dir / ArtifactCategory.MODELS.value).rmdir()
            val_missing = validate_project(proj_dir)
            self.assertFalse(val_missing.is_valid)
            self.assertTrue(any(i.code == "MISSING_DIRECTORY" for i in val_missing.issues))
            with self.assertRaises(ProjectValidationError):
                open_project(proj_dir)
            self.assertFalse((proj_dir / ArtifactCategory.MODELS.value).exists())

    def test_malformed_and_unsupported_schema_version_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proj_dir = Path(tmpdir) / "BadProj"
            create_project(proj_dir, "BadProj")
            manifest = proj_dir / PROJECT_MANIFEST_FILENAME
            raw = json.loads(manifest.read_text(encoding="utf-8"))
            raw["metadata"]["schema_version"] = "99.0"
            manifest.write_text(json.dumps(raw), encoding="utf-8")

            val = validate_project(proj_dir)
            self.assertFalse(val.is_valid)
            self.assertTrue(any(i.code == "INVALID_MANIFEST" for i in val.issues))

            manifest.write_text("{not valid json", encoding="utf-8")
            self.assertFalse(validate_project(proj_dir).is_valid)


class TestProjectPersistenceAndSecurity(unittest.TestCase):
    def test_json_round_trip_determinism_atomic_overwrite_and_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proj_dir = Path(tmpdir) / "PersistProj"
            create_project(proj_dir, "PersistProj")

            saved_path = save_artifact(
                proj_dir,
                ArtifactCategory.REQUIREMENTS,
                "spec_v1",
                {"b": 2, "a": 1},
            )
            self.assertTrue(artifact_exists(proj_dir, ArtifactCategory.REQUIREMENTS, "spec_v1"))
            loaded = load_artifact(proj_dir, ArtifactCategory.REQUIREMENTS, "spec_v1")
            self.assertEqual(loaded, {"a": 1, "b": 2})

            # Deterministic sorted-key output
            text = saved_path.read_text(encoding="utf-8")
            self.assertLess(text.index('"a"'), text.index('"b"'))

            # Overwrite protection by default; explicit overwrite=True succeeds atomically
            with self.assertRaises(ProjectStorageError):
                save_artifact(proj_dir, ArtifactCategory.REQUIREMENTS, "spec_v1", {"a": 9})
            save_artifact(
                proj_dir, ArtifactCategory.REQUIREMENTS, "spec_v1", {"a": 9}, overwrite=True
            )
            self.assertEqual(
                load_artifact(proj_dir, ArtifactCategory.REQUIREMENTS, "spec_v1"),
                {"a": 9},
            )

            # Duplicate JSON keys, invalid UTF-8, oversized, corrupted, missing
            with self.assertRaises(ProjectStorageError):
                parse_strict_json_bytes(b'{"a": 1, "a": 2}')
            bad_utf8 = proj_dir / ArtifactCategory.ARTIFACTS.value / "bad_utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\xfd")
            with self.assertRaises(ProjectStorageError):
                read_strict_json_file(bad_utf8)

            big_file = proj_dir / ArtifactCategory.ARTIFACTS.value / "big.json"
            big_file.write_text(json.dumps({"x": "A" * 500}), encoding="utf-8")
            with self.assertRaises(ProjectStorageError):
                read_strict_json_file(big_file, max_bytes=64)

            corrupt = proj_dir / ArtifactCategory.ARTIFACTS.value / "corrupt.json"
            corrupt.write_text("[]", encoding="utf-8")
            with self.assertRaises(ProjectStorageError):
                read_strict_json_file(corrupt)

            with self.assertRaises(ProjectStorageError):
                load_artifact(proj_dir, ArtifactCategory.REQUIREMENTS, "does_not_exist")

    def test_filesystem_security_traversal_unc_drive_and_symlink_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            proj_dir = Path(tmpdir) / "SecProj"
            create_project(proj_dir, "SecProj")

            for bad_name in (
                "../escape",
                "..\\escape",
                "/abs/path",
                "\\abs\\path",
                "C:\\Windows\\system.json",
                "C:drive_rel.json",
                "\\\\server\\share\\file.json",
                "//server/share/file.json",
                "sub/nested",
                "",
                "bad\x00name",
            ):
                with self.subTest(bad_name=bad_name):
                    with self.assertRaises(ProjectPathSecurityError):
                        resolve_contained_path(proj_dir, ArtifactCategory.MODELS, bad_name)

            # Unsafe artifact category rejected
            with self.assertRaises(ProjectPathSecurityError):
                resolve_contained_path(proj_dir, "requirements", "x")  # type: ignore[arg-type]

            # Directory supplied instead of file rejected
            dir_as_file = proj_dir / ArtifactCategory.ARTIFACTS.value / "subdir.json"
            dir_as_file.mkdir()
            with self.assertRaises(ProjectPathSecurityError):
                read_strict_json_file(dir_as_file)
            with self.assertRaises(ProjectPathSecurityError):
                write_atomic_json_file(dir_as_file, {"ok": True}, overwrite=True)

            # Simulated symlink / reparse point outside project or race replacement rejected
            outside_target = Path(tmpdir) / "outside.json"
            outside_target.write_text('{"secret": 1}', encoding="utf-8")
            fake_link = proj_dir / ArtifactCategory.ARTIFACTS.value / "link.json"
            try:
                os.symlink(outside_target, fake_link)
                has_symlink = True
            except OSError:
                has_symlink = False

            if has_symlink:
                with self.assertRaises(ProjectPathSecurityError):
                    read_strict_json_file(fake_link)
                self.assertFalse(artifact_exists(proj_dir, ArtifactCategory.ARTIFACTS, "link"))
            else:
                # Verify reparse-tag rejection directly when OS disables unprivileged symlinks
                fake_link.write_text('{"ok": 1}', encoding="utf-8")
                real_stat = os.lstat(fake_link)
                with patch(
                    "featureguard.project.storage._reparse_kind", return_value="symlink"
                ), patch("featureguard.project.storage.os.lstat", return_value=real_stat):
                    with self.assertRaises(ProjectPathSecurityError):
                        read_strict_json_file(fake_link)


class TestProjectConfigurationPrecedence(unittest.TestCase):
    def test_global_project_env_precedence_and_secret_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            global_path = Path(tmpdir) / "global_config.json"

            # Missing global config returns safe env-derived defaults
            g_missing = load_global_user_config(
                global_path, env={"FEATUREGUARD_LOG_LEVEL": "DEBUG"}
            )
            self.assertEqual(g_missing.log_level, LogLevel.DEBUG)
            self.assertEqual(g_missing.default_model, "qwen2.5-coder:7b")

            # Global config with custom model; project overrides global when set
            global_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "default_provider": "ollama",
                        "default_model": "llama3.1:8b",
                        "log_level": "WARNING",
                        "secret_env_refs": {"target_auth": "FEATUREGUARD_SECRET_TOKEN"},
                    }
                ),
                encoding="utf-8",
            )
            g_loaded = load_global_user_config(global_path)
            proj_cfg_inherit = ProjectConfig(project_name="Demo")
            res_inherit = resolve_project_config(proj_cfg_inherit, g_loaded)
            self.assertEqual(res_inherit.model, "llama3.1:8b")
            self.assertEqual(res_inherit.log_level, LogLevel.WARNING)

            proj_cfg_override = ProjectConfig(
                project_name="Demo",
                default_model="qwen2.5-coder:14b",
                log_level=LogLevel.ERROR,
            )
            res_override = resolve_project_config(proj_cfg_override, g_loaded)
            self.assertEqual(res_override.model, "qwen2.5-coder:14b")
            self.assertEqual(res_override.log_level, LogLevel.ERROR)

            # Plaintext secrets forbidden in global & project configs
            with self.assertRaises(ProjectConfigError):
                parse_global_user_config({"api_key": "sk-live-secret"})
            with self.assertRaises(ProjectConfigError):
                parse_project_manifest({"metadata": {}, "config": {"token": "abc"}})

            # Invalid target URL rejected in project manifest
            with self.assertRaises(ProjectConfigError):
                parse_project_manifest(
                    {
                        "metadata": {
                            "project_id": "proj-1",
                            "project_name": "Demo",
                            "schema_version": "1.0",
                            "created_at": "2026-01-01T00:00:00+00:00",
                        },
                        "config": {
                            "project_name": "Demo",
                            "target_base_url": "http://169.254.169.254/latest/meta-data/",
                        },
                    }
                )


if __name__ == "__main__":
    unittest.main()
