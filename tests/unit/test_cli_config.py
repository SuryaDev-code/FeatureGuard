"""Unit tests for M9.3A `--version` and `featureguard config` CLI commands."""

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import featureguard
from featureguard.cli import ExitCode, main


class TestCLIVersionAndConfig(unittest.TestCase):
    def test_version_flag_works_without_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            err = io.StringIO()
            code = main(["--version"], stdout=out, stderr=err, cwd=Path(tmp))
            self.assertEqual(code, int(ExitCode.OK))
            self.assertIn(featureguard.__version__, out.getvalue() + err.getvalue())

    def test_config_show_defaults_global_project_env_precedence_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            empty_dir = tmp_path / "empty"
            empty_dir.mkdir()
            gcfg = tmp_path / "nested" / "global_config.json"

            # 1. No configuration files, with env override
            with patch.dict(
                os.environ,
                {
                    "FEATUREGUARD_GLOBAL_CONFIG": str(gcfg),
                    "FEATUREGUARD_LOG_LEVEL": "DEBUG",
                },
                clear=False,
            ):
                out_none = io.StringIO()
                code_none = main(
                    ["--json", "config", "show"],
                    stdout=out_none,
                    stderr=io.StringIO(),
                    cwd=empty_dir,
                )
                self.assertEqual(code_none, int(ExitCode.OK))
                data_none = json.loads(out_none.getvalue())
                self.assertFalse(data_none["global_config_exists"])
                self.assertFalse(data_none["project_config_exists"])
                self.assertEqual(data_none["effective_values"]["log_level"], "DEBUG")
                self.assertEqual(data_none["value_sources"]["log_level"], "env")

            # 2. Global config + secret_env_refs (secret value must never leak)
            gcfg.parent.mkdir(parents=True, exist_ok=True)
            gcfg.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "default_provider": "ollama",
                        "default_model": "llama3.1:8b",
                        "ollama_base_url": "http://127.0.0.1:11434",
                        "ollama_timeout_s": 45.0,
                        "log_level": "INFO",
                        "default_reports_dir": "reports",
                        "secret_env_refs": {"SERVICE_AUTH_REF": "FG_TEST_SECRET_VALUE"},
                    }
                ),
                encoding="utf-8",
            )
            with patch.dict(
                os.environ,
                {
                    "FEATUREGUARD_GLOBAL_CONFIG": str(gcfg),
                    "FG_TEST_SECRET_VALUE": "TOP-SECRET-DO-NOT-PRINT",
                },
                clear=False,
            ):
                out_glob = io.StringIO()
                self.assertEqual(
                    main(["config", "show"], stdout=out_glob, stderr=io.StringIO(), cwd=empty_dir),
                    int(ExitCode.OK),
                )
                self.assertIn("llama3.1:8b", out_glob.getvalue())
                self.assertNotIn("TOP-SECRET-DO-NOT-PRINT", out_glob.getvalue())

                # 3. Project config overrides global config
                proj_dir = tmp_path / "proj"
                main(
                    ["init", "CfgProj", "--path", str(proj_dir)],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                )
                manifest_path = proj_dir / "featureguard.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest["config"]["default_model"] = "qwen2.5-coder:14b"
                manifest["config"]["log_level"] = "WARNING"
                manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

                out_proj = io.StringIO()
                self.assertEqual(
                    main(
                        ["--json", "--project-path", str(proj_dir), "config", "show"],
                        stdout=out_proj,
                        stderr=io.StringIO(),
                    ),
                    int(ExitCode.OK),
                )
                data_proj = json.loads(out_proj.getvalue())
                self.assertTrue(data_proj["global_config_exists"])
                self.assertTrue(data_proj["project_config_exists"])
                self.assertEqual(data_proj["effective_values"]["model"], "qwen2.5-coder:14b")
                self.assertEqual(data_proj["value_sources"]["model"], "project_config")
                self.assertEqual(data_proj["effective_values"]["log_level"], "WARNING")
                self.assertEqual(data_proj["value_sources"]["log_level"], "project_config")
                self.assertNotIn("TOP-SECRET-DO-NOT-PRINT", out_proj.getvalue())

    def test_config_init_creates_parents_and_blocks_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gcfg = Path(tmp) / "a" / "b" / "config.json"
            with patch.dict(os.environ, {"FEATUREGUARD_GLOBAL_CONFIG": str(gcfg)}, clear=False):
                out1 = io.StringIO()
                code1 = main(["--json", "config", "init"], stdout=out1, stderr=io.StringIO())
                self.assertEqual(code1, int(ExitCode.OK))
                self.assertTrue(gcfg.exists())
                self.assertEqual(json.loads(out1.getvalue())["status"], "created")

                # Second init without --overwrite must fail
                err2 = io.StringIO()
                code2 = main(["config", "init"], stdout=io.StringIO(), stderr=err2)
                self.assertNotEqual(code2, int(ExitCode.OK))

                # With --overwrite succeeds
                code3 = main(
                    ["config", "init", "--overwrite"],
                    stdout=io.StringIO(),
                    stderr=io.StringIO(),
                )
                self.assertEqual(code3, int(ExitCode.OK))

    def test_config_validate_valid_invalid_schema_values_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gcfg = tmp_path / "global_config.json"

            with patch.dict(os.environ, {"FEATUREGUARD_GLOBAL_CONFIG": str(gcfg)}, clear=False):
                # 1. Missing global config -> valid with defaults
                out_miss = io.StringIO()
                code_miss = main(
                    ["--json", "config", "validate"],
                    stdout=out_miss,
                    stderr=io.StringIO(),
                    cwd=tmp_path,
                )
                self.assertEqual(code_miss, int(ExitCode.OK))
                self.assertFalse(json.loads(out_miss.getvalue())["global_config_exists"])

                # 2. Valid global config
                main(["config", "init"], stdout=io.StringIO(), stderr=io.StringIO())
                self.assertEqual(
                    main(["config", "validate"], stdout=io.StringIO(), stderr=io.StringIO(), cwd=tmp_path),
                    int(ExitCode.OK),
                )

                # 3. Malformed JSON
                gcfg.write_text("{not-json", encoding="utf-8")
                out_bad_json = io.StringIO()
                code_bad_json = main(
                    ["--json", "config", "validate"],
                    stdout=out_bad_json,
                    stderr=io.StringIO(),
                    cwd=tmp_path,
                )
                self.assertEqual(code_bad_json, int(ExitCode.PROJECT_INVALID))
                self.assertFalse(json.loads(out_bad_json.getvalue())["is_valid"])

                # 4. Unsupported schema version
                gcfg.write_text(json.dumps({"schema_version": "99.0"}), encoding="utf-8")
                self.assertEqual(
                    main(["config", "validate"], stdout=io.StringIO(), stderr=io.StringIO(), cwd=tmp_path),
                    int(ExitCode.PROJECT_INVALID),
                )

                # 5. Invalid remote Ollama URL
                gcfg.write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "ollama_base_url": "https://api.example.com",
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertEqual(
                    main(["config", "validate"], stdout=io.StringIO(), stderr=io.StringIO(), cwd=tmp_path),
                    int(ExitCode.PROJECT_INVALID),
                )

                # 6. Plaintext secret rejected without leaking secret value
                gcfg.write_text(
                    json.dumps({"schema_version": "1.0", "api_key": "RAW-SECRET-999"}),
                    encoding="utf-8",
                )
                out_sec = io.StringIO()
                code_sec = main(
                    ["--json", "config", "validate"],
                    stdout=out_sec,
                    stderr=io.StringIO(),
                    cwd=tmp_path,
                )
                self.assertEqual(code_sec, int(ExitCode.PROJECT_INVALID))
                self.assertNotIn("RAW-SECRET-999", out_sec.getvalue())


if __name__ == "__main__":
    unittest.main()
