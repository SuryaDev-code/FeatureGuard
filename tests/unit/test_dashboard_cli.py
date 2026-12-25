"""Unit tests for the `featureguard dashboard` CLI launcher (ESC-1.3F)."""

from __future__ import annotations

import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from featureguard.cli import ExitCode, main
from featureguard.cli.commands.dashboard import (
    DEFAULT_DASHBOARD_HOST,
    DEFAULT_DASHBOARD_PORT,
    validate_dashboard_port,
)
from featureguard.cli.errors import CLIError

_REPO_ROOT = Path(__file__).resolve().parents[2]
_COMPLETE_APP = _REPO_ROOT / "examples" / "student_management" / "complete" / "app"


class TestDashboardCLI(unittest.TestCase):
    def test_help_and_no_public_host_flag(self) -> None:
        out = io.StringIO()
        code = main(["dashboard", "--help"], stdout=out, stderr=io.StringIO())
        self.assertEqual(code, int(ExitCode.OK))
        text = out.getvalue()
        self.assertIn("127.0.0.1", text)
        self.assertIn("8765", text)
        self.assertNotIn("--host", text)

    def test_port_validation(self) -> None:
        self.assertEqual(validate_dashboard_port(8765), 8765)
        self.assertEqual(validate_dashboard_port(1), 1)
        self.assertEqual(validate_dashboard_port(65535), 65535)
        for bad in (0, -1, 65536, True, "8765"):
            with self.assertRaises(CLIError):
                validate_dashboard_port(bad)

        err = io.StringIO()
        code = main(["dashboard", "--port", "99999"], stdout=io.StringIO(), stderr=err)
        self.assertEqual(code, int(ExitCode.INVALID_USAGE))

    def test_default_and_custom_port_and_service_wiring(self) -> None:
        with patch("featureguard.cli.commands.dashboard._check_port_available") as chk, patch(
            "uvicorn.run"
        ) as mock_run:
            out = io.StringIO()
            code = main(["dashboard"], stdout=out, stderr=io.StringIO())
            self.assertEqual(code, int(ExitCode.OK))
            chk.assert_called_once_with(DEFAULT_DASHBOARD_HOST, DEFAULT_DASHBOARD_PORT)
            self.assertEqual(mock_run.call_args.kwargs["host"], "127.0.0.1")
            self.assertEqual(mock_run.call_args.kwargs["port"], 8765)
            self.assertIn("http://127.0.0.1:8765", out.getvalue())

        with patch("featureguard.cli.commands.dashboard._check_port_available") as chk, patch(
            "uvicorn.run"
        ) as mock_run:
            code = main(
                [
                    "dashboard",
                    "--port",
                    "8766",
                    "--source-root",
                    f"complete={_COMPLETE_APP}",
                ],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(code, int(ExitCode.OK))
            chk.assert_called_once_with("127.0.0.1", 8766)
            self.assertEqual(mock_run.call_args.kwargs["host"], "127.0.0.1")
            self.assertEqual(mock_run.call_args.kwargs["port"], 8766)

    def test_keyboard_interrupt_and_oserror_and_bad_source_root(self) -> None:
        with patch("featureguard.cli.commands.dashboard._check_port_available"), patch(
            "uvicorn.run", side_effect=KeyboardInterrupt
        ):
            out = io.StringIO()
            code = main(["dashboard"], stdout=out, stderr=io.StringIO())
            self.assertEqual(code, int(ExitCode.OK))
            self.assertIn("stopped", out.getvalue().lower())

        with patch("featureguard.cli.commands.dashboard._check_port_available"), patch(
            "uvicorn.run", side_effect=OSError(98, "Address already in use")
        ):
            err = io.StringIO()
            code = main(["dashboard"], stdout=io.StringIO(), stderr=err)
            self.assertEqual(code, int(ExitCode.PROVIDER_OR_EXECUTION_ERROR))

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope"
            code = main(
                ["dashboard", "--source-root", f"bad={missing}"],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(code, int(ExitCode.INVALID_USAGE))
            code2 = main(
                ["dashboard", "--source-root", "badformat"],
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(code2, int(ExitCode.INVALID_USAGE))


if __name__ == "__main__":
    unittest.main()
