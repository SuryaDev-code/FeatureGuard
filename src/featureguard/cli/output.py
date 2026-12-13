"""Terminal output formatting and JSON output helpers (M8.3)."""

from collections.abc import Mapping
import json
import sys
from typing import Any, TextIO


_STATUS_BADGES: dict[str, str] = {
    "ok": "[OK]",
    "warn": "[WARN]",
    "fail": "[FAIL]",
    "info": "[INFO]",
}


def sanitize_cli_text(value: object) -> str:
    """Convert value to single-line-safe text without control characters."""
    text = str(value)
    return "".join(ch if (ch == "\n" or ch == "\t" or ord(ch) >= 32) else "?" for ch in text)


class OutputWriter:
    """Handles human-readable terminal formatting and --json output."""

    def __init__(
        self,
        *,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        json_mode: bool = False,
    ) -> None:
        self._stdout = stdout if stdout is not None else sys.stdout
        self._stderr = stderr if stderr is not None else sys.stderr
        self.json_mode = json_mode

    def _write_line(self, stream: TextIO, text: str) -> None:
        cleaned = sanitize_cli_text(text)
        encoding = getattr(stream, "encoding", None) or "utf-8"
        try:
            cleaned.encode(encoding)
            safe_text = cleaned
        except UnicodeEncodeError:
            safe_text = cleaned.encode(encoding, errors="replace").decode(encoding, errors="replace")
        stream.write(safe_text + "\n")

    def heading(self, title: str) -> None:
        if self.json_mode:
            return
        self._write_line(self._stdout, f"\n=== {title} ===")

    def line(self, text: str = "") -> None:
        if self.json_mode:
            return
        self._write_line(self._stdout, text)

    def field(self, label: str, value: object) -> None:
        if self.json_mode:
            return
        self._write_line(self._stdout, f"  {label}: {value}")

    def status_line(self, level: str, message: str) -> None:
        if self.json_mode:
            return
        badge = _STATUS_BADGES.get(level.lower(), "[INFO]")
        self._write_line(self._stdout, f"{badge} {message}")

    def emit_json(self, payload: Mapping[str, Any]) -> None:
        encoded = json.dumps(
            dict(payload),
            sort_keys=True,
            indent=2,
            ensure_ascii=True,
            allow_nan=False,
        )
        self._write_line(self._stdout, encoded)

    def error(self, message: str) -> None:
        self._write_line(self._stderr, f"[ERROR] {message}")
