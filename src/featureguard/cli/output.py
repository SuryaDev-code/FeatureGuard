"""Terminal output formatting and JSON output helpers (M8.3)."""

from collections.abc import Mapping, Sequence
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

    def stderr_line(self, message: str) -> None:
        self._write_line(self._stderr, message)

    def error(self, message: str, *, hint: str | None = None) -> None:
        self._write_line(self._stderr, f"[ERROR] {message}")
        if hint:
            self._write_line(self._stderr, f"[HINT] {hint}")

    def emit_guidance(self, steps: Sequence[Any]) -> None:
        """Render concise, state-aware next-step guidance in human-readable mode."""
        if self.json_mode or not steps:
            return
        badge_map = {
            "info": "[INFO]",
            "attention": "[ATTENTION]",
            "blocked": "[BLOCKED]",
        }
        for step in steps:
            priority = str(getattr(step, "priority", "info")).lower()
            badge = badge_map.get(priority, "[INFO]")
            message = str(getattr(step, "message", ""))
            command = getattr(step, "command", None)
            reason = getattr(step, "reason", None)
            self._write_line(self._stdout, f"{badge} {message}")
            if reason:
                self._write_line(self._stdout, f"       {reason}")
            if command:
                self._write_line(self._stdout, f"[NEXT] Run: {command}")

    def emit_verdict_summary(self, summary: Mapping[str, Any]) -> None:
        """Render M4 verdict explanations, evidence counts, and limitations in terminal mode."""
        if self.json_mode:
            return
        req_exps = summary.get("requirement_explanations") or []
        for item in req_exps:
            status_val = str(item.get("implementation_status", "unverified")).upper()
            oracle_verdict = str(item.get("oracle_verdict", "unknown"))
            req_id = str(item.get("requirement_id", ""))
            level = "ok" if oracle_verdict == "pass" else "warn" if status_val == "UNVERIFIED" else "fail"
            self.status_line(level, f"{req_id}: {status_val} (M4 verdict={oracle_verdict})")
            self.field("Explanation", item.get("explanation", ""))
            counts = item.get("assertion_counts") or {}
            self.field(
                "Assertions",
                f"passed={counts.get('passed', 0)}, failed={counts.get('failed', 0)}, "
                f"unverified={counts.get('unverified', 0)} (total={counts.get('total', 0)})",
            )
            for label, key in (
                ("Passed Evidence", "passed_assertions"),
                ("Unmet Evidence", "unmet_assertions"),
                ("Unverified Evidence", "unverified_assertions"),
            ):
                ev_items = item.get(key) or []
                for ev in ev_items[:3]:
                    cit = f" [{ev['citation']}]" if ev.get("citation") else ""
                    self.field(label, f"{ev['assertion_id']} ({ev['claim_ref']}): {ev['reason']}{cit}")
            for att in item.get("attested_conditions") or []:
                label_txt = att.get("status_label") or (
                    f"confirmed by reviewer {att.get('reviewer_id', '')}, not verified by SpecTrace"
                )
                claim_part = f" — {att['claim_text']}" if att.get("claim_text") else ""
                self.field("Attested Condition", f"{att['claim_ref']}: {label_txt}{claim_part}")
            for lim in item.get("limitations") or []:
                self.field("Limitation", lim)
            if item.get("investigation_next"):
                self.field("Investigate", item["investigation_next"])

        limitations = summary.get("limitations") or []
        if limitations:
            self.heading("Run Limitations")
            for lim in limitations:
                self.status_line("warn", str(lim))

        defs = summary.get("verdict_definitions") or {}
        if req_exps and isinstance(defs, Mapping):
            self.heading("Verdict Definitions (M4 Authority)")
            for key in ("implemented", "partially_implemented", "missing", "unverified"):
                if key in defs:
                    self.field(key.upper(), defs[key])
