"""Headless unit tests for the `featureguard desktop` command (M29 step 1)."""

from __future__ import annotations

import builtins
import io
from pathlib import Path
import socket
import sys
import tempfile
import tomllib
import types
import unittest
from unittest import mock

import httpx

from featureguard.cli import ExitCode, main


def _make_fake_webview(on_start):
    class _FakeEvent:
        def __init__(self) -> None:
            self._handlers: list = []

        def __iadd__(self, fn):
            self._handlers.append(fn)
            return self

        def fire(self) -> None:
            for fn in list(self._handlers):
                fn()

    class _FakeEvents:
        def __init__(self) -> None:
            self.closed = _FakeEvent()

    class _FakeWindow:
        def __init__(self, title: str, url: str | None = None, **kwargs) -> None:
            self.title = title
            self.url = url
            self.kwargs = kwargs
            self.events = _FakeEvents()

    state: dict = {
        "settings": {
            "OPEN_EXTERNAL_LINKS_IN_BROWSER": False,
            "OPEN_DEVTOOLS_IN_DEBUG": True,
            "ALLOW_DOWNLOADS": False,
        },
        "windows": [],
        "start_kwargs": None,
    }

    mod = types.ModuleType("webview")
    mod.settings = state["settings"]

    def create_window(title: str, url: str | None = None, **kwargs):
        win = _FakeWindow(title, url=url, **kwargs)
        state["windows"].append(win)
        return win

    def start(**kwargs):
        state["start_kwargs"] = kwargs
        win = state["windows"][0] if state["windows"] else None
        if win is not None:
            on_start(win, state)
            win.events.closed.fire()

    mod.create_window = create_window
    mod.start = start
    return mod, state


class DesktopCLITests(unittest.TestCase):
    def test_pyproject_declares_optional_desktop_dependency(self) -> None:
        pyproject_path = Path(__file__).resolve().parents[2] / "pyproject.toml"
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        deps = data["project"]["dependencies"]
        self.assertFalse(any(d.lower().startswith("pywebview") for d in deps))
        desktop_deps = data["project"]["optional-dependencies"]["desktop"]
        self.assertTrue(any(d.lower().startswith("pywebview") for d in desktop_deps))

    def test_missing_pywebview_prints_clear_install_instruction(self) -> None:
        real_import = builtins.__import__

        def _block_webview(name, *args, **kwargs):
            if name == "webview" or name.startswith("webview."):
                raise ImportError("No module named 'webview'")
            return real_import(name, *args, **kwargs)

        out = io.StringIO()
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(sys.modules, {"webview": None}):
                with mock.patch("builtins.__import__", side_effect=_block_webview):
                    code = main(["desktop"], stdout=out, stderr=err, cwd=Path(tmp))
        self.assertEqual(code, int(ExitCode.PROVIDER_OR_EXECUTION_ERROR))
        combined = out.getvalue() + err.getvalue()
        self.assertIn("pywebview", combined)
        self.assertIn("desktop", combined)

    def test_desktop_starts_loopback_server_enforces_security_and_stops_cleanly(self) -> None:
        observed: dict = {}

        def _on_start(win, _state) -> None:
            observed["url"] = win.url
            with httpx.Client(trust_env=False, timeout=5.0) as client:
                health = client.get(f"{win.url}/api/health")
                observed["health_status"] = health.status_code
                observed["health_json"] = health.json()
                bad_csrf = client.post(f"{win.url}/api/projects/open", json={"path": "C:/nope"})
                observed["bad_csrf_status"] = bad_csrf.status_code
                bad_origin = client.get(
                    f"{win.url}/api/health",
                    headers={"Origin": "https://evil.example"},
                )
                observed["bad_origin_status"] = bad_origin.status_code

        fake_mod, state = _make_fake_webview(_on_start)
        out = io.StringIO()
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(sys.modules, {"webview": fake_mod}):
                code = main(["desktop"], stdout=out, stderr=err, cwd=Path(tmp))

        self.assertEqual(code, int(ExitCode.OK), err.getvalue())
        self.assertEqual(len(state["windows"]), 1)
        win = state["windows"][0]
        self.assertEqual(win.title, "SpecTrace")
        self.assertIsNone(win.kwargs.get("js_api"))
        self.assertTrue(win.url.startswith("http://127.0.0.1:"))

        self.assertEqual(state["start_kwargs"]["debug"], False)
        self.assertEqual(state["start_kwargs"]["private_mode"], True)
        self.assertEqual(state["settings"]["OPEN_EXTERNAL_LINKS_IN_BROWSER"], True)
        self.assertEqual(state["settings"]["OPEN_DEVTOOLS_IN_DEBUG"], False)
        self.assertEqual(state["settings"]["ALLOW_DOWNLOADS"], True)

        # Existing dashboard protections remain active
        self.assertEqual(observed["health_status"], 200)
        self.assertEqual(observed["health_json"]["mode"], "local_loopback_only")
        self.assertEqual(observed["bad_csrf_status"], 403)
        self.assertEqual(observed["bad_origin_status"], 403)

        # Server stopped and port closed cleanly
        port = int(win.url.rsplit(":", 1)[1])
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.5)
            self.assertNotEqual(probe.connect_ex(("127.0.0.1", port)), 0)

    def test_summarize_run_verdicts_blocks_false_green_on_older_runs(self) -> None:
        from featureguard.dashboard.app import _summarize_run_verdicts

        def _fake_rec(overall: str, req_verdicts: list[str], inv_verdicts: list[str] | None = None):
            ns = types.SimpleNamespace
            report = ns(
                overall_verdict=ns(value=overall),
                requirement_results=[ns(verdict=ns(value=v)) for v in req_verdicts],
                global_invariant_results=[ns(verdict=ns(value=v)) for v in (inv_verdicts or [])],
            )
            return ns(verification_report=report)

        # Older run: stored overall pass, but two rules not_evaluable -> MUST NOT be all_rules_pass
        stale_pass = _summarize_run_verdicts(_fake_rec("pass", ["pass", "not_evaluable", "not_evaluable"]))
        self.assertFalse(stale_pass["all_rules_pass"])
        self.assertEqual(stale_pass["verdict_counts"]["not_evaluable"], 2)

        # Genuine pass: every rule and invariant pass -> all_rules_pass True
        real_pass = _summarize_run_verdicts(_fake_rec("pass", ["pass", "pass"], ["pass"]))
        self.assertTrue(real_pass["all_rules_pass"])

        # Empty report -> False
        empty = _summarize_run_verdicts(types.SimpleNamespace(verification_report=None))
        self.assertFalse(empty["all_rules_pass"])

    def test_load_matching_requirement_texts_requires_matching_spec_and_hashes(self) -> None:
        from featureguard.dashboard.app import _load_matching_requirement_texts

        ns = types.SimpleNamespace
        spec_match = ns(
            spec_id="spec-1",
            original_text_sha256="h1",
            normalized_text_sha256="h2",
            requirements=(
                ns(requirement_id="REQ-001", source_span=ns(excerpt="REQ-001: GET /student returns 200.")),
            ),
        )
        req_svc = ns(
            list_specs=lambda _root: [ns(name="spec"), ns(name="spec_source")],
            load_spec=lambda _root, name: spec_match,
        )
        rec_match = ns(spec_id="spec-1", spec_hashes=("h1", "h2"), verification_report=None)
        rec_stale = ns(spec_id="spec-1", spec_hashes=("h1", "different"), verification_report=None)
        rec_other = ns(spec_id="spec-2", spec_hashes=("h1", "h2"), verification_report=None)

        self.assertEqual(
            _load_matching_requirement_texts(req_svc, Path("."), rec_match),
            {"REQ-001": "REQ-001: GET /student returns 200."},
        )
        self.assertEqual(_load_matching_requirement_texts(req_svc, Path("."), rec_stale), {})
        self.assertEqual(_load_matching_requirement_texts(req_svc, Path("."), rec_other), {})

    def test_dashboard_js_contains_plain_status_wording_and_multi_check_rendering(self) -> None:
        app_js = (
            Path(__file__).resolve().parents[2]
            / "src"
            / "featureguard"
            / "dashboard"
            / "static"
            / "app.js"
        ).read_text(encoding="utf-8")
        for phrase in (
            "The app allowed it (200)",
            "The app redirected (302)",
            "The app refused it (${n})",
            "Not found (404)",
            "The app had an error",
            "The app answered with code ${n}",
            "should allow it (200)",
            "should redirect (302)",
            "should refuse it (${n})",
            "should be not found (404)",
            "should have an error",
            "should answer with code ${n}",
            "Check ${idx + 1}",
            "r.original_text",
        ):
            self.assertIn(phrase, app_js)


if __name__ == "__main__":
    unittest.main()
