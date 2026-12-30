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


if __name__ == "__main__":
    unittest.main()
