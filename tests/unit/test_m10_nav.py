"""Unit tests for M10.9 diagnostic navigation & safe source excerpts."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from fastapi.testclient import TestClient

from featureguard.dashboard import create_dashboard_app
from featureguard.dashboard.m10_nav import (
    MAX_EXCERPT_CHARS,
    MAX_EXCERPT_LINES,
    MAX_SOURCE_FILE_BYTES,
    DeepAnalysisSnapshotStore,
    read_safe_source_excerpt,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class _FakeDiag:
    diagnostic_id: str
    severity: str
    code: str
    message: str
    relative_path: str
    line: int | None = None


def _fake_result(
    *,
    ep_diags: tuple[_FakeDiag, ...] = (),
    df_diags: tuple[_FakeDiag, ...] = (),
    modules: tuple[object, ...] = (),
    sha: str = "a" * 64,
) -> SimpleNamespace:
    return SimpleNamespace(
        pipeline_sha256=sha,
        codebase_index=SimpleNamespace(diagnostics=(), modules=modules),
        call_graph=SimpleNamespace(diagnostics=()),
        data_flow=SimpleNamespace(diagnostics=df_diags),
        exec_paths=SimpleNamespace(diagnostics=ep_diags),
        evidence_mapping=None,
    )


class TestSnapshotStoreAndMembership(unittest.TestCase):
    def test_unique_ids_fifo_eviction_and_thread_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = DeepAnalysisSnapshotStore(max_snapshots=4)
            res = _fake_result(sha="b" * 64)

            snaps = [store.create(source_id="s", source_root=root, result=res) for _ in range(6)]
            # Every snapshot ID is distinct even with identical pipeline_sha256
            self.assertEqual(len({s.snapshot_id for s in snaps}), 6)
            # FIFO eviction keeps only latest 4
            self.assertEqual(len(store), 4)
            self.assertIsNone(store.get(snaps[0].snapshot_id))
            self.assertIsNone(store.get(snaps[1].snapshot_id))
            for s in snaps[2:]:
                self.assertIs(store.get(s.snapshot_id), s)

            # Concurrent create/get stays safe
            def _worker(i: int) -> str:
                snap = store.create(source_id=f"s{i}", source_root=root, result=res)
                _ = store.get(snap.snapshot_id)
                return snap.snapshot_id

            with ThreadPoolExecutor(max_workers=8) as ex:
                ids = list(ex.map(_worker, range(20)))
            self.assertEqual(len(set(ids)), 20)
            self.assertEqual(len(store), 4)

    def test_duplicate_diagnostic_ids_preserved_by_record_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dup = (
                _FakeDiag("epdiag:a.py:LOOP_BOUNDED:5:0", "warning", "LOOP_BOUNDED", "Loop 'For' modeled with bounded iteration assumption.", "a.py", 5),
                _FakeDiag("epdiag:a.py:LOOP_BOUNDED:5:0", "warning", "LOOP_BOUNDED", "Loop 'For' modeled with bounded iteration assumption.", "a.py", 5),
            )
            store = DeepAnalysisSnapshotStore()
            snap = store.create(source_id="s", source_root=root, result=_fake_result(ep_diags=dup))
            ep_groups = snap.stage_group_indices["exec_paths"]
            self.assertEqual(len(ep_groups), 1)
            only_indices = next(iter(ep_groups.values()))
            # Both records kept separately by index despite identical diagnostic_id
            self.assertEqual(only_indices, (0, 1))


class TestSafeSourceExcerpts(unittest.TestCase):
    def test_valid_hash_verified_modified_and_unavailable_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "mod.py"
            content = "\n".join(f"line_{i} = {i}" for i in range(1, 21))
            f.write_text(content, encoding="utf-8")
            sha = hashlib.sha256(f.read_bytes()).hexdigest()

            ok = read_safe_source_excerpt(root, "mod.py", 10, expected_sha256=sha, context=2)
            self.assertEqual(ok["status"], "ok")
            self.assertEqual(ok["start_line"], 8)
            self.assertEqual(ok["end_line"], 12)
            self.assertTrue(any(ln["line"] == 10 and ln["is_target"] for ln in ok["lines"]))
            self.assertNotIn(str(root), str(ok))

            unver = read_safe_source_excerpt(root, "mod.py", 10, expected_sha256=None, context=2)
            self.assertEqual(unver["status"], "verification_unavailable")

            stale = read_safe_source_excerpt(root, "mod.py", 10, expected_sha256="0" * 64, context=2)
            self.assertEqual(stale["status"], "modified_since_analysis")
            self.assertEqual(stale["lines"], [])

    def test_edge_cases_bounds_and_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.py").write_text("\n".join("x" * 400 for _ in range(30)), encoding="utf-8")
            (root / "big.py").write_bytes(b"a" * (MAX_SOURCE_FILE_BYTES + 1))
            (root / "bad.py").write_bytes(b"\xff\xfe\xfd")
            (root / "adir").mkdir()

            self.assertEqual(read_safe_source_excerpt(root, "ok.py", None)["status"], "no_line_number")
            self.assertEqual(read_safe_source_excerpt(root, "ok.py", 0)["status"], "no_line_number")
            self.assertEqual(read_safe_source_excerpt(root, "../secret.py", 1)["status"], "blocked_unsafe_path")
            self.assertEqual(read_safe_source_excerpt(root, "C:/Windows/win.ini", 1)["status"], "blocked_unsafe_path")
            self.assertEqual(read_safe_source_excerpt(root, "adir", 1)["status"], "blocked_unsafe_path")
            self.assertEqual(read_safe_source_excerpt(root, "missing.py", 1)["status"], "unavailable")
            self.assertEqual(read_safe_source_excerpt(root, "big.py", 1)["status"], "unavailable")
            self.assertEqual(read_safe_source_excerpt(root, "bad.py", 1)["status"], "unavailable")

            # Excerpt line & char bounds enforced
            long_ex = read_safe_source_excerpt(root, "ok.py", 15, context=10)
            self.assertLessEqual(len(long_ex["lines"]), MAX_EXCERPT_LINES)
            self.assertLessEqual(sum(len(ln["text"]) for ln in long_ex["lines"]), MAX_EXCERPT_CHARS)

            # Symlink escape rejected when host allows creating symlinks
            ext = Path(tempfile.gettempdir()) / "spectrace_m109_ext.py"
            ext.write_text("secret = 1\n", encoding="utf-8")
            link = root / "link.py"
            try:
                os.symlink(ext, link)
            except OSError:
                ext.unlink(missing_ok=True)
            else:
                try:
                    self.assertEqual(
                        read_safe_source_excerpt(root, "link.py", 1)["status"],
                        "blocked_unsafe_path",
                    )
                finally:
                    link.unlink(missing_ok=True)
                    ext.unlink(missing_ok=True)


class TestDashboardM10Navigation(unittest.TestCase):
    def test_deep_snapshot_pagination_and_source_endpoints(self) -> None:
        src = _REPO_ROOT / "src" / "featureguard"
        app = create_dashboard_app(allowed_source_roots={"self": src})
        client = TestClient(app)
        hdr = {"X-SpecTrace-CSRF": client.get("/api/health").json()["csrf_token"]}

        deep = client.post("/api/code-intel/deep", json={"source_id": "self"}, headers=hdr)
        self.assertEqual(deep.status_code, 200)
        body = deep.json()
        snap_id = body["snapshot_id"]
        self.assertTrue(snap_id.startswith("snap-"))
        self.assertTrue(body["advisory"])
        self.assertFalse(body["authoritative_for_verdicts"])

        stages = {s["stage_id"]: s for s in body["stages"]}
        df_group = stages["data_flow"]["diagnostics"]["summary"]["groups"][0]
        gid = df_group["group_id"]
        expected_total = df_group["occurrence_count"]

        # Paginate through entire group with no missing/duplicate record_index
        seen: list[int] = []
        offset = 0
        while True:
            page = client.get(
                f"/api/code-intel/deep/{snap_id}/stages/data_flow/groups/{gid}/diagnostics",
                params={"offset": offset, "limit": 5},
            )
            self.assertEqual(page.status_code, 200)
            pd = page.json()
            self.assertEqual(pd["total"], expected_total)
            seen.extend(item["record_index"] for item in pd["items"])
            if not pd["has_more"]:
                break
            offset += 5
        self.assertEqual(len(seen), expected_total)
        self.assertEqual(len(set(seen)), expected_total)

        # Source excerpt for first record in group (no absolute path leaked)
        src_res = client.get(
            f"/api/code-intel/deep/{snap_id}/stages/data_flow/diagnostics/{seen[0]}/source",
            params={"context": 3},
        )
        self.assertEqual(src_res.status_code, 200)
        sbody = src_res.json()
        self.assertIn(sbody["status"], ("ok", "verification_unavailable"))
        self.assertNotIn(str(src), src_res.text)
        self.assertTrue(len(sbody["lines"]) <= 7)

        # Validation & 404 checks
        self.assertEqual(
            client.get(f"/api/code-intel/deep/snap-missing/stages/data_flow/groups/{gid}/diagnostics").status_code,
            404,
        )
        self.assertEqual(
            client.get(f"/api/code-intel/deep/{snap_id}/stages/nope/groups/{gid}/diagnostics").status_code,
            404,
        )
        self.assertEqual(
            client.get(f"/api/code-intel/deep/{snap_id}/stages/data_flow/groups/dg-nope/diagnostics").status_code,
            404,
        )
        self.assertEqual(
            client.get(f"/api/code-intel/deep/{snap_id}/stages/data_flow/diagnostics/999999/source").status_code,
            404,
        )
        self.assertEqual(
            client.get(
                f"/api/code-intel/deep/{snap_id}/stages/data_flow/groups/{gid}/diagnostics",
                params={"limit": 100},
            ).status_code,
            400,
        )


if __name__ == "__main__":
    unittest.main()
