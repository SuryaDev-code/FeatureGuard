"""Unit tests for the defensive Code Intelligence filesystem scanner."""

import hashlib
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from featureguard.code_intel import CodeScanError, ScannerLimits, scan_project


class TestDefensiveScanner(unittest.TestCase):
    """Tests for bounded, deterministic, encoding-aware filesystem scanning."""

    def test_root_validation_rejects_missing_file_and_invalid_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist"
            with self.assertRaises(CodeScanError):
                scan_project(missing)

            file_root = Path(tmp) / "file.py"
            file_root.write_text("x = 1\n", encoding="utf-8")
            with self.assertRaises(CodeScanError):
                scan_project(file_root)

            with self.assertRaises(CodeScanError):
                scan_project(tmp, limits="bad")  # type: ignore[arg-type]

    def test_deterministic_ordering_ignores_hidden_and_ignored_dirs_and_preserves_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "z_mod.py").write_bytes(b"z = 1\n")
            (root / "a_mod.py").write_bytes(b"a = 1\n")
            (root / ".hidden_dir").mkdir()
            (root / ".hidden_dir" / "secret.py").write_text("x = 1\n", encoding="utf-8")
            (root / ".hidden.py").write_text("x = 1\n", encoding="utf-8")
            (root / "__pycache__").mkdir()
            (root / "__pycache__" / "cached.py").write_text("x = 1\n", encoding="utf-8")
            (root / "readme.txt").write_text("ignored\n", encoding="utf-8")

            res = scan_project(root)
            paths = [sf.file_record.relative_path for sf in res.scanned_files]
            self.assertEqual(paths, ["a_mod.py", "z_mod.py"])
            self.assertEqual(res.scanned_files[0].source_text, "a = 1\n")
            self.assertEqual(
                res.scanned_files[0].file_record.file_sha256,
                hashlib.sha256(b"a = 1\n").hexdigest(),
            )
            self.assertTrue(res.snapshot_consistent)
            self.assertFalse(res.truncated)

    def test_depth_limits_prune_deeper_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "top.py").write_text("x = 0\n", encoding="utf-8")
            d1 = root / "pkg"
            d1.mkdir()
            (d1 / "sub.py").write_text("x = 1\n", encoding="utf-8")
            d2 = d1 / "deep"
            d2.mkdir()
            (d2 / "too_deep.py").write_text("x = 2\n", encoding="utf-8")

            res = scan_project(root, limits=ScannerLimits(max_depth=1))
            paths = [sf.file_record.relative_path for sf in res.scanned_files]
            self.assertEqual(paths, ["top.py", "pkg/sub.py"])
            self.assertTrue(any(i.code == "DEPTH_EXCEEDED" for i in res.issues))

    def test_max_files_counts_skipped_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Two binary .py files come first alphabetically, then one valid .py file.
            (root / "a_bin.py").write_bytes(b"\x00\x01")
            (root / "b_bin.py").write_bytes(b"\x00\x02")
            (root / "c_ok.py").write_text("ok = True\n", encoding="utf-8")

            res = scan_project(root, limits=ScannerLimits(max_files=2))
            self.assertEqual(res.scanned_files, ())
            self.assertTrue(res.truncated)
            self.assertTrue(any(i.code == "MAX_FILES_EXCEEDED" for i in res.issues))

    def test_per_file_and_project_total_byte_budgets_and_short_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a_small.py").write_bytes(b"a = 1\n")  # 6 bytes
            (root / "b_big.py").write_bytes(b"b = " + b"1" * 100)  # exceeds max_file_bytes=20
            (root / "c_ok.py").write_bytes(b"c = 2\n")  # 6 bytes

            # Total budget 10 bytes: a_small (6) succeeds, b_big skipped (FILE_TOO_LARGE),
            # c_ok (6 > remaining 4) triggers TOTAL_BYTES_EXCEEDED.
            res = scan_project(
                root,
                limits=ScannerLimits(max_file_bytes=20, max_total_bytes=10),
            )
            paths = [sf.file_record.relative_path for sf in res.scanned_files]
            self.assertEqual(paths, ["a_small.py"])
            self.assertTrue(res.truncated)
            codes = {i.code for i in res.issues}
            self.assertIn("FILE_TOO_LARGE", codes)
            self.assertIn("TOTAL_BYTES_EXCEEDED", codes)

        # Verify _read_bounded_bytes handles short reads correctly
        from featureguard.code_intel.scanner import _read_bounded_bytes

        class _ShortReader:
            def __init__(self, chunks: list[bytes]) -> None:
                self._chunks = list(chunks)

            def read(self, n: int) -> bytes:
                if not self._chunks:
                    return b""
                chunk = self._chunks.pop(0)
                return chunk[:n]

        data = _read_bounded_bytes(_ShortReader([b"abc", b"de", b"fg"]), 6)  # type: ignore[arg-type]
        self.assertEqual(data, b"abcdef")

    def test_binary_pep263_utf8_bom_and_invalid_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin.py").write_bytes(b"x = 1\x00\n")
            (root / "bom.py").write_bytes(b"\xef\xbb\xbfx = 'caf\xc3\xa9'\n")
            (root / "latin1.py").write_bytes(b"# -*- coding: latin-1 -*-\nx = 'caf\xe9'\n")
            (root / "bad_utf8.py").write_bytes(b"x = '\xff\xfe'\n")

            res = scan_project(root)
            by_path = {sf.file_record.relative_path: sf for sf in res.scanned_files}
            self.assertIn("bom.py", by_path)
            self.assertEqual(by_path["bom.py"].encoding, "utf-8-sig")
            self.assertIn("latin1.py", by_path)
            self.assertEqual(by_path["latin1.py"].encoding, "iso-8859-1")
            self.assertIn("café", by_path["latin1.py"].source_text)
            issue_by_path = {i.relative_path: i.code for i in res.issues}
            self.assertEqual(issue_by_path["bin.py"], "BINARY_FILE")
            self.assertEqual(issue_by_path["bad_utf8.py"], "ENCODING_ERROR")

    def test_file_modified_during_scan_detected_via_fstat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "changing.py"
            target.write_text("x = 1\n", encoding="utf-8")

            real_fstat = os.fstat

            def _mutated_fstat(fd: int) -> os.stat_result:
                real = real_fstat(fd)
                return SimpleNamespace(  # type: ignore[return-value]
                    st_mode=real.st_mode,
                    st_dev=real.st_dev,
                    st_ino=real.st_ino,
                    st_size=real.st_size + 5,
                    st_mtime_ns=real.st_mtime_ns + 1,
                )

            with patch("featureguard.code_intel.scanner.os.fstat", side_effect=_mutated_fstat):
                res = scan_project(root)

            self.assertEqual(res.scanned_files, ())
            self.assertFalse(res.snapshot_consistent)
            self.assertTrue(any(i.code == "FILE_MODIFIED_DURING_SCAN" for i in res.issues))

    def test_windows_cloud_placeholder_and_junction_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cloud.py").write_text("x = 1\n", encoding="utf-8")
            (root / "junction.py").write_text("x = 2\n", encoding="utf-8")
            (root / "symlink.py").write_text("x = 4\n", encoding="utf-8")
            (root / "local.py").write_text("x = 3\n", encoding="utf-8")

            real_lstat = os.lstat

            def _mock_lstat(path: Path | str, *args: object, **kwargs: object) -> os.stat_result:
                st = real_lstat(path, *args, **kwargs)  # type: ignore[arg-type]
                name = Path(path).name
                if name == "cloud.py":
                    return SimpleNamespace(  # type: ignore[return-value]
                        st_mode=stat.S_IFREG | 0o644,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=st.st_size,
                        st_mtime_ns=st.st_mtime_ns,
                        st_reparse_tag=0,
                        st_file_attributes=0x00400000,  # FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
                    )
                if name == "junction.py":
                    return SimpleNamespace(  # type: ignore[return-value]
                        st_mode=stat.S_IFREG | 0o644,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=st.st_size,
                        st_mtime_ns=st.st_mtime_ns,
                        st_reparse_tag=getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
                        st_file_attributes=0x400,
                    )
                if name == "symlink.py":
                    return SimpleNamespace(  # type: ignore[return-value]
                        st_mode=stat.S_IFLNK | 0o777,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=st.st_size,
                        st_mtime_ns=st.st_mtime_ns,
                        st_reparse_tag=getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
                        st_file_attributes=0x400,
                    )
                return st

            with patch("featureguard.code_intel.scanner.os.lstat", side_effect=_mock_lstat):
                res = scan_project(root)

            self.assertEqual([sf.file_record.relative_path for sf in res.scanned_files], ["local.py"])
            issue_map = {i.relative_path: i.code for i in res.issues}
            self.assertEqual(issue_map["cloud.py"], "CLOUD_HYDRATION_SKIPPED")
            self.assertEqual(issue_map["junction.py"], "JUNCTION_SKIPPED")
            self.assertEqual(issue_map["symlink.py"], "SYMLINK_SKIPPED")

    def test_symlink_skipped_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root.parent / "outside_target.py"
            outside.write_text("secret = 1\n", encoding="utf-8")
            link_path = root / "link.py"
            try:
                os.symlink(outside, link_path)
            except OSError:
                self.skipTest("OS/user privilege does not allow creating symlinks.")
            try:
                res = scan_project(root)
                self.assertEqual(res.scanned_files, ())
                self.assertTrue(any(i.code == "SYMLINK_SKIPPED" for i in res.issues))
            finally:
                if outside.exists():
                    outside.unlink()

    def test_bounded_read_oversize_and_total_budget_not_misclassified_as_modified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a_ok.py").write_bytes(b"a = 1\n")  # 6 bytes
            big = root / "b_big.py"
            big.write_bytes(b"b = " + b"1" * 50)  # 54 bytes
            after = root / "c_after.py"
            after.write_bytes(b"c = 3\n")

            # Force pre_stat.st_size to report 10 so open+bounded read actually executes,
            # while post_stat.st_size also matches pre_stat.st_size (10) vs actual read (21)
            # OR test read_cap stopping at max_file_bytes + 1 without false FILE_MODIFIED_DURING_SCAN.
            real_lstat = os.lstat
            real_fstat = os.fstat

            def _stale_consistent_stat(st: os.stat_result) -> os.stat_result:
                return SimpleNamespace(  # type: ignore[return-value]
                    st_mode=st.st_mode,
                    st_dev=st.st_dev,
                    st_ino=st.st_ino,
                    st_size=10,
                    st_mtime_ns=st.st_mtime_ns,
                    st_reparse_tag=0,
                    st_file_attributes=0,
                )

            def _mock_lstat(p: Path | str, *args: object, **kwargs: object) -> os.stat_result:
                st = real_lstat(p, *args, **kwargs)  # type: ignore[arg-type]
                if Path(p).name == "b_big.py":
                    return _stale_consistent_stat(st)
                return st

            def _mock_fstat(fd: int) -> os.stat_result:
                st = real_fstat(fd)
                if st.st_size == 54:
                    return _stale_consistent_stat(st)
                return st

            with (
                patch("featureguard.code_intel.scanner.os.lstat", side_effect=_mock_lstat),
                patch("featureguard.code_intel.scanner.os.fstat", side_effect=_mock_fstat),
            ):
                # Case 1: exceeds max_file_bytes=20 -> FILE_TOO_LARGE, snapshot_consistent stays True
                res1 = scan_project(
                    root, limits=ScannerLimits(max_file_bytes=20, max_total_bytes=100)
                )
                self.assertTrue(res1.snapshot_consistent)
                self.assertIn("FILE_TOO_LARGE", {i.code for i in res1.issues})
                self.assertNotIn("FILE_MODIFIED_DURING_SCAN", {i.code for i in res1.issues})

                # Case 2: exceeds remaining total_bytes=10 (6 + 11 > 10) -> TOTAL_BYTES_EXCEEDED, stops before c_after.py
                res2 = scan_project(
                    root, limits=ScannerLimits(max_file_bytes=50, max_total_bytes=10)
                )
                self.assertTrue(res2.truncated)
                self.assertTrue(res2.snapshot_consistent)
                self.assertEqual([sf.file_record.relative_path for sf in res2.scanned_files], ["a_ok.py"])
                self.assertEqual([i.code for i in res2.issues], ["TOTAL_BYTES_EXCEEDED"])
                self.assertEqual([i.relative_path for i in res2.issues], ["b_big.py"])

    def test_directory_pruning_and_root_reparse_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.py").write_bytes(b"ok = 1\n")
            for dname in ("sym_dir", "junc_dir", "cloud_dir"):
                sub = root / dname
                sub.mkdir()
                (sub / "inside.py").write_bytes(b"secret = 1\n")

            real_lstat = os.lstat

            def _mock_dir_lstat(p: Path | str, *args: object, **kwargs: object) -> os.stat_result:
                st = real_lstat(p, *args, **kwargs)  # type: ignore[arg-type]
                name = Path(p).name
                if name == "sym_dir":
                    return SimpleNamespace(  # type: ignore[return-value]
                        st_mode=stat.S_IFLNK | 0o755,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=0,
                        st_mtime_ns=st.st_mtime_ns,
                        st_reparse_tag=getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
                        st_file_attributes=0x400,
                    )
                if name == "junc_dir":
                    return SimpleNamespace(  # type: ignore[return-value]
                        st_mode=stat.S_IFDIR | 0o755,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=0,
                        st_mtime_ns=st.st_mtime_ns,
                        st_reparse_tag=getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
                        st_file_attributes=0x400,
                    )
                if name == "cloud_dir":
                    return SimpleNamespace(  # type: ignore[return-value]
                        st_mode=stat.S_IFDIR | 0o755,
                        st_dev=st.st_dev,
                        st_ino=st.st_ino,
                        st_size=0,
                        st_mtime_ns=st.st_mtime_ns,
                        st_reparse_tag=0,
                        st_file_attributes=0x00040000,  # FILE_ATTRIBUTE_RECALL_ON_OPEN
                    )
                return st

            with patch("featureguard.code_intel.scanner.os.lstat", side_effect=_mock_dir_lstat):
                res = scan_project(root)

            # None of the inside.py files were descended into or scanned
            self.assertEqual([sf.file_record.relative_path for sf in res.scanned_files], ["ok.py"])
            issue_by_path = {i.relative_path: i.code for i in res.issues}
            self.assertEqual(issue_by_path["sym_dir"], "SYMLINK_SKIPPED")
            self.assertEqual(issue_by_path["junc_dir"], "JUNCTION_SKIPPED")
            self.assertEqual(issue_by_path["cloud_dir"], "CLOUD_HYDRATION_SKIPPED")

            # Root junction and cloud-placeholder root must fail fatally
            with patch("featureguard.code_intel.scanner.os.lstat", side_effect=_mock_dir_lstat):
                with self.assertRaises(CodeScanError):
                    scan_project(root / "junc_dir")
                with self.assertRaises(CodeScanError):
                    scan_project(root / "cloud_dir")


if __name__ == "__main__":
    unittest.main()
