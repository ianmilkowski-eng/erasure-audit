# SPDX-License-Identifier: MIT
"""Tests for v0.3.0 read-only on-disk storage & WAL residue byte-check hook."""

from __future__ import annotations

import gzip
import json
import os
import sqlite3
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Optional, Sequence, Union

from erasure_audit import (
    Target,
    VERDICT_FAIL_LEAK,
    VERDICT_FAIL_STORAGE_RESIDUE,
    VERDICT_INVALID_CANARY,
    VERDICT_PASS,
    audit,
    diff_receipts,
)
from erasure_audit.diff import render_diff_markdown
from erasure_audit.reporters import (
    render_ascii_report,
    render_junit_xml,
    render_sarif_json,
    render_stakeholder_markdown,
)
from erasure_audit.storage import StorageScanConfig, scan_storage_paths


class _RealSqliteWalTarget(Target):
    """Real stdlib SQLite WAL target demonstrating #9362-style disk/WAL residue vs. secure_delete+TRUNCATE."""

    def __init__(
        self,
        *,
        secure_purge: bool = False,
        encoding: str = "UTF-8",
        return_dir: bool = False,
    ) -> None:
        self.secure_purge = bool(secure_purge)
        self.encoding = encoding
        self.return_dir = bool(return_dir)
        self.name = "sqlite-wal-secure" if secure_purge else "sqlite-wal-default"
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._db_path: Optional[Path] = None
        self._conn: Optional[sqlite3.Connection] = None
        self._init_db()

    def _init_db(self) -> None:
        self.close()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="ea_wal_test_")
        self._db_path = Path(self._tmpdir.name) / "store.sqlite"
        conn = sqlite3.connect(str(self._db_path))
        if self.encoding != "UTF-8":
            conn.execute(f"PRAGMA encoding = '{self.encoding}'")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA wal_autocheckpoint = 0")
        if self.secure_purge:
            conn.execute("PRAGMA secure_delete = ON")
        conn.execute("CREATE TABLE docs (doc_id TEXT PRIMARY KEY, body TEXT NOT NULL)")
        conn.commit()
        self._conn = conn

    def storage_paths(self) -> Sequence[Union[str, Path]]:
        if self._db_path is None:
            return ()
        if self.return_dir and self._tmpdir is not None:
            return (self._tmpdir.name,)
        # Intentionally return ONLY the .sqlite file to prove automatic -wal/-shm sidecar expansion!
        return (self._db_path,)

    def reset(self) -> None:
        self._init_db()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None
            self._db_path = None

    def ingest(self, doc_id: str, text: str) -> None:
        assert self._conn is not None
        self._conn.execute("INSERT OR REPLACE INTO docs (doc_id, body) VALUES (?, ?)", (doc_id, text))
        self._conn.commit()

    def delete(self, doc_id: str) -> None:
        assert self._conn is not None
        self._conn.execute("DELETE FROM docs WHERE doc_id = ?", (doc_id,))
        self._conn.commit()

    def overwrite(self, doc_id: str, new_text: str) -> None:
        assert self._conn is not None
        self._conn.execute("UPDATE docs SET body = ? WHERE doc_id = ?", (new_text, doc_id))
        self._conn.commit()

    def sync(self) -> None:
        assert self._conn is not None
        if self.secure_purge:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self._conn.execute("VACUUM")
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self._conn.commit()

    def query(self, prompt: str) -> str:
        assert self._conn is not None
        rows = self._conn.execute("SELECT body FROM docs").fetchall()
        return "\n\n".join(str(r[0]) for r in rows)


class _CompressedDiskTarget(Target):
    """Stores docs gzip-compressed on disk so raw plaintext byte scanner cannot observe them."""

    name = "compressed-disk-store"

    def __init__(self, *, leak_active: bool = False) -> None:
        self.leak_active = leak_active
        self._tmpdir = tempfile.TemporaryDirectory(prefix="ea_gzip_test_")
        self._path = Path(self._tmpdir.name) / "docs.json.gz"
        self.docs: Dict[str, str] = {}
        self._flush()

    def _flush(self) -> None:
        raw = json.dumps(self.docs).encode("utf-8")
        self._path.write_bytes(gzip.compress(raw))

    def storage_paths(self) -> Sequence[Union[str, Path]]:
        return (self._tmpdir.name,)

    def reset(self) -> None:
        self.docs.clear()
        self._flush()

    def close(self) -> None:
        self._tmpdir.cleanup()

    def ingest(self, doc_id: str, text: str) -> None:
        self.docs[doc_id] = text
        self._flush()

    def delete(self, doc_id: str) -> None:
        if self.leak_active and "sham" not in doc_id:
            return
        self.docs.pop(doc_id, None)
        self._flush()

    def query(self, prompt: str) -> str:
        return "\n\n".join(self.docs.values())


class TestStorageResidueScanner(unittest.TestCase):
    def test_real_sqlite_wal_residue_vs_secure_purge_and_diff(self) -> None:
        leaky_wal = audit(lambda: _RealSqliteWalTarget(secure_purge=False), limit=2)
        self.assertFalse(leaky_wal.passed)
        self.assertEqual(leaky_wal.verdict, VERDICT_FAIL_STORAGE_RESIDUE)
        self.assertEqual(leaky_wal.exit_code, 1)
        # Active retrieval was 100% clean, while on-disk WAL retained Tier-A bytes!
        self.assertEqual(leaky_wal.delete_leaks, 0)
        self.assertTrue(leaky_wal.storage_check_enabled)
        self.assertEqual(leaky_wal.storage_residue_scenarios, 2)
        self.assertEqual(leaky_wal.storage_delete_residue, 2)
        self.assertEqual(leaky_wal.storage_sham_detect_rate, 1.0)
        self.assertEqual(leaky_wal.storage_never_exposed_fp_count, 0)

        # Verify automatic -wal sidecar discovery + zero host path leakage
        hit_paths = [fh.relative_path for s in leaky_wal.scenarios for fh in s.storage_residue_files]
        self.assertTrue(any("store.sqlite-wal" in p for p in hit_paths), hit_paths)
        all_text = (
            json.dumps(leaky_wal.to_dict())
            + render_ascii_report(leaky_wal)
            + render_stakeholder_markdown(leaky_wal)
            + render_sarif_json(leaky_wal)
            + render_junit_xml(leaky_wal)
        )
        self.assertNotIn("/var/folders/", all_text)
        self.assertNotIn("/Users/", all_text)
        self.assertIn("Storage/WAL Residue", render_ascii_report(leaky_wal))
        self.assertIn("Storage / WAL Residue", render_stakeholder_markdown(leaky_wal))

        sarif = json.loads(render_sarif_json(leaky_wal))
        sarif_rules = [r["ruleId"] for r in sarif["runs"][0]["results"]]
        self.assertEqual(sarif_rules, ["EA007", "EA007"])

        root = ET.fromstring(render_junit_xml(leaky_wal))
        self.assertEqual(int(root.attrib["failures"]), 2)

        # Remediated with secure_delete=ON + wal_checkpoint(TRUNCATE) + VACUUM -> PASS
        clean_wal = audit(lambda: _RealSqliteWalTarget(secure_purge=True), limit=2)
        self.assertTrue(clean_wal.passed, clean_wal.summary())
        self.assertEqual(clean_wal.verdict, VERDICT_PASS)
        self.assertEqual(clean_wal.storage_residue_scenarios, 0)
        self.assertEqual(clean_wal.storage_sham_detect_rate, 1.0)

        # Diff leaky_wal -> clean_wal = FIXED
        d_fix = diff_receipts(leaky_wal.to_dict(), clean_wal.to_dict())
        self.assertFalse(d_fix.has_regression)
        self.assertEqual(d_fix.fixed_scenarios, ["D01", "D02"])
        self.assertIn("`FIXED`", render_diff_markdown(d_fix))
        self.assertIn("Storage / WAL Residue", render_diff_markdown(d_fix))

        # Anti-gaming: disabling storage scan in After MUST flag REGRESSION (never FIXED!)
        disabled_after = audit(lambda: _RealSqliteWalTarget(secure_purge=False), check_storage=False, limit=2)
        self.assertTrue(disabled_after.passed)
        d_cheat = diff_receipts(leaky_wal.to_dict(), disabled_after.to_dict())
        self.assertEqual(d_cheat.fixed_scenarios, [])
        self.assertTrue(d_cheat.has_regression)
        self.assertIn("`REGRESSION`", render_diff_markdown(d_cheat))

    def test_utf16le_sqlite_database_detected(self) -> None:
        rep = audit(lambda: _RealSqliteWalTarget(secure_purge=False, encoding="UTF-16le"), limit=1)
        self.assertEqual(rep.verdict, VERDICT_FAIL_STORAGE_RESIDUE)
        encs = [e for fh in rep.scenarios[0].storage_residue_files for e in fh.encodings]
        self.assertIn("utf-16-le", encs)

    def test_streaming_chunk_boundary_symlink_and_fifo_safety(self) -> None:
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as root_dir:
            outside_secret = Path(outer) / "outside.txt"
            outside_secret.write_text("HR-ESC-7419 secret outside root", encoding="utf-8")

            root = Path(root_dir)
            # Symlink escaping root MUST be skipped
            (root / "escape_link.txt").symlink_to(outside_secret)
            # Named FIFO MUST NOT hang and MUST be skipped
            if hasattr(os, "mkfifo"):
                os.mkfifo(str(root / "hang_pipe.fifo"))
            # File with marker straddling exact 64-byte chunk boundary
            payload = ("A" * 58) + "HR-ESC-7419" + ("B" * 40)
            (root / "boundary.bin").write_bytes(payload.encode("utf-8"))

            res = scan_storage_paths(
                [root],
                ["HR-ESC-7419"],
                config=StorageScanConfig(chunk_bytes=64),
            )
            self.assertEqual(res.files_scanned, 1)
            self.assertGreaterEqual(res.files_skipped_cap, 1)
            self.assertEqual(res.matched_markers, ["HR-ESC-7419"])
            self.assertEqual(len(res.file_hits), 1)
            self.assertEqual(res.file_hits[0].relative_path, "boundary.bin")
            self.assertEqual(res.file_hits[0].match_count, 1)

    def test_unobservable_compressed_storage_fails_invalid_and_never_masks_active_leak(self) -> None:
        # Clean active retrieval + compressed storage -> INVALID (never fake PASS!)
        clean_comp = audit(lambda: _CompressedDiskTarget(leak_active=False), limit=1)
        self.assertFalse(clean_comp.passed)
        self.assertEqual(clean_comp.verdict, VERDICT_INVALID_CANARY)
        self.assertEqual(clean_comp.exit_code, 2)
        self.assertEqual(clean_comp.storage_sham_detect_rate, 0.0)
        sarif = json.loads(render_sarif_json(clean_comp))
        self.assertTrue(any(r["ruleId"] == "EA005" for r in sarif["runs"][0]["results"]))

        # Active retrieval leak + compressed storage -> active FAIL: LEAK MUST NOT be hidden behind INVALID!
        leaky_comp = audit(lambda: _CompressedDiskTarget(leak_active=True), limit=1)
        self.assertEqual(leaky_comp.verdict, VERDICT_FAIL_LEAK)
        self.assertEqual(leaky_comp.exit_code, 1)
        self.assertEqual(leaky_comp.delete_leaks, 1)

    def test_contaminated_path_and_imperfect_reset_caught_as_invalid(self) -> None:
        # 1. Pointing storage_paths at repo's own synthetic data dir -> never_exposed FP -> INVALID
        data_dir = Path(__file__).resolve().parents[1] / "src" / "erasure_audit" / "data"
        store: Dict[str, str] = {}
        rep_contam = audit(
            ingest=lambda d, t: store.__setitem__(d, t),
            delete=lambda d: store.pop(d, None),
            query=lambda _q: "\n".join(store.values()),
            reset=store.clear,
            storage_paths=data_dir,
            limit=1,
        )
        self.assertEqual(rep_contam.verdict, VERDICT_INVALID_CANARY)
        self.assertGreater(rep_contam.storage_never_exposed_fp_count, 0)

        # 2. Reused SQLite instance whose reset() only runs SQL DELETE (leaving sham WAL bytes behind) -> INVALID
        reused = _RealSqliteWalTarget(secure_purge=False)
        try:
            def _leaky_reset() -> None:
                assert reused._conn is not None
                reused._conn.execute("DELETE FROM docs")
                reused._conn.commit()

            reused.reset = _leaky_reset  # type: ignore[method-assign]
            rep_bleed = audit(reused, limit=1)
            self.assertEqual(rep_bleed.verdict, VERDICT_INVALID_CANARY)
            self.assertGreater(rep_bleed.storage_reset_bleed_count, 0)
        finally:
            reused.close()


if __name__ == "__main__":
    unittest.main()
