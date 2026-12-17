# SPDX-License-Identifier: MIT
"""CLI failures must leave inputs intact and return an actionable error."""

import io
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from erasure_audit.cli import main
from erasure_audit.reporters import write_json_receipt
from erasure_audit.runner import compute_run_sha256, run_audit
from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget


RUN = ["run", "--target", "python:erasure_audit.selftest_sqlite:SqliteFts5SelfTestTarget", "--limit", "2"]


class TestCliErrors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_audit(SqliteFts5SelfTestTarget, limit=2)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="cli errors ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.good = self.root / "run.json"
        write_json_receipt(self.report, str(self.good))

    def assert_error(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([str(arg) for arg in args])
        self.assertEqual(code, 2, out.getvalue() + err.getvalue())
        self.assertIn("ERROR", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        return err.getvalue()

    def test_diff_requires_both_checksums_and_valid_receipts(self):
        bad = self.root / "broken.json"
        dest = self.root / "diff.md"
        edited = json.loads(self.good.read_text(encoding="utf-8"))
        edited["verdict"] = "FAIL: LEAK"
        incomplete = {"run_sha256": compute_run_sha256({})}
        for content in (json.dumps(edited), "{}", "[]", "invalid", json.dumps(incomplete)):
            bad.write_text(content, encoding="utf-8")
            for before, after in ((bad, self.good), (self.good, bad)):
                with self.subTest(before=before, content=content[:30]):
                    error = self.assert_error("diff", before, after, "--out", dest, "--fail-on-regression")
                    self.assertIn(bad.name, error)
                    self.assertFalse(dest.exists())

    def test_diff_cannot_overwrite_either_receipt(self):
        original = self.good.read_bytes()
        alias = self.root / "alias"
        os.link(self.good, alias)
        other = self.root / "other.json"
        other.write_bytes(original)
        for dest in (self.good, alias, other):
            self.assertIn("--out", self.assert_error("diff", self.good, other, "--out", dest))
            self.assertEqual(self.good.read_bytes(), original)
            self.assertEqual(other.read_bytes(), original)

    def test_run_checks_all_outputs_before_writing(self):
        dest = self.root / "report.json"
        for flag in ("--junit", "--sarif", "--out"):
            self.assertIn(flag, self.assert_error(*RUN, flag, dest, "--json", dest))
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(dest)):
            self.assertIn("--github-summary", self.assert_error(*RUN, "--github-summary", "--json", dest))
        self.assertFalse(dest.exists())

    def test_run_rejects_symlink_to_a_future_report(self):
        dest = self.root / "report.json"
        alias = self.root / "report.md"
        try:
            alias.symlink_to(dest)
        except OSError as exc:
            self.skipTest(str(exc))
        self.assertIn("--json", self.assert_error(*RUN, "--json", dest, "--out", alias))
        self.assertFalse(dest.exists())

    def test_target_database_and_companions_are_never_reports(self):
        db = self.root / "fixtures.sqlite"
        conn = sqlite3.connect(db)
        try:
            conn.execute("CREATE TABLE keep_me (id INTEGER)")
            conn.commit()
        finally:
            conn.close()
        original = db.read_bytes()
        target = self.root / "fixture.py"
        target.write_text(
            "from pathlib import Path\n"
            "from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget\n"
            "class Demo(SqliteFts5SelfTestTarget):\n"
            "    def storage_paths(self): return (Path(__file__).with_name('fixtures.sqlite'),)\n",
            encoding="utf-8",
        )
        run = ["run", "--target", f"python:{target}:Demo", "--check-storage", "--fail-on-leak", "--limit", "1"]
        first = self.root / "first.md"
        for suffix in ("", "-wal", "-shm", "-journal"):
            dest = Path(str(db) + suffix)
            with self.subTest(suffix=suffix):
                self.assertIn("storage_paths", self.assert_error(*run, "--out", first, "--json", dest))
                self.assertFalse(first.exists())
                self.assertEqual(db.read_bytes(), original)
                if suffix:
                    self.assertFalse(dest.exists())

        wal = Path(str(db) + "-wal")
        wal.write_bytes(b"preserve this companion file")
        alias = self.root / "link"
        os.link(wal, alias)
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(alias)):
            self.assertIn("--github-summary", self.assert_error(*run, "--json", first, "--github-summary"))
        self.assertFalse(first.exists())
        self.assertEqual(wal.read_bytes(), b"preserve this companion file")

    def test_late_storage_paths_from_every_instance_survive_cleanup(self):
        # One probe, three main tests, one cache test and three ID-reuse tests.
        for instance in range(8):
            db = self.root / f"store-{instance}"
            db.write_bytes(b"keep this file")

            class Dynamic(SqliteFts5SelfTestTarget):
                counter = 0

                def __init__(self):
                    super().__init__()
                    self.index = Dynamic.counter
                    Dynamic.counter += 1
                    self.path = db if self.index == 0 else None

                def ingest(self, doc_id, text):
                    super().ingest(doc_id, text)
                    if self.index == instance:
                        self.path = db

                def storage_paths(self):
                    return (self.path,) if self.index == instance and self.path else ()

                def close(self):
                    self.path = None
                    super().close()

            with self.subTest(instance=instance), patch("erasure_audit.cli._resolve_target", return_value=Dynamic):
                error = self.assert_error(*RUN[:3], "--limit", "1", "--warm-cache", "--resurrection",
                                          "--no-check-storage", "--sarif", db)
                self.assertIn("storage_paths", error)
                self.assertEqual(db.read_bytes(), b"keep this file")

    def test_storage_directory_protects_new_files_and_links(self):
        store = self.root / "store"
        store.mkdir()
        db = store / "data"
        db.write_bytes(b"keep this file")
        link = self.root / "external-link"
        os.link(db, link)

        class Folder(SqliteFts5SelfTestTarget):
            def storage_paths(self):
                return (store,)

        with patch("erasure_audit.cli._resolve_target", return_value=Folder):
            for dest in (link, db, store / "nested" / "report"):
                self.assertIn("--junit", self.assert_error(*RUN, "--junit", dest))
                self.assertEqual(db.read_bytes(), b"keep this file")
                self.assertFalse((store / "nested").exists())

    def test_storage_filename_preserves_spaces(self):
        db = self.root / " file "
        db.write_bytes(b"keep this file")

        class Spaced(SqliteFts5SelfTestTarget):
            def storage_paths(self):
                return (db,)

        with patch("erasure_audit.cli._resolve_target", return_value=Spaced):
            self.assertIn("storage_paths", self.assert_error(*RUN, "--json", db))
        self.assertIn("--storage-path", self.assert_error(*RUN, "--storage-path", db, "--json", db))
        self.assertEqual(db.read_bytes(), b"keep this file")

    def test_report_hides_storage_and_absolute_paths_in_rerun_command(self):
        db = self.root / "private test file"
        db.write_bytes(b"example")
        dest = self.root / "report.md"
        for option in ("--storage-path", "--storage-pa"):
            for flags in ([option, str(db)], [f"{option}={db}"]):
                with self.subTest(flags=flags), redirect_stdout(io.StringIO()):
                    self.assertEqual(main([*RUN, *flags, f"--out={dest}"]), 0)
                    content = dest.read_text(encoding="utf-8")
                    self.assertIn("<storage-path>", content)
                    self.assertIn("<local-path>", content)
                    self.assertNotIn(str(self.root), content)

    def test_temporary_target_link_is_checked_before_close(self):
        db = self.root / "permanent"
        db.write_bytes(b"keep this file")
        link = self.root / "temporary"

        class Linked(SqliteFts5SelfTestTarget):
            def __init__(self):
                super().__init__()
                os.link(db, link)

            def storage_paths(self):
                return (link,)

            def close(self):
                link.unlink(missing_ok=True)
                super().close()

        with patch("erasure_audit.cli._resolve_target", return_value=Linked):
            self.assertIn("storage_paths", self.assert_error(*RUN, "--json", db))
        self.assertFalse(link.exists())
        self.assertEqual(db.read_bytes(), b"keep this file")

    def test_future_output_aliases_follow_the_destination_volume(self):
        probe = self.root / "probe"
        probe.touch()
        first = self.root / "new" / "first.json"
        second = self.root / "NEW" / "FIRST.json"
        args = [*RUN, "--json", str(first), "--junit", str(second)]
        if (self.root / "PROBE").exists():
            self.assertIn("--junit", self.assert_error(*args))
            self.assertFalse(first.parent.exists())
        else:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 0)
            self.assertEqual(json.loads(first.read_text(encoding="utf-8"))["verdict"], "PASS")
            self.assertTrue(second.read_bytes().startswith(b"<?xml"))

    def test_folder_needed_by_one_report_cannot_be_another_report(self):
        dest = self.root / "shared"
        for a, b in ((dest, dest / "subfile"), (dest / "subfile", dest)):
            self.assertIn("--json", self.assert_error(*RUN, "--out", a, "--json", b))
            self.assertFalse(dest.exists())

    def test_run_protects_target_scenarios_and_storage(self):
        target = self.root / "example.py"
        source = "from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget as Target\n"
        target.write_text(source, encoding="utf-8")
        self.assertIn("--target", self.assert_error("run", "--target", f"python:{target}:Target", "--json", target))
        self.assertEqual(target.read_text(encoding="utf-8"), source)
        original = self.good.read_bytes()
        alias = self.root / "alias"
        os.link(self.good, alias)
        for flag in ("--scenarios", "--storage-path"):
            self.assertIn(flag, self.assert_error(*RUN, flag, self.good, "--out", alias))
        self.assertEqual(self.good.read_bytes(), original)

    def test_run_and_diff_handle_write_errors(self):
        blocked = self.good / "not-a-directory"
        for command in (RUN, ["diff", self.good, self.good]):
            self.assertIn(self.good.name, self.assert_error(*command, "--out", blocked))

    def test_runtime_error_in_user_target(self):
        path = self.root / "target.py"
        path.write_text("def target():\n    raise RuntimeError('database unavailable')\n", encoding="utf-8")
        self.assertIn("database unavailable", self.assert_error("run", "--target", f"python:{path}:target"))
