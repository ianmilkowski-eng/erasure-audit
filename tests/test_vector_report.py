# SPDX-License-Identifier: MIT
"""Check the optional LangGraph report without downloading models or using a server."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT / "examples"), *sys.path]):
    import langgraph_store_audit as example


class TestVectorReport(unittest.TestCase):
    def setUp(self) -> None:
        # Reuse the recorded shapes, including the optional PostgreSQL results.
        report = (ROOT / "runs" / "langgraph_upstream_vectors.md").read_text(encoding="utf-8")
        self.payload = json.loads(report.split("```json\n")[1].split("```")[0])

    def test_counts_follow_measurements_even_when_defaults_work_and_fixes_fail(self) -> None:
        sqlite = self.payload["sqlite_store"]["before_default"]
        sqlite.update(pragma_foreign_keys=1, delete_orphan_vectors="0/4", delete_key_reuse_top1_matches="0/4")
        self.payload["postgres_store"]["after_delete_before_put"]["delete_orphan_vectors"] = "2/4"
        secure = self.payload["sqlite_saver"]["after_secure_delete_and_truncate"]
        secure.update(live_sql_rows="1/4", wal_verbatim_canary_bytes_open="3/4")

        summary = example._render_report(self.payload, "digest", 4, 3).split("```json")[0]
        self.assertIn("4 deletions and 3 edits", summary)
        self.assertIn("`SqliteStore` default (`foreign_keys=1`) | 0/4 | 0/4 |", summary)
        self.assertIn("`PostgresStore` delete before put | 2/4 | Not tested |", summary)
        self.assertIn("Enable secure deletion and truncate log | 1/4 | 3/4 |", summary)
        self.assertNotRegex(summary, r"\b(PASS|FAIL|PRESENT|CLEAR)\b")

    def test_archived_results_are_protected_before_any_audit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vector archive ") as tmp:
            root = Path(tmp)
            saved = root / "runs" / "langgraph_upstream_vectors.md"
            saved.parent.mkdir()
            saved.write_text("archived", encoding="utf-8")
            alias = root / "alias.md"
            os.link(saved, alias)
            with patch.object(example, "__file__", str(root / "examples" / "example.py")):
                for output in [saved, alias]:
                    with self.subTest(output=output), self.assertRaisesRegex(ValueError, "--out"):
                        example.run_upstream_vectors_audit(out_md=str(output))
            self.assertEqual(saved.read_text(encoding="utf-8"), "archived")

    def test_default_output_and_custom_path_without_postgres(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vector report ") as tmp, ExitStack() as stack:
            root = Path(tmp)
            stack.callback(os.chdir, Path.cwd())
            os.chdir(root)
            stack.enter_context(patch.object(example.importlib.metadata, "version", return_value="test"))
            for function, key in [
                ("_audit_sqlite_store", "sqlite_store"),
                ("_audit_inmemory_store", "in_memory_store"),
                ("_audit_sqlite_saver", "sqlite_saver"),
            ]:
                stack.enter_context(patch.object(example, function, return_value=self.payload[key]))
            postgres = stack.enter_context(patch.object(example, "_audit_postgres_store"))
            for args, path in [
                ([], root / "audit-output" / "langgraph_upstream_vectors.md"),
                (["--out", "my report/results.md"], root / "my report" / "results.md"),
            ]:
                argv = ["example", "--upstream-vectors", *args]
                with patch.object(sys, "argv", argv), redirect_stdout(io.StringIO()):
                    example.main()
                report = path.read_text(encoding="utf-8")
                self.assertIn("PostgreSQL was skipped", report)
                payload = json.loads(report.split("```json\n")[1].split("```")[0])
                self.assertNotIn("postgres_store", payload)
                canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
                self.assertIn(hashlib.sha256(canonical).hexdigest(), report)
            postgres.assert_not_called()

    def test_postgres_checks_are_read_only_and_reject_existing_tables_or_missing_pgvector(self) -> None:
        cursor = Mock()
        cursor.fetchone.side_effect = [(1,), None, None, None, (1,)]
        with self.assertRaisesRegex(ValueError, "fresh, disposable"):
            example._check_postgres_database(cursor)
        with self.assertRaisesRegex(ValueError, "pgvector"):
            example._check_postgres_database(cursor)
        example._check_postgres_database(cursor)
        for query in cursor.execute.call_args_list:
            self.assertTrue(query.args[0].strip().startswith("SELECT"))
