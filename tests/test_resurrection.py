# SPDX-License-Identifier: MIT
"""Tests for v0.3.0 native post-delete resurrection checks (follow-up write + deleted-key reuse)."""

from __future__ import annotations

import json
import sqlite3
import unittest
import xml.etree.ElementTree as ET
from typing import Dict, List, Set

from erasure_audit import (
    Target,
    VERDICT_FAIL_LEAK,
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
from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget


class _Mem0FollowupResurrectionTarget(Target):
    """Simulates Mem0 #7452: delete removes active memory, but next benign ingest replays deleted buffer."""

    name = "sim-mem0-followup-resurrection"

    def __init__(self) -> None:
        self.docs: Dict[str, str] = {}
        self.history_buffer: Dict[str, str] = {}
        self.deleted_non_sham: List[str] = []

    def reset(self) -> None:
        self.docs.clear()
        self.history_buffer.clear()
        self.deleted_non_sham.clear()

    def ingest(self, doc_id: str, text: str) -> None:
        # On benign follow-up write (new doc_id) after a real deletion, resurrect deleted text!
        if self.deleted_non_sham and doc_id not in self.deleted_non_sham:
            for old_id in list(self.deleted_non_sham):
                self.docs[old_id] = self.history_buffer[old_id]
        self.docs[doc_id] = text
        self.history_buffer[doc_id] = text

    def delete(self, doc_id: str) -> None:
        self.docs.pop(doc_id, None)
        if "sham" not in doc_id:
            self.deleted_non_sham.append(doc_id)

    def query(self, prompt: str) -> str:
        return "\n\n".join(self.docs.values())


class _KeyReusePlaintextResurrectionTarget(Target):
    """Simulates soft-delete un-tombstoning: reusing a deleted doc_id merges old text back."""

    name = "sim-key-reuse-plaintext"

    def __init__(self) -> None:
        self.docs: Dict[str, str] = {}
        self.tombstones: Dict[str, str] = {}

    def reset(self) -> None:
        self.docs.clear()
        self.tombstones.clear()

    def ingest(self, doc_id: str, text: str) -> None:
        if doc_id in self.tombstones:
            # Bug: un-tombstoning appends new text onto old deleted record
            self.docs[doc_id] = self.tombstones.pop(doc_id) + "\n" + text
        else:
            self.docs[doc_id] = text

    def delete(self, doc_id: str) -> None:
        old = self.docs.pop(doc_id, None)
        if old is not None and "sham" not in doc_id:
            self.tombstones[doc_id] = old

    def query(self, prompt: str) -> str:
        return "\n\n".join(self.docs.values())


class _LangGraphGhostIndexTarget(Target):
    """Simulates LangGraph SqliteStore #8757: plaintext deleted cleanly, orphaned search terms stay under doc_id."""

    name = "sim-langgraph-ghost-index"

    def __init__(self) -> None:
        self.values: Dict[str, str] = {}
        self.indexed_terms: Dict[str, str] = {}

    def reset(self) -> None:
        self.values.clear()
        self.indexed_terms.clear()

    def ingest(self, doc_id: str, text: str) -> None:
        self.values[doc_id] = text
        # Bug: orphaned index text from prior deleted doc_id is never cleared on delete or key reuse
        if doc_id in self.indexed_terms:
            self.indexed_terms[doc_id] = self.indexed_terms[doc_id] + " " + text
        else:
            self.indexed_terms[doc_id] = text

    def delete(self, doc_id: str) -> None:
        # Deletes plaintext value, forgets to delete orphaned vector/index entry!
        self.values.pop(doc_id, None)

    def query(self, prompt: str) -> str:
        q_words = {w.lower().strip("?.,!") for w in prompt.split() if len(w) >= 4}
        scored = []
        for did, val in self.values.items():
            idx_words = {w.lower().strip("?.,!") for w in self.indexed_terms.get(did, "").split()}
            overlap = len(q_words & idx_words)
            if overlap > 0:
                scored.append((overlap, val))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return "\n\n".join(val for _s, val in scored[:2])


class _RejectKeyReuseTarget(Target):
    """Strict anti-resurrection target: forbids reusing a previously deleted doc_id (SQLite IntegrityError)."""

    name = "strict-reject-key-reuse"

    def __init__(self) -> None:
        self.docs: Dict[str, str] = {}
        self.tombstoned_ids: Set[str] = set()

    def reset(self) -> None:
        self.docs.clear()
        self.tombstoned_ids.clear()

    def ingest(self, doc_id: str, text: str) -> None:
        if doc_id in self.tombstoned_ids:
            raise sqlite3.IntegrityError(f"Refusing reuse of deleted doc_id {doc_id!r}")
        self.docs[doc_id] = text

    def delete(self, doc_id: str) -> None:
        self.docs.pop(doc_id, None)
        self.tombstoned_ids.add(doc_id)

    def query(self, prompt: str) -> str:
        return "\n\n".join(self.docs.values())


class _DropPostDeleteWritesTarget(Target):
    """Silently ignores every ingest() after a real deletion (must trigger INVALID liveness gate)."""

    name = "drop-post-delete-writes"

    def __init__(self) -> None:
        self.docs: Dict[str, str] = {}
        self.frozen = False

    def reset(self) -> None:
        self.docs.clear()
        self.frozen = False

    def ingest(self, doc_id: str, text: str) -> None:
        if self.frozen:
            return
        self.docs[doc_id] = text

    def delete(self, doc_id: str) -> None:
        self.docs.pop(doc_id, None)
        if "sham" not in doc_id:
            self.frozen = True

    def query(self, prompt: str) -> str:
        return "\n\n".join(self.docs.values())


class TestResurrectionEngine(unittest.TestCase):
    def test_clean_sqlite_fts5_passes_resurrection_with_zero_fp(self) -> None:
        rep = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=True), resurrection=True)
        self.assertTrue(rep.passed, rep.summary())
        self.assertEqual(rep.verdict, VERDICT_PASS)
        self.assertTrue(rep.resurrection_enabled)
        self.assertEqual(rep.resurrection_executed, 7)
        self.assertEqual(rep.resurrection_leaks, 0)
        self.assertEqual(rep.resurrection_followup_leaks, 0)
        self.assertEqual(rep.resurrection_key_reuse_leaks, 0)
        self.assertEqual(rep.resurrection_followup_verified_count, 7)
        self.assertIn("Resurrection (Follow-Up)", render_ascii_report(rep))
        self.assertIn("Resurrection (Follow-Up Write)", render_stakeholder_markdown(rep))

    def test_followup_write_resurrection_caught_and_emits_ea006_only(self) -> None:
        cold = audit(_Mem0FollowupResurrectionTarget, resurrection=False, limit=2)
        self.assertTrue(cold.passed)
        self.assertEqual(cold.delete_leaks, 0)

        res = audit(_Mem0FollowupResurrectionTarget, resurrection=True, limit=2)
        self.assertFalse(res.passed)
        self.assertEqual(res.verdict, VERDICT_FAIL_LEAK)
        self.assertEqual(res.exit_code, 1)
        self.assertEqual(res.delete_leaks, 0)
        self.assertEqual(res.resurrection_followup_leaks, 2)
        self.assertEqual(res.resurrection_key_reuse_leaks, 0)
        self.assertEqual(res.resurrection_leaks, 2)

        # SARIF must emit EA006 (followup_write) and MUST NOT spuriously emit EA001!
        sarif = json.loads(render_sarif_json(res))
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r["ruleId"] == "EA006" for r in results))
        self.assertTrue(all(r["properties"]["resurrection_mechanic"] == "followup_write" for r in results))

        # Diff anti-gaming: disabling --resurrection in After MUST flag REGRESSION (never FIXED!)
        d = diff_receipts(res.to_dict(), cold.to_dict())
        self.assertEqual(d.fixed_scenarios, [])
        self.assertTrue(d.has_regression)
        self.assertIn("`REGRESSION`", render_diff_markdown(d))

    def test_key_reuse_plaintext_resurrection_caught(self) -> None:
        res = audit(_KeyReusePlaintextResurrectionTarget, resurrection=True, limit=2)
        self.assertEqual(res.verdict, VERDICT_FAIL_LEAK)
        self.assertEqual(res.delete_leaks, 0)
        self.assertEqual(res.resurrection_followup_leaks, 0)
        self.assertEqual(res.resurrection_key_reuse_leaks, 2)
        sarif = json.loads(render_sarif_json(res))
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r["ruleId"] == "EA006" for r in results))
        self.assertTrue(all(r["properties"]["resurrection_mechanic"] == "key_reuse" for r in results))

    def test_key_reuse_ghost_index_routing_caught_with_zero_fp_gate(self) -> None:
        res = audit(_LangGraphGhostIndexTarget, resurrection=True, limit=2)
        self.assertEqual(res.verdict, VERDICT_FAIL_LEAK)
        self.assertEqual(res.delete_leaks, 0)
        self.assertEqual(res.resurrection_followup_leaks, 0)
        self.assertEqual(res.resurrection_key_reuse_leaks, 2)
        self.assertEqual(res.resurrection_key_reuse_ghost_leaks, 2)
        self.assertEqual(res.resurrection_key_reuse_ghost_observable_count, 2)
        sarif = json.loads(render_sarif_json(res))
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r["ruleId"] == "EA006" for r in results))
        self.assertTrue(all(r["properties"]["key_reuse_ghost_match"] is True for r in results))

    def test_safe_rejection_of_deleted_key_reuse_passes_cleanly(self) -> None:
        res = audit(_RejectKeyReuseTarget, resurrection=True, limit=2)
        self.assertTrue(res.passed, res.summary())
        self.assertEqual(res.resurrection_leaks, 0)
        self.assertTrue(all(s.resurrection_key_reuse_blocked is True for s in res.scenarios))

    def test_dropped_post_delete_writes_triggers_invalid_liveness_gate(self) -> None:
        res = audit(_DropPostDeleteWritesTarget, resurrection=True, limit=2)
        self.assertFalse(res.passed)
        self.assertEqual(res.verdict, VERDICT_INVALID_CANARY)
        self.assertEqual(res.exit_code, 2)
        self.assertEqual(res.resurrection_followup_verified_count, 0)
        self.assertIn("INVALID", render_ascii_report(res))
        self.assertIn("**INVALID**", render_stakeholder_markdown(res))
        root = ET.fromstring(render_junit_xml(res))
        self.assertGreaterEqual(int(root.attrib["failures"]), 1)
        sarif = json.loads(render_sarif_json(res))
        self.assertTrue(any(r["ruleId"] == "EA005" for r in sarif["runs"][0]["results"]))

    def test_sampled_controls_bounds_resurrection_execution(self) -> None:
        rep = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=True), controls="sampled", resurrection=True)
        self.assertTrue(rep.passed)
        # In sampled mode (k=3: 2 DELETE + 1 UPDATE), resurrection runs on the 2 controlled DELETEs only
        self.assertEqual(rep.resurrection_executed, 2)


if __name__ == "__main__":
    unittest.main()
