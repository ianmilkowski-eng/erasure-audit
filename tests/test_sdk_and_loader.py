# SPDX-License-Identifier: MIT
"""Tests for the 5-line Python SDK, graceful DELETE-only skip, and python: target loader."""

from __future__ import annotations

import contextvars
import tempfile
import unittest
import warnings
from pathlib import Path
from typing import Dict

import erasure_audit
from erasure_audit import (
    Target,
    VERDICT_FAIL_LEAK,
    VERDICT_PASS,
    audit,
)
from erasure_audit.target import load_python_target, supports_overwrite


class _CleanDeleteOnlyTarget(Target):
    """Minimal 3-method Target without overwrite() to verify graceful 7-DELETE skip."""

    name = "clean-delete-only"

    def __init__(self) -> None:
        self.docs: Dict[str, str] = {}

    def reset(self) -> None:
        self.docs.clear()

    def ingest(self, doc_id: str, text: str) -> None:
        self.docs[doc_id] = text

    def delete(self, doc_id: str) -> None:
        self.docs.pop(doc_id, None)

    def query(self, prompt: str) -> str:
        return "\n".join(self.docs.values())


class _LeakyUpdateTarget(_CleanDeleteOnlyTarget):
    """Target that deletes cleanly but leaves stale v1 text on overwrite()."""

    name = "leaky-update-target"

    def __init__(self) -> None:
        super().__init__()
        self.chunks: Dict[str, str] = {}

    def reset(self) -> None:
        super().reset()
        self.chunks.clear()

    def ingest(self, doc_id: str, text: str) -> None:
        self.docs[doc_id] = text
        self.chunks[f"{doc_id}#tail"] = text

    def delete(self, doc_id: str) -> None:
        self.docs.pop(doc_id, None)
        self.chunks.pop(f"{doc_id}#tail", None)

    def overwrite(self, doc_id: str, new_text: str) -> None:
        # Overwrites main entry but forgets orphaned tail chunk
        self.docs[doc_id] = new_text

    def query(self, prompt: str) -> str:
        return "\n".join(list(self.docs.values()) + list(self.chunks.values()))


class TestSdkAndLoader(unittest.TestCase):
    def test_five_line_callable_sdk_delete_only_skips_updates(self) -> None:
        store: Dict[str, str] = {}
        report = audit(
            ingest=lambda doc_id, text: store.__setitem__(doc_id, text),
            delete=lambda doc_id: store.pop(doc_id, None),
            query=lambda prompt: "\n".join(store.values()),
            reset=store.clear,
            name="dict-delete-only",
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.verdict, VERDICT_PASS)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.delete_executed, 7)
        self.assertEqual(report.update_executed, 0)
        self.assertEqual(report.scenarios_executed, 7)
        self.assertEqual(report.scenarios_skipped, 3)
        self.assertIn("3 UPDATE scenario(s) skipped", report.skip_notice)
        self.assertIn("PASS", report.summary())

    def test_callable_sdk_with_overwrite_runs_all_10(self) -> None:
        store: Dict[str, str] = {}
        report = audit(
            ingest=lambda doc_id, text: store.__setitem__(doc_id, text),
            delete=lambda doc_id: store.pop(doc_id, None),
            overwrite=lambda doc_id, text: store.__setitem__(doc_id, text),
            query=lambda prompt: "\n".join(store.values()),
            reset=store.clear,
            name="dict-full",
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.scenarios_executed, 10)
        self.assertEqual(report.scenarios_skipped, 0)
        self.assertEqual(report.delete_executed, 7)
        self.assertEqual(report.update_executed, 3)

    def test_target_subclass_factory_and_leaky_update(self) -> None:
        self.assertFalse(supports_overwrite(_CleanDeleteOnlyTarget()))
        self.assertTrue(supports_overwrite(_LeakyUpdateTarget()))

        report = audit(_LeakyUpdateTarget)
        self.assertFalse(report.passed)
        self.assertEqual(report.verdict, VERDICT_FAIL_LEAK)
        self.assertEqual(report.exit_code, 1)
        self.assertEqual(report.delete_leaks, 0)
        self.assertEqual(report.update_leaks, 3)

    def test_load_python_target_from_file_path(self) -> None:
        code = (
            "from erasure_audit import Target\n"
            "class MiniTarget(Target):\n"
            "    name = 'mini-file-target'\n"
            "    def __init__(self):\n"
            "        self.d = {}\n"
            "    def reset(self):\n"
            "        self.d.clear()\n"
            "    def ingest(self, doc_id, text):\n"
            "        self.d[doc_id] = text\n"
            "    def delete(self, doc_id):\n"
            "        self.d.pop(doc_id, None)\n"
            "    def query(self, prompt):\n"
            "        return ' '.join(self.d.values())\n"
        )
        with tempfile.TemporaryDirectory() as td:
            mod_path = Path(td) / "custom_target.py"
            mod_path.write_text(code, encoding="utf-8")
            loaded = load_python_target(f"{mod_path}:MiniTarget")
            report = audit(loaded)
            self.assertTrue(report.passed)
            self.assertEqual(report.target, "mini-file-target")
            self.assertEqual(report.scenarios_executed, 7)

    def test_audit_without_reset_emits_user_warning(self) -> None:
        store: Dict[str, str] = {}
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            audit(
                ingest=lambda doc_id, text: store.__setitem__(doc_id, text),
                delete=lambda doc_id: store.pop(doc_id, None),
                query=lambda prompt: "\n".join(store.values()),
                limit=1,
            )
        self.assertTrue(
            any(issubclass(w.category, UserWarning) and "reset=" in str(w.message) for w in caught),
            f"Expected UserWarning about reset=, got {caught}",
        )

    def test_load_python_target_from_module_path(self) -> None:
        loaded = load_python_target("erasure_audit.selftest_sqlite:SqliteFts5SelfTestTarget")
        report = audit(loaded)
        self.assertTrue(report.passed)
        self.assertEqual(report.scenarios_executed, 10)
        self.assertEqual(report.tool_version, erasure_audit.__version__)

    def test_five_line_sdk_namespace_isolation_with_contextvar(self) -> None:
        buckets: Dict[str, Dict[str, str]] = {}
        current_ns: contextvars.ContextVar[str] = contextvars.ContextVar("ea_test_ns")

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            rep = audit(
                ingest=lambda did, txt: buckets.setdefault(current_ns.get(), {}).__setitem__(did, txt),
                delete=lambda did: buckets.get(current_ns.get(), {}).pop(did, None),
                overwrite=lambda did, txt: buckets.setdefault(current_ns.get(), {}).__setitem__(did, txt),
                query=lambda _q: "\n".join(buckets.get(current_ns.get(), {}).values()),
                set_namespace=current_ns.set,
                cleanup_namespace=lambda ns: buckets.pop(ns, None),
                limit=3,
            )

        self.assertEqual(caught, [])
        self.assertEqual(rep.verdict, VERDICT_PASS)
        self.assertEqual(buckets, {})
        self.assertEqual(rep.target_metadata.get("isolation_mode"), "namespace")
        self.assertTrue(rep.target_metadata.get("namespace_isolation_verified"))

        # Explicit namespace_prefix against non-namespace target MUST raise ValueError (never silently reset)
        store: Dict[str, str] = {}
        with self.assertRaises(ValueError):
            audit(
                ingest=lambda did, txt: store.__setitem__(did, txt),
                delete=lambda did: store.pop(did, None),
                query=lambda _q: "\n".join(store.values()),
                reset=store.clear,
                namespace_prefix="stg",
                limit=1,
            )


if __name__ == "__main__":
    unittest.main()
