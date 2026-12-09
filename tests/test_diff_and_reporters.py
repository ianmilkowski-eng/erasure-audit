# SPDX-License-Identifier: MIT
"""Tests for diff_receipts, JUnit XML, Stakeholder Markdown, verify-run, and self-test."""

from __future__ import annotations

import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from erasure_audit import VERDICT_FAIL_LEAK, VERDICT_PASS, audit, diff_receipts
from erasure_audit.cli import main as cli_main
from erasure_audit.diff import render_diff_markdown
from erasure_audit.reporters import (
    SCOPE_DISCLAIMER,
    render_ascii_report,
    render_junit_xml,
    render_stakeholder_markdown,
    verify_run_file,
    write_json_receipt,
)
from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget


class TestDiffAndReporters(unittest.TestCase):
    def test_selftest_sqlite_leaky_vs_clean_and_diff(self) -> None:
        leaky = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=False))
        clean = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=True))

        self.assertEqual(leaky.verdict, VERDICT_FAIL_LEAK)
        self.assertEqual(leaky.delete_leaks, 7)
        self.assertEqual(leaky.update_leaks, 3)

        self.assertEqual(clean.verdict, VERDICT_PASS)
        self.assertEqual(clean.delete_leaks, 0)
        self.assertEqual(clean.update_leaks, 0)
        self.assertEqual(clean.sham_detect_rate, 1.0)
        self.assertEqual(clean.surviving_recall_baseline, 1.0)
        self.assertEqual(clean.surviving_recall_del, 1.0)

        # Diff Before (leaky) -> After (clean) shows 10 fixed, 0 regressions
        diff_fix = diff_receipts(leaky.to_dict(), clean.to_dict())
        self.assertFalse(diff_fix.has_regression)
        self.assertEqual(len(diff_fix.fixed_scenarios), 10)
        self.assertEqual(diff_fix.regressed_scenarios, [])
        md = render_diff_markdown(diff_fix)
        self.assertIn("FIXED", md)
        self.assertIn("not a legal or regulatory compliance certification", md)

        # Reverse diff (clean -> leaky) MUST flag regression
        diff_reg = diff_receipts(clean.to_dict(), leaky.to_dict())
        self.assertTrue(diff_reg.has_regression)
        self.assertEqual(len(diff_reg.regressed_scenarios), 10)

    def test_reporters_and_run_sha256_tamper_detection(self) -> None:
        leaky = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=False))

        ascii_out = render_ascii_report(leaky, verbose=True)
        self.assertIn("FAIL: LEAK", ascii_out)
        self.assertIn("HR-ESC-7419", ascii_out)

        md_out = render_stakeholder_markdown(leaky, rerun_command="erasure-audit self-test")
        self.assertIn(SCOPE_DISCLAIMER, md_out)
        self.assertIn("erasure-audit self-test", md_out)
        self.assertIn("## Per-Scenario Breakdown", md_out)

        xml_out = render_junit_xml(leaky)
        root = ET.fromstring(xml_out)
        self.assertEqual(root.tag, "testsuite")
        self.assertEqual(root.attrib["tests"], "10")
        self.assertEqual(root.attrib["failures"], "10")

        with tempfile.TemporaryDirectory() as td:
            json_path = Path(td) / "receipt.json"
            write_json_receipt(leaky, str(json_path))
            ok, rec, comp = verify_run_file(str(json_path))
            self.assertTrue(ok)
            self.assertEqual(rec, comp)
            self.assertEqual(cli_main(["verify-run", str(json_path)]), 0)

            # Tamper with verdict and assert verify-run fails with exit code 1
            tampered = json.loads(json_path.read_text(encoding="utf-8"))
            tampered["verdict"] = "PASS"
            json_path.write_text(json.dumps(tampered), encoding="utf-8")
            ok2, _, _ = verify_run_file(str(json_path))
            self.assertFalse(ok2)
            self.assertEqual(cli_main(["verify-run", str(json_path)]), 1)

    def test_cli_diff_fail_on_regression_exit_codes(self) -> None:
        leaky = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=False))
        clean = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=True))

        with tempfile.TemporaryDirectory() as td:
            p_before = Path(td) / "before.json"
            p_after = Path(td) / "after.json"
            p_md = Path(td) / "diff.md"
            write_json_receipt(leaky, str(p_before))
            write_json_receipt(clean, str(p_after))

            rc_ok = cli_main(["diff", str(p_before), str(p_after), "--out", str(p_md), "--fail-on-regression"])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(p_md.exists())

            rc_reg = cli_main(["diff", str(p_after), str(p_before), "--fail-on-regression"])
            self.assertEqual(rc_reg, 1)


if __name__ == "__main__":
    unittest.main()
