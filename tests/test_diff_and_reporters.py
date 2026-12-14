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
    SARIF_SCHEMA_URL,
    SCOPE_DISCLAIMER,
    _sarif_artifact_uri,
    render_ascii_report,
    render_junit_xml,
    render_sarif_json,
    render_stakeholder_markdown,
    verify_run_file,
    write_json_receipt,
    write_sarif_report,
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

    def test_sarif_210_reporter_and_cli_flag(self) -> None:
        self.assertEqual(
            _sarif_artifact_uri("python:./examples/llamaindex_docstore_audit.py:Target"),
            "examples/llamaindex_docstore_audit.py",
        )
        self.assertEqual(_sarif_artifact_uri("python:../escape.py:Cls"), "erasure-audit-target.json")
        self.assertEqual(_sarif_artifact_uri("python:/abs/path.py:Cls"), "erasure-audit-target.json")
        self.assertEqual(_sarif_artifact_uri("http://127.0.0.1:8080"), "erasure-audit-target.json")

        leaky = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=False))
        clean = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=True))

        leaky_sarif = json.loads(render_sarif_json(leaky))
        self.assertEqual(leaky_sarif["$schema"], SARIF_SCHEMA_URL)
        self.assertEqual(leaky_sarif["version"], "2.1.0")
        self.assertEqual(len(leaky_sarif["runs"]), 1)
        run_obj = leaky_sarif["runs"][0]
        self.assertEqual(run_obj["tool"]["driver"]["name"], "erasure-audit")
        self.assertEqual(len(run_obj["results"]), 10)
        rule_ids = {r["ruleId"] for r in run_obj["results"]}
        self.assertEqual(rule_ids, {"EA001", "EA002"})
        for r in run_obj["results"]:
            self.assertIn("ruleIndex", r)
            self.assertIn("primaryLocationLineHash", r["partialFingerprints"])
            phys = r["locations"][0]["physicalLocation"]
            self.assertNotIn("://", phys["artifactLocation"]["uri"])
            self.assertEqual(phys["artifactLocation"]["uriBaseId"], "%SRCROOT%")
            self.assertEqual(phys["region"]["startLine"], 1)
        self.assertIn(SCOPE_DISCLAIMER, run_obj["invocations"][0]["properties"]["disclaimer"])

        clean_sarif = json.loads(render_sarif_json(clean))
        self.assertEqual(clean_sarif["runs"][0]["results"], [])
        self.assertTrue(clean_sarif["runs"][0]["invocations"][0]["executionSuccessful"])

        with tempfile.TemporaryDirectory() as td:
            out_sarif = Path(td) / "clean.sarif"
            write_sarif_report(clean, str(out_sarif))
            self.assertEqual(json.loads(out_sarif.read_text(encoding="utf-8"))["version"], "2.1.0")

            cli_sarif = Path(td) / "cli.sarif"
            rc = cli_main([
                "run",
                "--target",
                "python:erasure_audit.selftest_sqlite:SqliteFts5SelfTestTarget",
                "--sarif",
                str(cli_sarif),
                "--limit",
                "2",
            ])
            self.assertEqual(rc, 0)
            parsed = json.loads(cli_sarif.read_text(encoding="utf-8"))
            self.assertEqual(parsed["version"], "2.1.0")
            self.assertEqual(parsed["runs"][0]["results"], [])
            self.assertEqual(parsed["runs"][0]["invocations"][0]["properties"]["verdict"], VERDICT_PASS)


if __name__ == "__main__":
    unittest.main()
