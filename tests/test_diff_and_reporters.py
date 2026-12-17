# SPDX-License-Identifier: MIT
"""Tests for diff_receipts, JUnit XML, Stakeholder Markdown, verify-run, and self-test."""

from __future__ import annotations

import copy
import inspect
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from erasure_audit import (
    Target,
    VERDICT_FAIL_LEAK,
    VERDICT_FAIL_RECALL,
    VERDICT_INVALID_CANARY,
    VERDICT_PASS,
    audit,
    diff_receipts,
)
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

    def test_reports_distinguish_partial_key_reuse_coverage(self) -> None:
        clean = audit(SqliteFts5SelfTestTarget, resurrection=True, limit=2)
        partial = replace(clean, resurrection_key_reuse_ghost_observable_count=1)
        self.assertIn("0/2 (ghost: 0/1 observable)", render_ascii_report(partial))
        self.assertIn("`0` ghost-index / `1` observable", render_stakeholder_markdown(partial))
        blocked = replace(clean, resurrection_key_reuse_ghost_observable_count=0)
        self.assertIn("0/2 (ghost: unobservable)", render_ascii_report(blocked))

    def test_utility_row_does_not_pass_a_recall_collapse(self) -> None:
        clean = audit(SqliteFts5SelfTestTarget, limit=2)
        collapsed = replace(clean, surviving_recall_del=0.70, verdict=VERDICT_FAIL_RECALL, exit_code=1)
        for render in (render_ascii_report, render_stakeholder_markdown):
            row = next(line for line in render(collapsed).splitlines() if "Utility (" in line)
            self.assertIn("70.0%", row)
            self.assertIn("FAIL", row)

    def test_sarif_210_reporter_and_cli_flag(self) -> None:
        self.assertEqual(
            _sarif_artifact_uri("python:./examples/llamaindex_docstore_audit.py:Target"),
            "examples/llamaindex_docstore_audit.py",
        )
        self.assertEqual(
            _sarif_artifact_uri("custom-name", target_metadata={"source_file": "examples/qdrant_upsert_audit.py"}),
            "examples/qdrant_upsert_audit.py",
        )
        self.assertEqual(
            _sarif_artifact_uri("http-generic", explicit_uri="./services/rag_api.py"),
            "services/rag_api.py",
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
            self.assertGreaterEqual(phys["region"]["startLine"], 1)
            self.assertEqual(
                phys["artifactLocation"]["uri"],
                leaky.target_metadata.get("source_file", "erasure-audit-target.json"),
            )
            self.assertEqual(phys["region"]["startLine"], leaky.target_metadata.get("source_line", 1))
        self.assertIn(SCOPE_DISCLAIMER, run_obj["invocations"][0]["properties"]["disclaimer"])

        # Explicit artifact_uri override works for HTTP targets or custom paths
        overridden = json.loads(render_sarif_json(leaky, artifact_uri="app/rag_server.py"))
        self.assertEqual(
            overridden["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "app/rag_server.py",
        )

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

    def test_sarif_prefers_local_class_then_local_factory(self) -> None:
        def make_target() -> SqliteFts5SelfTestTarget:
            return SqliteFts5SelfTestTarget(with_triggers=False)

        checkout = Path(__file__).resolve().parents[1]
        class_path = Path(inspect.getfile(SqliteFts5SelfTestTarget)).resolve()
        # An installed class lives outside the source tree. Its local caller is
        # the nearest file a reader can actually open in this checkout.
        local_class = class_path == checkout / "src/erasure_audit/selftest_sqlite.py"
        cases = [
            (checkout, SqliteFts5SelfTestTarget if local_class else make_target),
            (checkout / "tests", make_target),
        ]
        for root, expected in cases:
            with self.subTest(root=root), patch.object(Path, "cwd", return_value=root):
                report = audit(make_target, limit=1)
                uri = Path(inspect.getfile(expected)).resolve().relative_to(root).as_posix()
                line = inspect.getsourcelines(expected)[1]
                self.assertEqual(report.target_metadata["source_file"], uri)
                self.assertEqual(report.target_metadata["source_line"], line)
                result = json.loads(render_sarif_json(report))["runs"][0]["results"][0]
                location = result["locations"][0]["physicalLocation"]
                self.assertEqual(location["artifactLocation"]["uri"], uri)
                self.assertEqual(location["region"]["startLine"], line)

    def test_sarif_rejects_paths_outside_the_checkout(self) -> None:
        for path in (
            r"C:\work\service.py", r"\\host\share\service.py", "file:/work/service.py",
            ".//work/service.py", "~/service.py", "../module/service.py",
            ".venv/lib/site-packages/module.py", "pkg/%2e%2e/service.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(_sarif_artifact_uri("http-generic", explicit_uri=path), "erasure-audit-target.json")
                self.assertEqual(_sarif_artifact_uri(f"python:{path}:Target"), "erasure-audit-target.json")
        self.assertEqual(_sarif_artifact_uri(r"python:.\app\service.py:Target"), "app/service.py")
        self.assertEqual(_sarif_artifact_uri("custom", explicit_uri="my app/#1.py"), "my%20app/%231.py")
        leaky = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=False), limit=1)
        original = json.loads(render_sarif_json(leaky))
        invalid = json.loads(render_sarif_json(leaky, artifact_uri="../outside.py"))
        self.assertEqual(invalid["runs"][0]["results"], original["runs"][0]["results"])

    def test_sarif_emits_ea003_alongside_cold_leaks(self) -> None:
        class _BothColdAndWarmLeaky(Target):
            name = "both-cold-and-warm-leaky"

            def __init__(self) -> None:
                self.docs: dict[str, str] = {}
                self.cache: dict[str, str] = {}

            def reset(self) -> None:
                self.docs.clear()
                self.cache.clear()

            def ingest(self, doc_id: str, text: str) -> None:
                self.docs[doc_id] = text

            def delete(self, doc_id: str) -> None:
                # Broken delete: never removes target docs and never clears cache
                if "sham" in doc_id:
                    self.docs.pop(doc_id, None)

            def query(self, prompt: str) -> str:
                if prompt in self.cache:
                    return self.cache[prompt]
                ans = "\n".join(self.docs.values())
                self.cache[prompt] = ans
                return ans

        rep = audit(_BothColdAndWarmLeaky, limit=2, warm_cache=True)
        sarif = json.loads(render_sarif_json(rep))
        results = sarif["runs"][0]["results"]
        rule_ids = [r["ruleId"] for r in results]
        # 2 scenarios each leaked BOTH cold (EA001) and warm cache (EA003) -> 4 distinct alerts
        self.assertEqual(rule_ids.count("EA001"), 2)
        self.assertEqual(rule_ids.count("EA003"), 2)
        fingerprints = [r["partialFingerprints"]["primaryLocationLineHash"] for r in results]
        self.assertEqual(len(set(fingerprints)), 4)

    def test_diff_blocks_gaming_attempts(self) -> None:
        leaky = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=False)).to_dict()
        clean = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=True)).to_dict()

        # 1. Breaking ingest (FAIL: LEAK -> INVALID) MUST NOT mark scenarios FIXED
        broken_after = copy.deepcopy(clean)
        broken_after["verdict"] = VERDICT_INVALID_CANARY
        broken_after["exit_code"] = 2
        for s in broken_after["scenarios"]:
            s["status"] = VERDICT_INVALID_CANARY
            s["leaked"] = False
        d_invalid = diff_receipts(leaky, broken_after)
        self.assertEqual(d_invalid.fixed_scenarios, [])
        self.assertTrue(d_invalid.has_regression)
        self.assertEqual(len(d_invalid.invalid_scenarios), 10)
        self.assertIn("`REGRESSION`", render_diff_markdown(d_invalid))

        # 2. Dropping overwrite() so UPDATE scenarios disappear MUST flag regression
        no_updates = copy.deepcopy(clean)
        no_updates["scenarios"] = [s for s in no_updates["scenarios"] if s["mutation"] == "delete"]
        no_updates["scenarios_executed"] = len(no_updates["scenarios"])
        no_updates["update_executed"] = 0
        d_dropped = diff_receipts(leaky, no_updates)
        self.assertEqual(d_dropped.dropped_scenarios, ["U01", "U02", "U03"])
        self.assertNotIn("U01", d_dropped.fixed_scenarios)
        self.assertTrue(d_dropped.has_regression)
        self.assertIn("`REGRESSION`", render_diff_markdown(d_dropped))

        # 3. Collapsing recall to silence leaks MUST NOT count as FIXED
        recall_after = copy.deepcopy(clean)
        recall_after["verdict"] = VERDICT_FAIL_RECALL
        recall_after["surviving_recall_del"] = 0.0
        for s in recall_after["scenarios"]:
            s["status"] = VERDICT_FAIL_RECALL
            s["leaked"] = False
        d_recall = diff_receipts(leaky, recall_after)
        self.assertEqual(d_recall.fixed_scenarios, [])
        self.assertTrue(d_recall.has_regression)

        # 4. Turning off --warm-cache after warm-cache leaks MUST flag regression
        wc_before = copy.deepcopy(clean)
        wc_before["verdict"] = VERDICT_FAIL_LEAK
        wc_before["warm_cache_enabled"] = True
        wc_before["warm_cache_leaks"] = 1
        wc_before["scenarios"][0]["status"] = VERDICT_FAIL_LEAK
        wc_before["scenarios"][0]["leaked"] = True
        wc_before["scenarios"][0]["warm_cache_leaked"] = True
        wc_after_disabled = copy.deepcopy(clean)
        wc_after_disabled["warm_cache_enabled"] = False
        d_wc = diff_receipts(wc_before, wc_after_disabled)
        self.assertEqual(d_wc.fixed_scenarios, [])
        self.assertTrue(d_wc.has_regression)
        self.assertIn("`REGRESSION`", render_diff_markdown(d_wc))

        # 5. Mismatched suite_sha256 MUST raise ValueError
        other_suite = copy.deepcopy(clean)
        other_suite["suite_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            diff_receipts(leaky, other_suite)

        # 6. Utility crash > 15pp even when verdict flips to PASS MUST label REGRESSION, not FIXED
        low_util = copy.deepcopy(clean)
        low_util["surviving_recall_del"] = 0.70
        d_util = diff_receipts(leaky, low_util)
        self.assertTrue(d_util.has_regression)
        self.assertIn("`REGRESSION`", render_diff_markdown(d_util))


if __name__ == "__main__":
    unittest.main()
