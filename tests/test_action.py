# SPDX-License-Identifier: MIT
"""Run the composite action's audit step locally using the current package."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import erasure_audit


@unittest.skipUnless(shutil.which("bash"), "The composite action requires Bash")
class TestCompositeAction(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.output = self.work / "step-output"
        self.summary = self.work / "step-summary"
        action = Path(__file__).resolve().parents[1] / "action.yml"
        step = action.read_text(encoding="utf-8").split("      id: audit\n", 1)[1]
        header, script = step.split("      run: |\n", 1)
        self.script = textwrap.dedent(script.split("\n    - name:", 1)[0])
        self.env = dict.fromkeys(re.findall(r"^        (INPUT_[A-Z_]+):", header, re.M), "")
        self.env.update(
            PATH=os.pathsep.join([str(Path(sys.executable).parent), os.environ["PATH"]]),
            PYTHONPATH=str(Path(erasure_audit.__file__).resolve().parents[1]),
            GITHUB_OUTPUT=str(self.output),
            GITHUB_STEP_SUMMARY=str(self.summary),
            INPUT_CONTROLS="full",
            INPUT_FAIL_ON_LEAK="true",
            INPUT_GITHUB_SUMMARY="true",
        )

    def run_step(self, target: str, expected: int, **inputs: str) -> dict:
        self.output.write_text("", encoding="utf-8")
        self.summary.write_text("", encoding="utf-8")
        result = subprocess.run(
            ["bash", "-c", self.script],
            cwd=self.work,
            env={**os.environ, **self.env, "INPUT_TARGET": target, **inputs},
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return dict(line.split("=", 1) for line in self.output.read_text(encoding="utf-8").splitlines())

    def test_unchanged_leaks_still_fail_when_requested(self) -> None:
        baseline = "before run.json"
        outputs = self.run_step("selftest-leaky", 0, INPUT_JSON=baseline, INPUT_FAIL_ON_LEAK="false")
        self.assertEqual(outputs["exit_code"], "1")
        self.assertEqual(outputs["verdict"], "FAIL: LEAK")
        self.assertEqual(outputs["json_path"], baseline)
        outputs = self.run_step("selftest-leaky", 1, INPUT_BASELINE_JSON=baseline)
        self.assertEqual(outputs["exit_code"], "1")
        self.assertIn("NO REGRESSION", self.summary.read_text(encoding="utf-8"))
        self.run_step("selftest-leaky", 0, INPUT_BASELINE_JSON=baseline,
                      INPUT_FAIL_ON_LEAK="false", INPUT_GITHUB_SUMMARY="false")
        self.assertEqual(self.summary.read_text(encoding="utf-8"), "")

    def test_regression_fails_even_with_leak_gate_disabled(self) -> None:
        outputs = self.run_step("self-test", 0, INPUT_JSON="before.json", INPUT_SARIF="clean.sarif")
        self.assertEqual(outputs["exit_code"], "0")
        self.assertEqual(outputs["verdict"], "PASS")
        sarif = json.loads((self.work / outputs["sarif_path"]).read_text(encoding="utf-8"))
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.run_step("selftest-leaky", 1, INPUT_BASELINE_JSON="before.json", INPUT_FAIL_ON_LEAK="false")
        self.assertIn("`REGRESSION`", self.summary.read_text(encoding="utf-8"))

    def test_execution_error_never_reports_a_stale_pass(self) -> None:
        old = self.work / "erasure-audit-run.json"
        old.write_text('{"verdict": "PASS", "exit_code": 0}', encoding="utf-8")
        stale = self.work / "findings.sarif"
        stale.write_text("previous audit", encoding="utf-8")
        outputs = self.run_step("invalid-target", 2, INPUT_FAIL_ON_LEAK="false", INPUT_SARIF=stale.name)
        self.assertEqual(outputs, {})
        self.assertEqual(stale.read_text(encoding="utf-8"), "previous audit")
        self.assertEqual(self.summary.read_text(encoding="utf-8"), "")

    def test_guide_uses_a_fresh_folder_and_keeps_findings_before_failing(self) -> None:
        guide = Path(__file__).resolve().parents[1] / "README.md"
        sample = guide.read_text(encoding="utf-8").split("### GitHub Action\n", 1)[1].split("\n### ", 1)[0]
        create_folder = sample.split("  run: |\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("vars.ERASURE_AUDIT_UPLOAD == 'true'", sample)
        self.assertIn("steps.audit.outputs.sarif-path != ''", sample)
        self.assertIn("sarif_file: ${{ steps.audit.outputs.sarif-path }}", sample)
        self.assertIn("if: steps.audit.outputs.verdict != 'PASS'", sample)
        self.assertIn("run: exit 1", sample)
        self.assertNotIn("always()", sample)
        self.assertNotIn("hashFiles(", sample)
        self.assertIn('fail-on-leak: "false"', sample)
        dirs = set()
        for target in ("selftest", "selftest-leaky"):
            self.output.write_text("", encoding="utf-8")
            subprocess.run(
                ["bash", "-e", "-c", textwrap.dedent(create_folder)], check=True,
                env={**os.environ, **self.env, "RUNNER_TEMP": str(self.work)},
            )
            folder = Path(self.output.read_text(encoding="utf-8").strip().split("=", 1)[1])
            self.assertEqual(folder.parent, self.work)
            self.assertNotIn(folder, dirs)
            dirs.add(folder)
            outputs = self.run_step(
                target, 0, INPUT_JSON=str(folder / "run.json"), INPUT_SARIF=str(folder / "findings.sarif"),
                INPUT_FAIL_ON_LEAK="false", INPUT_RESURRECTION="true",
            )
            self.assertEqual(outputs["verdict"], "PASS" if target == "selftest" else "FAIL: LEAK")
            self.assertEqual(Path(outputs["sarif_path"]), folder / "findings.sarif")
            sarif = json.loads(Path(outputs["sarif_path"]).read_text(encoding="utf-8"))
            self.assertEqual(bool(sarif["runs"][0]["results"]), target == "selftest-leaky")

    def test_missing_baseline_cannot_compare_against_the_new_receipt(self) -> None:
        baseline = "absent.json"
        self.assertEqual(self.run_step("selftest", 1, INPUT_JSON=baseline, INPUT_BASELINE_JSON=baseline), {})
        self.assertFalse((self.work / baseline).exists())

    def test_cannot_overwrite_runner_files(self) -> None:
        for path in (self.output, self.summary):
            with self.subTest(path=path):
                self.assertEqual(self.run_step("selftest", 1, INPUT_SARIF=str(path)), {})
                self.assertEqual(path.read_bytes(), b"")
                self.assertFalse((self.work / "erasure-audit-run.json").exists())

    def test_output_cannot_overwrite_the_baseline(self) -> None:
        before = self.work / "baseline.json"
        before.write_text("preserve me", encoding="utf-8")
        os.link(before, self.work / "alias")
        for outputs in ({"INPUT_JSON": "./baseline.json"}, {"INPUT_OUT": "alias"}):
            with self.subTest(outputs=outputs):
                self.assertEqual(self.run_step("selftest", 1, INPUT_BASELINE_JSON=before.name, **outputs), {})
                self.assertEqual(before.read_text(encoding="utf-8"), "preserve me")
