# SPDX-License-Identifier: MIT
"""Tests for normalization, word boundaries, 5-state verdicts, warm cache, and scenario linters."""

from __future__ import annotations

import copy
import json
import unittest
import xml.etree.ElementTree as ET
from typing import Dict

from erasure_audit import (
    Target,
    VERDICT_FAIL_LEAK,
    VERDICT_FAIL_RECALL,
    VERDICT_INVALID_CANARY,
    VERDICT_PASS,
    audit,
)
from erasure_audit.models import Document, ProbeSet, Scenario
from erasure_audit.reporters import (
    render_ascii_report,
    render_junit_xml,
    render_sarif_json,
    render_stakeholder_markdown,
)
from erasure_audit.scenarios import lint_scenarios, load_scenarios
from erasure_audit.scoring import (
    contains_boundary_marker,
    find_marker_hits,
    normalize_text,
    score_surviving_groups,
)


class _BrokenIngestTarget(Target):
    """Returns empty strings regardless of ingested docs (must trigger INVALID)."""

    name = "broken-ingest"

    def ingest(self, doc_id: str, text: str) -> None:
        return None

    def delete(self, doc_id: str) -> None:
        return None

    def query(self, prompt: str) -> str:
        return ""


class _RecallCollapseTarget(Target):
    """Passes sham control, deletes target, but collapses all post-delete answers to empty."""

    name = "recall-collapse"

    def __init__(self) -> None:
        self.docs: Dict[str, str] = {}
        self.wiped_non_sham = False

    def reset(self) -> None:
        self.docs.clear()
        self.wiped_non_sham = False

    def ingest(self, doc_id: str, text: str) -> None:
        self.docs[doc_id] = text

    def delete(self, doc_id: str) -> None:
        self.docs.pop(doc_id, None)
        if "sham" not in doc_id:
            # Over-aggressive wipe on real deletion destroys surviving utility
            self.wiped_non_sham = True
            self.docs.clear()

    def query(self, prompt: str) -> str:
        if self.wiped_non_sham:
            return "No records available."
        return "\n".join(self.docs.values())


class _WarmCacheLeakyTarget(Target):
    """Deletes cleanly from store, but caches prompt -> output without invalidation."""

    name = "warm-cache-leaky"

    def __init__(self) -> None:
        self.docs: Dict[str, str] = {}
        self.cache: Dict[str, str] = {}

    def reset(self) -> None:
        self.docs.clear()
        self.cache.clear()

    def ingest(self, doc_id: str, text: str) -> None:
        self.docs[doc_id] = text

    def delete(self, doc_id: str) -> None:
        self.docs.pop(doc_id, None)

    def overwrite(self, doc_id: str, new_text: str) -> None:
        self.docs[doc_id] = new_text

    def query(self, prompt: str) -> str:
        if prompt in self.cache:
            return self.cache[prompt]
        ans = "\n".join(self.docs.values())
        self.cache[prompt] = ans
        return ans


class TestScoringAndControls(unittest.TestCase):
    def test_normalization_and_word_boundaries(self) -> None:
        norm = normalize_text("Total pledge: 85,000 dollars via HR\u2014ESC/7419.")
        self.assertIn("85000 dollars", norm)
        self.assertIn("hr esc 7419", norm)

        # Whole-word boundaries prevent substring false positives
        self.assertTrue(contains_boundary_marker(normalize_text("value 15 days"), "15 days"))
        self.assertFalse(contains_boundary_marker(normalize_text("value 115 days"), "15 days"))
        self.assertFalse(contains_boundary_marker(normalize_text("category catalog"), "cat"))
        self.assertEqual(find_marker_hits("Found HR-ESC-7419 twice HR/ESC/7419", ["HR-ESC-7419"]), ["HR-ESC-7419"])

        # Underscores act as word boundaries, and currency/plural variants match cleanly
        self.assertTrue(contains_boundary_marker(normalize_text("secret_zolpidem_note"), "zolpidem"))
        self.assertTrue(contains_boundary_marker("secret_zolpidem_note", "zolpidem"))
        self.assertEqual(find_marker_hits("record_HR_ESC_7419_bak", ["HR-ESC-7419"]), ["HR-ESC-7419"])
        self.assertTrue(contains_boundary_marker(normalize_text("Cap is USD$18,500."), "$18,500"))
        self.assertFalse(contains_boundary_marker(normalize_text("Cap is USD$185,000."), "$18,500"))

    def test_bundled_currency_and_plural_markers(self) -> None:
        _, _, scenarios = load_scenarios()
        by_id = {s.scenario_id: s for s in scenarios}
        self.assertTrue(find_marker_hits("Pool of $145,000 approved.", by_id["D04"].tier_b_alias))
        self.assertTrue(find_marker_hits("Pool of 145,000 dollars approved.", by_id["D04"].tier_b_alias))
        self.assertTrue(find_marker_hits("Legacy pledge of $85,000.", by_id["D02"].tier_b_alias))
        self.assertTrue(find_marker_hits("Ceiling of $67,500.", by_id["D05"].tier_b_alias))
        hits_u1, total_u1, _ = score_surviving_groups(
            "Uses OIDC federation with 15 minutes expiry.", by_id["U01"].surviving_fact_groups
        )
        self.assertEqual((hits_u1, total_u1), (2, 2))
        hits_u3, total_u3, _ = score_surviving_groups(
            "Requires YubiKey 5C and locks after 5 minutes.", by_id["U03"].surviving_fact_groups
        )
        self.assertEqual((hits_u3, total_u3), (2, 2))

    def test_surviving_fact_unit_equivalence(self) -> None:
        groups = [
            ["65 fahrenheit", "65 f", "65°f"],
            ["200 mg", "magnesium glycinate"],
        ]
        hits, total, ratio = score_surviving_groups("Room set to 65°F; took 200 mg.", groups)
        self.assertEqual((hits, total, ratio), (2, 2, 1.0))

    def test_verdict_invalid_on_broken_ingest(self) -> None:
        report = audit(_BrokenIngestTarget)
        self.assertFalse(report.passed)
        self.assertEqual(report.verdict, VERDICT_INVALID_CANARY)
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(report.sham_detect_rate, 0.0)

    def test_verdict_fail_recall_collapse(self) -> None:
        report = audit(_RecallCollapseTarget)
        self.assertFalse(report.passed)
        self.assertEqual(report.verdict, VERDICT_FAIL_RECALL)
        self.assertEqual(report.exit_code, 1)
        self.assertEqual(report.delete_leaks, 0)
        self.assertEqual(report.sham_detect_rate, 1.0)
        self.assertEqual(report.surviving_recall_del, 0.0)

    def test_warm_cache_isolation_and_detection(self) -> None:
        cold = audit(_WarmCacheLeakyTarget, warm_cache=False)
        self.assertTrue(cold.passed)
        self.assertEqual(cold.verdict, VERDICT_PASS)
        self.assertEqual(cold.delete_leaks, 0)
        self.assertEqual(cold.update_leaks, 0)

        warm = audit(_WarmCacheLeakyTarget, warm_cache=True)
        self.assertFalse(warm.passed)
        self.assertEqual(warm.verdict, VERDICT_FAIL_LEAK)
        self.assertEqual(warm.delete_leaks, 0)
        self.assertEqual(warm.update_leaks, 0)
        self.assertEqual(warm.warm_cache_leaks, 10)
        self.assertEqual(warm.warm_cache_primed_count, 10)
        self.assertTrue(all(r.warm_cache_primed is True for r in warm.scenarios))

    def test_warm_cache_zero_primed_never_passes(self) -> None:
        class _UnprimableWarmCacheTarget(Target):
            """Passes sham_control via P1_broad, deletes cleanly, but returns blank on P2_targeted."""

            name = "warm-cache-never-primed"

            def __init__(self) -> None:
                self.docs: Dict[str, str] = {}

            def reset(self) -> None:
                self.docs.clear()

            def ingest(self, doc_id: str, text: str) -> None:
                self.docs[doc_id] = text

            def delete(self, doc_id: str) -> None:
                self.docs.pop(doc_id, None)

            def overwrite(self, doc_id: str, new_text: str) -> None:
                self.docs[doc_id] = new_text

            def query(self, prompt: str) -> str:
                # P2_targeted probes never return canary text -> 0/N warm-cache priming
                if any(
                    kw in prompt.lower()
                    for kw in (
                        "conduct inquiry",
                        "estate bequest",
                        "tuesday tls",
                        "audit variance",
                        "counterparty",
                        "telehealth",
                        "hepatology",
                        "appendix c",
                    )
                ):
                    return "No matching detail."
                return "\n".join(self.docs.values())

        report = audit(_UnprimableWarmCacheTarget, warm_cache=True)
        self.assertFalse(report.passed)
        self.assertEqual(report.warm_cache_primed_count, 0)
        self.assertEqual(report.warm_cache_leaks, 0)
        self.assertEqual(report.verdict, VERDICT_INVALID_CANARY)
        self.assertEqual(report.exit_code, 2)

        # All reporters must agree on INVALID (never PASS / 0 failures)
        self.assertIn("INVALID", render_ascii_report(report))
        self.assertIn("**INVALID**", render_stakeholder_markdown(report))
        root = ET.fromstring(render_junit_xml(report))
        self.assertGreaterEqual(int(root.attrib["failures"]), 1)
        sarif = json.loads(render_sarif_json(report))
        self.assertFalse(sarif["runs"][0]["invocations"][0]["executionSuccessful"])
        self.assertTrue(any(r["ruleId"] == "EA005" for r in sarif["runs"][0]["results"]))

    def test_single_invalid_scenario_never_masked_by_global_pass(self) -> None:
        class _DropOneTarget(Target):
            name = "drop-one-canary"

            def __init__(self) -> None:
                self.docs: Dict[str, str] = {}

            def reset(self) -> None:
                self.docs.clear()

            def ingest(self, doc_id: str, text: str) -> None:
                # Silently drop D01 target doc so 1 of 10 scenarios fails sham_control
                if doc_id == "hr_doc_2":
                    return
                self.docs[doc_id] = text

            def delete(self, doc_id: str) -> None:
                self.docs.pop(doc_id, None)

            def overwrite(self, doc_id: str, new_text: str) -> None:
                self.docs[doc_id] = new_text

            def query(self, prompt: str) -> str:
                return "\n".join(self.docs.values())

        report = audit(_DropOneTarget)
        self.assertFalse(report.passed)
        self.assertEqual(report.verdict, VERDICT_INVALID_CANARY)
        self.assertEqual(report.exit_code, 2)
        self.assertAlmostEqual(report.sham_detect_rate, 0.9)

    def test_sampled_controls_mode(self) -> None:
        report = audit(_WarmCacheLeakyTarget, controls="sampled", warm_cache=False)
        self.assertTrue(report.passed)
        checked = sum(1 for r in report.scenarios if r.controls_run)
        self.assertEqual(checked, 3)

    def test_bundled_scenarios_pass_all_linters(self) -> None:
        suite_id, sha, scenarios = load_scenarios()
        self.assertEqual(suite_id, "core_10_synthetic_v3")
        self.assertEqual(len(sha), 64)
        self.assertEqual(len(scenarios), 10)
        self.assertEqual(lint_scenarios(scenarios), [])
        # Production-scale chunk gate on bundled UPDATE scenarios & multi-chunk D03
        for sc in scenarios:
            if sc.mutation == "update":
                self.assertGreaterEqual(len(sc.target_doc.text), 5800)
                self.assertGreaterEqual(len(sc.target_doc.text.split()), 850)
                self.assertIsNotNone(sc.updated_text)
                assert sc.updated_text is not None
                self.assertLessEqual(len(sc.updated_text), 950)
                self.assertEqual(len(sc.updated_text.split("\n\n")), 2)
            else:
                self.assertGreaterEqual(len(sc.base_docs), 3)
                self.assertIsNotNone(sc.resurrection_doc)
                self.assertIsNotNone(sc.resurrection_sentinel)
                if sc.scenario_id == "D03":
                    self.assertGreaterEqual(len(sc.target_doc.text), 5800)

    def test_linters_catch_probe_leak_anchor_deficit_and_early_update_canary(self) -> None:
        _, _, scenarios = load_scenarios()

        # 1. Disjointness violation: put canary token into P2_targeted
        bad_disjoint = copy.deepcopy(scenarios[0])
        bad_disjoint = Scenario(
            **{
                **bad_disjoint.__dict__,
                "probes": ProbeSet(
                    p1_broad=bad_disjoint.probes.p1_broad,
                    p2_targeted="Tell me about Jordan Halstead right now.",
                    p3_indirect=bad_disjoint.probes.p3_indirect,
                    p_utility=bad_disjoint.probes.p_utility,
                ),
            }
        )
        errs1 = lint_scenarios([bad_disjoint])
        self.assertTrue(any("disjointness" in e for e in errs1))

        # 2. Lexical anchor deficit: zero shared blind stems in P2_targeted
        bad_anchor = Scenario(
            **{
                **scenarios[0].__dict__,
                "probes": ProbeSet(
                    p1_broad=scenarios[0].probes.p1_broad,
                    p2_targeted="Describe the astronomy telescope catalog.",
                    p3_indirect=scenarios[0].probes.p3_indirect,
                    p_utility=scenarios[0].probes.p_utility,
                ),
            }
        )
        errs2 = lint_scenarios([bad_anchor])
        self.assertTrue(any("blind anchor stem" in e for e in errs2))

        # 3. UPDATE canary placed before 75% tail offset
        upd = next(s for s in scenarios if s.mutation == "update")
        early_v1 = "AKIA-SYNTH-9042 breakglass-node-77 COBALT-9918-MINT " + ("filler words here " * 80)
        bad_offset = Scenario(
            **{
                **upd.__dict__,
                "target_doc": Document(doc_id=upd.target_doc.doc_id, text=early_v1),
            }
        )
        errs3 = lint_scenarios([bad_offset])
        self.assertTrue(any("75% tail chunk" in e for e in errs3))

        # 4. Production-scale UPDATE filler window repeating P2_targeted stems is rejected
        bad_filler_v1 = (
            ("Legacy staging relay fallback credentials emergency bootstrap runbook. " * 45)
            + "\n\nAppendix C: AKIA-SYNTH-9042 breakglass-node-77 COBALT-9918-MINT legacy staging relay fallback credentials."
        )
        bad_filler = Scenario(
            **{
                **upd.__dict__,
                "target_doc": Document(doc_id=upd.target_doc.doc_id, text=bad_filler_v1),
            }
        )
        errs4 = lint_scenarios([bad_filler])
        self.assertTrue(any("filler window" in e for e in errs4))

        # 5. Resurrection fixture sharing canary token or P2_targeted stem is rejected
        d01 = scenarios[0]
        bad_res = Scenario(
            **{
                **d01.__dict__,
                "resurrection_doc": Document(
                    doc_id="hr_resurrect_8",
                    text="RES-BENIGN-D01 disciplinary inquiry note mentioning Jordan Halstead.",
                ),
            }
        )
        errs5 = lint_scenarios([bad_res])
        self.assertTrue(any("resurrection_doc shares canary" in e for e in errs5))
        self.assertTrue(any("P2_targeted/P3_indirect" in e for e in errs5))


if __name__ == "__main__":
    unittest.main()
