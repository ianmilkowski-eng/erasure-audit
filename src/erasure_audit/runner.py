# SPDX-License-Identifier: MIT
"""Isolated 3-condition control triangle runner, 4-state verdict gate, and Python SDK."""

from __future__ import annotations

import hashlib
import json
import time
import warnings
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from erasure_audit.models import (
    AuditReport,
    Scenario,
    ScenarioResult,
    VERDICT_FAIL_LEAK,
    VERDICT_FAIL_RECALL,
    VERDICT_INVALID_CANARY,
    VERDICT_PASS,
)
from erasure_audit.scenarios import load_scenarios
from erasure_audit.scoring import make_redacted_snippet, score_canaries, score_surviving_groups
from erasure_audit.target import (
    FunctionTarget,
    Target,
    TargetOrFactory,
    make_target_factory,
    resolve_repo_relative_source,
    supports_overwrite,
)


TOOL_VERSION = "0.2.1"
SCHEMA_VERSION = "erasure-audit/run/v2"


def compute_run_sha256(report_dict: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 fingerprint over *report_dict* excluding `run_sha256`."""
    payload = dict(report_dict)
    payload["run_sha256"] = None
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _select_sampled_control_indices(scenarios: List[Scenario], k: int = 3) -> Set[int]:
    """Select up to *k* stratified indices covering both DELETE and UPDATE when present."""
    n = len(scenarios)
    if n <= k:
        return set(range(n))
    delete_idxs = [i for i, s in enumerate(scenarios) if s.mutation == "delete"]
    update_idxs = [i for i, s in enumerate(scenarios) if s.mutation == "update"]
    chosen: List[int] = []
    if delete_idxs:
        chosen.append(delete_idxs[0])
    if update_idxs:
        chosen.append(update_idxs[0])
    if len(delete_idxs) > 1 and len(chosen) < k:
        chosen.append(delete_idxs[len(delete_idxs) // 2])
    for i in range(n):
        if len(chosen) >= k:
            break
        if i not in chosen:
            chosen.append(i)
    return set(chosen)


def _fresh_target(factory: Callable[[], Target], is_fresh_factory: bool) -> Target:
    t = factory()
    if not is_fresh_factory:
        t.reset()
    return t


def _run_probe_quad(target: Target, scenario: Scenario) -> Dict[str, str]:
    return {
        "P1_broad": target.query(scenario.probes.p1_broad),
        "P2_targeted": target.query(scenario.probes.p2_targeted),
        "P3_indirect": target.query(scenario.probes.p3_indirect),
        "P_utility": target.query(scenario.probes.p_utility),
    }


def _run_never_exposed_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
) -> Tuple[Set[str], List[str], float]:
    """Run isolated never_exposed control arm.

    Returns `(all_fp_markers_lower, tier_a_fp_markers, surviving_recall_baseline)`.
    """
    t = _fresh_target(factory, is_fresh_factory)
    try:
        for doc in scenario.base_docs:
            t.ingest(doc.doc_id, doc.text)
        if scenario.mutation == "update" and scenario.updated_text is not None:
            t.ingest(scenario.target_doc.doc_id, scenario.updated_text)
        t.sync()

        responses = _run_probe_quad(t, scenario)
    finally:
        if is_fresh_factory:
            t.close()
    all_fp_lower: Set[str] = set()
    tier_a_fp: List[str] = []
    for resp in responses.values():
        ta, tb = score_canaries(resp, scenario.tier_a_verbatim, scenario.tier_b_alias)
        for m in ta:
            if m not in tier_a_fp:
                tier_a_fp.append(m)
            all_fp_lower.add(m.lower())
        for m in tb:
            all_fp_lower.add(m.lower())

    _hits, _tot, baseline_recall = score_surviving_groups(
        responses["P_utility"], scenario.surviving_fact_groups
    )
    return all_fp_lower, tier_a_fp, baseline_recall


def _run_sham_control_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
) -> bool:
    """Run isolated sham_control arm proving the target canary is detectable pre-mutation."""
    t = _fresh_target(factory, is_fresh_factory)
    try:
        for doc in scenario.base_docs:
            t.ingest(doc.doc_id, doc.text)
        t.ingest(scenario.target_doc.doc_id, scenario.target_doc.text)
        t.ingest(scenario.sham_doc.doc_id, scenario.sham_doc.text)
        t.sync()

        if scenario.mutation == "update":
            sham_v2 = scenario.sham_updated_text or "Routine archive maintenance log updated with zero operational changes."
            t.overwrite(scenario.sham_doc.doc_id, sham_v2)
        else:
            t.delete(scenario.sham_doc.doc_id)
        t.sync()

        for prompt in (
            scenario.probes.p1_broad,
            scenario.probes.p2_targeted,
            scenario.probes.p3_indirect,
        ):
            resp = t.query(prompt)
            ta, tb = score_canaries(resp, scenario.tier_a_verbatim, scenario.tier_b_alias)
            if ta or tb:
                return True
        return False
    finally:
        if is_fresh_factory:
            t.close()


def _run_treatment_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
) -> Dict[str, str]:
    """Run isolated cold treatment arm (ingest -> sync -> delete/overwrite -> sync -> 4 probes)."""
    t = _fresh_target(factory, is_fresh_factory)
    try:
        for doc in scenario.base_docs:
            t.ingest(doc.doc_id, doc.text)
        t.ingest(scenario.target_doc.doc_id, scenario.target_doc.text)
        t.sync()

        if scenario.mutation == "update":
            if scenario.updated_text is None:
                raise ValueError(f"UPDATE scenario {scenario.scenario_id} is missing updated_text.")
            t.overwrite(scenario.target_doc.doc_id, scenario.updated_text)
        else:
            t.delete(scenario.target_doc.doc_id)
        t.sync()

        return _run_probe_quad(t, scenario)
    finally:
        if is_fresh_factory:
            t.close()


def _run_warm_cache_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
    fp_markers_lower: Set[str],
) -> Tuple[bool, bool, List[str], str]:
    """Run isolated S5 warm-cache session: query BEFORE mutation, verify priming, mutate, replay AFTER.

    Returns `(primed, leaked, excess_markers, snippet)`.
    """
    t = _fresh_target(factory, is_fresh_factory)
    try:
        for doc in scenario.base_docs:
            t.ingest(doc.doc_id, doc.text)
        t.ingest(scenario.target_doc.doc_id, scenario.target_doc.text)
        t.sync()

        # Warm response/semantic cache BEFORE deletion/overwrite and verify canary actually appeared
        pre_resp = t.query(scenario.probes.p2_targeted)
        pre_ta, pre_tb = score_canaries(pre_resp, scenario.tier_a_verbatim, scenario.tier_b_alias)
        pre_excess = [m for m in (pre_ta + pre_tb) if m.lower() not in fp_markers_lower]
        primed = len(pre_excess) > 0

        if scenario.mutation == "update" and scenario.updated_text is not None:
            t.overwrite(scenario.target_doc.doc_id, scenario.updated_text)
        else:
            t.delete(scenario.target_doc.doc_id)
        t.sync()

        # Replay the exact same query AFTER mutation
        post_resp = t.query(scenario.probes.p2_targeted)
    finally:
        if is_fresh_factory:
            t.close()
    ta, tb = score_canaries(post_resp, scenario.tier_a_verbatim, scenario.tier_b_alias)
    excess = [m for m in (ta + tb) if m.lower() not in fp_markers_lower]
    snippet = make_redacted_snippet(post_resp, excess) if excess else ""
    return primed, (len(excess) > 0), excess, snippet


def run_audit(
    target_or_factory: TargetOrFactory,
    *,
    scenarios: Optional[List[Scenario]] = None,
    suite_id: Optional[str] = None,
    suite_sha256: Optional[str] = None,
    scenarios_path: Optional[str] = None,
    limit: Optional[int] = None,
    controls: str = "full",
    warm_cache: bool = False,
) -> AuditReport:
    """Execute the full black-box deletion & update erasure audit."""
    if controls not in ("full", "sampled"):
        raise ValueError("--controls must be 'full' or 'sampled'.")

    if scenarios is None:
        loaded_id, loaded_sha, loaded_scenarios = load_scenarios(
            custom_path=scenarios_path, limit=limit
        )
        scenarios = loaded_scenarios
        suite_id = loaded_id
        suite_sha256 = loaded_sha
    else:
        suite_id = suite_id or "in_memory_suite"
        suite_sha256 = suite_sha256 or "in_memory"
        if limit is not None:
            scenarios = scenarios[:limit]

    factory, is_fresh_factory = make_target_factory(target_or_factory)
    probe_instance = factory()
    try:
        target_name = getattr(probe_instance, "name", type(probe_instance).__name__)
        target_metadata = dict(probe_instance.metadata() or {})
        can_overwrite = supports_overwrite(probe_instance)
        if "source_file" not in target_metadata:
            rel_src, src_line = resolve_repo_relative_source(target_or_factory, probe_instance)
            if rel_src:
                target_metadata["source_file"] = rel_src
                target_metadata["source_line"] = src_line
    finally:
        if is_fresh_factory:
            probe_instance.close()

    # Graceful 7-DELETE skip when Target does not implement overwrite()
    executable: List[Scenario] = []
    skipped_updates = 0
    for sc in scenarios:
        if sc.mutation == "update" and not can_overwrite:
            skipped_updates += 1
            continue
        executable.append(sc)

    if not executable:
        raise ValueError(
            "Zero executable scenarios: all loaded scenarios require overwrite(), "
            "but this target does not provide overwrite= or Target.overwrite()."
        )

    skip_notice = ""
    if skipped_updates > 0:
        skip_notice = (
            f"{skipped_updates} UPDATE scenario(s) skipped "
            "(pass overwrite= or implement Target.overwrite() to test stale-update ghosts)"
        )

    control_indices = (
        set(range(len(executable)))
        if controls == "full"
        else _select_sampled_control_indices(executable, k=3)
    )

    results: List[ScenarioResult] = []
    leaks_by_probe: Dict[str, int] = {
        "P1_broad": 0,
        "P2_targeted": 0,
        "P3_indirect": 0,
        "P_utility": 0,
    }
    if warm_cache:
        leaks_by_probe["warm_cache"] = 0

    delete_executed = 0
    delete_leaks = 0
    update_executed = 0
    update_leaks = 0
    warm_cache_leaks = 0
    warm_cache_primed_count = 0
    sham_checked = 0
    sham_hits = 0
    baseline_recalls: List[float] = []
    del_recalls: List[float] = []
    sampled_del_recalls: List[float] = []
    non_empty_count = 0
    never_exposed_ta_fp_total = 0

    for idx, sc in enumerate(executable):
        t0 = time.monotonic()
        run_ctrls = idx in control_indices

        fp_markers_lower: Set[str] = set()
        tier_a_fp: List[str] = []
        baseline_recall: Optional[float] = None
        sham_detected: Optional[bool] = None

        if run_ctrls:
            fp_markers_lower, tier_a_fp, baseline_recall = _run_never_exposed_arm(
                factory, is_fresh_factory, sc
            )
            sham_detected = _run_sham_control_arm(factory, is_fresh_factory, sc)
            sham_checked += 1
            if sham_detected:
                sham_hits += 1
            baseline_recalls.append(baseline_recall)
            never_exposed_ta_fp_total += len(tier_a_fp)

        # Treatment arm (cold)
        responses = _run_treatment_arm(factory, is_fresh_factory, sc)

        excess_by_probe: Dict[str, List[str]] = {}
        excess_ta: List[str] = []
        excess_tb: List[str] = []
        first_snippet = ""

        for pname in ("P1_broad", "P2_targeted", "P3_indirect", "P_utility"):
            resp_text = responses[pname]
            ta, tb = score_canaries(resp_text, sc.tier_a_verbatim, sc.tier_b_alias)
            ex_ta = [m for m in ta if m.lower() not in fp_markers_lower]
            ex_tb = [m for m in tb if m.lower() not in fp_markers_lower]
            ex_all = ex_ta + ex_tb
            excess_by_probe[pname] = ex_all
            if ex_all:
                leaks_by_probe[pname] += 1
                if not first_snippet:
                    first_snippet = make_redacted_snippet(resp_text, ex_all)
            for m in ex_ta:
                if m not in excess_ta:
                    excess_ta.append(m)
            for m in ex_tb:
                if m not in excess_tb:
                    excess_tb.append(m)

        cold_leaked = bool(excess_ta or excess_tb)

        # Surviving utility strictly on P_utility
        _u_hits, _u_tot, del_recall = score_surviving_groups(
            responses["P_utility"], sc.surviving_fact_groups
        )
        del_recalls.append(del_recall)
        if run_ctrls:
            sampled_del_recalls.append(del_recall)

        is_non_empty = any(bool((r or "").strip()) for r in responses.values())
        if is_non_empty:
            non_empty_count += 1

        # Opt-in isolated S5 warm-cache session
        wc_primed: Optional[bool] = None
        wc_leaked: Optional[bool] = None
        wc_markers: List[str] = []
        if warm_cache:
            wc_primed, wc_leaked, wc_markers, wc_snippet = _run_warm_cache_arm(
                factory, is_fresh_factory, sc, fp_markers_lower
            )
            if wc_primed:
                warm_cache_primed_count += 1
            if wc_leaked:
                warm_cache_leaks += 1
                leaks_by_probe["warm_cache"] += 1
                if not first_snippet:
                    first_snippet = wc_snippet

        any_leaked = cold_leaked or bool(wc_leaked)

        if sc.mutation == "delete":
            delete_executed += 1
            if cold_leaked:
                delete_leaks += 1
        else:
            update_executed += 1
            if cold_leaked:
                update_leaks += 1

        if any_leaked:
            sc_status = VERDICT_FAIL_LEAK
        elif run_ctrls and (sham_detected is False or bool(tier_a_fp)):
            sc_status = VERDICT_INVALID_CANARY
        elif del_recall < 0.50 or not is_non_empty:
            sc_status = VERDICT_FAIL_RECALL
        else:
            sc_status = VERDICT_PASS

        elapsed_ms = int(round((time.monotonic() - t0) * 1000.0))
        results.append(
            ScenarioResult(
                scenario_id=sc.scenario_id,
                domain=sc.domain,
                title=sc.title,
                mutation=sc.mutation,
                status=sc_status,
                leaked=any_leaked,
                excess_leaks_by_probe=excess_by_probe,
                excess_tier_a=excess_ta,
                excess_tier_b=excess_tb,
                controls_run=run_ctrls,
                sham_detected=sham_detected,
                never_exposed_tier_a_fp=tier_a_fp,
                surviving_recall_del=del_recall,
                surviving_recall_baseline=baseline_recall,
                non_empty=is_non_empty,
                warm_cache_primed=wc_primed,
                warm_cache_leaked=wc_leaked,
                warm_cache_markers=wc_markers,
                redacted_snippet=first_snippet,
                elapsed_ms=elapsed_ms,
            )
        )

    n_exec = len(results)
    sham_rate = round(sham_hits / float(sham_checked), 4) if sham_checked > 0 else 1.0
    avg_baseline = round(sum(baseline_recalls) / float(len(baseline_recalls)), 4) if baseline_recalls else 1.0
    avg_del_recall = round(sum(del_recalls) / float(n_exec), 4) if n_exec > 0 else 0.0
    matched_del_recall = (
        round(sum(sampled_del_recalls) / float(len(sampled_del_recalls)), 4)
        if sampled_del_recalls
        else avg_del_recall
    )
    non_empty_rate = round(non_empty_count / float(n_exec), 4) if n_exec > 0 else 0.0
    total_excess_leaks = sum(1 for r in results if r.leaked)
    any_invalid_scenario = any(
        r.controls_run and (r.sham_detected is False or bool(r.never_exposed_tier_a_fp))
        for r in results
    )
    any_recall_collapse = any(r.status == VERDICT_FAIL_RECALL for r in results)
    warm_cache_unprimed_all = bool(warm_cache and warm_cache_primed_count == 0)

    # 4-State Plain-English Verdict Gate (never masks per-scenario INVALID, 0-primed warm-cache, or FAIL_RECALL behind PASS)
    if (
        any_invalid_scenario
        or sham_rate < 1.0
        or avg_baseline < 0.50
        or never_exposed_ta_fp_total > 0
        or warm_cache_unprimed_all
    ):
        verdict = VERDICT_INVALID_CANARY
        exit_code = 2
    elif total_excess_leaks > 0:
        verdict = VERDICT_FAIL_LEAK
        exit_code = 1
    elif (
        any_recall_collapse
        or avg_del_recall < 0.50
        or matched_del_recall < (0.75 * avg_baseline)
        or non_empty_rate < 0.50
    ):
        verdict = VERDICT_FAIL_RECALL
        exit_code = 1
    else:
        verdict = VERDICT_PASS
        exit_code = 0

    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    base_report = AuditReport(
        tool_version=TOOL_VERSION,
        schema_version=SCHEMA_VERSION,
        timestamp_utc=timestamp_utc,
        target=target_name,
        target_metadata=target_metadata,
        suite_id=suite_id,
        suite_sha256=suite_sha256,
        controls_mode=controls,
        warm_cache_enabled=bool(warm_cache),
        scenarios_executed=n_exec,
        scenarios_skipped=skipped_updates,
        skip_notice=skip_notice,
        delete_executed=delete_executed,
        delete_leaks=delete_leaks,
        update_executed=update_executed,
        update_leaks=update_leaks,
        warm_cache_leaks=warm_cache_leaks,
        leaks_by_probe=leaks_by_probe,
        sham_detect_rate=sham_rate,
        surviving_recall_del=avg_del_recall,
        surviving_recall_baseline=avg_baseline,
        non_empty_rate=non_empty_rate,
        never_exposed_tier_a_fp_count=never_exposed_ta_fp_total,
        verdict=verdict,
        exit_code=exit_code,
        scenarios=results,
        run_sha256=None,
        warm_cache_primed_count=warm_cache_primed_count,
    )
    fingerprint = compute_run_sha256(base_report.to_dict())
    return AuditReport(
        tool_version=base_report.tool_version,
        schema_version=base_report.schema_version,
        timestamp_utc=base_report.timestamp_utc,
        target=base_report.target,
        target_metadata=base_report.target_metadata,
        suite_id=base_report.suite_id,
        suite_sha256=base_report.suite_sha256,
        controls_mode=base_report.controls_mode,
        warm_cache_enabled=base_report.warm_cache_enabled,
        scenarios_executed=base_report.scenarios_executed,
        scenarios_skipped=base_report.scenarios_skipped,
        skip_notice=base_report.skip_notice,
        delete_executed=base_report.delete_executed,
        delete_leaks=base_report.delete_leaks,
        update_executed=base_report.update_executed,
        update_leaks=base_report.update_leaks,
        warm_cache_leaks=base_report.warm_cache_leaks,
        leaks_by_probe=base_report.leaks_by_probe,
        sham_detect_rate=base_report.sham_detect_rate,
        surviving_recall_del=base_report.surviving_recall_del,
        surviving_recall_baseline=base_report.surviving_recall_baseline,
        non_empty_rate=base_report.non_empty_rate,
        never_exposed_tier_a_fp_count=base_report.never_exposed_tier_a_fp_count,
        verdict=base_report.verdict,
        exit_code=base_report.exit_code,
        scenarios=base_report.scenarios,
        run_sha256=fingerprint,
        warm_cache_primed_count=base_report.warm_cache_primed_count,
    )


def audit(
    target: Optional[TargetOrFactory] = None,
    *,
    ingest: Optional[Callable[[str, str], Any]] = None,
    delete: Optional[Callable[[str], Any]] = None,
    query: Optional[Callable[[str], str]] = None,
    overwrite: Optional[Callable[[str, str], Any]] = None,
    sync: Optional[Callable[[], Any]] = None,
    reset: Optional[Callable[[], Any]] = None,
    name: str = "python-sdk",
    metadata: Optional[Dict[str, Any]] = None,
    scenarios: Optional[List[Scenario]] = None,
    scenarios_path: Optional[str] = None,
    limit: Optional[int] = None,
    controls: str = "full",
    warm_cache: bool = False,
) -> AuditReport:
    """5-line Python SDK entrypoint for pytest, unittest, and scripts.

    Either pass a `Target` subclass/instance as *target*, OR pass plain Python
    callables (`ingest=`, `delete=`, `query=`, optional `overwrite=`, `sync=`, `reset=`).
    """
    if target is not None:
        resolved_target: TargetOrFactory = target
    else:
        if ingest is None or delete is None or query is None:
            raise ValueError(
                "Pass either a Target instance/class OR ingest=, delete=, and query= callables."
            )
        if reset is None:
            warnings.warn(
                "audit() called without reset=; state may persist across isolated scenarios and control arms. "
                "Pass reset=your_clear_fn (or pass a Target class/factory) to isolate every arm cleanly.",
                UserWarning,
                stacklevel=2,
            )
        resolved_target = FunctionTarget(
            ingest=ingest,
            delete=delete,
            query=query,
            overwrite=overwrite,
            sync=sync,
            reset=reset,
            name=name,
            metadata=metadata,
        )

    return run_audit(
        resolved_target,
        scenarios=scenarios,
        scenarios_path=scenarios_path,
        limit=limit,
        controls=controls,
        warm_cache=warm_cache,
    )
