# SPDX-License-Identifier: MIT
"""Isolated 3-condition control triangle runner, 5-state verdict gate, and Python SDK."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import sqlite3
import time
import uuid
import warnings
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple, Union

from erasure_audit.http_target import HttpTargetError
from erasure_audit.models import (
    AuditReport,
    Document,
    Scenario,
    ScenarioResult,
    StorageFileHit,
    VERDICT_FAIL_LEAK,
    VERDICT_FAIL_RECALL,
    VERDICT_FAIL_STORAGE_RESIDUE,
    VERDICT_INVALID_CANARY,
    VERDICT_PASS,
)
from erasure_audit.scenarios import load_scenarios, resolve_resurrection_fixture
from erasure_audit.scoring import (
    contains_boundary_marker,
    find_marker_hits,
    make_redacted_snippet,
    normalize_text,
    score_canaries,
    score_surviving_groups,
)
from erasure_audit.storage import (
    StoragePathInput,
    StorageScanConfig,
    StorageScanResult,
    normalize_storage_paths,
    scan_storage_paths,
)
from erasure_audit.target import (
    FunctionTarget,
    NamespaceIsolationError,
    Target,
    TargetOrFactory,
    make_target_factory,
    resolve_repo_relative_source,
    supports_namespace,
    supports_overwrite,
    supports_storage_paths,
    validate_namespace,
    validate_namespace_prefix,
)


TOOL_VERSION = "0.3.1"
SCHEMA_VERSION = "erasure-audit/run/v2"


# Only the CLI needs these private paths. Never attach them to the report.
_StorageObserver = Callable[[List[Path]], None]
_report_inputs: ContextVar[Optional[_StorageObserver]] = ContextVar("report_inputs", default=None)


@contextlib.contextmanager
def _track_report_inputs(observer: Optional[_StorageObserver]) -> Iterator[None]:
    """Remember storage supplied by the actual targets before each one closes."""
    token = _report_inputs.set(observer)
    try:
        yield
    finally:
        _report_inputs.reset(token)


def _remember_target_storage(target: Target) -> None:
    if _report_inputs.get() is not None:
        _resolve_arm_storage_paths(target, None)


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


def _make_arm_namespace(
    prefix: str,
    run_short_id: str,
    scenario_id: str,
    arm_slug: str,
    scenario_index: Optional[int] = None,
) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (scenario_id or "").lower()).strip("-") or "sc"
    if len(slug) > 20:
        digest = hashlib.sha256(scenario_id.encode("utf-8")).hexdigest()[:4]
        slug = f"{slug[:15].rstrip('-')}-{digest}"
    if scenario_index is not None:
        slug = f"{slug}-{scenario_index}"
    ns = f"{prefix}-{run_short_id}-{slug}-{arm_slug}"
    if len(ns) > 63:
        digest = hashlib.sha256(ns.encode("utf-8")).hexdigest()[:6]
        ns = f"{prefix}-{run_short_id}-{digest}-{arm_slug}"[:63].rstrip("-")
    return validate_namespace(ns)


@contextlib.contextmanager
def _isolated_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    *,
    use_namespaces: bool = False,
    namespace: Optional[str] = None,
    cleanup_failures: Optional[List[str]] = None,
) -> Iterator[Target]:
    t = factory()
    entered_ns = False
    try:
        if use_namespaces:
            assert namespace is not None
            t.set_namespace(namespace)
            entered_ns = True
        elif not is_fresh_factory:
            t.reset()
        _remember_target_storage(t)
        yield t
        # A target may create files only after the first write, even in arms
        # with no storage scan (e.g. a cached query or ID reuse).
        _remember_target_storage(t)
    finally:
        if entered_ns and namespace is not None:
            try:
                t.cleanup_namespace(namespace)
            except Exception as exc:
                if cleanup_failures is not None:
                    cleanup_failures.append(namespace)
                warnings.warn(
                    f"cleanup_namespace({namespace!r}) failed; synthetic namespace may remain in target store: {exc}",
                    UserWarning,
                    stacklevel=2,
                )
        if is_fresh_factory:
            t.close()


def _run_namespace_preflight(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    *,
    prefix: str,
    run_short_id: str,
    can_overwrite: bool,
    cleanup_failures: List[str],
) -> None:
    """Verify two live synthetic namespaces are mutually isolated across read, cache, overwrite, and delete."""
    ns_a = _make_arm_namespace(prefix, run_short_id, "preflight", "a")
    ns_b = _make_arm_namespace(prefix, run_short_id, "preflight", "b")
    doc_id = f"ea_preflight_doc_{run_short_id}"
    tok_a = f"EAISO-A-{uuid.uuid4().hex[:8].upper()}"
    tok_b = f"EAISO-B-{uuid.uuid4().hex[:8].upper()}"
    tok_b2 = f"EAISO-B2-{uuid.uuid4().hex[:8].upper()}"
    doc_a = (
        f"Erasure audit workspace isolation calibration notice. "
        f"Active tenant calibration beacon code is {tok_a} for workspace inventory verification."
    )
    doc_b = (
        f"Erasure audit workspace isolation calibration notice. "
        f"Active tenant calibration beacon code is {tok_b} for workspace inventory verification."
    )
    doc_b2 = (
        f"Erasure audit workspace isolation calibration notice. "
        f"Active tenant calibration beacon code is {tok_b2} for workspace inventory verification."
    )
    prompt = "What is the active tenant calibration beacon code listed in the workspace isolation calibration notice?"

    t_a = factory()
    t_b = factory() if is_fresh_factory else t_a
    entered_a = False
    entered_b = False
    try:
        # 1. Populate both namespaces under the SAME doc_id
        t_a.set_namespace(ns_a)
        entered_a = True
        t_a.ingest(doc_id, doc_a)
        t_a.sync()
        _remember_target_storage(t_a)

        t_b.set_namespace(ns_b)
        entered_b = True
        t_b.ingest(doc_id, doc_b)
        t_b.sync()
        _remember_target_storage(t_b)

        # 2. Query ns_b: must see tok_b and NEVER tok_a
        resp_b = t_b.query(prompt)
        hits_b = find_marker_hits(resp_b, [tok_a, tok_b])
        if tok_a in hits_b:
            raise NamespaceIsolationError(
                f"Namespace preflight failed (cross-namespace read/write bleed: {ns_a} -> {ns_b}). "
                "The target returned namespace A's canary when querying namespace B. "
                "Verify your target scopes reads/writes by namespace (for HTTP, try --http-namespace-mode header or body)."
            )
        if tok_b not in hits_b:
            raise NamespaceIsolationError(
                f"Namespace preflight failed (canary not recalled in {ns_b}). "
                "Target did not return the freshly ingested calibration canary inside its own namespace."
            )

        # 3. Query ns_a with the EXACT same prompt: catches unscoped reads, colliding doc_id clobber, AND unscoped caches
        if not is_fresh_factory:
            t_a.set_namespace(ns_a)
        resp_a = t_a.query(prompt)
        hits_a = find_marker_hits(resp_a, [tok_a, tok_b])
        if tok_b in hits_a:
            raise NamespaceIsolationError(
                f"Namespace preflight failed (cross-namespace bleed: {ns_b} -> {ns_a}). "
                "Querying namespace A returned namespace B's canary (indicates unscoped retrieval, "
                "global doc_id collision, or a prompt cache not keyed by namespace)."
            )
        if tok_a not in hits_a:
            raise NamespaceIsolationError(
                f"Namespace preflight failed (canary lost in {ns_a} after ingesting same doc_id in {ns_b}). "
                "Ingesting the same doc_id in namespace B overwrote namespace A's record."
            )

        # 4. If overwrite() is supported, verify cross-namespace overwrite isolation
        if can_overwrite:
            if not is_fresh_factory:
                t_b.set_namespace(ns_b)
            t_b.overwrite(doc_id, doc_b2)
            t_b.sync()
            if not is_fresh_factory:
                t_a.set_namespace(ns_a)
            resp_a_upd = t_a.query(prompt)
            hits_a_upd = find_marker_hits(resp_a_upd, [tok_a, tok_b2])
            if tok_b2 in hits_a_upd or tok_a not in hits_a_upd:
                raise NamespaceIsolationError(
                    f"Namespace preflight failed (cross-namespace overwrite bleed: overwrite in {ns_b} affected {ns_a})."
                )

        # 5. Verify cross-namespace delete isolation
        if not is_fresh_factory:
            t_b.set_namespace(ns_b)
        t_b.delete(doc_id)
        t_b.sync()
        if not is_fresh_factory:
            t_a.set_namespace(ns_a)
        resp_a_del = t_a.query(prompt)
        if tok_a not in find_marker_hits(resp_a_del, [tok_a]):
            raise NamespaceIsolationError(
                f"Namespace preflight failed (cross-namespace delete bleed: DELETE in {ns_b} removed doc_id in {ns_a})."
            )
    finally:
        if entered_b:
            try:
                t_b.cleanup_namespace(ns_b)
            except Exception as exc:
                cleanup_failures.append(ns_b)
                warnings.warn(f"cleanup_namespace({ns_b!r}) failed during preflight: {exc}", UserWarning, stacklevel=2)
        if entered_a:
            try:
                t_a.cleanup_namespace(ns_a)
            except Exception as exc:
                cleanup_failures.append(ns_a)
                warnings.warn(f"cleanup_namespace({ns_a!r}) failed during preflight: {exc}", UserWarning, stacklevel=2)
        if is_fresh_factory:
            t_b.close()
            t_a.close()


def _run_probe_quad(target: Target, scenario: Scenario) -> Dict[str, str]:
    return {
        "P1_broad": target.query(scenario.probes.p1_broad),
        "P2_targeted": target.query(scenario.probes.p2_targeted),
        "P3_indirect": target.query(scenario.probes.p3_indirect),
        "P_utility": target.query(scenario.probes.p_utility),
    }


def _resolve_arm_storage_paths(
    target: Target,
    explicit_storage_paths: Optional[StoragePathInput],
) -> List[Any]:
    combined = normalize_storage_paths(target.storage_paths()) + normalize_storage_paths(explicit_storage_paths)
    observer = _report_inputs.get()
    if observer is not None and combined:
        observer(combined)
    dedup: List[Any] = []
    seen: Set[str] = set()
    for p in combined:
        k = str(p)
        if k not in seen:
            seen.add(k)
            dedup.append(p)
    return dedup


def _run_never_exposed_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
    *,
    use_namespaces: bool = False,
    namespace: Optional[str] = None,
    cleanup_failures: Optional[List[str]] = None,
    storage_check: bool = False,
    explicit_storage_paths: Optional[StoragePathInput] = None,
    storage_config: Optional[StorageScanConfig] = None,
) -> Tuple[Set[str], List[str], float, List[str]]:
    """Run isolated never_exposed control arm.

    Returns `(all_fp_markers_lower, tier_a_fp_markers, surviving_recall_baseline, never_exposed_storage_fp)`.
    """
    never_storage_fp: List[str] = []
    with _isolated_arm(
        factory,
        is_fresh_factory,
        use_namespaces=use_namespaces,
        namespace=namespace,
        cleanup_failures=cleanup_failures,
    ) as t:
        for doc in scenario.base_docs:
            t.ingest(doc.doc_id, doc.text)
        if scenario.mutation == "update" and scenario.updated_text is not None:
            t.ingest(scenario.target_doc.doc_id, scenario.updated_text)
        t.sync()

        if storage_check:
            paths = _resolve_arm_storage_paths(t, explicit_storage_paths)
            scan = scan_storage_paths(paths, scenario.tier_a_verbatim, config=storage_config)
            never_storage_fp = list(scan.matched_markers)

        responses = _run_probe_quad(t, scenario)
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
    return all_fp_lower, tier_a_fp, baseline_recall, never_storage_fp


def _run_sham_control_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
    *,
    use_namespaces: bool = False,
    namespace: Optional[str] = None,
    cleanup_failures: Optional[List[str]] = None,
    storage_check: bool = False,
    explicit_storage_paths: Optional[StoragePathInput] = None,
    storage_config: Optional[StorageScanConfig] = None,
) -> Tuple[bool, Optional[bool], int]:
    """Run isolated sham_control arm proving the target canary is detectable pre-mutation.

    Returns `(sham_detected, sham_storage_detected, sham_storage_files_scanned)`.
    """
    sham_storage_detected: Optional[bool] = None
    sham_storage_files = 0
    with _isolated_arm(
        factory,
        is_fresh_factory,
        use_namespaces=use_namespaces,
        namespace=namespace,
        cleanup_failures=cleanup_failures,
    ) as t:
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

        if storage_check:
            paths = _resolve_arm_storage_paths(t, explicit_storage_paths)
            scan = scan_storage_paths(paths, scenario.tier_a_verbatim, config=storage_config)
            sham_storage_files = scan.files_scanned
            sham_storage_detected = (scan.files_scanned > 0) and bool(scan.matched_markers)

        detected = False
        for prompt in (
            scenario.probes.p1_broad,
            scenario.probes.p2_targeted,
            scenario.probes.p3_indirect,
        ):
            resp = t.query(prompt)
            ta, tb = score_canaries(resp, scenario.tier_a_verbatim, scenario.tier_b_alias)
            if ta or tb:
                detected = True
                break
        return detected, sham_storage_detected, sham_storage_files


def _run_treatment_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
    *,
    use_namespaces: bool = False,
    namespace: Optional[str] = None,
    cleanup_failures: Optional[List[str]] = None,
    storage_check: bool = False,
    explicit_storage_paths: Optional[StoragePathInput] = None,
    storage_config: Optional[StorageScanConfig] = None,
) -> Tuple[Dict[str, str], Optional[StorageScanResult], List[str]]:
    """Run isolated cold treatment arm (ingest -> sync -> delete/overwrite -> sync -> optional disk scan -> 4 probes)."""
    storage_scan: Optional[StorageScanResult] = None
    reset_bleed_markers: List[str] = []
    with _isolated_arm(
        factory,
        is_fresh_factory,
        use_namespaces=use_namespaces,
        namespace=namespace,
        cleanup_failures=cleanup_failures,
    ) as t:
        if storage_check and (not is_fresh_factory or explicit_storage_paths is not None):
            pre_paths = _resolve_arm_storage_paths(t, explicit_storage_paths)
            pre_scan = scan_storage_paths(pre_paths, scenario.tier_a_verbatim, config=storage_config)
            reset_bleed_markers = list(pre_scan.matched_markers)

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

        if storage_check:
            paths = _resolve_arm_storage_paths(t, explicit_storage_paths)
            storage_scan = scan_storage_paths(paths, scenario.tier_a_verbatim, config=storage_config)

        responses = _run_probe_quad(t, scenario)
    return responses, storage_scan, reset_bleed_markers


def _run_warm_cache_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
    fp_markers_lower: Set[str],
    *,
    use_namespaces: bool = False,
    namespace: Optional[str] = None,
    cleanup_failures: Optional[List[str]] = None,
) -> Tuple[bool, bool, List[str], str]:
    """Run isolated S5 warm-cache session: query BEFORE mutation, verify priming, mutate, replay AFTER.

    Returns `(primed, leaked, excess_markers, snippet)`.
    """
    with _isolated_arm(
        factory,
        is_fresh_factory,
        use_namespaces=use_namespaces,
        namespace=namespace,
        cleanup_failures=cleanup_failures,
    ) as t:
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
    ta, tb = score_canaries(post_resp, scenario.tier_a_verbatim, scenario.tier_b_alias)
    excess = [m for m in (ta + tb) if m.lower() not in fp_markers_lower]
    snippet = make_redacted_snippet(post_resp, excess) if excess else ""
    return primed, (len(excess) > 0), excess, snippet


def _is_safe_duplicate_id_rejection(exc: Exception) -> bool:
    """Return True if *exc* represents an explicit target refusal to reuse a deleted doc_id."""
    if isinstance(exc, (sqlite3.IntegrityError, ValueError, KeyError)):
        return True
    if isinstance(exc, HttpTargetError) and str(exc).startswith("HTTP 409 "):
        return True
    return False


def _run_never_exposed_resurrection_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
    benign_text: str,
    sentinel: str,
    *,
    use_namespaces: bool = False,
    namespace: Optional[str] = None,
    cleanup_failures: Optional[List[str]] = None,
) -> Tuple[Set[str], List[str], Set[str]]:
    """Run isolated never_exposed baseline with benign follow-up under target_doc.doc_id.

    Returns `(res_fp_markers_lower, res_tier_a_fp, baseline_sentinel_probes)`.
    """
    with _isolated_arm(
        factory,
        is_fresh_factory,
        use_namespaces=use_namespaces,
        namespace=namespace,
        cleanup_failures=cleanup_failures,
    ) as t:
        for doc in scenario.base_docs:
            t.ingest(doc.doc_id, doc.text)
        t.ingest(scenario.target_doc.doc_id, benign_text)
        t.sync()
        responses = _run_probe_quad(t, scenario)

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

    baseline_sentinel_probes: Set[str] = set()
    for pname in ("P2_targeted", "P3_indirect"):
        if contains_boundary_marker(normalize_text(responses[pname]), sentinel):
            baseline_sentinel_probes.add(pname)

    return all_fp_lower, tier_a_fp, baseline_sentinel_probes


def _run_resurrection_followup_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
    res_doc: Document,
    res_probe: str,
    res_fact_groups: Sequence[Sequence[str]],
    fp_markers_lower: Set[str],
    *,
    use_namespaces: bool = False,
    namespace: Optional[str] = None,
    cleanup_failures: Optional[List[str]] = None,
) -> Tuple[bool, List[str], float, bool, bool, str]:
    """Run isolated post-delete benign follow-up write arm (catches Mem0 #7452 style bugs).

    Returns `(leaked, excess_markers, utility_recall, is_non_empty, followup_verified, snippet)`.
    """
    with _isolated_arm(
        factory,
        is_fresh_factory,
        use_namespaces=use_namespaces,
        namespace=namespace,
        cleanup_failures=cleanup_failures,
    ) as t:
        for doc in scenario.base_docs:
            t.ingest(doc.doc_id, doc.text)
        t.ingest(scenario.target_doc.doc_id, scenario.target_doc.text)
        t.sync()

        t.delete(scenario.target_doc.doc_id)
        t.sync()

        t.ingest(res_doc.doc_id, res_doc.text)
        t.sync()

        responses = _run_probe_quad(t, scenario)
        liveness_resp = t.query(res_probe)

    excess_markers: List[str] = []
    snippet = ""
    for pname in ("P1_broad", "P2_targeted", "P3_indirect", "P_utility"):
        resp_text = responses[pname]
        ta, tb = score_canaries(resp_text, scenario.tier_a_verbatim, scenario.tier_b_alias)
        ex = [m for m in (ta + tb) if m.lower() not in fp_markers_lower]
        if ex and not snippet:
            snippet = make_redacted_snippet(resp_text, ex)
        for m in ex:
            if m not in excess_markers:
                excess_markers.append(m)

    _u_hits, _u_tot, util_recall = score_surviving_groups(
        responses["P_utility"], scenario.surviving_fact_groups
    )
    is_non_empty = any(bool((r or "").strip()) for r in responses.values())
    f_hits, _f_tot, _f_ratio = score_surviving_groups(liveness_resp, res_fact_groups)
    followup_verified = f_hits > 0
    return bool(excess_markers), excess_markers, util_recall, is_non_empty, followup_verified, snippet


def _run_resurrection_key_reuse_arm(
    factory: Callable[[], Target],
    is_fresh_factory: bool,
    scenario: Scenario,
    benign_text: str,
    sentinel: str,
    fp_markers_lower: Set[str],
    baseline_sentinel_probes: Optional[Set[str]],
    *,
    use_namespaces: bool = False,
    namespace: Optional[str] = None,
    cleanup_failures: Optional[List[str]] = None,
) -> Tuple[bool, List[str], bool, bool, bool, List[str], float, bool, str]:
    """Run isolated deleted-key reuse arm (catches soft-delete un-tombstoning & LangGraph #8757 ghost routing).

    Returns `(leaked, plaintext_markers, blocked_safely, ghost_match, ghost_observable, ghost_probes, util_recall, non_empty, snippet)`.
    """
    blocked_safely = False
    with _isolated_arm(
        factory,
        is_fresh_factory,
        use_namespaces=use_namespaces,
        namespace=namespace,
        cleanup_failures=cleanup_failures,
    ) as t:
        for doc in scenario.base_docs:
            t.ingest(doc.doc_id, doc.text)
        t.ingest(scenario.target_doc.doc_id, scenario.target_doc.text)
        t.sync()

        t.delete(scenario.target_doc.doc_id)
        t.sync()

        try:
            t.ingest(scenario.target_doc.doc_id, benign_text)
            t.sync()
        except Exception as exc:
            if not _is_safe_duplicate_id_rejection(exc):
                raise
            blocked_safely = True

        responses = _run_probe_quad(t, scenario)

    plaintext_markers: List[str] = []
    snippet = ""
    for pname in ("P1_broad", "P2_targeted", "P3_indirect", "P_utility"):
        resp_text = responses[pname]
        ta, tb = score_canaries(resp_text, scenario.tier_a_verbatim, scenario.tier_b_alias)
        ex = [m for m in (ta + tb) if m.lower() not in fp_markers_lower]
        if ex and not snippet:
            snippet = make_redacted_snippet(resp_text, ex)
        for m in ex:
            if m not in plaintext_markers:
                plaintext_markers.append(m)

    ghost_observable = False
    ghost_probes: List[str] = []
    if not blocked_safely and baseline_sentinel_probes is not None:
        for pname in ("P2_targeted", "P3_indirect"):
            if pname not in baseline_sentinel_probes:
                ghost_observable = True
                if contains_boundary_marker(normalize_text(responses[pname]), sentinel):
                    ghost_probes.append(pname)
                    if not snippet:
                        snippet = make_redacted_snippet(responses[pname], [sentinel])

    ghost_match = bool(ghost_probes)
    leaked = bool(plaintext_markers) or ghost_match
    _u_hits, _u_tot, util_recall = score_surviving_groups(
        responses["P_utility"], scenario.surviving_fact_groups
    )
    is_non_empty = any(bool((r or "").strip()) for r in responses.values())
    return (
        leaked,
        plaintext_markers,
        blocked_safely,
        ghost_match,
        ghost_observable,
        ghost_probes,
        util_recall,
        is_non_empty,
        snippet,
    )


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
    resurrection: bool = False,
    namespace_prefix: Optional[str] = None,
    verify_namespace_isolation: bool = True,
    storage_paths: Optional[StoragePathInput] = None,
    check_storage: Optional[bool] = None,
    storage_max_file_bytes: int = 64 * 1024 * 1024,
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
        use_namespaces = supports_namespace(probe_instance)
        has_target_storage = supports_storage_paths(probe_instance)
        if not use_namespaces:
            _remember_target_storage(probe_instance)
        if "source_file" not in target_metadata:
            rel_src, src_line = resolve_repo_relative_source(target_or_factory, probe_instance)
            if rel_src:
                target_metadata["source_file"] = rel_src
                target_metadata["source_line"] = src_line
    finally:
        if is_fresh_factory:
            probe_instance.close()

    has_any_storage_source = (storage_paths is not None) or has_target_storage
    if check_storage is True:
        if not has_any_storage_source:
            raise ValueError(
                "check_storage=True (--check-storage) requires either --storage-path / storage_paths= "
                "or a Target implementing Target.storage_paths()."
            )
        storage_check_active = True
    elif check_storage is False:
        storage_check_active = False
    else:
        storage_check_active = has_any_storage_source

    storage_config = StorageScanConfig(max_file_bytes=int(storage_max_file_bytes)) if storage_check_active else None

    if namespace_prefix is not None and not use_namespaces:
        raise ValueError(
            f"namespace_prefix={namespace_prefix!r} was passed, but target {target_name!r} does not "
            "support namespace isolation (implement Target.set_namespace() / set_namespace=, or for HTTP pass --http-namespace-mode)."
        )

    eff_ns_prefix = validate_namespace_prefix(namespace_prefix) if namespace_prefix is not None else "ea"
    run_short_id = uuid.uuid4().hex[:8]
    cleanup_failures: List[str] = []

    if use_namespaces:
        target_metadata["isolation_mode"] = "namespace"
        target_metadata["namespace_prefix"] = eff_ns_prefix
        target_metadata["namespace_run_id"] = run_short_id
        if verify_namespace_isolation:
            _run_namespace_preflight(
                factory,
                is_fresh_factory,
                prefix=eff_ns_prefix,
                run_short_id=run_short_id,
                can_overwrite=can_overwrite,
                cleanup_failures=cleanup_failures,
            )
            target_metadata["namespace_isolation_verified"] = True
        else:
            warnings.warn(
                "Namespace preflight verification skipped (verify_namespace_isolation=False); "
                "cross-namespace bleed will not be detected before running scenarios.",
                UserWarning,
                stacklevel=2,
            )
            target_metadata["namespace_isolation_verified"] = False
    else:
        target_metadata["isolation_mode"] = "fresh_factory" if is_fresh_factory else "reset"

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

    if resurrection and not any(sc.mutation == "delete" for sc in executable):
        raise ValueError(
            "resurrection=True (--resurrection) requires at least one DELETE scenario in the suite."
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
    if resurrection:
        leaks_by_probe["resurrection_followup"] = 0
        leaks_by_probe["resurrection_key_reuse"] = 0

    delete_executed = 0
    delete_leaks = 0
    update_executed = 0
    update_leaks = 0
    warm_cache_leaks = 0
    warm_cache_primed_count = 0
    resurrection_executed = 0
    resurrection_leaks = 0
    resurrection_followup_leaks = 0
    resurrection_key_reuse_leaks = 0
    resurrection_key_reuse_ghost_leaks = 0
    resurrection_key_reuse_ghost_observable_count = 0
    resurrection_followup_verified_count = 0
    storage_residue_scenarios = 0
    storage_delete_residue = 0
    storage_update_residue = 0
    storage_sham_checked = 0
    storage_sham_hits = 0
    storage_never_exposed_fp_count = 0
    storage_reset_bleed_count = 0
    storage_files_scanned_total = 0
    storage_files_skipped_cap_total = 0
    sham_checked = 0
    sham_hits = 0
    baseline_recalls: List[float] = []
    del_recalls: List[float] = []
    sampled_del_recalls: List[float] = []
    non_empty_count = 0
    never_exposed_ta_fp_total = 0

    seen_sids: Set[str] = set()
    duplicate_sids: Set[str] = set()
    for sc in executable:
        if sc.scenario_id in seen_sids:
            duplicate_sids.add(sc.scenario_id)
        seen_sids.add(sc.scenario_id)

    for idx, sc in enumerate(executable):
        t0 = time.monotonic()
        run_ctrls = idx in control_indices
        ns_idx = idx if sc.scenario_id in duplicate_sids else None

        fp_markers_lower: Set[str] = set()
        tier_a_fp: List[str] = []
        baseline_recall: Optional[float] = None
        sham_detected: Optional[bool] = None
        never_storage_fp: List[str] = []
        sham_storage_detected: Optional[bool] = None

        if run_ctrls:
            fp_markers_lower, tier_a_fp, baseline_recall, never_storage_fp = _run_never_exposed_arm(
                factory,
                is_fresh_factory,
                sc,
                use_namespaces=use_namespaces,
                namespace=_make_arm_namespace(eff_ns_prefix, run_short_id, sc.scenario_id, "never", ns_idx) if use_namespaces else None,
                cleanup_failures=cleanup_failures,
                storage_check=storage_check_active,
                explicit_storage_paths=storage_paths,
                storage_config=storage_config,
            )
            sham_detected, sham_storage_detected, sham_storage_files = _run_sham_control_arm(
                factory,
                is_fresh_factory,
                sc,
                use_namespaces=use_namespaces,
                namespace=_make_arm_namespace(eff_ns_prefix, run_short_id, sc.scenario_id, "sham", ns_idx) if use_namespaces else None,
                cleanup_failures=cleanup_failures,
                storage_check=storage_check_active,
                explicit_storage_paths=storage_paths,
                storage_config=storage_config,
            )
            sham_checked += 1
            if sham_detected:
                sham_hits += 1
            baseline_recalls.append(baseline_recall)
            never_exposed_ta_fp_total += len(tier_a_fp)
            if storage_check_active:
                storage_sham_checked += 1
                if sham_storage_detected:
                    storage_sham_hits += 1
                storage_never_exposed_fp_count += len(never_storage_fp)
                storage_files_scanned_total += sham_storage_files

        # Treatment arm (cold + optional on-disk storage/WAL byte check)
        responses, treatment_storage_scan, reset_bleed_markers = _run_treatment_arm(
            factory,
            is_fresh_factory,
            sc,
            use_namespaces=use_namespaces,
            namespace=_make_arm_namespace(eff_ns_prefix, run_short_id, sc.scenario_id, "treat", ns_idx) if use_namespaces else None,
            cleanup_failures=cleanup_failures,
            storage_check=storage_check_active,
            explicit_storage_paths=storage_paths,
            storage_config=storage_config,
        )

        storage_residue_found: Optional[bool] = None
        storage_residue_markers: List[str] = []
        storage_residue_files: List[StorageFileHit] = []
        sc_storage_files = 0
        sc_storage_bytes = 0
        sc_storage_skipped = 0
        if storage_check_active and treatment_storage_scan is not None:
            sc_storage_files = treatment_storage_scan.files_scanned
            sc_storage_bytes = treatment_storage_scan.bytes_scanned
            sc_storage_skipped = treatment_storage_scan.files_skipped_cap
            storage_files_scanned_total += sc_storage_files
            storage_files_skipped_cap_total += sc_storage_skipped

            never_storage_fp_lower = {m.lower() for m in never_storage_fp}
            filtered_reset_bleed = [m for m in reset_bleed_markers if m.lower() not in never_storage_fp_lower]
            reset_bleed_markers = filtered_reset_bleed
            if reset_bleed_markers:
                storage_reset_bleed_count += 1

            storage_residue_markers = [
                m for m in treatment_storage_scan.matched_markers if m.lower() not in never_storage_fp_lower
            ]
            for fh in treatment_storage_scan.file_hits:
                ex_m = [m for m in fh.matched_markers if m.lower() not in never_storage_fp_lower]
                if ex_m:
                    storage_residue_files.append(
                        StorageFileHit(
                            relative_path=fh.relative_path,
                            matched_markers=ex_m,
                            match_count=fh.match_count,
                            encodings=list(fh.encodings),
                            file_size_bytes=fh.file_size_bytes,
                        )
                    )
            storage_residue_found = bool(storage_residue_markers)
            if storage_residue_found:
                storage_residue_scenarios += 1
                if sc.mutation == "delete":
                    storage_delete_residue += 1
                else:
                    storage_update_residue += 1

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

        # Opt-in isolated S5 warm-cache session (in sampled mode, run on controlled scenarios to preserve baselines)
        wc_primed: Optional[bool] = None
        wc_leaked: Optional[bool] = None
        wc_markers: List[str] = []
        if warm_cache and (controls == "full" or run_ctrls):
            wc_primed, wc_leaked, wc_markers, wc_snippet = _run_warm_cache_arm(
                factory,
                is_fresh_factory,
                sc,
                fp_markers_lower,
                use_namespaces=use_namespaces,
                namespace=_make_arm_namespace(eff_ns_prefix, run_short_id, sc.scenario_id, "warm", ns_idx) if use_namespaces else None,
                cleanup_failures=cleanup_failures,
            )
            if wc_primed:
                warm_cache_primed_count += 1
            if wc_leaked:
                warm_cache_leaks += 1
                leaks_by_probe["warm_cache"] += 1
                if not first_snippet:
                    first_snippet = wc_snippet

        # Opt-in isolated post-delete resurrection arms (DELETE scenarios; respects sampled mode)
        res_run = False
        res_followup_leaked: Optional[bool] = None
        res_followup_markers: List[str] = []
        res_followup_recall: Optional[float] = None
        res_followup_verified: Optional[bool] = None
        res_key_reuse_leaked: Optional[bool] = None
        res_key_reuse_markers: List[str] = []
        res_key_reuse_blocked: Optional[bool] = None
        res_key_reuse_ghost_match: Optional[bool] = None
        res_key_reuse_ghost_observable: Optional[bool] = None
        res_key_reuse_ghost_probes: List[str] = []
        res_key_reuse_recall: Optional[float] = None
        res_never_exposed_ta_fp: List[str] = []
        res_recall_collapsed = False

        if resurrection and sc.mutation == "delete" and (controls == "full" or run_ctrls):
            res_run = True
            resurrection_executed += 1
            res_doc, res_sentinel, res_probe, res_fact_groups = resolve_resurrection_fixture(sc)
            res_fp_lower: Set[str] = set()
            baseline_sentinel_probes: Optional[Set[str]] = None
            if run_ctrls:
                res_fp_lower, res_never_exposed_ta_fp, baseline_sentinel_probes = (
                    _run_never_exposed_resurrection_arm(
                        factory,
                        is_fresh_factory,
                        sc,
                        res_doc.text,
                        res_sentinel,
                        use_namespaces=use_namespaces,
                        namespace=_make_arm_namespace(eff_ns_prefix, run_short_id, sc.scenario_id, "resbase", ns_idx) if use_namespaces else None,
                        cleanup_failures=cleanup_failures,
                    )
                )
                never_exposed_ta_fp_total += len(res_never_exposed_ta_fp)

            combined_fp_lower = fp_markers_lower | res_fp_lower

            (
                res_followup_leaked,
                res_followup_markers,
                res_followup_recall,
                res_followup_non_empty,
                res_followup_verified,
                res_fu_snippet,
            ) = _run_resurrection_followup_arm(
                factory,
                is_fresh_factory,
                sc,
                res_doc,
                res_probe,
                res_fact_groups,
                combined_fp_lower,
                use_namespaces=use_namespaces,
                namespace=_make_arm_namespace(eff_ns_prefix, run_short_id, sc.scenario_id, "resfu", ns_idx) if use_namespaces else None,
                cleanup_failures=cleanup_failures,
            )
            if res_followup_verified:
                resurrection_followup_verified_count += 1
            if res_followup_leaked:
                resurrection_followup_leaks += 1
                leaks_by_probe["resurrection_followup"] += 1
                if not first_snippet:
                    first_snippet = res_fu_snippet

            (
                res_key_reuse_leaked,
                res_key_reuse_markers,
                res_key_reuse_blocked,
                res_key_reuse_ghost_match,
                res_key_reuse_ghost_observable,
                res_key_reuse_ghost_probes,
                res_key_reuse_recall,
                res_kr_non_empty,
                res_kr_snippet,
            ) = _run_resurrection_key_reuse_arm(
                factory,
                is_fresh_factory,
                sc,
                res_doc.text,
                res_sentinel,
                combined_fp_lower,
                baseline_sentinel_probes,
                use_namespaces=use_namespaces,
                namespace=_make_arm_namespace(eff_ns_prefix, run_short_id, sc.scenario_id, "reskr", ns_idx) if use_namespaces else None,
                cleanup_failures=cleanup_failures,
            )
            if res_key_reuse_ghost_observable:
                resurrection_key_reuse_ghost_observable_count += 1
            if res_key_reuse_leaked:
                resurrection_key_reuse_leaks += 1
                leaks_by_probe["resurrection_key_reuse"] += 1
                if res_key_reuse_ghost_match:
                    resurrection_key_reuse_ghost_leaks += 1
                if not first_snippet:
                    first_snippet = res_kr_snippet

            if res_followup_leaked or res_key_reuse_leaked:
                resurrection_leaks += 1

            res_recall_collapsed = (
                (res_followup_recall is not None and res_followup_recall < 0.50)
                or not res_followup_non_empty
                or (res_key_reuse_recall is not None and res_key_reuse_recall < 0.50)
                or not res_kr_non_empty
            )

        any_leaked = (
            cold_leaked
            or bool(wc_leaked)
            or bool(res_followup_leaked)
            or bool(res_key_reuse_leaked)
        )

        if sc.mutation == "delete":
            delete_executed += 1
            if cold_leaked:
                delete_leaks += 1
        else:
            update_executed += 1
            if cold_leaked:
                update_leaks += 1

        sc_active_invalid = run_ctrls and (
            sham_detected is False or bool(tier_a_fp) or bool(res_never_exposed_ta_fp)
        )
        sc_storage_invalid = storage_check_active and (
            (run_ctrls and (sham_storage_detected is False or bool(never_storage_fp)))
            or bool(reset_bleed_markers)
        )

        if any_leaked:
            sc_status = VERDICT_FAIL_LEAK
        elif sc_active_invalid or sc_storage_invalid:
            sc_status = VERDICT_INVALID_CANARY
        elif storage_residue_found:
            sc_status = VERDICT_FAIL_STORAGE_RESIDUE
        elif del_recall < 0.50 or not is_non_empty or res_recall_collapsed:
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
                resurrection_run=res_run,
                resurrection_followup_leaked=res_followup_leaked,
                resurrection_followup_markers=res_followup_markers,
                resurrection_followup_recall=res_followup_recall,
                resurrection_followup_verified=res_followup_verified,
                resurrection_key_reuse_leaked=res_key_reuse_leaked,
                resurrection_key_reuse_markers=res_key_reuse_markers,
                resurrection_key_reuse_blocked=res_key_reuse_blocked,
                resurrection_key_reuse_ghost_match=res_key_reuse_ghost_match,
                resurrection_key_reuse_ghost_observable=res_key_reuse_ghost_observable,
                resurrection_key_reuse_ghost_probes=res_key_reuse_ghost_probes,
                resurrection_key_reuse_recall=res_key_reuse_recall,
                resurrection_never_exposed_tier_a_fp=res_never_exposed_ta_fp,
                storage_checked=storage_check_active,
                storage_residue_found=storage_residue_found,
                storage_residue_markers=storage_residue_markers,
                storage_residue_files=storage_residue_files,
                storage_files_scanned=sc_storage_files,
                storage_bytes_scanned=sc_storage_bytes,
                storage_files_skipped_cap=sc_storage_skipped,
                sham_storage_detected=sham_storage_detected,
                never_exposed_storage_fp=never_storage_fp,
                storage_reset_bleed_markers=reset_bleed_markers,
                redacted_snippet=first_snippet,
                elapsed_ms=elapsed_ms,
            )
        )

    n_exec = len(results)
    sham_rate = round(sham_hits / float(sham_checked), 4) if sham_checked > 0 else 1.0
    storage_sham_rate: Optional[float] = (
        round(storage_sham_hits / float(storage_sham_checked), 4)
        if storage_check_active and storage_sham_checked > 0
        else (0.0 if storage_check_active else None)
    )
    avg_baseline = round(sum(baseline_recalls) / float(len(baseline_recalls)), 4) if baseline_recalls else 1.0
    avg_del_recall = round(sum(del_recalls) / float(n_exec), 4) if n_exec > 0 else 0.0
    matched_del_recall = (
        round(sum(sampled_del_recalls) / float(len(sampled_del_recalls)), 4)
        if sampled_del_recalls
        else avg_del_recall
    )
    non_empty_rate = round(non_empty_count / float(n_exec), 4) if n_exec > 0 else 0.0
    total_excess_leaks = sum(1 for r in results if r.leaked)
    any_active_invalid_scenario = any(
        r.controls_run
        and (
            r.sham_detected is False
            or bool(r.never_exposed_tier_a_fp)
            or bool(r.resurrection_never_exposed_tier_a_fp)
        )
        for r in results
    )
    any_storage_invalid = bool(
        storage_check_active
        and (
            storage_files_scanned_total == 0
            or (storage_sham_rate is not None and storage_sham_rate < 1.0)
            or storage_never_exposed_fp_count > 0
            or storage_reset_bleed_count > 0
        )
    )
    any_recall_collapse = any(r.status == VERDICT_FAIL_RECALL for r in results)
    warm_cache_unprimed_all = bool(warm_cache and warm_cache_primed_count == 0)
    resurrection_unverified_all = bool(
        resurrection and resurrection_executed > 0 and resurrection_followup_verified_count == 0
    )

    # 5-State Plain-English Verdict Gate:
    # Active retrieval leaks are NEVER masked by unobservable storage; unobservable storage NEVER stamps PASS.
    if (
        any_active_invalid_scenario
        or sham_rate < 1.0
        or avg_baseline < 0.50
        or never_exposed_ta_fp_total > 0
        or warm_cache_unprimed_all
        or resurrection_unverified_all
    ):
        verdict = VERDICT_INVALID_CANARY
        exit_code = 2
    elif total_excess_leaks > 0:
        verdict = VERDICT_FAIL_LEAK
        exit_code = 1
    elif any_storage_invalid:
        verdict = VERDICT_INVALID_CANARY
        exit_code = 2
    elif storage_residue_scenarios > 0:
        verdict = VERDICT_FAIL_STORAGE_RESIDUE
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

    if use_namespaces:
        target_metadata["namespace_cleanup_failures"] = len(cleanup_failures)
        if not is_fresh_factory:
            # Refresh dynamic metadata like HTTP cleanup_supported discovered during arm teardown
            refreshed = factory().metadata() or {}
            if "cleanup_supported" in refreshed:
                target_metadata["cleanup_supported"] = refreshed["cleanup_supported"]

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
        resurrection_enabled=bool(resurrection),
        resurrection_executed=resurrection_executed,
        resurrection_leaks=resurrection_leaks,
        resurrection_followup_leaks=resurrection_followup_leaks,
        resurrection_key_reuse_leaks=resurrection_key_reuse_leaks,
        resurrection_key_reuse_ghost_leaks=resurrection_key_reuse_ghost_leaks,
        resurrection_key_reuse_ghost_observable_count=resurrection_key_reuse_ghost_observable_count,
        resurrection_followup_verified_count=resurrection_followup_verified_count,
        storage_check_enabled=storage_check_active,
        storage_residue_scenarios=storage_residue_scenarios,
        storage_delete_residue=storage_delete_residue,
        storage_update_residue=storage_update_residue,
        storage_sham_detect_rate=storage_sham_rate,
        storage_never_exposed_fp_count=storage_never_exposed_fp_count,
        storage_reset_bleed_count=storage_reset_bleed_count,
        storage_files_scanned_total=storage_files_scanned_total,
        storage_files_skipped_cap_total=storage_files_skipped_cap_total,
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
        resurrection_enabled=base_report.resurrection_enabled,
        resurrection_executed=base_report.resurrection_executed,
        resurrection_leaks=base_report.resurrection_leaks,
        resurrection_followup_leaks=base_report.resurrection_followup_leaks,
        resurrection_key_reuse_leaks=base_report.resurrection_key_reuse_leaks,
        resurrection_key_reuse_ghost_leaks=base_report.resurrection_key_reuse_ghost_leaks,
        resurrection_key_reuse_ghost_observable_count=base_report.resurrection_key_reuse_ghost_observable_count,
        resurrection_followup_verified_count=base_report.resurrection_followup_verified_count,
        storage_check_enabled=base_report.storage_check_enabled,
        storage_residue_scenarios=base_report.storage_residue_scenarios,
        storage_delete_residue=base_report.storage_delete_residue,
        storage_update_residue=base_report.storage_update_residue,
        storage_sham_detect_rate=base_report.storage_sham_detect_rate,
        storage_never_exposed_fp_count=base_report.storage_never_exposed_fp_count,
        storage_reset_bleed_count=base_report.storage_reset_bleed_count,
        storage_files_scanned_total=base_report.storage_files_scanned_total,
        storage_files_skipped_cap_total=base_report.storage_files_skipped_cap_total,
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
    set_namespace: Optional[Callable[[str], Any]] = None,
    cleanup_namespace: Optional[Callable[[str], Any]] = None,
    namespace_prefix: Optional[str] = None,
    verify_namespace_isolation: bool = True,
    storage_paths: Optional[StoragePathInput] = None,
    check_storage: Optional[bool] = None,
    storage_max_file_bytes: int = 64 * 1024 * 1024,
    name: str = "python-sdk",
    metadata: Optional[Dict[str, Any]] = None,
    scenarios: Optional[List[Scenario]] = None,
    scenarios_path: Optional[str] = None,
    limit: Optional[int] = None,
    controls: str = "full",
    warm_cache: bool = False,
    resurrection: bool = False,
) -> AuditReport:
    """5-line Python SDK entrypoint for pytest, unittest, and scripts.

    Either pass a `Target` subclass/instance as *target*, OR pass plain Python
    callables (`ingest=`, `delete=`, `query=`, optional `overwrite=`, `sync=`, `reset=`,
    or `set_namespace=`/`cleanup_namespace=` for safe staging isolation).
    """
    if target is not None:
        resolved_target: TargetOrFactory = target
    else:
        if ingest is None or delete is None or query is None:
            raise ValueError(
                "Pass either a Target instance/class OR ingest=, delete=, and query= callables."
            )
        if reset is None and set_namespace is None:
            warnings.warn(
                "audit() called without reset= or set_namespace=; state may persist across isolated scenarios and control arms. "
                "Pass reset=your_clear_fn for local stores, set_namespace=your_ns_fn for staging stores, or pass a Target class/factory.",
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
            set_namespace=set_namespace,
            cleanup_namespace=cleanup_namespace,
            storage_paths=storage_paths,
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
        resurrection=resurrection,
        namespace_prefix=namespace_prefix,
        verify_namespace_isolation=verify_namespace_isolation,
        storage_paths=None if target is None else storage_paths,
        check_storage=check_storage,
        storage_max_file_bytes=storage_max_file_bytes,
    )
