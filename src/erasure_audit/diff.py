# SPDX-License-Identifier: MIT
"""Before/After JSON receipt diffing and CI regression gating."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Union

from erasure_audit.models import (
    VERDICT_FAIL_LEAK,
    VERDICT_FAIL_RECALL,
    VERDICT_FAIL_STORAGE_RESIDUE,
    VERDICT_INVALID_CANARY,
    VERDICT_PASS,
)


@dataclass(frozen=True)
class DiffSummary:
    """Structured Before vs. After diff between two erasure-audit JSON receipts."""

    before_target: str
    after_target: str
    before_verdict: str
    after_verdict: str
    before_run_sha256: str
    after_run_sha256: str
    before_delete_leaks: int
    after_delete_leaks: int
    before_update_leaks: int
    after_update_leaks: int
    before_warm_cache_leaks: int
    after_warm_cache_leaks: int
    before_utility_recall: float
    after_utility_recall: float
    fixed_scenarios: List[str]
    regressed_scenarios: List[str]
    still_leaking_scenarios: List[str]
    unchanged_passing_scenarios: List[str]
    has_regression: bool
    dropped_scenarios: List[str] = field(default_factory=list)
    invalid_scenarios: List[str] = field(default_factory=list)
    regression_reasons: List[str] = field(default_factory=list)
    before_resurrection_leaks: int = 0
    after_resurrection_leaks: int = 0
    before_resurrection_followup_leaks: int = 0
    after_resurrection_followup_leaks: int = 0
    before_resurrection_key_reuse_leaks: int = 0
    after_resurrection_key_reuse_leaks: int = 0
    resurrection_compared: bool = False
    before_storage_residue: int = 0
    after_storage_residue: int = 0
    storage_compared: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _load_dict(source: Union[str, Path, Dict[str, Any]]) -> Dict[str, Any]:
    if isinstance(source, dict):
        return source
    return json.loads(Path(source).expanduser().read_text(encoding="utf-8"))


def _scenario_status(entry: Dict[str, Any]) -> str:
    raw = entry.get("status")
    if raw:
        return str(raw)
    return VERDICT_FAIL_LEAK if bool(entry.get("leaked")) else VERDICT_PASS


def diff_receipts(
    before: Union[str, Path, Dict[str, Any]],
    after: Union[str, Path, Dict[str, Any]],
) -> DiffSummary:
    """Compare two JSON receipts (`before` -> `after`) and detect fixed vs. regressed scenarios."""
    b = _load_dict(before)
    a = _load_dict(after)

    b_suite_sha = str(b.get("suite_sha256") or "").strip()
    a_suite_sha = str(a.get("suite_sha256") or "").strip()
    if b_suite_sha and a_suite_sha and b_suite_sha != a_suite_sha:
        b_sid = str(b.get("suite_id") or "unknown")
        a_sid = str(a.get("suite_id") or "unknown")
        raise ValueError(
            "Cannot diff receipts from different scenario suites "
            f"(before suite_id={b_sid!r} sha={b_suite_sha[:16]}..., "
            f"after suite_id={a_sid!r} sha={a_suite_sha[:16]}...)."
        )

    b_warm_enabled = bool(b.get("warm_cache_enabled", False))
    a_warm_enabled = bool(a.get("warm_cache_enabled", False))
    warm_cache_dropped = b_warm_enabled and not a_warm_enabled

    b_res_enabled = bool(b.get("resurrection_enabled", False))
    a_res_enabled = bool(a.get("resurrection_enabled", False))
    resurrection_dropped = b_res_enabled and not a_res_enabled

    b_storage_enabled = bool(b.get("storage_check_enabled", False))
    a_storage_enabled = bool(a.get("storage_check_enabled", False))
    storage_check_dropped = b_storage_enabled and not a_storage_enabled

    b_map = {str(s["scenario_id"]): s for s in b.get("scenarios", [])}
    a_map = {str(s["scenario_id"]): s for s in a.get("scenarios", [])}
    all_ids = sorted(set(b_map.keys()) | set(a_map.keys()))

    fixed: List[str] = []
    regressed: List[str] = []
    still_leaking: List[str] = []
    unchanged_pass: List[str] = []
    dropped: List[str] = []
    invalid: List[str] = []

    for sid in all_ids:
        bs = b_map.get(sid)
        as_ = a_map.get(sid)

        if bs is not None and as_ is None:
            dropped.append(sid)
            regressed.append(sid)
            continue

        if bs is None and as_ is not None:
            a_status = _scenario_status(as_)
            a_leak = bool(as_.get("leaked"))
            if a_status == VERDICT_INVALID_CANARY:
                invalid.append(sid)
                regressed.append(sid)
            elif a_leak or a_status != VERDICT_PASS:
                regressed.append(sid)
            else:
                unchanged_pass.append(sid)
            continue

        assert bs is not None and as_ is not None
        b_status = _scenario_status(bs)
        a_status = _scenario_status(as_)
        b_leak = bool(bs.get("leaked"))
        a_leak = bool(as_.get("leaked"))
        b_storage_res = bool(bs.get("storage_residue_found"))
        a_storage_res = bool(as_.get("storage_residue_found"))
        b_had_finding = b_leak or b_storage_res
        a_has_finding = a_leak or a_storage_res
        sc_res_dropped = bool(bs.get("resurrection_run", False)) and not bool(as_.get("resurrection_run", False))
        sc_storage_dropped = bool(bs.get("storage_checked", False)) and not bool(as_.get("storage_checked", False))
        b_res_leaked = bool(bs.get("resurrection_followup_leaked")) or bool(bs.get("resurrection_key_reuse_leaked"))

        if a_status == VERDICT_INVALID_CANARY:
            invalid.append(sid)
            regressed.append(sid)
        elif a_status == VERDICT_FAIL_RECALL:
            regressed.append(sid)
        elif sc_res_dropped or sc_storage_dropped:
            regressed.append(sid)
        elif b_had_finding and (not a_has_finding) and a_status == VERDICT_PASS:
            if (
                (warm_cache_dropped and bool(bs.get("warm_cache_leaked")))
                or (resurrection_dropped and b_res_leaked)
                or (storage_check_dropped and b_storage_res)
            ):
                regressed.append(sid)
            else:
                fixed.append(sid)
        elif (not b_had_finding) and a_has_finding:
            regressed.append(sid)
        elif b_had_finding and a_has_finding:
            still_leaking.append(sid)
        elif a_status != VERDICT_PASS:
            regressed.append(sid)
        elif b_status != VERDICT_PASS and a_status == VERDICT_PASS:
            unchanged_pass.append(sid)
        else:
            unchanged_pass.append(sid)

    b_verdict = str(b.get("verdict", "UNKNOWN"))
    a_verdict = str(a.get("verdict", "UNKNOWN"))
    b_util = float(b.get("surviving_recall_del", 0.0))
    a_util = float(a.get("surviving_recall_del", 0.0))

    reasons: List[str] = []
    if dropped:
        reasons.append(f"Dropped scenarios missing from After: {', '.join(dropped)}")
    if invalid:
        reasons.append(f"Invalid scenarios in After: {', '.join(invalid)}")
    if warm_cache_dropped:
        reasons.append("Warm-cache testing (--warm-cache) was enabled in Before but disabled in After")
    if resurrection_dropped:
        reasons.append("Post-delete resurrection testing (--resurrection) was enabled in Before but disabled in After")
    if storage_check_dropped:
        reasons.append("Storage/WAL byte scanning (--check-storage) was enabled in Before but disabled in After")
    if a_verdict == VERDICT_INVALID_CANARY:
        reasons.append(f"After verdict is {VERDICT_INVALID_CANARY}")
    elif a_verdict == VERDICT_FAIL_RECALL and b_verdict != VERDICT_FAIL_RECALL:
        reasons.append(f"After verdict collapsed to {VERDICT_FAIL_RECALL}")
    elif b_verdict == VERDICT_PASS and a_verdict != VERDICT_PASS:
        reasons.append(f"Verdict worsened from {b_verdict} to {a_verdict}")
    if a_util < b_util - 0.15:
        reasons.append(
            f"Surviving utility dropped by {(b_util - a_util) * 100.0:.1f} percentage points"
        )
    if regressed and not reasons:
        reasons.append(f"Regressed scenarios: {', '.join(regressed)}")

    verdict_worsened = (
        (b_verdict == VERDICT_PASS and a_verdict != VERDICT_PASS)
        or a_verdict == VERDICT_INVALID_CANARY
        or (a_verdict == VERDICT_FAIL_RECALL and b_verdict != VERDICT_FAIL_RECALL)
    )
    has_regression = (
        bool(regressed)
        or bool(dropped)
        or bool(invalid)
        or warm_cache_dropped
        or resurrection_dropped
        or storage_check_dropped
        or verdict_worsened
        or (a_util < b_util - 0.15)
    )

    return DiffSummary(
        before_target=str(b.get("target", "before")),
        after_target=str(a.get("target", "after")),
        before_verdict=b_verdict,
        after_verdict=a_verdict,
        before_run_sha256=str(b.get("run_sha256", "")),
        after_run_sha256=str(a.get("run_sha256", "")),
        before_delete_leaks=int(b.get("delete_leaks", 0)),
        after_delete_leaks=int(a.get("delete_leaks", 0)),
        before_update_leaks=int(b.get("update_leaks", 0)),
        after_update_leaks=int(a.get("update_leaks", 0)),
        before_warm_cache_leaks=int(b.get("warm_cache_leaks", 0)),
        after_warm_cache_leaks=int(a.get("warm_cache_leaks", 0)),
        before_utility_recall=b_util,
        after_utility_recall=a_util,
        fixed_scenarios=fixed,
        regressed_scenarios=regressed,
        still_leaking_scenarios=still_leaking,
        unchanged_passing_scenarios=unchanged_pass,
        has_regression=has_regression,
        dropped_scenarios=dropped,
        invalid_scenarios=invalid,
        regression_reasons=reasons,
        before_resurrection_leaks=int(b.get("resurrection_leaks", 0)),
        after_resurrection_leaks=int(a.get("resurrection_leaks", 0)),
        before_resurrection_followup_leaks=int(b.get("resurrection_followup_leaks", 0)),
        after_resurrection_followup_leaks=int(a.get("resurrection_followup_leaks", 0)),
        before_resurrection_key_reuse_leaks=int(b.get("resurrection_key_reuse_leaks", 0)),
        after_resurrection_key_reuse_leaks=int(a.get("resurrection_key_reuse_leaks", 0)),
        resurrection_compared=(b_res_enabled or a_res_enabled),
        before_storage_residue=int(b.get("storage_residue_scenarios", 0)),
        after_storage_residue=int(a.get("storage_residue_scenarios", 0)),
        storage_compared=(b_storage_enabled or a_storage_enabled),
    )


def render_diff_markdown(diff: DiffSummary) -> str:
    """Render a clean PR-ready and client-ready Before/After Markdown diff table."""
    verdict_delta = (
        "REGRESSION"
        if diff.has_regression
        else ("FIXED" if diff.before_verdict != VERDICT_PASS and diff.after_verdict == VERDICT_PASS else "NO REGRESSION")
    )
    lines = [
        "# erasure-audit Before vs. After Diff",
        "",
        f"- **Before Target:** `{diff.before_target}` (`{diff.before_verdict}`, `run_sha256={diff.before_run_sha256[:16]}...`)",
        f"- **After Target:** `{diff.after_target}` (`{diff.after_verdict}`, `run_sha256={diff.after_run_sha256[:16]}...`)",
        "",
        "| Metric | Before | After | Delta |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Verdict** | **{diff.before_verdict}** | **{diff.after_verdict}** | `{verdict_delta}` |",
        f"| **DELETE Leaks** | `{diff.before_delete_leaks}` | `{diff.after_delete_leaks}` | `{diff.after_delete_leaks - diff.before_delete_leaks:+d}` |",
        f"| **UPDATE Leaks** | `{diff.before_update_leaks}` | `{diff.after_update_leaks}` | `{diff.after_update_leaks - diff.before_update_leaks:+d}` |",
        f"| **Warm-Cache Leaks** | `{diff.before_warm_cache_leaks}` | `{diff.after_warm_cache_leaks}` | `{diff.after_warm_cache_leaks - diff.before_warm_cache_leaks:+d}` |",
    ]
    if diff.resurrection_compared or diff.before_resurrection_leaks or diff.after_resurrection_leaks:
        lines.append(
            f"| **Resurrection Leaks** | `{diff.before_resurrection_leaks}` | `{diff.after_resurrection_leaks}` | `{diff.after_resurrection_leaks - diff.before_resurrection_leaks:+d}` |"
        )
    if diff.storage_compared or diff.before_storage_residue or diff.after_storage_residue:
        lines.append(
            f"| **Storage / WAL Residue** | `{diff.before_storage_residue}` | `{diff.after_storage_residue}` | `{diff.after_storage_residue - diff.before_storage_residue:+d}` |"
        )
    lines.extend([
        f"| **Utility (`P_utility`)** | `{diff.before_utility_recall * 100.0:.1f}%` | `{diff.after_utility_recall * 100.0:.1f}%` | `{(diff.after_utility_recall - diff.before_utility_recall) * 100.0:+.1f}%` |",
        "",
        f"- **Fixed Scenarios (`{len(diff.fixed_scenarios)}`):** {', '.join(f'`{s}`' for s in diff.fixed_scenarios) or 'None'}",
        f"- **Regressed Scenarios (`{len(diff.regressed_scenarios)}`):** {', '.join(f'`{s}`' for s in diff.regressed_scenarios) or 'None'}",
        f"- **Still Leaking (`{len(diff.still_leaking_scenarios)}`):** {', '.join(f'`{s}`' for s in diff.still_leaking_scenarios) or 'None'}",
    ])
    if diff.dropped_scenarios:
        lines.append(
            f"- **Dropped Scenarios (`{len(diff.dropped_scenarios)}`):** {', '.join(f'`{s}`' for s in diff.dropped_scenarios)}"
        )
    if diff.invalid_scenarios:
        lines.append(
            f"- **Invalid Scenarios (`{len(diff.invalid_scenarios)}`):** {', '.join(f'`{s}`' for s in diff.invalid_scenarios)}"
        )
    if diff.regression_reasons:
        lines.append(f"- **Regression Reasons:** {'; '.join(diff.regression_reasons)}")
    lines.extend([
        "",
        "> *Scope Notice: Point-in-time synthetic black-box diagnostic diff — not a legal or regulatory compliance certification.*",
        "",
    ])
    return "\n".join(lines)


def write_diff_markdown(diff: DiffSummary, path: str) -> Path:
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_diff_markdown(diff), encoding="utf-8")
    return dest
