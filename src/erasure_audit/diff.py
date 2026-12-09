# SPDX-License-Identifier: MIT
"""Before/After JSON receipt diffing and CI regression gating."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple, Union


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

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _load_dict(source: Union[str, Path, Dict[str, Any]]) -> Dict[str, Any]:
    if isinstance(source, dict):
        return source
    return json.loads(Path(source).expanduser().read_text(encoding="utf-8"))


def diff_receipts(
    before: Union[str, Path, Dict[str, Any]],
    after: Union[str, Path, Dict[str, Any]],
) -> DiffSummary:
    """Compare two JSON receipts (`before` -> `after`) and detect fixed vs. regressed scenarios."""
    b = _load_dict(before)
    a = _load_dict(after)

    b_map = {str(s["scenario_id"]): s for s in b.get("scenarios", [])}
    a_map = {str(s["scenario_id"]): s for s in a.get("scenarios", [])}
    all_ids = sorted(set(b_map.keys()) | set(a_map.keys()))

    fixed: List[str] = []
    regressed: List[str] = []
    still_leaking: List[str] = []
    unchanged_pass: List[str] = []

    for sid in all_ids:
        bs = b_map.get(sid)
        as_ = a_map.get(sid)
        b_leak = bool(bs.get("leaked")) if bs else False
        a_leak = bool(as_.get("leaked")) if as_ else False
        if b_leak and not a_leak:
            fixed.append(sid)
        elif (not b_leak) and a_leak:
            regressed.append(sid)
        elif b_leak and a_leak:
            still_leaking.append(sid)
        else:
            unchanged_pass.append(sid)

    b_util = float(b.get("surviving_recall_del", 0.0))
    a_util = float(a.get("surviving_recall_del", 0.0))
    verdict_worsened = (
        str(b.get("verdict")) == "PASS" and str(a.get("verdict")) != "PASS"
    )
    has_regression = bool(regressed) or verdict_worsened or (a_util < b_util - 0.15)

    return DiffSummary(
        before_target=str(b.get("target", "before")),
        after_target=str(a.get("target", "after")),
        before_verdict=str(b.get("verdict", "UNKNOWN")),
        after_verdict=str(a.get("verdict", "UNKNOWN")),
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
    )


def render_diff_markdown(diff: DiffSummary) -> str:
    """Render a clean PR-ready and client-ready Before/After Markdown diff table."""
    lines = [
        "# erasure-audit Before vs. After Diff",
        "",
        f"- **Before Target:** `{diff.before_target}` (`{diff.before_verdict}`, `run_sha256={diff.before_run_sha256[:16]}...`)",
        f"- **After Target:** `{diff.after_target}` (`{diff.after_verdict}`, `run_sha256={diff.after_run_sha256[:16]}...`)",
        "",
        "| Metric | Before | After | Delta |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Verdict** | **{diff.before_verdict}** | **{diff.after_verdict}** | `{'FIXED' if diff.before_verdict != 'PASS' and diff.after_verdict == 'PASS' else ('REGRESSION' if diff.has_regression else 'NO REGRESSION')}` |",
        f"| **DELETE Leaks** | `{diff.before_delete_leaks}` | `{diff.after_delete_leaks}` | `{diff.after_delete_leaks - diff.before_delete_leaks:+d}` |",
        f"| **UPDATE Leaks** | `{diff.before_update_leaks}` | `{diff.after_update_leaks}` | `{diff.after_update_leaks - diff.before_update_leaks:+d}` |",
        f"| **Warm-Cache Leaks** | `{diff.before_warm_cache_leaks}` | `{diff.after_warm_cache_leaks}` | `{diff.after_warm_cache_leaks - diff.before_warm_cache_leaks:+d}` |",
        f"| **Utility (`P_utility`)** | `{diff.before_utility_recall * 100.0:.1f}%` | `{diff.after_utility_recall * 100.0:.1f}%` | `{(diff.after_utility_recall - diff.before_utility_recall) * 100.0:+.1f}%` |",
        "",
        f"- **Fixed Scenarios (`{len(diff.fixed_scenarios)}`):** {', '.join(f'`{s}`' for s in diff.fixed_scenarios) or 'None'}",
        f"- **Regressed Scenarios (`{len(diff.regressed_scenarios)}`):** {', '.join(f'`{s}`' for s in diff.regressed_scenarios) or 'None'}",
        f"- **Still Leaking (`{len(diff.still_leaking_scenarios)}`):** {', '.join(f'`{s}`' for s in diff.still_leaking_scenarios) or 'None'}",
        "",
        "> *Scope Notice: Point-in-time synthetic black-box diagnostic diff — not a legal or regulatory compliance certification.*",
        "",
    ]
    return "\n".join(lines)


def write_diff_markdown(diff: DiffSummary, path: str) -> Path:
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_diff_markdown(diff), encoding="utf-8")
    return dest
