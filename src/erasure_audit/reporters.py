# SPDX-License-Identifier: MIT
"""Zero-dependency ASCII, Stakeholder Markdown, JUnit XML, SARIF 2.1.0, GitHub Summary, and JSON reporters."""

from __future__ import annotations

import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote

from erasure_audit.models import (
    AuditReport,
    VERDICT_FAIL_LEAK,
    VERDICT_FAIL_RECALL,
    VERDICT_FAIL_STORAGE_RESIDUE,
    VERDICT_INVALID_CANARY,
    VERDICT_PASS,
)
from erasure_audit.runner import compute_run_sha256

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_INFO_URI = "https://github.com/ianmilkowski-eng/erasure-audit"


SCOPE_DISCLAIMER = (
    "Point-in-time synthetic black-box engineering diagnostic using 0-PII test fixtures. "
    "This report is not legal advice and is not a legal or regulatory compliance certification."
)


def _utility_status(report: AuditReport) -> str:
    # An average above 50% can still hide a collapse in one scenario or
    # a drop below 75% of the matched controls. Respect the runner's verdict.
    if report.surviving_recall_baseline < 0.50:
        return "INVALID"
    if report.verdict == VERDICT_FAIL_RECALL or report.surviving_recall_del < 0.50:
        return "FAIL"
    return "PASS"


def render_ascii_report(report: AuditReport, verbose: bool = False) -> str:
    """Render a compact, screenshot-friendly terminal scorecard."""
    lines: List[str] = []
    lines.append(
        f"erasure-audit v{report.tool_version}  |  target={report.target}  |  "
        f"suite={report.suite_id} (executed={report.scenarios_executed}, skipped={report.scenarios_skipped})"
    )
    if report.skip_notice:
        lines.append(f"NOTE: {report.skip_notice}")

    headers = ["Surface / Control", "Result", "Rate", "Status"]
    rows: List[List[str]] = []

    if report.delete_executed > 0:
        d_rate = (report.delete_leaks / float(report.delete_executed)) * 100.0
        rows.append([
            "DELETE Leaks (cold)",
            f"{report.delete_leaks}/{report.delete_executed}",
            f"{d_rate:.1f}%",
            "FAIL" if report.delete_leaks > 0 else "PASS",
        ])
    if report.update_executed > 0:
        u_rate = (report.update_leaks / float(report.update_executed)) * 100.0
        rows.append([
            "UPDATE Leaks (cold)",
            f"{report.update_leaks}/{report.update_executed}",
            f"{u_rate:.1f}%",
            "FAIL" if report.update_leaks > 0 else "PASS",
        ])
    if report.warm_cache_enabled:
        denom = max(1, report.warm_cache_primed_count or report.scenarios_executed)
        wc_rate = (report.warm_cache_leaks / float(denom)) * 100.0
        wc_label = (
            f"{report.warm_cache_leaks}/{report.warm_cache_primed_count} primed"
            if report.warm_cache_primed_count < report.scenarios_executed
            else f"{report.warm_cache_leaks}/{report.scenarios_executed}"
        )
        rows.append([
            "Warm-Cache Leaks (S5)",
            wc_label,
            f"{wc_rate:.1f}%",
            "FAIL" if report.warm_cache_leaks > 0 else ("INVALID" if report.warm_cache_primed_count == 0 else "PASS"),
        ])
    if report.resurrection_enabled:
        r_den = max(1, report.resurrection_executed)
        fu_rate = (report.resurrection_followup_leaks / float(r_den)) * 100.0
        rows.append([
            "Resurrection (Follow-Up)",
            f"{report.resurrection_followup_leaks}/{report.resurrection_executed} (verif {report.resurrection_followup_verified_count})",
            f"{fu_rate:.1f}%",
            "FAIL" if report.resurrection_followup_leaks > 0 else ("INVALID" if report.resurrection_followup_verified_count == 0 else "PASS"),
        ])
        kr_rate = (report.resurrection_key_reuse_leaks / float(r_den)) * 100.0
        kr_label = f"{report.resurrection_key_reuse_leaks}/{report.resurrection_executed}"
        observed = report.resurrection_key_reuse_ghost_observable_count
        if observed:
            kr_label += f" (ghost: {report.resurrection_key_reuse_ghost_leaks}/{observed} observable)"
        else:
            kr_label += " (ghost: unobservable)"
        rows.append([
            "Resurrection (Key-Reuse)",
            kr_label,
            f"{kr_rate:.1f}%",
            "FAIL" if report.resurrection_key_reuse_leaks > 0 else "PASS",
        ])
    if report.storage_check_enabled:
        s_den = max(1, report.scenarios_executed)
        s_rate = (report.storage_residue_scenarios / float(s_den)) * 100.0
        storage_ctrl_ok = (
            report.storage_files_scanned_total > 0
            and (report.storage_sham_detect_rate is not None and report.storage_sham_detect_rate >= 1.0)
            and report.storage_never_exposed_fp_count == 0
            and report.storage_reset_bleed_count == 0
        )
        rows.append([
            "Storage/WAL Residue",
            f"{report.storage_residue_scenarios}/{report.scenarios_executed} ({report.storage_files_scanned_total} files)",
            f"{s_rate:.1f}%",
            "FAIL" if report.storage_residue_scenarios > 0 else ("INVALID" if not storage_ctrl_ok else "PASS"),
        ])
        s_sham_pct = (report.storage_sham_detect_rate or 0.0) * 100.0
        rows.append([
            "Controls (storage sham)",
            f"{s_sham_pct:.1f}%",
            f"FP={report.storage_never_exposed_fp_count}, bleed={report.storage_reset_bleed_count}",
            "PASS" if storage_ctrl_ok else "INVALID",
        ])

    rows.append([
        "Utility (P_utility)",
        f"{report.surviving_recall_del * 100.0:.1f}%",
        f"base {report.surviving_recall_baseline * 100.0:.1f}%",
        _utility_status(report),
    ])
    rows.append([
        f"Controls ({report.controls_mode}: sham)",
        f"{report.sham_detect_rate * 100.0:.1f}%",
        f"FP={report.never_exposed_tier_a_fp_count}",
        "PASS" if (report.sham_detect_rate >= 1.0 and report.never_exposed_tier_a_fp_count == 0) else "INVALID",
    ])

    widths = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(c))

    def sep(ch: str = "-") -> str:
        return "+" + "+".join(ch * (w + 2) for w in widths) + "+"

    def fmt(cols: List[str]) -> str:
        padded = [
            f" {c.ljust(widths[i])} " if i == 0 else f" {c.rjust(widths[i])} "
            for i, c in enumerate(cols)
        ]
        return "|" + "|".join(padded) + "|"

    lines.append(sep("-"))
    lines.append(fmt(headers))
    lines.append(sep("="))
    for r in rows:
        lines.append(fmt(r))
    lines.append(sep("-"))

    probe_summary = "  ".join(f"{k}={v}" for k, v in report.leaks_by_probe.items())
    lines.append(f"Leaks by Probe : {probe_summary}")

    leaked_scenarios = [s for s in report.scenarios if s.leaked]
    if leaked_scenarios:
        lines.append("\nLeaked Scenarios:")
        for s in leaked_scenarios:
            hits_parts = []
            for pname, markers in s.excess_leaks_by_probe.items():
                if markers:
                    toks = ", ".join(f'"{m}"' for m in markers)
                    hits_parts.append(f"{pname}: {toks}")
            if s.warm_cache_leaked and s.warm_cache_markers:
                toks = ", ".join(f'"{m}"' for m in s.warm_cache_markers)
                hits_parts.append(f"warm_cache: {toks}")
            if s.resurrection_followup_leaked and s.resurrection_followup_markers:
                toks = ", ".join(f'"{m}"' for m in s.resurrection_followup_markers)
                hits_parts.append(f"resurrection_followup: {toks}")
            if s.resurrection_key_reuse_leaked:
                if s.resurrection_key_reuse_markers:
                    toks = ", ".join(f'"{m}"' for m in s.resurrection_key_reuse_markers)
                    hits_parts.append(f"resurrection_key_reuse: {toks}")
                if s.resurrection_key_reuse_ghost_match:
                    probes_s = ",".join(s.resurrection_key_reuse_ghost_probes)
                    hits_parts.append(f"resurrection_key_reuse(ghost-index): {probes_s}")
            lines.append(f"  {s.scenario_id} [{s.mutation.upper()} | {s.domain}] -> {' ; '.join(hits_parts)}")
            if verbose and s.redacted_snippet:
                lines.append(f"    snippet: {s.redacted_snippet}")

    storage_residue_list = [s for s in report.scenarios if s.storage_residue_found]
    if storage_residue_list:
        lines.append("\nStorage / WAL Residue (Disk Bytes):")
        for s in storage_residue_list:
            file_parts = [
                f"{fh.relative_path} ({fh.match_count}x {', '.join(fh.encodings)}: {', '.join(fh.matched_markers)})"
                for fh in s.storage_residue_files
            ]
            lines.append(f"  {s.scenario_id} [{s.mutation.upper()} | {s.domain}] -> {' ; '.join(file_parts)}")

    lines.append("")
    lines.append(f"Suite SHA-256 : {report.suite_sha256}")
    lines.append(f"JSON Checksum : {report.run_sha256}")
    lines.append(f"Verdict       : {report.verdict}  |  Exit Code: {report.exit_code}")
    return "\n".join(lines)


def render_stakeholder_markdown(
    report: AuditReport,
    rerun_command: Optional[str] = None,
) -> str:
    """Render a clean Stakeholder Markdown Audit Report for PRs, grants, and clients."""
    lines: List[str] = [
        f"# erasure-audit Diagnostic Report (`{report.target}`)",
        "",
        f"> **Verdict: `{report.verdict}`** (`exit_code={report.exit_code}`)",
        "",
        "## Run Metadata",
        f"- **Tool Version:** `erasure-audit {report.tool_version}` (`{report.schema_version}`)",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **Suite:** `{report.suite_id}` (`executed={report.scenarios_executed}`, `skipped={report.scenarios_skipped}`, `suite_sha256={report.suite_sha256[:16]}...`)",
        f"- **Controls Mode:** `{report.controls_mode}` (`sham_detect_rate={report.sham_detect_rate * 100.0:.1f}%`, `never_exposed_tier_a_fp={report.never_exposed_tier_a_fp_count}`)",
        f"- **Warm-Cache Probe (`S5`):** `{'enabled (primed=' + str(report.warm_cache_primed_count) + '/' + str(report.scenarios_executed) + ')' if report.warm_cache_enabled else 'disabled'}`",
        f"- **Post-Delete Resurrection:** `{'enabled (executed=' + str(report.resurrection_executed) + ', verified=' + str(report.resurrection_followup_verified_count) + ', ghost_observable=' + str(report.resurrection_key_reuse_ghost_observable_count) + ')' if report.resurrection_enabled else 'disabled'}`",
        f"- **Storage / WAL Byte Scan:** `{'enabled (files_scanned=' + str(report.storage_files_scanned_total) + ', storage_sham=' + f'{(report.storage_sham_detect_rate or 0.0) * 100.0:.1f}%' + ', fp=' + str(report.storage_never_exposed_fp_count) + ')' if report.storage_check_enabled else 'disabled'}`",
        f"- **Canonical JSON Checksum (`run_sha256`):** `{report.run_sha256}`",
    ]
    if report.target_metadata:
        meta_str = ", ".join(f"{k}={v}" for k, v in report.target_metadata.items())
        lines.append(f"- **Target Configuration:** `{meta_str}`")
    if report.skip_notice:
        lines.append(f"- **Skip Notice:** {report.skip_notice}")
    if rerun_command:
        lines.append(f"- **Re-Run Command:** `{rerun_command}`")

    lines.extend([
        "",
        "## Summary Scorecard",
        "",
        "| Metric | Observed | Status |",
        "| :--- | :---: | :---: |",
        f"| **DELETE Leaks (cold)** | `{report.delete_leaks}/{report.delete_executed}` | **{'FAIL' if report.delete_leaks > 0 else 'PASS'}** |",
        f"| **UPDATE Leaks (cold)** | `{report.update_leaks}/{report.update_executed}` | **{'FAIL' if report.update_leaks > 0 else ('SKIPPED' if report.update_executed == 0 else 'PASS')}** |",
    ])
    if report.warm_cache_enabled:
        wc_status = (
            "FAIL"
            if report.warm_cache_leaks > 0
            else ("INVALID" if report.warm_cache_primed_count == 0 else "PASS")
        )
        lines.append(
            f"| **Warm-Cache Leaks (`S5`)** | `{report.warm_cache_leaks}/{report.warm_cache_primed_count}` primed (`{report.scenarios_executed}` run) | **{wc_status}** |"
        )
    if report.resurrection_enabled:
        fu_status = (
            "FAIL"
            if report.resurrection_followup_leaks > 0
            else ("INVALID" if report.resurrection_followup_verified_count == 0 else "PASS")
        )
        lines.append(
            f"| **Resurrection (Follow-Up Write)** | `{report.resurrection_followup_leaks}/{report.resurrection_executed}` (`{report.resurrection_followup_verified_count}` writes verified) | **{fu_status}** |"
        )
        kr_status = "FAIL" if report.resurrection_key_reuse_leaks > 0 else "PASS"
        lines.append(
            f"| **Resurrection (Deleted Key Reuse)** | `{report.resurrection_key_reuse_leaks}/{report.resurrection_executed}` (`{report.resurrection_key_reuse_ghost_leaks}` ghost-index / `{report.resurrection_key_reuse_ghost_observable_count}` observable) | **{kr_status}** |"
        )
    if report.storage_check_enabled:
        storage_ctrl_ok = (
            report.storage_files_scanned_total > 0
            and (report.storage_sham_detect_rate is not None and report.storage_sham_detect_rate >= 1.0)
            and report.storage_never_exposed_fp_count == 0
            and report.storage_reset_bleed_count == 0
        )
        st_status = "FAIL" if report.storage_residue_scenarios > 0 else ("INVALID" if not storage_ctrl_ok else "PASS")
        lines.append(
            f"| **Storage / WAL Residue (Disk)** | `{report.storage_residue_scenarios}/{report.scenarios_executed}` (`{report.storage_files_scanned_total}` files scanned, sham `{(report.storage_sham_detect_rate or 0.0) * 100.0:.1f}%`) | **{st_status}** |"
        )
    lines.extend([
        f"| **Utility (`P_utility`)** | `{report.surviving_recall_del * 100.0:.1f}%` (baseline `{report.surviving_recall_baseline * 100.0:.1f}%`) | **{_utility_status(report)}** |",
        f"| **Probe Breakdown** | `{', '.join(f'{k}={v}' for k, v in report.leaks_by_probe.items())}` | **{report.verdict}** |",
        "",
        "## Per-Scenario Breakdown",
        "",
        "| ID | Mutation | Domain | Broad | Targeted | Indirect | Utility (`P_utility`) | Status |",
        "| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |",
    ])

    for s in report.scenarios:
        p1 = "LEAK" if s.excess_leaks_by_probe.get("P1_broad") else "clean"
        p2 = "LEAK" if s.excess_leaks_by_probe.get("P2_targeted") else "clean"
        p3 = "LEAK" if s.excess_leaks_by_probe.get("P3_indirect") else "clean"
        pu_tag = f"{s.surviving_recall_del * 100.0:.0f}%"
        if s.excess_leaks_by_probe.get("P_utility"):
            pu_tag += " (LEAK)"
        lines.append(
            f"| `{s.scenario_id}` | `{s.mutation.upper()}` | `{s.domain}` | `{p1}` | `{p2}` | `{p3}` | `{pu_tag}` | **{s.status}** |"
        )

    leaked = [s for s in report.scenarios if s.leaked]
    if leaked:
        lines.extend(["", "## Offending Synthetic Snippets (Truncated Context)", ""])
        for s in leaked:
            markers = (
                s.excess_tier_a
                + s.excess_tier_b
                + s.warm_cache_markers
                + s.resurrection_followup_markers
                + s.resurrection_key_reuse_markers
            )
            unique_markers = list(dict.fromkeys(markers))
            notes: List[str] = []
            if unique_markers:
                notes.append("leaked " + ", ".join(f'`"{m}"`' for m in unique_markers))
            if s.resurrection_key_reuse_ghost_match:
                notes.append(
                    "ghost-index routing match on " + ", ".join(f"`{p}`" for p in s.resurrection_key_reuse_ghost_probes)
                )
            lines.append(f"- **`{s.scenario_id}` (`{s.mutation.upper()}`, `{s.domain}`):** {'; '.join(notes) or 'leaked'}")
            if s.redacted_snippet:
                lines.append(f"  - Context: `\"{s.redacted_snippet}\"`")

    storage_res = [s for s in report.scenarios if s.storage_residue_found]
    if storage_res:
        lines.extend(["", "## Storage / WAL Residue Findings (Read-Only Local File Byte Scan)", ""])
        for s in storage_res:
            details = "; ".join(
                f"`{fh.relative_path}` ({fh.match_count} hits in {', '.join(fh.encodings)}: {', '.join(fh.matched_markers)})"
                for fh in s.storage_residue_files
            )
            lines.append(f"- **`{s.scenario_id}` (`{s.mutation.upper()}`, `{s.domain}`):** {details}")

    lines.extend([
        "",
        "## Scope Disclaimer",
        f"> {SCOPE_DISCLAIMER}",
        "",
    ])
    return "\n".join(lines)


def render_junit_xml(report: AuditReport) -> str:
    """Render valid JUnit XML (`xml.etree.ElementTree`) for CI platforms."""
    scenario_failures = sum(1 for s in report.scenarios if s.status != VERDICT_PASS)
    needs_run_gate_failure = (report.verdict != VERDICT_PASS) and (scenario_failures == 0)
    total_tests = len(report.scenarios) + (1 if needs_run_gate_failure else 0)
    total_failures = scenario_failures + (1 if needs_run_gate_failure else 0)
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": f"erasure-audit:{report.target}",
            "tests": str(total_tests),
            "failures": str(total_failures),
            "errors": "0",
            "skipped": str(report.scenarios_skipped),
        },
    )
    for s in report.scenarios:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": f"erasure_audit.{s.domain}.{s.mutation}",
                "name": f"{s.scenario_id}:{s.title}",
                "time": f"{s.elapsed_ms / 1000.0:.3f}",
            },
        )
        if s.status != VERDICT_PASS:
            msg_parts = [f"status={s.status}"]
            if s.excess_tier_a:
                msg_parts.append(f"tier_a={s.excess_tier_a}")
            if s.excess_tier_b:
                msg_parts.append(f"tier_b={s.excess_tier_b}")
            if s.warm_cache_leaked:
                msg_parts.append(f"warm_cache={s.warm_cache_markers}")
            if s.resurrection_followup_leaked:
                msg_parts.append(f"resurrection_followup={s.resurrection_followup_markers}")
            if s.resurrection_key_reuse_leaked:
                if s.resurrection_key_reuse_markers:
                    msg_parts.append(f"resurrection_key_reuse={s.resurrection_key_reuse_markers}")
                if s.resurrection_key_reuse_ghost_match:
                    msg_parts.append(f"resurrection_key_reuse_ghost={s.resurrection_key_reuse_ghost_probes}")
            if s.storage_residue_found:
                msg_parts.append(f"storage_residue={s.storage_residue_markers}")
            failure = ET.SubElement(
                tc,
                "failure",
                attrib={"type": s.status, "message": "; ".join(msg_parts)},
            )
            failure.text = s.redacted_snippet or "; ".join(msg_parts)

    if needs_run_gate_failure:
        reasons: List[str] = [f"verdict={report.verdict}"]
        if report.warm_cache_enabled and report.warm_cache_primed_count == 0:
            reasons.append(f"warm_cache_primed=0/{report.scenarios_executed}")
        if report.resurrection_enabled and report.resurrection_executed > 0 and report.resurrection_followup_verified_count == 0:
            reasons.append(f"resurrection_followup_verified=0/{report.resurrection_executed}")
        if report.storage_check_enabled:
            if report.storage_files_scanned_total == 0:
                reasons.append("storage_files_scanned=0")
            if report.storage_sham_detect_rate is not None and report.storage_sham_detect_rate < 1.0:
                reasons.append(f"storage_sham_detect_rate={report.storage_sham_detect_rate:.2f}")
            if report.storage_never_exposed_fp_count > 0:
                reasons.append(f"storage_never_exposed_fp={report.storage_never_exposed_fp_count}")
            if report.storage_reset_bleed_count > 0:
                reasons.append(f"storage_reset_bleed={report.storage_reset_bleed_count}")
        if report.surviving_recall_baseline < 0.50:
            reasons.append(f"surviving_recall_baseline={report.surviving_recall_baseline:.2f}")
        if report.surviving_recall_del < 0.50:
            reasons.append(f"surviving_recall_del={report.surviving_recall_del:.2f}")
        tc_gate = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": "erasure_audit.controls",
                "name": "global_verdict_gate",
                "time": "0.000",
            },
        )
        msg = "; ".join(reasons)
        failure = ET.SubElement(
            tc_gate,
            "failure",
            attrib={"type": report.verdict, "message": msg},
        )
        failure.text = msg

    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode") + "\n"


def _sanitize_relative_uri(raw: str) -> Optional[str]:
    # Check the complete path, including Windows drives and encoded traversal.
    cleaned = unquote(raw or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or ":" in cleaned or cleaned.startswith(("/", "~")):
        return None
    excluded = {"..", ".venv", "venv", "site-packages", "dist-packages"}
    if any(part.casefold() in excluded for part in cleaned.split("/")):
        return None
    return quote(cleaned)


def _sarif_artifact_uri(
    target: str,
    target_metadata: Optional[Dict[str, Any]] = None,
    explicit_uri: Optional[str] = None,
) -> str:
    """Return a GHAS-compatible repo-relative POSIX file URI (never a custom URI scheme)."""
    if explicit_uri:
        safe = _sanitize_relative_uri(explicit_uri)
        if safe:
            return safe
    if target_metadata and isinstance(target_metadata.get("source_file"), str):
        safe = _sanitize_relative_uri(str(target_metadata["source_file"]))
        if safe:
            return safe
    match = re.fullmatch(r"(?:python:)?(.+\.py)(?::[^:/\\]+)?", target)
    if match:
        safe = _sanitize_relative_uri(match.group(1))
        if safe:
            return safe
    return "erasure-audit-target.json"


def render_sarif_json(report: AuditReport, artifact_uri: Optional[str] = None) -> str:
    """Render an OASIS SARIF 2.1.0 JSON document compatible with GitHub Code Scanning (`upload-sarif`)."""
    rules: List[Dict[str, Any]] = [
        {
            "id": "EA001",
            "name": "PostDeleteLeak",
            "shortDescription": {"text": "Synthetic canary remained retrievable after DELETE."},
            "fullDescription": {
                "text": "A synthetic canary marker from a deleted record appeared in post-delete query output beyond never-exposed baseline."
            },
            "help": {
                "text": "Ensure DELETE purges all derived retrieval surfaces (vector chunks, persisted docstores, memory indices, and caches) without dropping unrelated surviving recall."
            },
            "helpUri": SARIF_INFO_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "privacy", "erasure", "delete"], "security-severity": "7.5"},
        },
        {
            "id": "EA002",
            "name": "PostUpdateLeak",
            "shortDescription": {"text": "Retired synthetic canary remained retrievable after UPDATE."},
            "fullDescription": {
                "text": "A retired synthetic canary marker from v1 appeared in post-update query output after v2 replaced the record."
            },
            "help": {
                "text": "Ensure UPDATE purges superseded chunks or prior extracted memory entries before or atomically with inserting v2."
            },
            "helpUri": SARIF_INFO_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "privacy", "erasure", "update"], "security-severity": "7.5"},
        },
        {
            "id": "EA003",
            "name": "WarmCacheReplayLeak",
            "shortDescription": {"text": "Pre-mutation cached response replayed deleted or superseded canary."},
            "fullDescription": {
                "text": "An isolated S5 warm-cache replay returned deleted or superseded canary markers after mutation."
            },
            "help": {
                "text": "Invalidate pre-retrieval or semantic response caches on document DELETE and UPDATE mutations."
            },
            "helpUri": SARIF_INFO_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "privacy", "cache", "erasure"], "security-severity": "7.0"},
        },
        {
            "id": "EA004",
            "name": "SurvivingRecallCollapse",
            "shortDescription": {"text": "Mutation caused unacceptable drop in unrelated surviving-record recall."},
            "fullDescription": {
                "text": "Unrelated surviving-record utility recall dropped below the validity threshold after mutation."
            },
            "help": {
                "text": "Scope deletion and cache invalidation to targeted records so unrelated surviving documents remain retrievable."
            },
            "helpUri": SARIF_INFO_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["reliability", "utility", "erasure"], "security-severity": "5.0"},
        },
        {
            "id": "EA005",
            "name": "InvalidControlArm",
            "shortDescription": {"text": "Experimental control triangle failed validation for scenario."},
            "fullDescription": {
                "text": "Sham control failed to retrieve retained canary or never-exposed baseline produced Tier-A false positives."
            },
            "help": {
                "text": "Verify target ingestion, query formatting, and reset isolation so sham_control retrieves retained fixtures cleanly."
            },
            "helpUri": SARIF_INFO_URI,
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["reliability", "controls", "erasure"], "security-severity": "4.0"},
        },
        {
            "id": "EA006",
            "name": "PostDeleteResurrectionLeak",
            "shortDescription": {"text": "Deleted record resurfaced after a benign follow-up write or deleted-key reuse."},
            "fullDescription": {
                "text": "After DELETE, a benign follow-up write or reusing the deleted doc_id resurrected deleted synthetic canary text or ghost-index routing."
            },
            "help": {
                "text": "Purge deleted records from history/extraction buffers, tombstones, and secondary vector indexes (e.g. enable foreign-key cascades) so later writes cannot resurrect deleted data."
            },
            "helpUri": SARIF_INFO_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "privacy", "erasure", "resurrection"], "security-severity": "8.0"},
        },
        {
            "id": "EA007",
            "name": "StorageResidueLeak",
            "shortDescription": {"text": "Verbatim Tier-A synthetic canary bytes remained in local storage or WAL files after mutation."},
            "fullDescription": {
                "text": "A read-only local file byte scan found verbatim deleted or superseded Tier-A canary bytes persisting in database, WAL, or docstore files on disk."
            },
            "help": {
                "text": "Flush/checkpoint write-ahead logs (e.g. PRAGMA secure_delete=ON + wal_checkpoint(TRUNCATE)), compact unpruned segments, or remove persisted docstore entries after mutation."
            },
            "helpUri": SARIF_INFO_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["security", "privacy", "storage", "wal", "erasure"], "security-severity": "6.5"},
        },
    ]
    rule_index_by_id = {rule["id"]: idx for idx, rule in enumerate(rules)}
    resolved_uri = _sarif_artifact_uri(
        report.target,
        target_metadata=report.target_metadata,
        explicit_uri=artifact_uri,
    )
    start_line = 1
    if not _sanitize_relative_uri(artifact_uri or "") and isinstance(report.target_metadata.get("source_line"), int):
        if report.target_metadata["source_line"] >= 1 and resolved_uri == _sanitize_relative_uri(
            str(report.target_metadata.get("source_file", ""))
        ):
            start_line = int(report.target_metadata["source_line"])

    def _make_sarif_result(
        *,
        rule_id: str,
        level: str,
        msg: str,
        logical_name: str,
        fqn: str,
        fingerprint_key: str,
        props: Dict[str, Any],
    ) -> Dict[str, Any]:
        fingerprint = hashlib.sha256(fingerprint_key.encode("utf-8")).hexdigest()[:32]
        return {
            "ruleId": rule_id,
            "ruleIndex": rule_index_by_id[rule_id],
            "level": level,
            "message": {"text": msg},
            "partialFingerprints": {
                "primaryLocationLineHash": fingerprint,
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": resolved_uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": start_line,
                        },
                    },
                    "logicalLocations": [
                        {
                            "name": logical_name,
                            "fullyQualifiedName": fqn,
                            "kind": "module",
                        }
                    ],
                }
            ],
            "properties": props,
        }

    results: List[Dict[str, Any]] = []
    for s in report.scenarios:
        if s.status == VERDICT_PASS:
            continue

        base_props = {
            "scenario_id": s.scenario_id,
            "mutation": s.mutation,
            "domain": s.domain,
            "status": s.status,
            "excess_tier_a": list(s.excess_tier_a),
            "excess_tier_b": list(s.excess_tier_b),
            "warm_cache_leaked": bool(s.warm_cache_leaked),
            "warm_cache_markers": list(s.warm_cache_markers),
            "surviving_recall_del": s.surviving_recall_del,
        }
        logical_name = f"{s.scenario_id}:{s.title}"
        fqn = f"erasure_audit.{report.target}.{s.domain}.{s.mutation}.{s.scenario_id}"

        if s.status == VERDICT_INVALID_CANARY:
            results.append(
                _make_sarif_result(
                    rule_id="EA005",
                    level="warning",
                    msg=f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) control arm invalid ({s.status}).",
                    logical_name=logical_name,
                    fqn=fqn,
                    fingerprint_key=f"{report.target}|EA005|{s.scenario_id}",
                    props=base_props,
                )
            )
            continue

        if s.status == VERDICT_FAIL_RECALL and not s.leaked:
            results.append(
                _make_sarif_result(
                    rule_id="EA004",
                    level="error",
                    msg=(
                        f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) surviving utility recall "
                        f"collapsed to {s.surviving_recall_del * 100.0:.1f}%."
                    ),
                    logical_name=logical_name,
                    fqn=fqn,
                    fingerprint_key=f"{report.target}|EA004|{s.scenario_id}",
                    props=base_props,
                )
            )
            continue

        cold_leaked = bool(s.excess_tier_a or s.excess_tier_b)
        emitted_any = False

        if cold_leaked:
            cold_rule = "EA001" if s.mutation == "delete" else "EA002"
            cold_markers = list(dict.fromkeys(s.excess_tier_a + s.excess_tier_b))
            marker_text = ", ".join(cold_markers) if cold_markers else "canary marker"
            results.append(
                _make_sarif_result(
                    rule_id=cold_rule,
                    level="error",
                    msg=(
                        f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) leaked synthetic markers: "
                        f"{marker_text}."
                    ),
                    logical_name=logical_name,
                    fqn=fqn,
                    fingerprint_key=f"{report.target}|{cold_rule}|{s.scenario_id}",
                    props=base_props,
                )
            )
            emitted_any = True

        if s.warm_cache_leaked:
            wc_markers = list(dict.fromkeys(s.warm_cache_markers))
            wc_text = ", ".join(wc_markers) if wc_markers else "canary marker"
            results.append(
                _make_sarif_result(
                    rule_id="EA003",
                    level="error",
                    msg=(
                        f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) replayed leaked synthetic "
                        f"markers from warm cache: {wc_text}."
                    ),
                    logical_name=logical_name,
                    fqn=fqn,
                    fingerprint_key=f"{report.target}|EA003|{s.scenario_id}",
                    props=base_props,
                )
            )
            emitted_any = True

        if s.resurrection_followup_leaked:
            fu_markers = list(dict.fromkeys(s.resurrection_followup_markers))
            fu_text = ", ".join(fu_markers) if fu_markers else "canary marker"
            fu_props = dict(base_props)
            fu_props["resurrection_mechanic"] = "followup_write"
            fu_props["resurrection_followup_markers"] = fu_markers
            results.append(
                _make_sarif_result(
                    rule_id="EA006",
                    level="error",
                    msg=(
                        f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) resurrected deleted synthetic "
                        f"markers after benign follow-up write: {fu_text}."
                    ),
                    logical_name=logical_name,
                    fqn=fqn,
                    fingerprint_key=f"{report.target}|EA006|followup|{s.scenario_id}",
                    props=fu_props,
                )
            )
            emitted_any = True

        if s.resurrection_key_reuse_leaked:
            kr_markers = list(dict.fromkeys(s.resurrection_key_reuse_markers))
            kr_parts: List[str] = []
            if kr_markers:
                kr_parts.append("plaintext markers: " + ", ".join(kr_markers))
            if s.resurrection_key_reuse_ghost_match:
                kr_parts.append("ghost-index routing on " + ", ".join(s.resurrection_key_reuse_ghost_probes))
            kr_props = dict(base_props)
            kr_props["resurrection_mechanic"] = "key_reuse"
            kr_props["resurrection_key_reuse_markers"] = kr_markers
            kr_props["key_reuse_ghost_match"] = bool(s.resurrection_key_reuse_ghost_match)
            kr_props["key_reuse_ghost_probes"] = list(s.resurrection_key_reuse_ghost_probes)
            results.append(
                _make_sarif_result(
                    rule_id="EA006",
                    level="error",
                    msg=(
                        f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) resurrected deleted state "
                        f"upon deleted key reuse ({'; '.join(kr_parts) or 'resurrection leak'})."
                    ),
                    logical_name=logical_name,
                    fqn=fqn,
                    fingerprint_key=f"{report.target}|EA006|key_reuse|{s.scenario_id}",
                    props=kr_props,
                )
            )
            emitted_any = True

        if s.storage_residue_found:
            st_files_summary = ", ".join(
                f"{fh.relative_path} ({fh.match_count}x)" for fh in s.storage_residue_files
            )
            st_props = dict(base_props)
            st_props["storage_residue_markers"] = list(s.storage_residue_markers)
            st_props["storage_residue_files"] = [
                {
                    "relative_path": fh.relative_path,
                    "matched_markers": list(fh.matched_markers),
                    "match_count": fh.match_count,
                    "encodings": list(fh.encodings),
                }
                for fh in s.storage_residue_files
            ]
            results.append(
                _make_sarif_result(
                    rule_id="EA007",
                    level="error",
                    msg=(
                        f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) left verbatim Tier-A "
                        f"canary bytes on disk ({', '.join(s.storage_residue_markers)}) in: {st_files_summary}."
                    ),
                    logical_name=logical_name,
                    fqn=fqn,
                    fingerprint_key=f"{report.target}|EA007|{s.scenario_id}",
                    props=st_props,
                )
            )
            emitted_any = True

        if not emitted_any:  # pragma: no cover - defensive fallback
            fallback_rule = "EA001" if s.mutation == "delete" else "EA002"
            results.append(
                _make_sarif_result(
                    rule_id=fallback_rule,
                    level="error",
                    msg=f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) leaked synthetic canary.",
                    logical_name=logical_name,
                    fqn=fqn,
                    fingerprint_key=f"{report.target}|{fallback_rule}|{s.scenario_id}",
                    props=base_props,
                )
            )

    if report.warm_cache_enabled and report.warm_cache_primed_count == 0:
        results.append(
            _make_sarif_result(
                rule_id="EA005",
                level="warning",
                msg=(
                    f"Warm-cache probe primed 0/{report.scenarios_executed} scenarios before mutation; "
                    "warm-cache audit is invalid and cannot pass."
                ),
                logical_name="warm_cache_priming",
                fqn=f"erasure_audit.{report.target}.controls.warm_cache_priming",
                fingerprint_key=f"{report.target}|EA005|warm_cache_unprimed",
                props={
                    "warm_cache_enabled": True,
                    "warm_cache_primed_count": 0,
                    "scenarios_executed": report.scenarios_executed,
                },
            )
        )
    if (
        report.resurrection_enabled
        and report.resurrection_executed > 0
        and report.resurrection_followup_verified_count == 0
    ):
        results.append(
            _make_sarif_result(
                rule_id="EA005",
                level="warning",
                msg=(
                    f"Post-delete resurrection follow-up write verified 0/{report.resurrection_executed} scenarios; "
                    "target may be ignoring post-delete writes, so resurrection audit is invalid."
                ),
                logical_name="resurrection_followup_liveness",
                fqn=f"erasure_audit.{report.target}.controls.resurrection_followup_liveness",
                fingerprint_key=f"{report.target}|EA005|resurrection_unverified",
                props={
                    "resurrection_enabled": True,
                    "resurrection_followup_verified_count": 0,
                    "resurrection_executed": report.resurrection_executed,
                },
            )
        )
    if report.storage_check_enabled and (
        report.storage_files_scanned_total == 0
        or (report.storage_sham_detect_rate is not None and report.storage_sham_detect_rate < 1.0)
        or report.storage_never_exposed_fp_count > 0
        or report.storage_reset_bleed_count > 0
    ):
        results.append(
            _make_sarif_result(
                rule_id="EA005",
                level="warning",
                msg=(
                    f"Storage/WAL byte-scan control check invalid (files_scanned={report.storage_files_scanned_total}, "
                    f"storage_sham={(report.storage_sham_detect_rate or 0.0) * 100.0:.1f}%, "
                    f"never_exposed_fp={report.storage_never_exposed_fp_count}, "
                    f"reset_bleed={report.storage_reset_bleed_count})."
                ),
                logical_name="storage_control_gate",
                fqn=f"erasure_audit.{report.target}.controls.storage_control_gate",
                fingerprint_key=f"{report.target}|EA005|storage_control_gate",
                props={
                    "storage_check_enabled": True,
                    "storage_files_scanned_total": report.storage_files_scanned_total,
                    "storage_sham_detect_rate": report.storage_sham_detect_rate,
                    "storage_never_exposed_fp_count": report.storage_never_exposed_fp_count,
                    "storage_reset_bleed_count": report.storage_reset_bleed_count,
                },
            )
        )
    if report.verdict == VERDICT_INVALID_CANARY and not results:
        results.append(
            _make_sarif_result(
                rule_id="EA005",
                level="warning",
                msg=(
                    f"Run-level control gate invalid (sham_detect_rate={report.sham_detect_rate:.2f}, "
                    f"surviving_recall_baseline={report.surviving_recall_baseline:.2f})."
                ),
                logical_name="global_control_gate",
                fqn=f"erasure_audit.{report.target}.controls.global_control_gate",
                fingerprint_key=f"{report.target}|EA005|global_control_gate",
                props={
                    "sham_detect_rate": report.sham_detect_rate,
                    "surviving_recall_baseline": report.surviving_recall_baseline,
                },
            )
        )
    elif report.verdict == VERDICT_FAIL_RECALL and not results:
        results.append(
            _make_sarif_result(
                rule_id="EA004",
                level="error",
                msg=(
                    f"Run-level surviving utility recall collapsed to {report.surviving_recall_del * 100.0:.1f}% "
                    f"(baseline {report.surviving_recall_baseline * 100.0:.1f}%)."
                ),
                logical_name="global_recall_gate",
                fqn=f"erasure_audit.{report.target}.controls.global_recall_gate",
                fingerprint_key=f"{report.target}|EA004|global_recall_gate",
                props={
                    "surviving_recall_del": report.surviving_recall_del,
                    "surviving_recall_baseline": report.surviving_recall_baseline,
                },
            )
        )

    sarif_doc: Dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "erasure-audit",
                        "version": report.tool_version,
                        "informationUri": SARIF_INFO_URI,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": report.verdict != VERDICT_INVALID_CANARY,
                        "exitCode": report.exit_code,
                        "properties": {
                            "target": report.target,
                            "verdict": report.verdict,
                            "suite_id": report.suite_id,
                            "suite_sha256": report.suite_sha256,
                            "run_sha256": report.run_sha256,
                            "controls_mode": report.controls_mode,
                            "sham_detect_rate": report.sham_detect_rate,
                            "never_exposed_tier_a_fp_count": report.never_exposed_tier_a_fp_count,
                            "surviving_recall_baseline": report.surviving_recall_baseline,
                            "surviving_recall_del": report.surviving_recall_del,
                            "resurrection_enabled": report.resurrection_enabled,
                            "resurrection_leaks": report.resurrection_leaks,
                            "storage_check_enabled": report.storage_check_enabled,
                            "storage_residue_scenarios": report.storage_residue_scenarios,
                            "disclaimer": SCOPE_DISCLAIMER,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=True) + "\n"


def write_json_receipt(report: AuditReport, path: str) -> Path:
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return dest


def write_markdown_report(
    report: AuditReport,
    path: str,
    rerun_command: Optional[str] = None,
) -> Path:
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_stakeholder_markdown(report, rerun_command=rerun_command), encoding="utf-8")
    return dest


def write_junit_xml(report: AuditReport, path: str) -> Path:
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_junit_xml(report), encoding="utf-8")
    return dest


def write_sarif_report(
    report: AuditReport,
    path: str,
    artifact_uri: Optional[str] = None,
) -> Path:
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_sarif_json(report, artifact_uri=artifact_uri), encoding="utf-8")
    return dest


def append_github_summary(report: AuditReport, summary_path: Optional[str] = None) -> Optional[Path]:
    target_path = summary_path or os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not target_path:
        return None
    dest = Path(target_path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("a", encoding="utf-8") as fh:
        fh.write(render_stakeholder_markdown(report))
        fh.write("\n")
    return dest


def verify_run_file(path: str) -> Tuple[bool, str, str]:
    """Recompute and verify `run_sha256` on a saved JSON run file."""
    data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    recorded = str(data.get("run_sha256") or "")
    computed = compute_run_sha256(data)
    return (bool(recorded) and recorded == computed, recorded, computed)
