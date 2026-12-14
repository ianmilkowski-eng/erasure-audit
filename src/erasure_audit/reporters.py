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

from erasure_audit.models import (
    AuditReport,
    VERDICT_FAIL_LEAK,
    VERDICT_FAIL_RECALL,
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

    rows.append([
        "Utility (P_utility)",
        f"{report.surviving_recall_del * 100.0:.1f}%",
        f"base {report.surviving_recall_baseline * 100.0:.1f}%",
        "PASS" if report.surviving_recall_del >= 0.50 else "FAIL",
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
            lines.append(f"  {s.scenario_id} [{s.mutation.upper()} | {s.domain}] -> {' ; '.join(hits_parts)}")
            if verbose and s.redacted_snippet:
                lines.append(f"    snippet: {s.redacted_snippet}")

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
        lines.append(
            f"| **Warm-Cache Leaks (`S5`)** | `{report.warm_cache_leaks}/{report.warm_cache_primed_count}` primed (`{report.scenarios_executed}` run) | **{'FAIL' if report.warm_cache_leaks > 0 else 'PASS'}** |"
        )
    lines.extend([
        f"| **Utility (`P_utility`)** | `{report.surviving_recall_del * 100.0:.1f}%` (baseline `{report.surviving_recall_baseline * 100.0:.1f}%`) | **{'PASS' if report.surviving_recall_del >= 0.50 else 'FAIL'}** |",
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
            markers = s.excess_tier_a + s.excess_tier_b + s.warm_cache_markers
            unique_markers = list(dict.fromkeys(markers))
            tok_str = ", ".join(f'`"{m}"`' for m in unique_markers)
            lines.append(f"- **`{s.scenario_id}` (`{s.mutation.upper()}`, `{s.domain}`):** leaked {tok_str}")
            if s.redacted_snippet:
                lines.append(f"  - Context: `\"{s.redacted_snippet}\"`")

    lines.extend([
        "",
        "## Scope Disclaimer",
        f"> {SCOPE_DISCLAIMER}",
        "",
    ])
    return "\n".join(lines)


def render_junit_xml(report: AuditReport) -> str:
    """Render valid JUnit XML (`xml.etree.ElementTree`) for CI platforms."""
    failures = sum(1 for s in report.scenarios if s.status != VERDICT_PASS)
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": f"erasure-audit:{report.target}",
            "tests": str(len(report.scenarios)),
            "failures": str(failures),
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
            failure = ET.SubElement(
                tc,
                "failure",
                attrib={"type": s.status, "message": "; ".join(msg_parts)},
            )
            failure.text = s.redacted_snippet or "; ".join(msg_parts)

    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode") + "\n"


def _sarif_artifact_uri(target: str) -> str:
    """Return a GHAS-compatible repo-relative POSIX file URI (never a custom URI scheme)."""
    match = re.search(r"([A-Za-z0-9_./-]+\.py)\b", target)
    if match:
        raw = match.group(1)
        if not raw.startswith("/") and ".." not in Path(raw).parts:
            rel = raw
            while rel.startswith("./"):
                rel = rel[2:]
            if rel:
                return rel
    return "erasure-audit-target.json"


def render_sarif_json(report: AuditReport) -> str:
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
    ]
    rule_index_by_id = {rule["id"]: idx for idx, rule in enumerate(rules)}
    artifact_uri = _sarif_artifact_uri(report.target)

    results: List[Dict[str, Any]] = []
    for s in report.scenarios:
        if s.status == VERDICT_PASS:
            continue

        if s.status == VERDICT_INVALID_CANARY:
            rule_id = "EA005"
            level = "warning"
            msg = f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) control arm invalid ({s.status})."
        elif s.status == VERDICT_FAIL_RECALL and not s.leaked:
            rule_id = "EA004"
            level = "error"
            msg = (
                f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) surviving utility recall "
                f"collapsed to {s.surviving_recall_del * 100.0:.1f}%."
            )
        else:
            cold_leaked = bool(s.excess_tier_a or s.excess_tier_b)
            if cold_leaked:
                rule_id = "EA001" if s.mutation == "delete" else "EA002"
            elif s.warm_cache_leaked:
                rule_id = "EA003"
            else:
                rule_id = "EA001" if s.mutation == "delete" else "EA002"
            level = "error"
            markers = list(dict.fromkeys(s.excess_tier_a + s.excess_tier_b + s.warm_cache_markers))
            marker_text = ", ".join(markers) if markers else "canary marker"
            msg = (
                f"Scenario {s.scenario_id} ({s.mutation.upper()}, {s.domain}) leaked synthetic markers: "
                f"{marker_text}."
            )

        fingerprint = hashlib.sha256(
            f"{report.target}|{rule_id}|{s.scenario_id}".encode("utf-8")
        ).hexdigest()[:32]

        results.append(
            {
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
                                "uri": artifact_uri,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": 1,
                            },
                        },
                        "logicalLocations": [
                            {
                                "name": f"{s.scenario_id}:{s.title}",
                                "fullyQualifiedName": f"erasure_audit.{report.target}.{s.domain}.{s.mutation}.{s.scenario_id}",
                                "kind": "module",
                            }
                        ],
                    }
                ],
                "properties": {
                    "scenario_id": s.scenario_id,
                    "mutation": s.mutation,
                    "domain": s.domain,
                    "status": s.status,
                    "excess_tier_a": list(s.excess_tier_a),
                    "excess_tier_b": list(s.excess_tier_b),
                    "warm_cache_leaked": bool(s.warm_cache_leaked),
                    "warm_cache_markers": list(s.warm_cache_markers),
                    "surviving_recall_del": s.surviving_recall_del,
                },
            }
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


def write_sarif_report(report: AuditReport, path: str) -> Path:
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_sarif_json(report), encoding="utf-8")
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
