# SPDX-License-Identifier: MIT
"""Zero-dependency Python SDK and CI regression gate for AI erasure auditing."""

from __future__ import annotations

from erasure_audit.diff import DiffSummary, diff_receipts
from erasure_audit.models import (
    AuditReport,
    Document,
    ProbeSet,
    Scenario,
    ScenarioResult,
    StorageFileHit,
    VERDICT_FAIL_LEAK,
    VERDICT_FAIL_RECALL,
    VERDICT_FAIL_STORAGE_RESIDUE,
    VERDICT_INVALID_CANARY,
    VERDICT_PASS,
)
from erasure_audit.reporters import render_sarif_json, write_sarif_report
from erasure_audit.runner import TOOL_VERSION as __version__, audit, run_audit
from erasure_audit.target import (
    FunctionTarget,
    NamespaceIsolationError,
    Target,
    supports_namespace,
    supports_overwrite,
    supports_storage_paths,
)

__all__ = [
    "AuditReport",
    "DiffSummary",
    "Document",
    "FunctionTarget",
    "NamespaceIsolationError",
    "ProbeSet",
    "Scenario",
    "ScenarioResult",
    "StorageFileHit",
    "Target",
    "VERDICT_FAIL_LEAK",
    "VERDICT_FAIL_RECALL",
    "VERDICT_FAIL_STORAGE_RESIDUE",
    "VERDICT_INVALID_CANARY",
    "VERDICT_PASS",
    "__version__",
    "audit",
    "diff_receipts",
    "render_sarif_json",
    "run_audit",
    "supports_namespace",
    "supports_overwrite",
    "supports_storage_paths",
    "write_sarif_report",
]
