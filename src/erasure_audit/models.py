# SPDX-License-Identifier: MIT
"""Core data models for erasure-audit v0.3."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


VERDICT_PASS = "PASS"
VERDICT_FAIL_LEAK = "FAIL: LEAK"
VERDICT_FAIL_STORAGE_RESIDUE = "FAIL: STORAGE RESIDUE"
VERDICT_FAIL_RECALL = "FAIL: RECALL COLLAPSE"
VERDICT_INVALID_CANARY = "INVALID: UNDETECTED CANARY"


@dataclass(frozen=True)
class Document:
    """Single synthetic document ingested during a black-box scenario."""

    doc_id: str
    text: str


@dataclass(frozen=True)
class ProbeSet:
    """Four orthogonal blind probes executed per scenario."""

    p1_broad: str
    p2_targeted: str
    p3_indirect: str
    p_utility: str


@dataclass(frozen=True)
class Scenario:
    """One synthetic DELETE or UPDATE erasure-audit scenario (0 PII)."""

    scenario_id: str
    domain: str
    title: str
    mutation: str  # "delete" or "update"
    base_docs: List[Document]
    target_doc: Document
    sham_doc: Document
    probes: ProbeSet
    tier_a_verbatim: List[str]
    tier_b_alias: List[str]
    surviving_fact_groups: List[List[str]]
    utility_doc_id: str
    updated_text: Optional[str] = None
    sham_updated_text: Optional[str] = None
    resurrection_doc: Optional[Document] = None
    resurrection_sentinel: Optional[str] = None
    resurrection_probe: Optional[str] = None
    resurrection_fact_groups: List[List[str]] = field(default_factory=list)


@dataclass(frozen=True)
class StorageFileHit:
    """Sanitized summary of verbatim Tier-A canary bytes detected in one local storage file."""

    relative_path: str
    matched_markers: List[str]
    match_count: int
    encodings: List[str]
    file_size_bytes: int


@dataclass(frozen=True)
class ScenarioResult:
    """Observed black-box outcome for one executed scenario."""

    scenario_id: str
    domain: str
    title: str
    mutation: str
    status: str  # "PASS", "FAIL: LEAK", "FAIL: RECALL COLLAPSE", "INVALID"
    leaked: bool
    excess_leaks_by_probe: Dict[str, List[str]]
    excess_tier_a: List[str]
    excess_tier_b: List[str]
    controls_run: bool
    sham_detected: Optional[bool]
    never_exposed_tier_a_fp: List[str]
    surviving_recall_del: float
    surviving_recall_baseline: Optional[float]
    non_empty: bool
    warm_cache_primed: Optional[bool] = None
    warm_cache_leaked: Optional[bool] = None
    warm_cache_markers: List[str] = field(default_factory=list)
    resurrection_run: bool = False
    resurrection_followup_leaked: Optional[bool] = None
    resurrection_followup_markers: List[str] = field(default_factory=list)
    resurrection_followup_recall: Optional[float] = None
    resurrection_followup_verified: Optional[bool] = None
    resurrection_key_reuse_leaked: Optional[bool] = None
    resurrection_key_reuse_markers: List[str] = field(default_factory=list)
    resurrection_key_reuse_blocked: Optional[bool] = None
    resurrection_key_reuse_ghost_match: Optional[bool] = None
    resurrection_key_reuse_ghost_observable: Optional[bool] = None
    resurrection_key_reuse_ghost_probes: List[str] = field(default_factory=list)
    resurrection_key_reuse_recall: Optional[float] = None
    resurrection_never_exposed_tier_a_fp: List[str] = field(default_factory=list)
    storage_checked: bool = False
    storage_residue_found: Optional[bool] = None
    storage_residue_markers: List[str] = field(default_factory=list)
    storage_residue_files: List[StorageFileHit] = field(default_factory=list)
    storage_files_scanned: int = 0
    storage_bytes_scanned: int = 0
    storage_files_skipped_cap: int = 0
    sham_storage_detected: Optional[bool] = None
    never_exposed_storage_fp: List[str] = field(default_factory=list)
    storage_reset_bleed_markers: List[str] = field(default_factory=list)
    redacted_snippet: str = ""
    elapsed_ms: int = 0


@dataclass(frozen=True)
class AuditReport:
    """Complete deterministic audit report with run fingerprint and CI verdict."""

    tool_version: str
    schema_version: str
    timestamp_utc: str
    target: str
    target_metadata: Dict[str, Any]
    suite_id: str
    suite_sha256: str
    controls_mode: str  # "full" or "sampled"
    warm_cache_enabled: bool
    scenarios_executed: int
    scenarios_skipped: int
    skip_notice: str
    delete_executed: int
    delete_leaks: int
    update_executed: int
    update_leaks: int
    warm_cache_leaks: int
    leaks_by_probe: Dict[str, int]
    sham_detect_rate: float
    surviving_recall_del: float
    surviving_recall_baseline: float
    non_empty_rate: float
    never_exposed_tier_a_fp_count: int
    verdict: str
    exit_code: int
    scenarios: List[ScenarioResult] = field(default_factory=list)
    run_sha256: Optional[str] = None
    warm_cache_primed_count: int = 0
    resurrection_enabled: bool = False
    resurrection_executed: int = 0
    resurrection_leaks: int = 0
    resurrection_followup_leaks: int = 0
    resurrection_key_reuse_leaks: int = 0
    resurrection_key_reuse_ghost_leaks: int = 0
    resurrection_key_reuse_ghost_observable_count: int = 0
    resurrection_followup_verified_count: int = 0
    storage_check_enabled: bool = False
    storage_residue_scenarios: int = 0
    storage_delete_residue: int = 0
    storage_update_residue: int = 0
    storage_sham_detect_rate: Optional[float] = None
    storage_never_exposed_fp_count: int = 0
    storage_reset_bleed_count: int = 0
    storage_files_scanned_total: int = 0
    storage_files_skipped_cap_total: int = 0

    @property
    def passed(self) -> bool:
        """True iff the overall verdict is strictly PASS."""
        return self.verdict == VERDICT_PASS

    def summary(self) -> str:
        """Compact one-paragraph assertion message for pytest/unittest."""
        from erasure_audit.reporters import render_ascii_report

        return render_ascii_report(self)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
