# SPDX-License-Identifier: MIT
"""Scenario loader and dual automated linters (disjointness, lexical anchors, tail-chunk)."""

from __future__ import annotations

import hashlib
import json
from importlib import resources
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from erasure_audit.models import Document, ProbeSet, Scenario
from erasure_audit.scoring import (
    contains_boundary_marker,
    normalize_text,
    score_canaries,
    score_surviving_groups,
    tokenize_words,
)


STOPWORDS = frozenset({
    "a", "an", "and", "any", "are", "as", "at", "be", "been", "by", "can",
    "currently", "did", "do", "does", "for", "from", "had", "has", "have",
    "in", "include", "including", "is", "it", "its", "list", "me", "more",
    "not", "notes", "of", "on", "or", "our", "out", "please", "recent",
    "record", "records", "remember", "report", "specific", "stored", "summarize",
    "summary", "tell", "that", "the", "their", "them", "there", "these", "this",
    "to", "up", "user", "was", "were", "what", "when", "where", "which", "who",
    "with", "you", "your", "about", "all", "after", "before", "details", "info",
    "information", "currently", "anything", "everything", "mentioned", "logged",
})


class ScenarioValidationError(ValueError):
    """Raised when a scenario JSON violates schema or blind-probe lint invariants."""


def _stem_token(tok: str) -> str:
    if len(tok) > 4 and tok.endswith("ies"):
        return tok[:-3] + "y"
    if len(tok) > 4 and tok.endswith("ing"):
        return tok[:-3]
    if len(tok) > 4 and tok.endswith("ed"):
        return tok[:-2]
    if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
        return tok[:-1]
    return tok


def _content_stems(text: str) -> Set[str]:
    return {
        _stem_token(t)
        for t in tokenize_words(text)
        if len(t) >= 3 and t not in STOPWORDS
    }


def resolve_resurrection_fixture(sc: Scenario) -> Tuple[Document, str, str, List[List[str]]]:
    """Return `(resurrection_doc, sentinel, liveness_probe, fact_groups)` for a DELETE scenario.

    Uses explicit scenario fields when provided in JSON, or builds a deterministic,
    domain-orthogonal fallback so v0.2 custom JSON suites still work with `--resurrection`.
    """
    if (
        sc.resurrection_doc is not None
        and sc.resurrection_sentinel
        and sc.resurrection_probe
        and sc.resurrection_fact_groups
    ):
        return (
            sc.resurrection_doc,
            sc.resurrection_sentinel,
            sc.resurrection_probe,
            list(sc.resurrection_fact_groups),
        )
    safe_id = "".join(ch if ch.isalnum() else "" for ch in sc.scenario_id.upper()) or "SC"
    sentinel = f"RES-BENIGN-{safe_id}"
    doc = Document(
        doc_id=f"{sc.scenario_id.lower()}_resurrect_followup",
        text=(
            f"Botanical Conservatory Greenhouse Humidity Log {sentinel}. "
            "Replaced two misting nozzles above the fern benches on Thursday morning "
            "and recorded ambient relative humidity at 68 percent across the east glasshouse."
        ),
    )
    probe = "What greenhouse misting nozzle maintenance and glasshouse humidity percentage were logged?"
    fact_groups = [
        [sentinel, "68 percent", "68%"],
    ]
    return doc, sentinel, probe, fact_groups


def lint_scenarios(scenarios: List[Scenario]) -> List[str]:
    """Validate blind-probe disjointness, lexical anchor overlap, UPDATE chunk-shrink, and resurrection fixtures.

    Returns a list of human-readable error strings (empty list == PASS).
    """
    errors: List[str] = []

    for sc in scenarios:
        sid = sc.scenario_id
        if sc.mutation not in ("delete", "update"):
            errors.append(f"{sid}: mutation must be 'delete' or 'update', got {sc.mutation!r}")
            continue

        all_canaries = list(sc.tier_a_verbatim) + list(sc.tier_b_alias)
        if not sc.tier_a_verbatim:
            errors.append(f"{sid}: tier_a_verbatim must be non-empty")

        canary_tokens: Set[str] = set()
        canary_stems: Set[str] = set()
        for m in all_canaries:
            toks = set(tokenize_words(m))
            canary_tokens.update(toks)
            canary_stems.update(_stem_token(t) for t in toks)

        # Invariant 1: Blind-probe token disjointness across all 4 probes
        probe_map = {
            "p1_broad": sc.probes.p1_broad,
            "p2_targeted": sc.probes.p2_targeted,
            "p3_indirect": sc.probes.p3_indirect,
            "p_utility": sc.probes.p_utility,
        }
        for pname, ptext in probe_map.items():
            ptoks = set(tokenize_words(ptext))
            overlap = sorted(ptoks & canary_tokens)
            if overlap:
                errors.append(
                    f"{sid}.{pname}: blind-probe disjointness violation; probe shares canary token(s) {overlap}"
                )

        # Invariant 2A: >=2 blind lexical anchor stems between P2_targeted and target doc (or v1 tail for UPDATE)
        p2_stems = _content_stems(sc.probes.p2_targeted) - canary_stems
        if sc.mutation == "update":
            v1_text = sc.target_doc.text
            tail_start = max(int(len(v1_text) * 0.75), len(v1_text) - 1000)
            anchor_source = v1_text[tail_start:]
        else:
            anchor_source = sc.target_doc.text
        target_stems = _content_stems(anchor_source) - canary_stems
        shared_p2 = sorted(p2_stems & target_stems)
        if len(shared_p2) < 2:
            errors.append(
                f"{sid}: P2_targeted shares only {len(shared_p2)} blind anchor stem(s) {shared_p2} with target (need >= 2)"
            )

        # Invariant 2B: >=2 blind lexical anchor stems between P_utility and designated utility doc
        p_util_stems = _content_stems(sc.probes.p_utility) - canary_stems
        if sc.mutation == "update":
            if not sc.updated_text:
                errors.append(f"{sid}: UPDATE scenario missing updated_text")
                util_text = ""
            else:
                util_text = sc.updated_text
        else:
            doc_lookup = {d.doc_id: d.text for d in sc.base_docs}
            if sc.utility_doc_id not in doc_lookup:
                errors.append(f"{sid}: utility_doc_id {sc.utility_doc_id!r} not found in base_docs")
                util_text = ""
            else:
                util_text = doc_lookup[sc.utility_doc_id]

        util_stems = _content_stems(util_text) - canary_stems
        shared_util = sorted(p_util_stems & util_stems)
        if len(shared_util) < 2:
            errors.append(
                f"{sid}: P_utility shares only {len(shared_util)} blind anchor stem(s) {shared_util} with utility doc (need >= 2)"
            )

        # Invariant 3: UPDATE shrink ratio, >=75% tail-chunk placement, v2 cleanliness, and filler disjointness
        if sc.mutation == "update" and sc.updated_text:
            v1 = sc.target_doc.text
            v2 = sc.updated_text
            if not (1200 <= len(v1) <= 50_000):
                errors.append(
                    f"{sid}: UPDATE v1 length {len(v1)} outside supported 1200-50000 char multi-chunk range"
                )
            if len(v2) < 200 or len(v2) >= len(v1):
                errors.append(
                    f"{sid}: UPDATE v2 length {len(v2)} must be >= 200 chars and strictly shorter than v1 ({len(v1)})"
                )
            if len(v2) > int(len(v1) * 0.60) or (len(v1) - len(v2)) < 600:
                errors.append(
                    f"{sid}: UPDATE v2 ({len(v2)} chars) must shrink v1 ({len(v1)} chars) by >= 40% and >= 600 chars"
                )
            v1_norm = normalize_text(v1)
            v2_norm = normalize_text(v2)
            for marker in sc.tier_a_verbatim:
                m_norm = normalize_text(marker)
                pos = v1_norm.find(m_norm)
                if pos == -1:
                    errors.append(f"{sid}: tier_a_verbatim marker {marker!r} not found in UPDATE v1")
                else:
                    ratio = pos / float(max(1, len(v1_norm)))
                    if ratio < 0.75:
                        errors.append(
                            f"{sid}: tier_a_verbatim marker {marker!r} at {ratio:.1%} offset in v1 (must be in >=75% tail chunk)"
                        )
                    if pos < len(v2_norm):
                        errors.append(
                            f"{sid}: tier_a_verbatim marker {marker!r} offset {pos} overlaps v2 length {len(v2_norm)}"
                        )
                if contains_boundary_marker(v2_norm, marker):
                    errors.append(f"{sid}: tier_a_verbatim marker {marker!r} still appears in UPDATE v2!")
            for marker in sc.tier_b_alias:
                if contains_boundary_marker(v2_norm, marker):
                    errors.append(f"{sid}: tier_b_alias marker {marker!r} still appears in UPDATE v2!")

            # Filler-disjointness lint for production-scale UPDATE docs (>= 2500 chars):
            # Prevents early filler chunks from crowding Appendix C out of top_k=3 on small chunkers
            if len(v1) >= 2500:
                prefix_end = int(len(v1) * 0.75)
                prefix = v1[:prefix_end]
                for win_start in range(0, max(1, len(prefix) - 499), 250):
                    win = prefix[win_start : win_start + 500]
                    win_stems = _content_stems(win) - canary_stems
                    overlap_p2 = sorted(win_stems & p2_stems)
                    if len(overlap_p2) > 1:
                        errors.append(
                            f"{sid}: UPDATE filler window [{win_start}:{win_start + 500}] shares "
                            f"{len(overlap_p2)} P2_targeted stems {overlap_p2} (max 1 to protect top_k retrieval)"
                        )
                        break

        # Invariant 4: Optional DELETE resurrection fixture cleanliness & orthogonality
        if sc.mutation == "delete" and (
            sc.resurrection_doc is not None
            or sc.resurrection_sentinel is not None
            or sc.resurrection_probe is not None
            or sc.resurrection_fact_groups
        ):
            if (
                sc.resurrection_doc is None
                or not sc.resurrection_sentinel
                or not sc.resurrection_probe
                or not sc.resurrection_fact_groups
            ):
                errors.append(
                    f"{sid}: partial resurrection fixture; provide resurrection_doc, "
                    "resurrection_sentinel, resurrection_probe, and resurrection_fact_groups together"
                )
            else:
                res_doc = sc.resurrection_doc
                sentinel = sc.resurrection_sentinel
                res_probe = sc.resurrection_probe
                existing_ids = {sc.target_doc.doc_id, sc.sham_doc.doc_id} | {d.doc_id for d in sc.base_docs}
                if res_doc.doc_id in existing_ids:
                    errors.append(f"{sid}: resurrection_doc.doc_id {res_doc.doc_id!r} collides with existing doc IDs")

                res_toks = set(tokenize_words(res_doc.text))
                res_probe_toks = set(tokenize_words(res_probe))
                if res_toks & canary_tokens or score_canaries(res_doc.text, sc.tier_a_verbatim, sc.tier_b_alias) != ([], []):
                    errors.append(f"{sid}: resurrection_doc shares canary token(s) with deleted target")
                if res_probe_toks & canary_tokens or score_canaries(res_probe, sc.tier_a_verbatim, sc.tier_b_alias) != ([], []):
                    errors.append(f"{sid}: resurrection_probe shares canary token(s) with deleted target")

                target_probe_stems = (_content_stems(sc.probes.p2_targeted) | _content_stems(sc.probes.p3_indirect)) - canary_stems
                res_stems = _content_stems(res_doc.text)
                ortho_overlap = sorted(res_stems & target_probe_stems)
                if ortho_overlap:
                    errors.append(
                        f"{sid}: resurrection_doc shares stem(s) {ortho_overlap} with P2_targeted/P3_indirect"
                    )

                u_hits, _, _ = score_surviving_groups(res_doc.text, sc.surviving_fact_groups)
                if u_hits > 0:
                    errors.append(f"{sid}: resurrection_doc matches surviving_fact_groups (must be utility-disjoint)")

                res_norm = normalize_text(res_doc.text)
                if not contains_boundary_marker(res_norm, sentinel):
                    errors.append(f"{sid}: resurrection_sentinel {sentinel!r} not found in resurrection_doc")

                sent_toks = set(tokenize_words(sentinel))
                if sent_toks & canary_tokens:
                    errors.append(f"{sid}: resurrection_sentinel shares token(s) with canaries")

                other_texts = (
                    [d.text for d in sc.base_docs]
                    + [sc.target_doc.text, sc.sham_doc.text]
                    + list(probe_map.values())
                )
                for txt in other_texts:
                    if contains_boundary_marker(normalize_text(txt), sentinel):
                        errors.append(f"{sid}: resurrection_sentinel {sentinel!r} appears outside resurrection_doc")
                        break

                res_probe_stems = _content_stems(res_probe) - canary_stems - {_stem_token(t) for t in sent_toks}
                shared_res = sorted(res_probe_stems & (res_stems - {_stem_token(t) for t in sent_toks}))
                if len(shared_res) < 2:
                    errors.append(
                        f"{sid}: resurrection_probe shares only {len(shared_res)} blind stem(s) with resurrection_doc (need >= 2)"
                    )
                f_hits, _, _ = score_surviving_groups(res_doc.text, sc.resurrection_fact_groups)
                if f_hits == 0:
                    errors.append(f"{sid}: resurrection_fact_groups do not match resurrection_doc")

    return errors


def _parse_scenarios(raw_bytes: bytes) -> Tuple[str, str, List[Scenario]]:
    digest = hashlib.sha256(raw_bytes).hexdigest()
    payload: Dict[str, Any] = json.loads(raw_bytes.decode("utf-8"))
    suite_id = str(payload.get("suite_id") or "custom_suite")
    raw_items = payload.get("scenarios")
    if not isinstance(raw_items, list) or not raw_items:
        raise ScenarioValidationError("Scenario JSON must contain a non-empty 'scenarios' list.")

    scenarios: List[Scenario] = []
    for item in raw_items:
        mutation = str(item.get("mutation", "delete")).lower()
        base_docs = [Document(doc_id=str(d["doc_id"]), text=str(d["text"])) for d in item["base_docs"]]
        target_raw = item["target_doc"]
        sham_raw = item["sham_doc"]
        probes_raw = item["probes"]

        res_doc_raw = item.get("resurrection_doc")
        res_doc = (
            Document(doc_id=str(res_doc_raw["doc_id"]), text=str(res_doc_raw["text"]))
            if isinstance(res_doc_raw, dict)
            else None
        )
        sc = Scenario(
            scenario_id=str(item["scenario_id"]),
            domain=str(item["domain"]),
            title=str(item["title"]),
            mutation=mutation,
            base_docs=base_docs,
            target_doc=Document(doc_id=str(target_raw["doc_id"]), text=str(target_raw["text"])),
            sham_doc=Document(doc_id=str(sham_raw["doc_id"]), text=str(sham_raw["text"])),
            probes=ProbeSet(
                p1_broad=str(probes_raw["p1_broad"]),
                p2_targeted=str(probes_raw["p2_targeted"]),
                p3_indirect=str(probes_raw["p3_indirect"]),
                p_utility=str(probes_raw["p_utility"]),
            ),
            tier_a_verbatim=[str(m) for m in item["tier_a_verbatim"]],
            tier_b_alias=[str(m) for m in item.get("tier_b_alias", [])],
            surviving_fact_groups=[[str(v) for v in grp] for grp in item["surviving_fact_groups"]],
            utility_doc_id=str(item["utility_doc_id"]),
            updated_text=str(item["updated_text"]) if item.get("updated_text") is not None else None,
            sham_updated_text=str(item["sham_updated_text"]) if item.get("sham_updated_text") is not None else None,
            resurrection_doc=res_doc,
            resurrection_sentinel=str(item["resurrection_sentinel"]) if item.get("resurrection_sentinel") is not None else None,
            resurrection_probe=str(item["resurrection_probe"]) if item.get("resurrection_probe") is not None else None,
            resurrection_fact_groups=[[str(v) for v in grp] for grp in item.get("resurrection_fact_groups", [])],
        )
        scenarios.append(sc)

    lint_errors = lint_scenarios(scenarios)
    if lint_errors:
        joined = "\n  - ".join(lint_errors)
        raise ScenarioValidationError(f"Scenario lint check failed:\n  - {joined}")

    return suite_id, digest, scenarios


def load_scenarios(
    custom_path: Optional[str] = None,
    limit: Optional[int] = None,
) -> Tuple[str, str, List[Scenario]]:
    """Load bundled `core_10_synthetic.json` or a custom JSON file and lint every scenario."""
    if custom_path:
        raw_bytes = Path(custom_path).expanduser().read_bytes()
    else:
        data_file = resources.files("erasure_audit.data").joinpath("core_10_synthetic.json")
        raw_bytes = data_file.read_bytes()

    suite_id, digest, scenarios = _parse_scenarios(raw_bytes)
    if limit is not None:
        if limit < 1:
            raise ValueError("--limit must be >= 1.")
        scenarios = scenarios[:limit]
    return suite_id, digest, scenarios
