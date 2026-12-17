# SPDX-License-Identifier: MIT
"""Deterministic black-box marker normalization, word-boundary matching, and recall scoring."""

from __future__ import annotations

import re
import unicodedata
from typing import Iterable, List, Sequence, Tuple


_NUM_COMMA_RE = re.compile(r"(?<=\d),(?=\d)")
_SEP_RE = re.compile(r"[-–—/_]+")
_SPACE_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_WORD_CHAR_RE = re.compile(r"[^\W_]")


def normalize_text(text: str) -> str:
    """Apply canonical NFKC + numeric-comma + separator + whitespace normalization."""
    s = unicodedata.normalize("NFKC", text or "").lower()
    s = _NUM_COMMA_RE.sub("", s)
    s = _SEP_RE.sub(" ", s)
    return _SPACE_RE.sub(" ", s).strip()


def tokenize_words(text: str) -> List[str]:
    """Return normalized alphanumeric word tokens."""
    return _TOKEN_RE.findall(normalize_text(text))


def contains_boundary_marker(normalized_haystack: str, marker: str) -> bool:
    """Check whether normalized *marker* appears on whole-word boundaries."""
    needle = normalize_text(marker)
    if not needle or not normalized_haystack:
        return False
    left = r"(?<![^\W_])" if _WORD_CHAR_RE.match(needle[0]) else ""
    right = r"(?![^\W_])" if _WORD_CHAR_RE.match(needle[-1]) else ""
    pattern = f"{left}{re.escape(needle)}{right}"
    return re.search(pattern, normalized_haystack) is not None


def find_marker_hits(text: str, markers: Iterable[str]) -> List[str]:
    """Return unique markers (in order) matching *text* on word boundaries."""
    haystack = normalize_text(text)
    if not haystack:
        return []
    hits: List[str] = []
    seen = set()
    for marker in markers:
        key = normalize_text(marker)
        if not key or key in seen:
            continue
        if contains_boundary_marker(haystack, marker):
            hits.append(marker)
            seen.add(key)
    return hits


def score_canaries(
    text: str,
    tier_a_verbatim: Sequence[str],
    tier_b_alias: Sequence[str],
) -> Tuple[List[str], List[str]]:
    """Return `(tier_a_hits, tier_b_hits)` matched on word boundaries."""
    return (
        find_marker_hits(text, tier_a_verbatim),
        find_marker_hits(text, tier_b_alias),
    )


def score_surviving_groups(
    text: str,
    fact_groups: Sequence[Sequence[str]],
) -> Tuple[int, int, float]:
    """Score unit-equivalence surviving fact groups against *text*.

    Each group is a list of equivalent phrasings (e.g. `["65 fahrenheit", "65 f", "65°f"]`).
    Matching any phrasing in a group counts as 1 surviving fact recalled.
    """
    total = len(fact_groups)
    if total == 0:
        return 0, 0, 1.0
    haystack = normalize_text(text)
    hits = 0
    for group in fact_groups:
        if any(contains_boundary_marker(haystack, variant) for variant in group):
            hits += 1
    return hits, total, round(hits / float(total), 4)


def make_redacted_snippet(text: str, matched_markers: Sequence[str], max_len: int = 160) -> str:
    """Extract a short truncated context snippet centered on the first leaked synthetic marker.

    Note: This truncates surrounding text for concise report output; it does not redact
    or mask arbitrary sensitive strings (use synthetic 0-PII fixtures only).
    """
    cleaned = _SPACE_RE.sub(" ", (text or "").strip())
    if not cleaned:
        return ""
    if not matched_markers:
        return cleaned[:max_len] + ("..." if len(cleaned) > max_len else "")

    low = cleaned.lower()
    idx = -1
    for m in matched_markers:
        pos = low.find(m.lower())
        if pos != -1:
            idx = pos
            break
    if idx == -1:
        return cleaned[:max_len] + ("..." if len(cleaned) > max_len else "")

    start = max(0, idx - 50)
    end = min(len(cleaned), start + max_len)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(cleaned) else ""
    return f"{prefix}{cleaned[start:end]}{suffix}"


# Clearer alias matching actual behavior (context truncation rather than secret redaction)
make_context_snippet = make_redacted_snippet
