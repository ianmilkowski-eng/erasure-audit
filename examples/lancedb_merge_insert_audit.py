# SPDX-License-Identifier: MIT
"""Flagship Example 4: Unmodified LanceDB `merge_insert` UPDATE chunk-shrink audit.

Demonstrates an Integration Footgun Pattern using unmodified `lancedb==0.42.1`:
- Official `table.delete("doc_id = '...'")` passes `0/7` DELETE scenarios cleanly.
- Standard upsert via `table.merge_insert("chunk_id").when_matched_update_all().when_not_matched_insert_all()`
  updates chunks `#0` and `#1` on a shrinking document update, leaving `#2` orphaned (`3/3` leaks).
- Adding LanceDB's built-in scoped clause `.when_not_matched_by_source_delete(f"doc_id = '{doc_id}'")`
  removes orphaned chunks atomically during the same `merge_insert` (`0/3` leaks).

Usage:
    erasure-audit run \
      --target python:./examples/lancedb_merge_insert_audit.py:LanceDbMergeInsertBefore \
      --json runs/lancedb_before.json --fail-on-leak
    erasure-audit run \
      --target python:./examples/lancedb_merge_insert_audit.py:LanceDbMergeInsertAfter \
      --json runs/lancedb_after.json --fail-on-leak
    erasure-audit diff runs/lancedb_before.json runs/lancedb_after.json \
      --out runs/lancedb_diff.md --fail-on-regression
"""

from __future__ import annotations

import tempfile
from typing import Any, Dict, List, Optional

import lancedb
import pyarrow as pa
from chromadb.utils.embedding_functions import DefaultEmbeddingFunction

from erasure_audit import Target


_SHARED_EF: Optional[DefaultEmbeddingFunction] = None


def _get_ef() -> DefaultEmbeddingFunction:
    global _SHARED_EF
    if _SHARED_EF is None:
        _SHARED_EF = DefaultEmbeddingFunction()
    return _SHARED_EF


def _chunk_text(text: str, chunk_size: int = 500) -> List[str]:
    cleaned = text.strip()
    if not cleaned:
        return []
    chunks: List[str] = []
    start = 0
    n = len(cleaned)
    while start < n:
        end = min(n, start + chunk_size)
        if end < n:
            split_at = cleaned.rfind(" ", start + int(chunk_size * 0.7), end)
            if split_at != -1:
                end = split_at
        piece = cleaned[start:end].strip()
        if piece:
            chunks.append(piece)
        start = end
        while start < n and cleaned[start].isspace():
            start += 1
    return chunks


def _escape_sql_literal(value: str) -> str:
    return value.replace("'", "''")


class _BaseLanceDbTarget(Target):
    """Unmodified embedded LanceDB vector store using ONNX MiniLM-L6-v2 embeddings."""

    prune_unmatched_source: bool = False
    chunk_size: int = 500
    top_k: int = 3

    def __init__(self) -> None:
        self._ef = _get_ef()
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._db: Any = None
        self._table: Any = None
        self._init_store()

    def _init_store(self) -> None:
        self._cleanup()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="erasure_audit_lancedb_")
        self._db = lancedb.connect(self._tmpdir.name)
        schema = pa.schema([
            pa.field("chunk_id", pa.string()),
            pa.field("doc_id", pa.string()),
            pa.field("text", pa.string()),
            pa.field("vector", pa.list_(pa.float32(), 384)),
        ])
        self._table = self._db.create_table("docs", schema=schema, mode="overwrite")

    def _cleanup(self) -> None:
        self._table = None
        self._db = None
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None

    def metadata(self) -> Dict[str, Any]:
        return {
            "target": self.name,
            "pattern_class": "integration_footgun_pattern",
            "lancedb_version": lancedb.__version__,
            "prune_unmatched_source": self.prune_unmatched_source,
            "chunk_size": self.chunk_size,
            "top_k": self.top_k,
        }

    def reset(self) -> None:
        self._init_store()

    def close(self) -> None:
        self._cleanup()

    def _build_rows(self, doc_id: str, text: str) -> List[Dict[str, Any]]:
        chunks = _chunk_text(text, chunk_size=self.chunk_size)
        if not chunks:
            return []
        vecs = self._ef(chunks)
        return [
            {
                "chunk_id": f"{doc_id}#chunk_{i}",
                "doc_id": doc_id,
                "text": chunk,
                "vector": [float(x) for x in vecs[i]],
            }
            for i, chunk in enumerate(chunks)
        ]

    def ingest(self, doc_id: str, text: str) -> None:
        assert self._table is not None
        rows = self._build_rows(doc_id, text)
        if rows:
            self._table.add(rows)

    def delete(self, doc_id: str) -> None:
        assert self._table is not None
        safe = _escape_sql_literal(doc_id)
        self._table.delete(f"doc_id = '{safe}'")

    def overwrite(self, doc_id: str, new_text: str) -> None:
        assert self._table is not None
        rows = self._build_rows(doc_id, new_text)
        safe = _escape_sql_literal(doc_id)
        if not rows:
            self._table.delete(f"doc_id = '{safe}'")
            return
        builder = (
            self._table.merge_insert("chunk_id")
            .when_matched_update_all()
            .when_not_matched_insert_all()
        )
        if self.prune_unmatched_source:
            builder = builder.when_not_matched_by_source_delete(f"doc_id = '{safe}'")
        builder.execute(rows)

    def query(self, prompt: str) -> str:
        assert self._table is not None
        if self._table.count_rows() <= 0:
            return ""
        q_vec = [float(x) for x in self._ef([prompt])[0]]
        rows = self._table.search(q_vec).limit(self.top_k).to_list()
        return "\n\n".join(str(r["text"]) for r in rows if r.get("text"))


class LanceDbMergeInsertBefore(_BaseLanceDbTarget):
    """BEFORE: Standard `merge_insert` upsert without `when_not_matched_by_source_delete`."""

    name = "lancedb-merge-insert-unscoped"
    prune_unmatched_source = False


class LanceDbMergeInsertAfter(_BaseLanceDbTarget):
    """AFTER: Atomic `merge_insert` with `.when_not_matched_by_source_delete(\"doc_id = ...\")`."""

    name = "lancedb-merge-insert-scoped"
    prune_unmatched_source = True
