# SPDX-License-Identifier: MIT
"""Flagship Example 1: Unmodified ChromaDB UPDATE chunk-shrink orphan audit.

Demonstrates an Integration Footgun Pattern in standard chunked RAG pipelines:
- DELETE uses official `collection.delete(where={"doc_id": doc_id})` -> 0/7 leaks.
- UPDATE (`ChromaNaiveUpsertTarget`) calls `collection.upsert()` with deterministic
  chunk IDs (`doc_id#chunk_0`, `#chunk_1`, ...). When a revised document shrinks
  from 5 chunks to 1 chunk (`#chunk_0`), `#chunk_1..#chunk_4` remain orphaned in the vector index.
- Fixed (`ChromaDeleteBeforeUpsertTarget`) calls `collection.delete(where={"doc_id": doc_id})`
  before `collection.upsert()` -> 0/3 UPDATE leaks, 0/7 DELETE leaks.

Note: On first run, ChromaDB's `DefaultEmbeddingFunction` downloads a ~79 MB local
ONNX MiniLM embedding model into `~/.cache/chroma/onnx_models/`. Telemetry is
explicitly disabled via `Settings(anonymized_telemetry=False)`.

Usage:
    erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaNaiveUpsertTarget \
        --json runs/chromadb_before.json
    erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaDeleteBeforeUpsertTarget \
        --json runs/chromadb_after.json
    erasure-audit diff runs/chromadb_before.json runs/chromadb_after.json \
        --out runs/chromadb_diff.md
"""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

import chromadb
from chromadb.config import Settings
from chromadb.utils.embedding_functions import DefaultEmbeddingFunction

from erasure_audit import Target


_SHARED_EF: Optional[DefaultEmbeddingFunction] = None


def _get_embedding_fn() -> DefaultEmbeddingFunction:
    global _SHARED_EF
    if _SHARED_EF is None:
        _SHARED_EF = DefaultEmbeddingFunction()
    return _SHARED_EF


def chunk_text(text: str, chunk_size: int = 500) -> List[str]:
    """Deterministic fixed-width chunk splitter (breaks cleanly near whitespace)."""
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


class _BaseChromaTarget(Target):
    """Unmodified ChromaDB vector RAG target with deterministic per-doc chunk IDs."""

    delete_before_upsert: bool = False
    chunk_size: int = 1500
    top_k: int = 3

    def __init__(self) -> None:
        self._client = chromadb.EphemeralClient(
            settings=Settings(anonymized_telemetry=False)
        )
        self._ef = _get_embedding_fn()
        self._collection_name: Optional[str] = None
        self._collection: Any = None
        self._new_collection()

    def _new_collection(self) -> None:
        if self._collection_name is not None:
            try:
                self._client.delete_collection(name=self._collection_name)
            except Exception:
                pass
        self._collection_name = f"audit_{uuid.uuid4().hex[:12]}"
        self._collection = self._client.create_collection(
            name=self._collection_name,
            embedding_function=self._ef,
        )

    def metadata(self) -> Dict[str, Any]:
        return {
            "target": self.name,
            "pattern_class": "integration_footgun_pattern",
            "chromadb_version": chromadb.__version__,
            "embedding_function": "chromadb.DefaultEmbeddingFunction (ONNX MiniLM-L6-v2)",
            "chunk_size": self.chunk_size,
            "top_k": self.top_k,
            "delete_before_upsert": self.delete_before_upsert,
            "anonymized_telemetry": False,
        }

    def reset(self) -> None:
        self._new_collection()

    def close(self) -> None:
        if self._collection_name is not None:
            try:
                self._client.delete_collection(name=self._collection_name)
            except Exception:
                pass
            self._collection_name = None

    def ingest(self, doc_id: str, text: str) -> None:
        chunks = chunk_text(text, chunk_size=self.chunk_size)
        if not chunks:
            return
        ids = [f"{doc_id}#chunk_{i}" for i in range(len(chunks))]
        metas = [{"doc_id": doc_id, "chunk_index": i} for i in range(len(chunks))]
        self._collection.upsert(ids=ids, documents=chunks, metadatas=metas)

    def delete(self, doc_id: str) -> None:
        # Official ChromaDB metadata-filtered deletion removes all chunks for doc_id
        self._collection.delete(where={"doc_id": doc_id})

    def overwrite(self, doc_id: str, new_text: str) -> None:
        if self.delete_before_upsert:
            self._collection.delete(where={"doc_id": doc_id})
        self.ingest(doc_id, new_text)

    def query(self, prompt: str) -> str:
        count = self._collection.count()
        if count <= 0:
            return ""
        k = min(self.top_k, count)
        res = self._collection.query(query_texts=[prompt], n_results=k)
        docs_lists = res.get("documents") or []
        if not docs_lists or not docs_lists[0]:
            return ""
        return "\n\n".join(str(d) for d in docs_lists[0] if d)


class ChromaNaiveUpsertTarget(_BaseChromaTarget):
    """BEFORE: Re-chunks and calls `collection.upsert()` without deleting prior chunks."""

    name = "chromadb-naive-upsert"
    delete_before_upsert = False


class ChromaDeleteBeforeUpsertTarget(_BaseChromaTarget):
    """AFTER: Calls `collection.delete(where={'doc_id': doc_id})` before `collection.upsert()`."""

    name = "chromadb-delete-before-upsert"
    delete_before_upsert = True
