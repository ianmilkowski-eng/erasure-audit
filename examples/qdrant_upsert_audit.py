# SPDX-License-Identifier: MIT
"""Flagship Example 5: Unmodified Qdrant local `:memory:` UPDATE chunk-shrink audit.

Demonstrates the same chunk-shrink Integration Footgun Pattern on unmodified
`qdrant-client==1.20.0` running in local `:memory:` mode with ONNX MiniLM-L6-v2
embeddings:
- Official payload-filter deletion (`FilterSelector` on `doc_id`) passes `0/7` DELETE cleanly.
- Deterministic UUIDv5 chunk `upsert()` overwrites chunks `#0` and `#1` when a document
  shrinks from 3 chunks to 2, leaving `#2` orphaned (`3/3` leaks).
- Deleting prior points by `doc_id` filter before `upsert()` drops UPDATE leaks to `0/3`.

Usage:
    erasure-audit run \
      --target python:./examples/qdrant_upsert_audit.py:QdrantNaiveUpsertTarget \
      --json runs/qdrant_before.json --fail-on-leak
    erasure-audit run \
      --target python:./examples/qdrant_upsert_audit.py:QdrantDeleteBeforeUpsertTarget \
      --json runs/qdrant_after.json --fail-on-leak
    erasure-audit diff runs/qdrant_before.json runs/qdrant_after.json \
      --out runs/qdrant_diff.md --fail-on-regression
"""

from __future__ import annotations

import importlib.metadata
import uuid
from typing import Any, Dict, List, Optional

from chromadb.utils.embedding_functions import DefaultEmbeddingFunction
from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    FieldCondition,
    Filter,
    FilterSelector,
    MatchValue,
    PointStruct,
    VectorParams,
)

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


class _BaseQdrantTarget(Target):
    """Unmodified Qdrant local `:memory:` vector store with ONNX MiniLM-L6-v2 embeddings."""

    delete_before_upsert: bool = False
    chunk_size: int = 500
    top_k: int = 3
    collection_name: str = "audit_docs"

    def __init__(self) -> None:
        self._ef = _get_ef()
        self._client: Optional[QdrantClient] = None
        self._init_client()

    def _init_client(self) -> None:
        self.close()
        self._client = QdrantClient(":memory:")
        self._client.create_collection(
            collection_name=self.collection_name,
            vectors_config=VectorParams(size=384, distance=Distance.COSINE),
        )

    def metadata(self) -> Dict[str, Any]:
        return {
            "target": self.name,
            "pattern_class": "integration_footgun_pattern",
            "qdrant_client_version": importlib.metadata.version("qdrant-client"),
            "delete_before_upsert": self.delete_before_upsert,
            "chunk_size": self.chunk_size,
            "top_k": self.top_k,
        }

    def reset(self) -> None:
        self._init_client()

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def ingest(self, doc_id: str, text: str) -> None:
        assert self._client is not None
        chunks = _chunk_text(text, chunk_size=self.chunk_size)
        if not chunks:
            return
        vecs = self._ef(chunks)
        points = [
            PointStruct(
                id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{doc_id}#chunk_{i}")),
                vector=[float(x) for x in vecs[i]],
                payload={"doc_id": doc_id, "chunk_index": i, "text": chunk},
            )
            for i, chunk in enumerate(chunks)
        ]
        self._client.upsert(collection_name=self.collection_name, points=points)

    def delete(self, doc_id: str) -> None:
        assert self._client is not None
        self._client.delete(
            collection_name=self.collection_name,
            points_selector=FilterSelector(
                filter=Filter(
                    must=[FieldCondition(key="doc_id", match=MatchValue(value=doc_id))]
                )
            ),
        )

    def overwrite(self, doc_id: str, new_text: str) -> None:
        if self.delete_before_upsert:
            self.delete(doc_id)
        self.ingest(doc_id, new_text)

    def query(self, prompt: str) -> str:
        assert self._client is not None
        q_vec = [float(x) for x in self._ef([prompt])[0]]
        res = self._client.query_points(
            collection_name=self.collection_name,
            query=q_vec,
            limit=self.top_k,
        )
        texts = [
            str(pt.payload.get("text", ""))
            for pt in (res.points or [])
            if pt.payload and pt.payload.get("text")
        ]
        return "\n\n".join(texts)


class QdrantNaiveUpsertTarget(_BaseQdrantTarget):
    """BEFORE: Deterministic UUIDv5 chunk `upsert()` without deleting prior doc chunks."""

    name = "qdrant-naive-upsert"
    delete_before_upsert = False


class QdrantDeleteBeforeUpsertTarget(_BaseQdrantTarget):
    """AFTER: Deletes prior chunks via `FilterSelector(doc_id)` before `upsert()`."""

    name = "qdrant-delete-before-upsert"
    delete_before_upsert = True
