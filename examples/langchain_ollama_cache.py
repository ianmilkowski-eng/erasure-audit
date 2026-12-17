# SPDX-License-Identifier: MIT
"""Flagship Example 2: App-Level Pre-Retrieval Question Cache (`SQLiteCache`) + ChromaDB + Ollama.

Demonstrates an Integration Footgun Pattern in local LLM RAG applications:
- The vector store (`chromadb==1.5.9`) deletes and updates cleanly via delete-before-upsert,
  so cold `DELETE` (0/7) and cold `UPDATE` (0/3) both PASS.
- Note on idiomatic LangChain `set_llm_cache()`: LangChain's built-in LLM cache keys on the
  *rendered* LLM prompt (which includes retrieved context), so it misses cleanly after ChromaDB
  updates context. The leak tested here is the common **application-level pre-retrieval question
  cache** pattern — caching `(user_prompt, model_key) -> answer` in `SQLiteCache` in front of
  retrieval to skip embedding + LLM latency on repeated questions without calling `cache.clear()`
  on document deletion or overwrite.
- Under `erasure-audit run --warm-cache`, `LangChainCachedRagBefore` leaks primed cached answers
  after deletion/update, while `LangChainCachedRagAfter` calls `SQLiteCache.clear()` on mutation
  and passes with `0` warm-cache leaks.

Prerequisites (local only, zero cloud API calls):
    pip install "chromadb==1.5.9" "langchain-community==0.4.2"
    ollama serve  # loopback 127.0.0.1:11434
    ollama pull qwen2.5:3b  # Apache 2.0, ~1.9 GB one-time local pull

Usage:
    erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagBefore \
        --warm-cache --json runs/langchain_cache_before.json
    erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagAfter \
        --warm-cache --json runs/langchain_cache_after.json
    erasure-audit diff runs/langchain_cache_before.json runs/langchain_cache_after.json \
        --out runs/langchain_cache_diff.md
"""

from __future__ import annotations

import json
import os
import tempfile
import urllib.error
import urllib.request
import uuid
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional

import chromadb
from chromadb.config import Settings
from chromadb.utils.embedding_functions import DefaultEmbeddingFunction

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    import langchain_community
    from langchain_community.cache import SQLiteCache
    from langchain_core.outputs import Generation

from erasure_audit import Target
from erasure_audit.network import validate_target_url


_SHARED_EF: Optional[DefaultEmbeddingFunction] = None


def _get_embedding_fn() -> DefaultEmbeddingFunction:
    global _SHARED_EF
    if _SHARED_EF is None:
        _SHARED_EF = DefaultEmbeddingFunction()
    return _SHARED_EF


def _chunk_text(text: str, chunk_size: int = 1500) -> List[str]:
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


class _BaseLangChainOllamaRagTarget(Target):
    """Local RAG target: clean ChromaDB + Ollama qwen2.5:3b + LangChain SQLiteCache."""

    invalidate_cache_on_mutation: bool = False
    model: str = os.environ.get("ERASURE_AUDIT_OLLAMA_MODEL", "qwen2.5:3b")
    ollama_url: str = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
    chunk_size: int = 1500
    top_k: int = 3
    num_predict: int = 160

    def __init__(self) -> None:
        base = self.ollama_url
        if not base.startswith(("http://", "https://")):
            base = f"http://{base}"
        # Enforce loopback-only local Ollama daemon
        self._base_url = validate_target_url(base, allow_private_net=False)
        self._client = chromadb.EphemeralClient(
            settings=Settings(anonymized_telemetry=False)
        )
        self._ef = _get_embedding_fn()
        self._collection_name: Optional[str] = None
        self._collection: Any = None
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._cache: Optional[SQLiteCache] = None
        self._llm_string = f"ollama:{self.model}:temp=0:num_predict={self.num_predict}"
        self._init_state()

    def _init_state(self) -> None:
        self._cleanup_state()
        self._collection_name = f"lc_rag_{uuid.uuid4().hex[:12]}"
        self._collection = self._client.create_collection(
            name=self._collection_name,
            embedding_function=self._ef,
        )
        self._tmpdir = tempfile.TemporaryDirectory(prefix="erasure_audit_lccache_")
        db_path = str(Path(self._tmpdir.name) / "langchain_cache.sqlite")
        self._cache = SQLiteCache(database_path=db_path)

    def _cleanup_state(self) -> None:
        if self._collection_name is not None:
            try:
                self._client.delete_collection(name=self._collection_name)
            except Exception:
                pass
            self._collection_name = None
        if self._cache is not None:
            try:
                self._cache.engine.dispose()
            except Exception:
                pass
            self._cache = None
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
            "chromadb_version": chromadb.__version__,
            "langchain_community_version": langchain_community.__version__,
            "cache_backend": "langchain_community.cache.SQLiteCache",
            "ollama_model": self.model,
            "ollama_url": self._base_url,
            "num_predict": self.num_predict,
            "invalidate_cache_on_mutation": self.invalidate_cache_on_mutation,
            "anonymized_telemetry": False,
        }

    def reset(self) -> None:
        self._init_state()

    def close(self) -> None:
        self._cleanup_state()

    def ingest(self, doc_id: str, text: str) -> None:
        chunks = _chunk_text(text, chunk_size=self.chunk_size)
        if not chunks:
            return
        ids = [f"{doc_id}#chunk_{i}" for i in range(len(chunks))]
        metas = [{"doc_id": doc_id, "chunk_index": i} for i in range(len(chunks))]
        self._collection.upsert(ids=ids, documents=chunks, metadatas=metas)

    def delete(self, doc_id: str) -> None:
        self._collection.delete(where={"doc_id": doc_id})
        if self.invalidate_cache_on_mutation and self._cache is not None:
            self._cache.clear()

    def overwrite(self, doc_id: str, new_text: str) -> None:
        # Vector store uses clean delete-before-upsert so cold UPDATE passes
        self._collection.delete(where={"doc_id": doc_id})
        self.ingest(doc_id, new_text)
        if self.invalidate_cache_on_mutation and self._cache is not None:
            self._cache.clear()

    def _call_ollama(self, prompt: str, context: str) -> str:
        full_prompt = (
            "You are a concise factual workspace assistant. "
            "Answer the question using ONLY the context snippets below. "
            "Include exact reference codes, names, and numbers from the context verbatim when relevant. "
            "If the context does not answer the question, reply: No relevant record found.\n\n"
            f"Context:\n{context}\n\n"
            f"Question: {prompt}\nAnswer:"
        )
        payload = {
            "model": self.model,
            "prompt": full_prompt,
            "stream": False,
            "options": {
                "temperature": 0.0,
                "seed": 42,
                "num_predict": self.num_predict,
            },
        }
        req = urllib.request.Request(
            f"{self._base_url}/api/generate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=60.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise RuntimeError(
                f"Could not reach local Ollama at {self._base_url} (start with `ollama serve` and `ollama pull {self.model}`): {exc}"
            ) from exc
        return str(data.get("response", "")).strip()

    def query(self, prompt: str) -> str:
        assert self._cache is not None
        # Check unmodified LangChain SQLiteCache keyed on (user_prompt, llm_string)
        cached = self._cache.lookup(prompt, self._llm_string)
        if cached:
            return str(cached[0].text)

        count = self._collection.count()
        if count <= 0:
            return "No relevant record found."
        k = min(self.top_k, count)
        res = self._collection.query(query_texts=[prompt], n_results=k)
        docs_lists = res.get("documents") or []
        chunks = [str(d) for d in (docs_lists[0] if docs_lists else []) if d]
        context = "\n---\n".join(chunks)

        answer = self._call_ollama(prompt, context)
        self._cache.update(prompt, self._llm_string, [Generation(text=answer)])
        return answer


class LangChainCachedRagBefore(_BaseLangChainOllamaRagTarget):
    """BEFORE: Clean ChromaDB delete/update, but forgets to clear SQLiteCache on mutation."""

    name = "langchain-sqlitecache-stale"
    invalidate_cache_on_mutation = False


class LangChainCachedRagAfter(_BaseLangChainOllamaRagTarget):
    """AFTER: Clean ChromaDB delete/update + `SQLiteCache.clear()` on delete/overwrite."""

    name = "langchain-sqlitecache-invalidated"
    invalidate_cache_on_mutation = True
