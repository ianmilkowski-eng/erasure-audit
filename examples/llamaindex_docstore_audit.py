# SPDX-License-Identifier: MIT
"""Flagship Example 3: Unmodified LlamaIndex `StorageContext.persist()` + Hybrid Retriever audit.

Demonstrates an observed upstream API default asymmetry in `llama-index-core==0.14.26`
using 100% built-in LlamaIndex components across disk persistence and reload:
- `VectorStoreIndex.update_ref_doc(doc)` internally passes `delete_from_docstore=True`,
  so `UPDATE` chunk-shrink scenarios pass cleanly (`0/3` leaks).
- However, `VectorStoreIndex.delete_ref_doc(ref_doc_id)` defaults to
  `delete_from_docstore=False`. Pure vector retrieval drops the deleted nodes, yet
  `storage_context.persist()` still serializes 100% of deleted nodes into `docstore.json`.
  After reloading from disk (`load_index_from_storage`) and building LlamaIndex's built-in
  `SimpleKeywordTableIndex` over the persisted `docstore` for hybrid retrieval, all 7
  deleted documents resurface until the caller explicitly passes `delete_from_docstore=True`.

Usage:
    erasure-audit run \
      --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridDefaultDeleteTarget \
      --json runs/llamaindex_before.json --fail-on-leak
    erasure-audit run \
      --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridExplicitDeleteTarget \
      --json runs/llamaindex_after.json --fail-on-leak
    erasure-audit diff runs/llamaindex_before.json runs/llamaindex_after.json \
      --out runs/llamaindex_diff.md --fail-on-regression
"""

from __future__ import annotations

import importlib.metadata
import tempfile
from typing import Any, Dict, List, Optional

from _local_embedder import LocalMiniLMEmbedder, get_local_embedder
from llama_index.core import (
    Document,
    Settings as LlamaSettings,
    SimpleKeywordTableIndex,
    StorageContext,
    VectorStoreIndex,
    load_index_from_storage,
)
from llama_index.core.embeddings import BaseEmbedding
from llama_index.core.node_parser import SentenceSplitter

LlamaSettings.llm = None

from erasure_audit import Target


def _get_ef() -> LocalMiniLMEmbedder:
    return get_local_embedder()


class _LocalMiniLMEmbedding(BaseEmbedding):
    """Local ONNX MiniLM-L6-v2 embedding adapter for LlamaIndex (zero cloud API calls)."""

    def _get_query_embedding(self, query: str) -> List[float]:
        return [float(x) for x in _get_ef()([query])[0]]

    def _get_text_embedding(self, text: str) -> List[float]:
        return [float(x) for x in _get_ef()([text])[0]]

    async def _aget_query_embedding(self, query: str) -> List[float]:
        return self._get_query_embedding(query)

    async def _aget_text_embedding(self, text: str) -> List[float]:
        return self._get_text_embedding(text)


class _BaseLlamaIndexHybridTarget(Target):
    """Unmodified LlamaIndex VectorStoreIndex + persisted docstore SimpleKeywordTableIndex."""

    delete_from_docstore: bool = False
    use_keyword_hybrid: bool = True
    enable_storage_scan: bool = False
    top_k: int = 3

    def __init__(self) -> None:
        self._embed = _LocalMiniLMEmbedding(model_name="onnx-minilm-l6-v2")
        self._splitter = SentenceSplitter()  # unmodified LlamaIndex default (chunk_size=1024, chunk_overlap=200)
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._index: Optional[VectorStoreIndex] = None
        self._kw_index: Optional[SimpleKeywordTableIndex] = None
        self._init_index()

    def _init_index(self) -> None:
        self.close()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="erasure_audit_llamaindex_")
        sc = StorageContext.from_defaults()
        self._index = VectorStoreIndex(
            [],
            storage_context=sc,
            embed_model=self._embed,
            transformations=[self._splitter],
        )
        self._kw_index = None

    def close(self) -> None:
        self._index = None
        self._kw_index = None
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None

    @property
    def storage_paths_supported(self) -> bool:
        return self.enable_storage_scan

    def storage_paths(self) -> tuple[str, ...]:
        if self.enable_storage_scan and self._tmpdir is not None:
            return (self._tmpdir.name,)
        return ()

    def metadata(self) -> Dict[str, Any]:
        retriever_desc = (
            "persisted VectorStoreIndex + built-in SimpleKeywordTableIndex(docstore)"
            if self.use_keyword_hybrid
            else "persisted pure VectorStoreIndex only (no keyword index)"
        )
        return {
            "target": self.name,
            "pattern_class": "observed_upstream_default_flag",
            "llama_index_core_version": importlib.metadata.version("llama-index-core"),
            "delete_from_docstore": self.delete_from_docstore,
            "use_keyword_hybrid": self.use_keyword_hybrid,
            "retriever": retriever_desc,
            "splitter": "SentenceSplitter() default (chunk_size=1024, chunk_overlap=200)",
            "top_k": self.top_k,
        }

    def reset(self) -> None:
        self._init_index()

    def ingest(self, doc_id: str, text: str) -> None:
        assert self._index is not None
        self._index.insert(Document(text=text, id_=doc_id))

    def delete(self, doc_id: str) -> None:
        assert self._index is not None
        if self.delete_from_docstore:
            self._index.delete_ref_doc(doc_id, delete_from_docstore=True)
        else:
            # Official upstream default signature: delete_from_docstore defaults to False
            self._index.delete_ref_doc(doc_id)

    def overwrite(self, doc_id: str, new_text: str) -> None:
        assert self._index is not None
        # Official LlamaIndex update API (internally passes delete_from_docstore=True)
        self._index.update_ref_doc(Document(text=new_text, id_=doc_id))

    def sync(self) -> None:
        """Persist StorageContext to disk (`docstore.json`) and reload both retrievers."""
        assert self._index is not None and self._tmpdir is not None
        persist_dir = self._tmpdir.name
        self._index.storage_context.persist(persist_dir=persist_dir)
        reloaded_sc = StorageContext.from_defaults(persist_dir=persist_dir)
        reloaded = load_index_from_storage(reloaded_sc, embed_model=self._embed)
        assert isinstance(reloaded, VectorStoreIndex)
        self._index = reloaded
        if self.use_keyword_hybrid:
            nodes = list(self._index.docstore.docs.values())
            self._kw_index = SimpleKeywordTableIndex(nodes) if nodes else None
        else:
            self._kw_index = None

    def query(self, prompt: str) -> str:
        assert self._index is not None
        vector_nodes = self._index.as_retriever(similarity_top_k=self.top_k).retrieve(prompt)
        vec_texts = [n.get_content() for n in vector_nodes]

        kw_texts: List[str] = []
        if self._kw_index is not None:
            kw_nodes = self._kw_index.as_retriever(num_chunks_per_query=self.top_k).retrieve(prompt)
            kw_texts = [n.get_content() for n in kw_nodes]

        merged: List[str] = []
        for txt in vec_texts + kw_texts:
            if txt and txt not in merged:
                merged.append(txt)
        return "\n\n".join(merged[: self.top_k * 2])


class LlamaIndexHybridDefaultDeleteTarget(_BaseLlamaIndexHybridTarget):
    """BEFORE: Uses LlamaIndex's default `index.delete_ref_doc(doc_id)` (`delete_from_docstore=False`)."""

    name = "llamaindex-default-delete-hybrid"
    delete_from_docstore = False


class LlamaIndexHybridExplicitDeleteTarget(_BaseLlamaIndexHybridTarget):
    """AFTER: Passes `index.delete_ref_doc(doc_id, delete_from_docstore=True)`."""

    name = "llamaindex-explicit-docstore-delete"
    delete_from_docstore = True


class LlamaIndexVectorOnlyDefaultDeleteTarget(_BaseLlamaIndexHybridTarget):
    """BEFORE (Pure Vector + `--check-storage`): Active vector search passes 0/7, yet `docstore.json` retains 7/7 deleted docs verbatim on disk."""

    name = "llamaindex-vector-only-default-delete"
    delete_from_docstore = False
    use_keyword_hybrid = False
    enable_storage_scan = True


class LlamaIndexVectorOnlyExplicitDeleteTarget(_BaseLlamaIndexHybridTarget):
    """AFTER (Pure Vector + `--check-storage`): `delete_from_docstore=True` clears both active search and `docstore.json` on disk."""

    name = "llamaindex-vector-only-explicit-docstore-delete"
    delete_from_docstore = True
    use_keyword_hybrid = False
    enable_storage_scan = True
