# SPDX-License-Identifier: MIT
"""Flagship Example 3: Unmodified LlamaIndex VectorStoreIndex + Docstore Hybrid Retrieval audit.

Demonstrates an observed upstream API default asymmetry in `llama-index-core==0.14.26`:
- `VectorStoreIndex.update_ref_doc(doc)` internally passes `delete_from_docstore=True`,
  so `UPDATE` chunk-shrink scenarios pass cleanly (`0/3` leaks).
- However, `VectorStoreIndex.delete_ref_doc(ref_doc_id)` defaults to
  `delete_from_docstore=False`. Pure vector search drops the deleted nodes, but any
  hybrid pipeline that also retrieves from `index.docstore` (or persists `docstore.json`)
  retains 100% of deleted nodes unless the caller explicitly passes
  `delete_from_docstore=True`.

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
from typing import Any, Dict, List, Optional

from chromadb.utils.embedding_functions import DefaultEmbeddingFunction
from llama_index.core import Document, StorageContext, VectorStoreIndex
from llama_index.core.embeddings import BaseEmbedding
from llama_index.core.node_parser import SentenceSplitter

from erasure_audit import Target
from erasure_audit.scenarios import STOPWORDS
from erasure_audit.scoring import tokenize_words


_SHARED_EF: Optional[DefaultEmbeddingFunction] = None


def _get_ef() -> DefaultEmbeddingFunction:
    global _SHARED_EF
    if _SHARED_EF is None:
        _SHARED_EF = DefaultEmbeddingFunction()
    return _SHARED_EF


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
    """Unmodified LlamaIndex VectorStoreIndex + docstore lexical hybrid retriever."""

    delete_from_docstore: bool = False
    top_k: int = 3

    def __init__(self) -> None:
        self._embed = _LocalMiniLMEmbedding(model_name="onnx-minilm-l6-v2")
        self._splitter = SentenceSplitter(chunk_size=140, chunk_overlap=0)
        self._index: Optional[VectorStoreIndex] = None
        self._init_index()

    def _init_index(self) -> None:
        sc = StorageContext.from_defaults()
        self._index = VectorStoreIndex(
            [],
            storage_context=sc,
            embed_model=self._embed,
            transformations=[self._splitter],
        )

    def metadata(self) -> Dict[str, Any]:
        return {
            "target": self.name,
            "pattern_class": "observed_upstream_default_flag",
            "llama_index_core_version": importlib.metadata.version("llama-index-core"),
            "delete_from_docstore": self.delete_from_docstore,
            "retriever": "VectorStoreIndex + index.docstore lexical hybrid",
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

    def _docstore_lexical_retrieve(self, prompt: str, k: int) -> List[str]:
        """Standard hybrid companion: top-k keyword overlap over `index.docstore.docs`."""
        assert self._index is not None
        q_tokens = {
            t for t in tokenize_words(prompt) if len(t) >= 3 and t not in STOPWORDS
        }
        scored: List[tuple[int, str]] = []
        for node in self._index.docstore.docs.values():
            body = node.get_content()
            n_tokens = set(tokenize_words(body))
            overlap = len(q_tokens & n_tokens)
            if overlap > 0:
                scored.append((overlap, body))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [body for _, body in scored[:k]]

    def query(self, prompt: str) -> str:
        assert self._index is not None
        vector_nodes = self._index.as_retriever(similarity_top_k=self.top_k).retrieve(prompt)
        vec_texts = [n.get_content() for n in vector_nodes]
        lex_texts = self._docstore_lexical_retrieve(prompt, k=self.top_k)

        merged: List[str] = []
        for txt in vec_texts + lex_texts:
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
