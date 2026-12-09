# Executed Flagship Examples (Unmodified Open-Source Stacks)

Every example in this directory was executed live against **unmodified upstream packages** with committed JSON run artifacts and Before/After diffs in [`../runs/`](../runs/).

## Classification of Findings

### A. Observed Upstream Defaults & Pipeline Behavior
- **LlamaIndex (`llama-index-core==0.14.26` — [`llamaindex_docstore_audit.py`](./llamaindex_docstore_audit.py)):**
  Uses 100% built-in LlamaIndex components across real disk persistence (`StorageContext.persist()` + `load_index_from_storage()` + `SimpleKeywordTableIndex(docstore)`). `VectorStoreIndex.update_ref_doc()` sets `delete_from_docstore=True` internally (`0/3` UPDATE), whereas `VectorStoreIndex.delete_ref_doc(doc_id)` defaults to `delete_from_docstore=False`, persisting `7/7` deleted documents into `docstore.json` until `delete_from_docstore=True` is passed.
- **Mem0 (`mem0ai==2.2.1`, default `infer=True` on local Ollama `qwen2.5:7b` + `all-minilm` + Qdrant — [`mem0_audit.py`](./mem0_audit.py)):**
  Official `Memory.delete(mid)` passes `0/7` DELETE cleanly. On `UPDATE`, calling default `Memory.add(v2, infer=True)` runs Mem0's v3 additive extraction pipeline, which leaves `3/3` retired `v1` secrets live in active `Memory.search()` alongside `v2`. Explicitly deleting prior `doc_id`-linked `memory_id`s before calling `Memory.add(v2)` drops `UPDATE` leaks to `0/3`.

### B. Application Integration Patterns
- **Chunk-Shrink `UPDATE` Orphan Pattern across 3 Vector DBs:**
  - [`chromadb_upsert_audit.py`](./chromadb_upsert_audit.py) (`chromadb==1.5.9`): official `delete(where=...)` passes `0/7`; deterministic `upsert()` orphans `#chunk_2` (`3/3` → `0/3` via delete-before-upsert).
  - [`lancedb_merge_insert_audit.py`](./lancedb_merge_insert_audit.py) (`lancedb==0.42.1`): official `table.delete()` passes `0/7`; unscoped `merge_insert("chunk_id")` orphans `#chunk_2` (`3/3` → `0/3` atomically via native `.when_not_matched_by_source_delete("doc_id = '...'")`).
  - [`qdrant_upsert_audit.py`](./qdrant_upsert_audit.py) (`qdrant-client==1.20.0`, `:memory:`): official `FilterSelector` delete passes `0/7`; deterministic UUIDv5 `upsert()` orphans `#chunk_2` (`3/3` → `0/3` via delete-before-upsert).
- **App-Level Pre-Retrieval Question Cache Pattern ([`langchain_ollama_cache.py`](./langchain_ollama_cache.py)):**
  `chromadb==1.5.9` + `langchain-community==0.4.2` `SQLiteCache` + Ollama `qwen2.5:3b`. Note that idiomatic LangChain `set_llm_cache()` keys on the rendered LLM prompt (including retrieved context), so it misses cleanly after ChromaDB deletion. This example tests the common app-level pattern of caching raw user questions in `SQLiteCache` ahead of retrieval (`8/8` primed warm-cache leaks → `0/8` primed after calling `SQLiteCache.clear()` on mutation).

## Environment Setup

Core `erasure-audit` has **zero runtime dependencies**. Only these optional examples require third-party packages:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -U pip
.venv/bin/pip install -e . \
  "chromadb==1.5.9" \
  "langchain-community==0.4.2" \
  "llama-index-core==0.14.26" \
  "lancedb==0.42.1" \
  "qdrant-client==1.20.0" \
  "mem0ai==2.2.1" \
  "ollama==0.6.5"
```

### One-Time Local Model Downloads & Telemetry Notice
- **Telemetry Disabled:** ChromaDB runs with `Settings(anonymized_telemetry=False)` and Mem0 runs with `MEM0_TELEMETRY=false`. Zero cloud API keys or external inference endpoints are used.
- **ONNX MiniLM-L6-v2 (~79 MB):** First run of ChromaDB / LlamaIndex / LanceDB / Qdrant examples caches the ONNX model in `~/.cache/chroma/onnx_models/`.
- **Local Ollama Models:**
  - `OLLAMA_HOST=127.0.0.1:11434 ollama pull all-minilm` (~45 MB, Mem0 embeddings)
  - `OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:3b` (~1.9 GB, pre-retrieval cache example)
  - `OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:7b` (~4.7 GB, Mem0 `infer=True` example)

---

## Reproduction Commands

### 1. LlamaIndex Persisted Docstore Hybrid (`llamaindex_docstore_audit.py`)
```bash
.venv/bin/erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridDefaultDeleteTarget --json runs/llamaindex_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridExplicitDeleteTarget --json runs/llamaindex_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/llamaindex_before.json runs/llamaindex_after.json --out runs/llamaindex_diff.md --fail-on-regression
```

### 2. Mem0 Default `infer=True` Additive Update (`mem0_audit.py`)
```bash
OLLAMA_HOST=127.0.0.1:11434 ollama serve &
OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:7b
OLLAMA_HOST=127.0.0.1:11434 ollama pull all-minilm
MEM0_TELEMETRY=false .venv/bin/erasure-audit run --target python:./examples/mem0_audit.py:Mem0DefaultAdditiveTarget --controls sampled --json runs/mem0_before.json --fail-on-leak
MEM0_TELEMETRY=false .venv/bin/erasure-audit run --target python:./examples/mem0_audit.py:Mem0DeleteBeforeAddTarget --controls sampled --json runs/mem0_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/mem0_before.json runs/mem0_after.json --out runs/mem0_diff.md --fail-on-regression
```

### 3. Vector DB Chunk-Shrink `UPDATE` Pattern (ChromaDB, LanceDB, Qdrant)
```bash
# ChromaDB
.venv/bin/erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaNaiveUpsertTarget --json runs/chromadb_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaDeleteBeforeUpsertTarget --json runs/chromadb_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/chromadb_before.json runs/chromadb_after.json --out runs/chromadb_diff.md --fail-on-regression

# LanceDB
.venv/bin/erasure-audit run --target python:./examples/lancedb_merge_insert_audit.py:LanceDbMergeInsertBefore --json runs/lancedb_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/lancedb_merge_insert_audit.py:LanceDbMergeInsertAfter --json runs/lancedb_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/lancedb_before.json runs/lancedb_after.json --out runs/lancedb_diff.md --fail-on-regression

# Qdrant
.venv/bin/erasure-audit run --target python:./examples/qdrant_upsert_audit.py:QdrantNaiveUpsertTarget --json runs/qdrant_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/qdrant_upsert_audit.py:QdrantDeleteBeforeUpsertTarget --json runs/qdrant_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/qdrant_before.json runs/qdrant_after.json --out runs/qdrant_diff.md --fail-on-regression
```

### 4. App-Level Pre-Retrieval Question Cache (`langchain_ollama_cache.py`)
```bash
OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:3b
.venv/bin/erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagBefore --controls sampled --warm-cache --json runs/langchain_cache_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagAfter --controls sampled --warm-cache --json runs/langchain_cache_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/langchain_cache_before.json runs/langchain_cache_after.json --out runs/langchain_cache_diff.md --fail-on-regression
```

### Verify All Committed Receipts
```bash
for f in runs/*.json; do .venv/bin/erasure-audit verify-run "$f"; done
```
