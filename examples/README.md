# Executed Flagship Examples (6 Unmodified Open-Source Stacks)

Every example in this directory was executed live against **unmodified upstream packages** with committed, SHA-256-verifiable JSON run artifacts and Before/After diffs in [`../runs/`](../runs/).

Each example explicitly separates **Observed Upstream Defaults / Retention Behavior** from **Integration Footgun Patterns** in application glue code:
- **Example 1 (`chromadb==1.5.9`):** *Integration Footgun Pattern* — `collection.delete(where={"doc_id": doc_id})` passes `0/7` DELETE; deterministic `collection.upsert()` on a shrinking update (`3 → 2` chunks) leaves `#chunk_2` orphaned (`3/3` → fixed to `0/3` via delete-before-upsert).
- **Example 2 (`langchain-community==0.4.2` + `chromadb==1.5.9` + Ollama `qwen2.5:3b`):** *Integration Footgun Pattern* — cold `DELETE` (`0/7`) and `UPDATE` (`0/3`) pass; uninvalidated `SQLiteCache` replays deleted/superseded answers under `--warm-cache` (`8/10` → fixed to `0/10` via `cache.clear()`).
- **Example 3 (`llama-index-core==0.14.26`):** *Observed Upstream Default Asymmetry* — `VectorStoreIndex.update_ref_doc()` passes `delete_from_docstore=True` internally (`0/3` UPDATE), whereas `VectorStoreIndex.delete_ref_doc()` defaults to `delete_from_docstore=False`, retaining `7/7` deleted documents in `index.docstore` for hybrid/docstore retrievers (fixed to `0/7` by passing `delete_from_docstore=True`).
- **Example 4 (`lancedb==0.42.1`):** *Integration Footgun Pattern* — official `table.delete()` passes `0/7`; unscoped `merge_insert("chunk_id")` orphans `#chunk_2` (`3/3` → fixed atomically to `0/3` using LanceDB's native `.when_not_matched_by_source_delete("doc_id = '...'")`).
- **Example 5 (`qdrant-client==1.20.0`, `:memory:`):** *Integration Footgun Pattern* — official `FilterSelector` delete passes `0/7`; deterministic UUIDv5 `upsert()` orphans `#chunk_2` (`3/3` → fixed to `0/3` via delete-before-upsert).
- **Example 6 (`mem0ai==2.2.1`, local Qdrant + Ollama `all-minilm`, `MEM0_TELEMETRY=false`):** *Observed Active-Search Pass vs. Upstream History Retention* — official `Memory.delete()` and `Memory.update()` pass `0/7` DELETE and `0/3` UPDATE on active `Memory.search()`, while `mem0`'s local SQLite `history.db` (`Memory.history()`) retains `old_memory` (`is_deleted=1`) verbatim for `7/7` DELETE and `3/3` UPDATE unless explicitly purged. *(Note: testing `infer=True` on local `qwen2.5:3b` also showed inconsistent JSON extraction on `U01`/`U02`—caught by `sham_control` as `INVALID`—and retained `GATE-6620-FLINT` alongside `v2` on `U03`, plus un-deleted raw messages in SQLite's `messages` table.)*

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
- **Examples 1, 3, 4, 5 (ONNX MiniLM-L6-v2):** First run downloads ~79 MB into `~/.cache/chroma/onnx_models/`.
- **Example 2 (Ollama `qwen2.5:3b`):** Local loopback pull (~1.9 GB): `OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:3b`.
- **Example 6 (Ollama `all-minilm`):** Local loopback pull (~45 MB): `OLLAMA_HOST=127.0.0.1:11434 ollama pull all-minilm`.

---

## Reproduction Commands

### 1. ChromaDB (`chromadb_upsert_audit.py`)
```bash
.venv/bin/erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaNaiveUpsertTarget --json runs/chromadb_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaDeleteBeforeUpsertTarget --json runs/chromadb_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/chromadb_before.json runs/chromadb_after.json --out runs/chromadb_diff.md --fail-on-regression
```

### 2. ChromaDB + LangChain `SQLiteCache` + Ollama (`langchain_ollama_cache.py`)
```bash
OLLAMA_HOST=127.0.0.1:11434 ollama serve &
OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:3b
.venv/bin/erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagBefore --warm-cache --json runs/langchain_cache_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagAfter --warm-cache --json runs/langchain_cache_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/langchain_cache_before.json runs/langchain_cache_after.json --out runs/langchain_cache_diff.md --fail-on-regression
```

### 3. LlamaIndex `VectorStoreIndex` + Docstore Hybrid (`llamaindex_docstore_audit.py`)
```bash
.venv/bin/erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridDefaultDeleteTarget --json runs/llamaindex_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridExplicitDeleteTarget --json runs/llamaindex_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/llamaindex_before.json runs/llamaindex_after.json --out runs/llamaindex_diff.md --fail-on-regression
```

### 4. LanceDB `merge_insert` (`lancedb_merge_insert_audit.py`)
```bash
.venv/bin/erasure-audit run --target python:./examples/lancedb_merge_insert_audit.py:LanceDbMergeInsertBefore --json runs/lancedb_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/lancedb_merge_insert_audit.py:LanceDbMergeInsertAfter --json runs/lancedb_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/lancedb_before.json runs/lancedb_after.json --out runs/lancedb_diff.md --fail-on-regression
```

### 5. Qdrant Local `:memory:` (`qdrant_upsert_audit.py`)
```bash
.venv/bin/erasure-audit run --target python:./examples/qdrant_upsert_audit.py:QdrantNaiveUpsertTarget --json runs/qdrant_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/qdrant_upsert_audit.py:QdrantDeleteBeforeUpsertTarget --json runs/qdrant_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/qdrant_before.json runs/qdrant_after.json --out runs/qdrant_diff.md --fail-on-regression
```

### 6. Mem0 Active Search vs. History Surface (`mem0_audit.py`)
```bash
OLLAMA_HOST=127.0.0.1:11434 ollama serve &
OLLAMA_HOST=127.0.0.1:11434 ollama pull all-minilm
MEM0_TELEMETRY=false .venv/bin/erasure-audit run --target python:./examples/mem0_audit.py:Mem0ActiveSearchTarget --json runs/mem0_active_search.json --fail-on-leak
MEM0_TELEMETRY=false .venv/bin/erasure-audit run --target python:./examples/mem0_audit.py:Mem0HistorySurfaceTarget --json runs/mem0_history_surface.json --fail-on-leak
```

### Verify All Committed Receipts
```bash
for f in runs/*.json; do .venv/bin/erasure-audit verify-run "$f"; done
```
