# Executed Flagship Examples (Unmodified Open-Source Stacks)

Every example in this directory was executed live against **unmodified upstream packages** with committed JSON run artifacts and Before/After diffs in [`../runs/`](../runs/).

## Classification of Findings

### A. Observed Upstream Defaults & Pipeline Behavior
- **LlamaIndex (`llama-index-core==0.14.26` — [`llamaindex_docstore_audit.py`](./llamaindex_docstore_audit.py)):**
  Uses 100% built-in LlamaIndex components across real disk persistence (`StorageContext.persist()` + `load_index_from_storage()`). `VectorStoreIndex.update_ref_doc()` sets `delete_from_docstore=True` internally (`0/3` UPDATE), whereas `VectorStoreIndex.delete_ref_doc(doc_id)` defaults to `delete_from_docstore=False` — leaving `7/7` deleted documents verbatim on disk in `docstore.json` (`--check-storage`, `EA007`, even under pure `VectorStoreIndex` with `0/7` active leaks) and resurfacing `7/7` in active search under docstore-backed hybrid retrieval (`SimpleKeywordTableIndex`) until `delete_from_docstore=True` is passed.
- **Mem0 (`mem0ai==2.2.1`, default `infer=True` on local Ollama `qwen2.5:7b` + `all-minilm` + Qdrant — [`mem0_audit.py`](./mem0_audit.py)):**
  Official `Memory.delete(mid)` passes `0/7` DELETE cleanly. On `UPDATE`, calling default `Memory.add(v2, infer=True)` runs Mem0's v3 additive extraction pipeline, which leaves `3/3` retired `v1` facts live in active `Memory.search()` alongside `v2`. Explicitly deleting prior `doc_id`-linked `memory_id`s before calling `Memory.add(v2)` drops `UPDATE` leaks to `0/3`.
- **LangGraph Stores & Checkpointer (`langgraph==1.3.4`, `langgraph-checkpoint==4.4.1`, `langgraph-checkpoint-sqlite==3.2.0`, `langgraph-checkpoint-postgres==3.3.0` — [`langgraph_store_audit.py`](./langgraph_store_audit.py)):**
  Upstream vector-index and WAL cleanup audit (`--upstream-vectors`, see [`../runs/langgraph_upstream_vectors.md`](../runs/langgraph_upstream_vectors.md)): `SqliteStore` leaves `7/7` deleted vectors in `store_vectors` (`PRAGMA foreign_keys=0`, `#8757`) with `7/7` key-reuse top-1 search resurrection plus `3/3` shrinking-array (`sections[*]`) and `3/3` `index=False` stale vectors (`0/7` and `0/3` with `PRAGMA foreign_keys=ON` for new writes); `PostgresStore` (PostgreSQL 18 + pgvector 1.0.0) and `InMemoryStore` pass `DELETE 0/7` cleanly yet leave `3/3` shrinking-array and `3/3` `index=False` stale vectors (`#9801`, `#8214`; `0/3` via `delete()` before `put()`); `SqliteSaver.delete_thread()` leaves `7/7` verbatim canary bytes in `-wal` (`#9362`; `0/7` with `PRAGMA secure_delete=ON` + `wal_checkpoint(TRUNCATE)`).

### B. Application Integration Patterns
- **Chunk-Shrink `UPDATE` Orphan Pattern across 4 Stores:**
  - [`chromadb_upsert_audit.py`](./chromadb_upsert_audit.py) (`chromadb==1.5.9`): official `delete(where=...)` passes `0/7`; deterministic `upsert()` orphans tail chunks `#chunk_1..#chunk_4` (`3/3` → `0/3` via delete-before-upsert).
  - [`lancedb_merge_insert_audit.py`](./lancedb_merge_insert_audit.py) (`lancedb==0.42.1`): official `table.delete()` passes `0/7`; unscoped `merge_insert("chunk_id")` orphans tail chunks `#chunk_1..#chunk_4` (`3/3` → `0/3` atomically via native `.when_not_matched_by_source_delete("doc_id = '...'")`).
  - [`qdrant_upsert_audit.py`](./qdrant_upsert_audit.py) (`qdrant-client==1.20.0`, `:memory:`): official `FilterSelector` delete passes `0/7`; deterministic UUIDv5 `upsert()` orphans tail chunks `#chunk_1..#chunk_4` (`3/3` → `0/3` via delete-before-upsert).
  - [`langgraph_store_audit.py`](./langgraph_store_audit.py) (`langgraph-checkpoint-sqlite==3.2.0`): official `store.delete()` passes `0/7` at active retrieval; deterministic `doc_id#chunk_i` `put()` orphans tail chunks `#chunk_1..#chunk_4` (`3/3` → `0/3` via `PRAGMA foreign_keys=ON` + delete prior chunk keys before `put()`).
- **App-Level Pre-Retrieval Question Cache Pattern ([`langchain_ollama_cache.py`](./langchain_ollama_cache.py)):**
  `chromadb==1.5.9` + `langchain-community==0.4.2` `SQLiteCache` + Ollama `qwen2.5:3b`. Note that idiomatic LangChain `set_llm_cache()` keys on the rendered LLM prompt (including retrieved context), so it misses cleanly after ChromaDB deletion. This example tests the common app-level pattern of caching raw user questions in `SQLiteCache` ahead of retrieval (`8/8` primed warm-cache leaks → `0/8` primed after calling `SQLiteCache.clear()` on mutation).
- **Safe Staging HTTP Service Namespace Pattern ([`http_namespace_staging_audit.py`](./http_namespace_staging_audit.py)):**
  Zero-dependency stdlib `http.server` + `sqlite3` FTS5 staging service with global `POST /reset` disabled (`404`), audited via `--target http-generic --http-namespace-mode header --http-overwrite --warm-cache --resurrection` (`3/3` shrinking-doc UPDATE + `10/10` warm-cache leaks → `0/3` and `0/10` PASS with `POST /cleanup`).

## Environment Setup

Core `erasure-audit` has **zero runtime dependencies**. Only these optional examples require third-party packages:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -U pip
.venv/bin/pip install -e . \
  "onnxruntime>=1.19" \
  "tokenizers>=0.20" \
  "numpy>=1.26" \
  "chromadb==1.5.9" \
  "langchain-community==0.4.2" \
  "llama-index-core==0.14.26" \
  "lancedb==0.42.1" \
  "qdrant-client==1.20.0" \
  "mem0ai==2.2.1" \
  "ollama==0.6.5" \
  "langgraph==1.3.4" \
  "langgraph-checkpoint==4.4.1" \
  "langgraph-checkpoint-sqlite==3.2.0" \
  "langgraph-checkpoint-postgres==3.3.0" \
  "psycopg[binary]==3.3.10"
```

*(Non-Chroma examples — LlamaIndex, LanceDB, Qdrant, and LangGraph — do **not** import `chromadb`; they use the standalone local ONNX helper [`_local_embedder.py`](./_local_embedder.py) built on `onnxruntime`, `tokenizers`, and `numpy`.)*

### One-Time Local Model Downloads & Telemetry Notice
- **Telemetry Disabled:** ChromaDB runs with `Settings(anonymized_telemetry=False)` and Mem0 runs with `MEM0_TELEMETRY=false`. Zero cloud API keys or external inference endpoints are used.
- **Standalone ONNX MiniLM-L6-v2 (~90 MB):** First run of LlamaIndex / LanceDB / Qdrant / LangGraph examples downloads `sentence-transformers/all-MiniLM-L6-v2` ONNX weights into `~/.cache/erasure-audit/onnx/all-MiniLM-L6-v2/` (override with `ERASURE_AUDIT_ONNX_DIR`). ChromaDB examples use Chroma's own local ONNX cache (`~/.cache/chroma/onnx_models/`).
- **Local Ollama Models:**
  - `OLLAMA_HOST=127.0.0.1:11434 ollama pull all-minilm` (~45 MB, Mem0 embeddings)
  - `OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:3b` (~1.9 GB, pre-retrieval cache example)
  - `OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:7b` (~4.7 GB, Mem0 `infer=True` example)

---

## Reproduction Commands

### 1. LlamaIndex Persisted Docstore Hybrid & Pure-Vector Disk Scan (`llamaindex_docstore_audit.py`)
```bash
# Active hybrid retrieval (7/7 DELETE -> 0/7)
.venv/bin/erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridDefaultDeleteTarget --json runs/llamaindex_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridExplicitDeleteTarget --json runs/llamaindex_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/llamaindex_before.json runs/llamaindex_after.json --out runs/llamaindex_diff.md --fail-on-regression

# Pure VectorStoreIndex + read-only docstore.json disk scan (0/7 active, 7/7 disk EA007 -> 0/7 PASS)
.venv/bin/erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexVectorOnlyDefaultDeleteTarget --check-storage --json runs/llamaindex_vector_storage_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexVectorOnlyExplicitDeleteTarget --check-storage --json runs/llamaindex_vector_storage_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/llamaindex_vector_storage_before.json runs/llamaindex_vector_storage_after.json --out runs/llamaindex_vector_storage_diff.md --fail-on-regression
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

# LangGraph SqliteStore (chunk-shrink + key-reuse --resurrection EA006 + SqliteSaver --check-storage EA007 + upstream cross-store vector & WAL audit)
.venv/bin/erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteChunkNaiveTarget --json runs/langgraph_sqlite_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteChunkCleanTarget --json runs/langgraph_sqlite_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/langgraph_sqlite_before.json runs/langgraph_sqlite_after.json --out runs/langgraph_sqlite_diff.md --fail-on-regression
.venv/bin/erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteSaverDefaultTarget --check-storage --json runs/langgraph_saver_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteSaverSecureTarget --check-storage --json runs/langgraph_saver_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/langgraph_saver_before.json runs/langgraph_saver_after.json --out runs/langgraph_saver_diff.md --fail-on-regression
.venv/bin/erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteKeyReuseDefaultTarget --resurrection --json runs/langgraph_keyreuse_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteKeyReuseFkTarget --resurrection --json runs/langgraph_keyreuse_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/langgraph_keyreuse_before.json runs/langgraph_keyreuse_after.json --out runs/langgraph_keyreuse_diff.md --fail-on-regression
.venv/bin/python examples/langgraph_store_audit.py --upstream-vectors --out runs/langgraph_upstream_vectors.md
# Add --postgres-uri "postgresql://postgres@127.0.0.1:5432/lgtest" to include PostgresStore + pgvector
```

### 4. App-Level Pre-Retrieval Question Cache (`langchain_ollama_cache.py`) & Staging HTTP Namespace Service (`http_namespace_staging_audit.py`)
```bash
# Pre-retrieval question cache (local Ollama qwen2.5:3b; note: on v0.3.0, --controls sampled scopes S5 warm-cache to k=3 scenarios — omit --controls sampled to prime all 10)
OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:3b
.venv/bin/erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagBefore --controls sampled --warm-cache --json runs/langchain_cache_before.json --fail-on-leak
.venv/bin/erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagAfter --controls sampled --warm-cache --json runs/langchain_cache_after.json --fail-on-leak
.venv/bin/erasure-audit diff runs/langchain_cache_before.json runs/langchain_cache_after.json --out runs/langchain_cache_diff.md --fail-on-regression

# Zero-dependency staging HTTP microservice (--http-namespace-mode header, POST /reset disabled)
.venv/bin/python examples/http_namespace_staging_audit.py --run-audit
```

### Verify All Committed Receipts
```bash
for f in runs/*.json; do .venv/bin/erasure-audit verify-run "$f"; done
```
