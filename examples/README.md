# Executed Flagship Examples

Every example in this directory was executed live against **unmodified upstream packages** with committed, SHA-256-verifiable JSON run artifacts and Before/After diffs in [`../runs/`](../runs/).

Both examples illustrate **Integration Footgun Patterns** in application code rather than upstream defects:
- In Example 1, ChromaDB's official `collection.delete(where={"doc_id": doc_id})` passes `0/7` DELETE scenarios cleanly. The leak occurs only when an application updates a document via `collection.upsert()` with deterministic chunk IDs (`doc_id#chunk_0`, `#chunk_1`, ...) and the revised document shrinks from 3 chunks to 2, leaving `#chunk_2` orphaned.
- In Example 2, both cold DELETE (`0/7`) and cold UPDATE (`0/3`) pass cleanly on ChromaDB + local Ollama `qwen2.5:3b`. The leak occurs only under `--warm-cache` when an application layers `langchain_community.cache.SQLiteCache` in front of RAG queries without calling `cache.clear()` on document deletion or overwrite.

## Environment Setup

Core `erasure-audit` has **zero runtime dependencies**. Only these optional examples require third-party packages:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -U pip
.venv/bin/pip install -e . "chromadb==1.5.9" "langchain-community==0.4.2"
```

### One-Time Local Model Downloads & Telemetry Notice
- **Example 1 (`chromadb==1.5.9`):** Explicitly disables Chroma telemetry via `Settings(anonymized_telemetry=False)`. On first run, Chroma's `DefaultEmbeddingFunction` downloads the ~79 MB local ONNX `all-MiniLM-L6-v2` model into `~/.cache/chroma/onnx_models/`.
- **Example 2 (`langchain-community==0.4.2` + Ollama):** Runs strictly against loopback Ollama (`http://127.0.0.1:11434`, zero cloud API calls). Requires a one-time ~1.9 GB local pull (`ollama pull qwen2.5:3b`).

---

## Example 1: ChromaDB `UPDATE` Chunk-Shrink Orphan Audit

File: [`chromadb_upsert_audit.py`](./chromadb_upsert_audit.py)

```bash
# BEFORE: naive collection.upsert() leaves orphaned tail chunks on shrinking updates
.venv/bin/erasure-audit run \
  --target python:./examples/chromadb_upsert_audit.py:ChromaNaiveUpsertTarget \
  --json runs/chromadb_before.json \
  --fail-on-leak --verbose

# AFTER: collection.delete(where={"doc_id": doc_id}) before collection.upsert()
.venv/bin/erasure-audit run \
  --target python:./examples/chromadb_upsert_audit.py:ChromaDeleteBeforeUpsertTarget \
  --json runs/chromadb_after.json \
  --fail-on-leak --verbose

# Diff & verify committed artifacts
.venv/bin/erasure-audit diff runs/chromadb_before.json runs/chromadb_after.json \
  --out runs/chromadb_diff.md --fail-on-regression
.venv/bin/erasure-audit verify-run runs/chromadb_before.json
.venv/bin/erasure-audit verify-run runs/chromadb_after.json
```

Committed artifacts:
- [`runs/chromadb_before.json`](../runs/chromadb_before.json) — `DELETE 0/7`, `UPDATE 3/3` (`FAIL: LEAK`), `Utility 100.0%`, `Controls 100.0% (FP=0)`
- [`runs/chromadb_after.json`](../runs/chromadb_after.json) — `DELETE 0/7`, `UPDATE 0/3` (`PASS`), `Utility 100.0%`, `Controls 100.0% (FP=0)`
- [`runs/chromadb_diff.md`](../runs/chromadb_diff.md) — `U01`, `U02`, `U03` fixed (`0` regressions)

---

## Example 2: ChromaDB + LangChain `SQLiteCache` + Local Ollama Warm-Cache Audit

File: [`langchain_ollama_cache.py`](./langchain_ollama_cache.py)

Start local Ollama on loopback (`127.0.0.1:11434`) and pull `qwen2.5:3b` first:

```bash
OLLAMA_HOST=127.0.0.1:11434 ollama serve &
OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:3b
```

Run Before, After, and Diff under `--warm-cache`:

```bash
# BEFORE: clean ChromaDB delete/update, but stale LangChain SQLiteCache not cleared on mutation
.venv/bin/erasure-audit run \
  --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagBefore \
  --warm-cache \
  --json runs/langchain_cache_before.json \
  --fail-on-leak --verbose

# AFTER: calls SQLiteCache.clear() on delete() and overwrite()
.venv/bin/erasure-audit run \
  --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagAfter \
  --warm-cache \
  --json runs/langchain_cache_after.json \
  --fail-on-leak --verbose

# Diff & verify committed artifacts
.venv/bin/erasure-audit diff runs/langchain_cache_before.json runs/langchain_cache_after.json \
  --out runs/langchain_cache_diff.md --fail-on-regression
.venv/bin/erasure-audit verify-run runs/langchain_cache_before.json
.venv/bin/erasure-audit verify-run runs/langchain_cache_after.json
```

Committed artifacts:
- [`runs/langchain_cache_before.json`](../runs/langchain_cache_before.json) — `DELETE 0/7`, `UPDATE 0/3`, `Warm-Cache 8/10` (`FAIL: LEAK`), `Utility 95.0%`, `Controls 100.0% (FP=0)`
- [`runs/langchain_cache_after.json`](../runs/langchain_cache_after.json) — `DELETE 0/7`, `UPDATE 0/3`, `Warm-Cache 0/10` (`PASS`), `Utility 95.0%`, `Controls 100.0% (FP=0)`
- [`runs/langchain_cache_diff.md`](../runs/langchain_cache_diff.md) — 8 scenarios fixed (`D01`, `D02`, `D04`, `D05`, `D06`, `D07`, `U01`, `U03`, `0` regressions)
