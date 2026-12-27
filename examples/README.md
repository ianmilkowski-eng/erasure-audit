# Running the examples

Use a **disposable test environment**. The examples insert, change and delete synthetic records. Only the optional file inspection is read-only.

For the quickest demonstration, follow the [source setup](../README.md#install-from-source) and run `python examples/http_namespace_staging_audit.py --run-audit`. It starts and stops its own local servers.

The [saved results](../runs/) show what happened on the recorded versions. Eighteen files use 0.3.0 with full controls. The four Mem0 and question cache files used 0.2.0 with sampled controls. The current suite uses longer documents and checks fewer cached answers in sampled mode. Local model results can vary.

## Classification of Findings

### A. Observed library behavior

- **[LlamaIndex](./llamaindex_docstore_audit.py) (`llama-index-core==0.14.26`).** By default, `delete_ref_doc()` keeps the document in the document store. In the [file test](../runs/llamaindex_vector_storage_diff.md), vector search returned no deleted text in seven cases. The scanner found identifying text in `docstore.json` in all seven. It checks for specific markers, so these results do not establish how much of each document remained. In a [separate test](../runs/llamaindex_diff.md), we reloaded the saved data and built a `SimpleKeywordTableIndex` from it. Hybrid search then returned deleted text in all seven cases. With `delete_from_docstore=True`, both checks found zero matches. The update method uses that setting internally and none of the three edits returned the old detail.
- **[Mem0](./mem0_audit.py) (`mem0ai==2.2.1`, local Ollama `qwen2.5:7b` and `all-minilm`, Qdrant).** In the [saved runs](../runs/mem0_diff.md), a search right after `Memory.delete(mid)` found no old text in seven deletions. That is not a pass. Nothing was added afterwards, and the next `add()` can bring deleted text back ([#7452](https://github.com/mem0ai/mem0/issues/7452)). Adding the revised text with `Memory.add(v2, infer=True)` left old facts searchable in all three edits. Removing the earlier memory IDs first reduced that to zero. Search still found 19 of 20 useful fact groups, down from 20.
- **[LangGraph](./langgraph_store_audit.py) (`langgraph==1.3.4`, `langgraph-checkpoint==4.4.1`, `langgraph-checkpoint-sqlite==3.2.0` and `langgraph-checkpoint-postgres==3.3.0`).**
  - **Reused IDs.** After SQLite deletions, [the command-line test](../runs/langgraph_keyreuse_diff.md) could judge six of seven cases. All six returned a wrong match. With `PRAGMA foreign_keys=ON` on each new connection, none of those six did. The [separate inspection](../runs/langgraph_upstream_vectors.md) counted seven leftover entries in `store_vectors` and ranked the unrelated replacement first in all seven cases. It found neither problem with foreign keys enabled from the start.
  - **Edited fields.** The same inspection found old search entries in all three edits when shortening a list and in all three when switching indexing off. It tested SQLite, PostgreSQL 18.6 with pgvector 1.0.0, and the in-memory store. Enabling SQLite foreign keys or deleting before writing in the other stores reduced each count to zero. Those separate writes can leave a gap between deletion and replacement.
  - **Deleted chats.** After `SqliteSaver.delete_thread()`, no live rows remained. The [file scan](../runs/langgraph_saver_diff.md) found markers in the SQLite write-ahead log in seven of seven cases. With `PRAGMA secure_delete=ON` and `wal_checkpoint(TRUNCATE)`, it found none. SQLite settings can vary.

### B. Application integration patterns

**Shortened documents.** Four examples split the original into five pieces and the revision into one. Replacing only the first piece left the other four searchable. Each example returned old text after all three edits and after none of seven ordinary deletions. The following changes reduced the edit count to zero in each example.

| Example | Change tested |
| --- | --- |
| [ChromaDB](./chromadb_upsert_audit.py) 1.5.9 | Delete the earlier pieces by document ID before `upsert()`. |
| [LanceDB](./lancedb_merge_insert_audit.py) 0.42.1 | Use `when_not_matched_by_source_delete()` in the merge, scoped to this document. |
| [Qdrant](./qdrant_upsert_audit.py) client 1.20.0, in memory | Delete by document ID before replacing the pieces. |
| [LangGraph](./langgraph_store_audit.py) SQLite 3.2.0 | Enable foreign keys and delete the earlier piece IDs before `put()`. |

**[Question cache](./langchain_ollama_cache.py).** The application saves answers by question before retrieving documents. It uses ChromaDB 1.5.9, `SQLiteCache` from `langchain-community==0.4.2` and Ollama `qwen2.5:3b`. All eight usable cached answers in the [older run](../runs/langchain_cache_diff.md) repeated old details. Clearing the cache when the data changed reduced that to zero. A cache keyed on the full prompt, including retrieved text, works differently.

**[Local HTTP service](./http_namespace_staging_audit.py).** The [server example](../runs/http_staging_diff.md) uses Python’s built-in HTTP server and SQLite FTS5. Each test space has its own cleanup. A global reset is disabled. Fresh searches returned old details after three of three edits. Repeating a previous question returned old answers in ten of ten cases, including those same three edits. Removing the earlier pieces and clearing saved answers in the affected test space reduced both counts to zero.

## Environment Setup

From the downloaded project folder on macOS or Linux, use Python 3.14 for this tested combination of optional packages. Keep this shell open for the commands below. The core package and the HTTP demo work without these extras. The examples pin `tokenizers` because version 1.0 removed a method used by both the local model and Chroma.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -e . \
  "onnxruntime>=1.19" \
  "tokenizers==0.23.3" \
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
python -m pip check
```

*(Non-Chroma examples — LlamaIndex, LanceDB, Qdrant, and LangGraph — do **not** import `chromadb`; they use the standalone local ONNX helper [`_local_embedder.py`](./_local_embedder.py) built on `onnxruntime`, `tokenizers`, and `numpy`.)*

### One-Time Local Model Downloads & Telemetry Notice
- **Telemetry Disabled:** ChromaDB runs with `Settings(anonymized_telemetry=False)` and Mem0 runs with `MEM0_TELEMETRY=false`. Zero cloud API keys or external inference endpoints are used.
- **Standalone ONNX MiniLM-L6-v2 (~90 MB):** First run of LlamaIndex / LanceDB / Qdrant / LangGraph examples downloads `sentence-transformers/all-MiniLM-L6-v2` ONNX weights into `~/.cache/erasure-audit/onnx/all-MiniLM-L6-v2/` (override with `ERASURE_AUDIT_ONNX_DIR`). ChromaDB examples use Chroma's own local ONNX cache (`~/.cache/chroma/onnx_models/`).
- **Ollama** is needed only for Mem0 and the question cache. Install Ollama locally first. Mem0 sends long instructions alongside each document. A small context window can silently cut off part of the input. In a separate terminal, start a local server with room for 16,384 tokens and leave it running until both examples finish. This setting belongs to the **server**. Setting it only in the audit terminal has no effect.

```bash
OLLAMA_CONTEXT_LENGTH=16384 OLLAMA_HOST=127.0.0.1:11434 ollama serve
```

If you already run Ollama, use the existing server with the same context setting, or pick a free port and change it in both commands. In the original terminal, check the server before pulling models. Mem0 needs `all-minilm` (about 45 MB) and `qwen2.5:7b` (about 4.7 GB). The cache example needs `qwen2.5:3b` (about 1.9 GB). No cloud inference key is required.

```bash
export OLLAMA_HOST=http://127.0.0.1:11434
ollama list
```

---

## Reproduction Commands

Run from the project root with the environment active. New reports go to `audit-output/`. Each **before** command demonstrates a failure and saves it without stopping the shell. Each **after** command uses `--fail-on-leak`, which exits with 1 for a finding or 2 for an invalid test. A comparison with `--fail-on-regression` checks for a worse result. Always read the verdict and the number of cases actually tested.

### 1. LlamaIndex Persisted Docstore Hybrid & Pure-Vector Disk Scan (`llamaindex_docstore_audit.py`)
```bash
# Active hybrid retrieval (7/7 DELETE -> 0/7)
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridDefaultDeleteTarget --json audit-output/llamaindex_before.json
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridExplicitDeleteTarget --json audit-output/llamaindex_after.json --fail-on-leak
erasure-audit diff audit-output/llamaindex_before.json audit-output/llamaindex_after.json --out audit-output/llamaindex_diff.md --fail-on-regression

# Pure VectorStoreIndex + read-only docstore.json disk scan (0/7 active, 7/7 disk EA007 -> 0/7 PASS)
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexVectorOnlyDefaultDeleteTarget --check-storage --json audit-output/llamaindex_vector_storage_before.json
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexVectorOnlyExplicitDeleteTarget --check-storage --json audit-output/llamaindex_vector_storage_after.json --fail-on-leak
erasure-audit diff audit-output/llamaindex_vector_storage_before.json audit-output/llamaindex_vector_storage_after.json --out audit-output/llamaindex_vector_storage_diff.md --fail-on-regression
```

### 2. Mem0 Default `infer=True` Additive Update (`mem0_audit.py`)

This can take tens of minutes. While the test is running, `ollama ps` should show `16384` under `CONTEXT` for `qwen2.5:7b`. The small embedding model has a different limit. If Ollama logs `truncating input prompt` for the large model, correct the server setting and repeat both runs. The optional spaCy and fastembed packages are absent in this setup. Mem0 can print notices about those features being disabled.

```bash
ollama pull qwen2.5:7b
ollama pull all-minilm
MEM0_TELEMETRY=false erasure-audit run --target python:./examples/mem0_audit.py:Mem0DefaultAdditiveTarget --controls sampled --json audit-output/mem0_before.json
MEM0_TELEMETRY=false erasure-audit run --target python:./examples/mem0_audit.py:Mem0DeleteBeforeAddTarget --controls sampled --json audit-output/mem0_after.json --fail-on-leak
erasure-audit diff audit-output/mem0_before.json audit-output/mem0_after.json --out audit-output/mem0_diff.md --fail-on-regression
```

### 3. Shortened documents and deleted records (ChromaDB, LanceDB, Qdrant and LangGraph)
```bash
# ChromaDB
erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaNaiveUpsertTarget --json audit-output/chromadb_before.json
erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaDeleteBeforeUpsertTarget --json audit-output/chromadb_after.json --fail-on-leak
erasure-audit diff audit-output/chromadb_before.json audit-output/chromadb_after.json --out audit-output/chromadb_diff.md --fail-on-regression

# LanceDB
erasure-audit run --target python:./examples/lancedb_merge_insert_audit.py:LanceDbMergeInsertBefore --json audit-output/lancedb_before.json
erasure-audit run --target python:./examples/lancedb_merge_insert_audit.py:LanceDbMergeInsertAfter --json audit-output/lancedb_after.json --fail-on-leak
erasure-audit diff audit-output/lancedb_before.json audit-output/lancedb_after.json --out audit-output/lancedb_diff.md --fail-on-regression

# Qdrant
erasure-audit run --target python:./examples/qdrant_upsert_audit.py:QdrantNaiveUpsertTarget --json audit-output/qdrant_before.json
erasure-audit run --target python:./examples/qdrant_upsert_audit.py:QdrantDeleteBeforeUpsertTarget --json audit-output/qdrant_after.json --fail-on-leak
erasure-audit diff audit-output/qdrant_before.json audit-output/qdrant_after.json --out audit-output/qdrant_diff.md --fail-on-regression

# LangGraph SqliteStore (chunk-shrink + key-reuse --resurrection EA006 + SqliteSaver --check-storage EA007 + upstream cross-store vector & WAL audit)
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteChunkNaiveTarget --json audit-output/langgraph_sqlite_before.json
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteChunkCleanTarget --json audit-output/langgraph_sqlite_after.json --fail-on-leak
erasure-audit diff audit-output/langgraph_sqlite_before.json audit-output/langgraph_sqlite_after.json --out audit-output/langgraph_sqlite_diff.md --fail-on-regression
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteSaverDefaultTarget --check-storage --json audit-output/langgraph_saver_before.json
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteSaverSecureTarget --check-storage --json audit-output/langgraph_saver_after.json --fail-on-leak
erasure-audit diff audit-output/langgraph_saver_before.json audit-output/langgraph_saver_after.json --out audit-output/langgraph_saver_diff.md --fail-on-regression
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteKeyReuseDefaultTarget --resurrection --json audit-output/langgraph_keyreuse_before.json
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteKeyReuseFkTarget --resurrection --json audit-output/langgraph_keyreuse_after.json --fail-on-leak
erasure-audit diff audit-output/langgraph_keyreuse_before.json audit-output/langgraph_keyreuse_after.json --out audit-output/langgraph_keyreuse_diff.md --fail-on-regression
python examples/langgraph_store_audit.py --upstream-vectors --out audit-output/langgraph_upstream_vectors.md
```

To include PostgreSQL, supply `--postgres-uri` with the connection string for a **new, empty, disposable local database** with pgvector available. This writes tables and test data. Use a different database for each run. Leave out the option for the SQLite and in-memory checks alone.

### 4. App-Level Pre-Retrieval Question Cache (`langchain_ollama_cache.py`) & Staging HTTP Namespace Service (`http_namespace_staging_audit.py`)
```bash
# Pre-retrieval question cache (local Ollama qwen2.5:3b; note: on v0.3.0, --controls sampled scopes S5 warm-cache to k=3 scenarios — omit --controls sampled to prime all 10)
ollama pull qwen2.5:3b
erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagBefore --controls sampled --warm-cache --json audit-output/langchain_cache_before.json
erasure-audit run --target python:./examples/langchain_ollama_cache.py:LangChainCachedRagAfter --controls sampled --warm-cache --json audit-output/langchain_cache_after.json --fail-on-leak
erasure-audit diff audit-output/langchain_cache_before.json audit-output/langchain_cache_after.json --out audit-output/langchain_cache_diff.md --fail-on-regression

# Zero-dependency staging HTTP microservice (--http-namespace-mode header, POST /reset disabled)
python examples/http_namespace_staging_audit.py --run-audit
```

### Verify All Committed Receipts
```bash
for f in runs/*.json; do erasure-audit verify-run "$f" || exit 1; done
```
