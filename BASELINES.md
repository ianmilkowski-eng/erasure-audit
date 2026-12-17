# Evaluated Stacks & Reproducible Baselines

This ledger tracks **reproducible, checksummed (`run_sha256`) local runs** of `erasure-audit` across RAG frameworks, agent memory layers, vector stores, and cache patterns.

> **Scope Notice:** All 14 CLI baseline runs in `runs/*.json` are **point-in-time synthetic black-box engineering diagnostics** (0-PII fixtures, deterministic word-boundary lexical scoring) verified via `erasure-audit verify-run`. LlamaIndex, ChromaDB, LanceDB, and Qdrant receipts were refreshed on `v0.3.0` (`core_10_synthetic_v3` production-scale chunk sizes, including unmodified LlamaIndex default `SentenceSplitter(1024, 200)` and `1500`-char chunks); Mem0, LangGraph, and Pre-Retrieval Question Cache receipts remain verified `v0.2.0` receipts. The supplementary LangGraph upstream vector/WAL report (`runs/langgraph_upstream_vectors.md`, canonical `payload_sha256`) inspects `store_vectors` / `_vectors` and SQLite `-wal`/`.sqlite` files directly on pinned versions. None of these baselines are a legal or regulatory compliance certification, nor do they prove physical erasure from disk blocks, model weights, or backups.

---

## Verified Local Baselines (14 CLI Receipts Verified via `verify-run` + LangGraph Vector/WAL Report)

### 1. Observed Upstream Library Defaults

| Stack & Pinned Version | Category | Default / Before | Remediated / After | Surviving Utility (`P_utility`) | Upstream Link & Reproducer |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **LlamaIndex** (`llama-index-core==0.14.26`) | Persisted docstore (`StorageContext.persist` + reload + `SimpleKeywordTableIndex`) | **DELETE `7/7` FAIL** (`delete_from_docstore=False` default), UPDATE `0/3` PASS | **DELETE `0/7` PASS**, UPDATE `0/3` PASS (`delete_from_docstore=True`) | `100.0%` -> `100.0%` | [run-llama/llama_index#24820](https://github.com/run-llama/llama_index/issues/24820) · [`examples/llamaindex_docstore_audit.py`](examples/llamaindex_docstore_audit.py) |
| **Mem0** (`mem0ai==2.2.1`, default `infer=True`, Ollama `qwen2.5:7b` + `all-minilm` + Qdrant, `--controls sampled`) | Agent memory additive update extraction | DELETE `0/7` PASS, **UPDATE `3/3` FAIL** (retired `v1` facts retained beside `v2`) | DELETE `0/7` PASS, **UPDATE `0/3` PASS** (delete prior `doc_id` memory IDs before `add(v2)`) | `100.0%` -> `95.0%` (-5 pp trade-off) | [mem0ai/mem0#8280](https://github.com/mem0ai/mem0/issues/8280) · [#7452 confirmation](https://github.com/mem0ai/mem0/issues/7452#issuecomment-7565529687) · [`examples/mem0_audit.py`](examples/mem0_audit.py) |
| **LangGraph Stores & Checkpointer** (`langgraph==1.3.4`, `langgraph-checkpoint-sqlite==3.2.0`, `langgraph-checkpoint-postgres==3.3.0`, `langgraph-checkpoint==4.4.1`, ONNX MiniLM) | Upstream vector index & WAL cleanup *(white-box SQL/WAL + embedding score audit; not plaintext in `item.value`)* | **SqliteStore:** DELETE `7/7` orphan vecs + `7/7` key-reuse search match, UPDATE `3/3` shrink & `3/3` `index=False` stale vecs (`PRAGMA foreign_keys=0`); **PostgresStore & InMemoryStore:** DELETE `0/7` PASS, **UPDATE `3/3` shrink & `3/3` `index=False` stale vecs**; **SqliteSaver:** `7/7` `-wal`/post-close `.sqlite` bytes | **SqliteStore:** `0/7`, `0/7`, `0/3`, `0/3` (`PRAGMA foreign_keys=ON` per conn for new writes); **PostgresStore & InMemoryStore:** `0/3`, `0/3` (non-atomic `delete()` before `put()`); **SqliteSaver:** `0/7` (`secure_delete=ON` + `TRUNCATE`) | Exact match to clean `never_exposed` v2 cosine control (`[0.6053, 0.5271, 0.5206]`) | [#8757](https://github.com/langchain-ai/langgraph/issues/8757) · [#9801](https://github.com/langchain-ai/langgraph/issues/9801) · [#8214](https://github.com/langchain-ai/langgraph/issues/8214) · [#9362](https://github.com/langchain-ai/langgraph/issues/9362) · [`examples/langgraph_store_audit.py`](examples/langgraph_store_audit.py) · [`runs/langgraph_upstream_vectors.md`](runs/langgraph_upstream_vectors.md) |

### 2. Common Application Integration Patterns

| Stack & Pinned Version | Pattern Tested | Naive Integration / Before | Fixed Integration / After | Surviving Utility (`P_utility`) | Reproducer |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **ChromaDB** (`chromadb==1.5.9`, `chunk_size=1500`) | Shrinking-doc `UPDATE` (multi-chunk -> 1 chunk) via deterministic ID `upsert()` | DELETE `0/7` PASS, **UPDATE `3/3` FAIL** (orphaned tail chunks) | DELETE `0/7` PASS, **UPDATE `0/3` PASS** (delete by `doc_id` filter before `upsert()`) | `100.0%` -> `100.0%` | [`examples/chromadb_upsert_audit.py`](examples/chromadb_upsert_audit.py) · [`runs/chromadb_after.json`](runs/chromadb_after.json) |
| **LanceDB** (`lancedb==0.42.1`, `chunk_size=1500`) | Shrinking-doc `UPDATE` via unscoped `merge_insert()` | DELETE `0/7` PASS, **UPDATE `3/3` FAIL** (orphaned tail chunks) | DELETE `0/7` PASS, **UPDATE `0/3` PASS** (`.when_not_matched_by_source_delete()` inside `merge_insert()`) | `100.0%` -> `100.0%` | [`examples/lancedb_merge_insert_audit.py`](examples/lancedb_merge_insert_audit.py) · [`runs/lancedb_after.json`](runs/lancedb_after.json) |
| **Qdrant** (`qdrant-client==1.20.0`, in-memory, `chunk_size=1500`) | Shrinking-doc `UPDATE` via deterministic chunk-ID `upsert()` | DELETE `0/7` PASS, **UPDATE `3/3` FAIL** (orphaned tail chunks) | DELETE `0/7` PASS, **UPDATE `0/3` PASS** (delete by payload filter before `upsert()`) | `100.0%` -> `100.0%` | [`examples/qdrant_upsert_audit.py`](examples/qdrant_upsert_audit.py) · [`runs/qdrant_after.json`](runs/qdrant_after.json) |
| **LangGraph `SqliteStore`** (`langgraph-checkpoint-sqlite==3.2.0`) | Shrinking-doc `UPDATE` via deterministic `doc_id#chunk_i` `put()` | DELETE `0/7` PASS, **UPDATE `3/3` FAIL** (orphaned `#chunk_2` plaintext) | DELETE `0/7` PASS, **UPDATE `0/3` PASS** (`PRAGMA foreign_keys=ON` + delete prior chunks before `put()`) | `100.0%` -> `100.0%` | [`examples/langgraph_store_audit.py`](examples/langgraph_store_audit.py) · [`runs/langgraph_sqlite_diff.md`](runs/langgraph_sqlite_diff.md) |
| **Pre-Retrieval Question Cache** (`SQLiteCache` + ChromaDB + Ollama `qwen2.5:3b`, `--controls sampled`) | App-level question cache keyed before retrieval (`--warm-cache`) | Cold `0/7` / `0/3` PASS, **Warm-Cache `8/8` primed FAIL** | Cold `0/7` / `0/3` PASS, **Warm-Cache `0/8` PASS** (`cache.clear()` on mutation) | `95.0%` -> `95.0%` | [`examples/langchain_ollama_cache.py`](examples/langchain_ollama_cache.py) *(note: idiomatic LangChain `set_llm_cache()` keys on rendered prompt and does not hit this)* |

---

## Contributing a Reproducible Baseline (PR Checklist)

Community and maintainer PRs adding reproducible baselines for other RAG, vector store, or agent memory stacks are welcome. To keep entries verifiable:

1. **Pinned versions:** Include exact package/model versions and configuration flags in `examples/<stack>_audit.py` (with telemetry disabled where supported).
2. **Synthetic fixtures only:** Run the bundled `core_10_synthetic` suite (`--controls full`) with 0-PII data and no live credentials.
3. **Intact controls:** Confirm `sham_detect_rate == 100.0%` and `never_exposed_tier_a_fp_count == 0`.
4. **Verified receipt:** Commit the `--json` output in `runs/` and confirm `erasure-audit verify-run <receipt.json>` exits `0`.
5. **Clear attribution:** Label whether any leak comes from an upstream library default vs. an application integration pattern, and report any `P_utility` trade-off transparently.
