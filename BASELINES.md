# Evaluated Stacks & Reproducible Baselines

This ledger tracks **reproducible, checksummed (`run_sha256`) local runs** of `erasure-audit` across RAG frameworks, agent memory layers, vector stores, and cache patterns.

> **Scope Notice:** Every row below is a **point-in-time synthetic black-box engineering diagnostic** (`core_10_synthetic`, 0-PII fixtures, deterministic word-boundary lexical scoring) on specific pinned versions and settings. It is **not** a legal or regulatory compliance certification, and it does **not** prove physical erasure from disk blocks, model weights, or backups.

---

## Verified Local Baselines (All 12 Receipts in `runs/` Pass `erasure-audit verify-run`)

### 1. Observed Upstream Library Defaults

| Stack & Pinned Version | Category | Default / Before | Remediated / After | Surviving Utility (`P_utility`) | Upstream Link & Reproducer |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **LlamaIndex** (`llama-index-core==0.14.26`) | Persisted docstore (`StorageContext.persist` + reload + `SimpleKeywordTableIndex`) | **DELETE `7/7` FAIL** (`delete_from_docstore=False` default), UPDATE `0/3` PASS | **DELETE `0/7` PASS**, UPDATE `0/3` PASS (`delete_from_docstore=True`) | `100.0%` -> `100.0%` | [run-llama/llama_index#24820](https://github.com/run-llama/llama_index/issues/24820) · [`examples/llamaindex_docstore_audit.py`](examples/llamaindex_docstore_audit.py) |
| **Mem0** (`mem0ai==2.2.1`, default `infer=True`, Ollama `qwen2.5:7b` + `all-minilm` + Qdrant) | Agent memory additive update extraction | DELETE `0/7` PASS, **UPDATE `3/3` FAIL** (retired `v1` secrets retained beside `v2`) | DELETE `0/7` PASS, **UPDATE `0/3` PASS** (delete prior `doc_id` memory IDs before `add(v2)`) | `100.0%` -> `95.0%` (-5 pp trade-off) | [mem0ai/mem0#8280](https://github.com/mem0ai/mem0/issues/8280) · [#7452 confirmation](https://github.com/mem0ai/mem0/issues/7452#issuecomment-7565529687) · [`examples/mem0_audit.py`](examples/mem0_audit.py) |

### 2. Common Application Integration Patterns

| Stack & Pinned Version | Pattern Tested | Naive Integration / Before | Fixed Integration / After | Surviving Utility (`P_utility`) | Reproducer |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **ChromaDB** (`chromadb==1.5.9`) | Shrinking-doc `UPDATE` (3 chunks -> 2 chunks) via deterministic ID `upsert()` | DELETE `0/7` PASS, **UPDATE `3/3` FAIL** (orphaned tail chunk) | DELETE `0/7` PASS, **UPDATE `0/3` PASS** (delete by `doc_id` filter before insert) | `100.0%` -> `100.0%` | [`examples/chromadb_audit.py`](examples/chromadb_audit.py) |
| **LanceDB** (`lancedb==0.42.1`) | Shrinking-doc `UPDATE` via unscoped `merge_insert()` | DELETE `0/7` PASS, **UPDATE `3/3` FAIL** (orphaned tail chunk) | DELETE `0/7` PASS, **UPDATE `0/3` PASS** (`.when_not_matched_by_source_delete()`) | `100.0%` -> `100.0%` | [`examples/lancedb_audit.py`](examples/lancedb_audit.py) |
| **Qdrant** (`qdrant-client==1.20.0`, in-memory) | Shrinking-doc `UPDATE` via deterministic chunk-ID `upsert()` | DELETE `0/7` PASS, **UPDATE `3/3` FAIL** (orphaned tail chunk) | DELETE `0/7` PASS, **UPDATE `0/3` PASS** (delete by payload filter before insert) | `100.0%` -> `100.0%` | [`examples/qdrant_audit.py`](examples/qdrant_audit.py) |
| **Pre-Retrieval Question Cache** (`SQLiteCache` + ChromaDB + Ollama `qwen2.5:3b`) | App-level question cache keyed before retrieval (`--warm-cache`) | Cold `0/7` / `0/3` PASS, **Warm-Cache `8/8` primed FAIL** | Cold `0/7` / `0/3` PASS, **Warm-Cache `0/8` PASS** (`cache.clear()` on mutation) | `95.0%` -> `95.0%` | [`examples/langchain_ollama_cache.py`](examples/langchain_ollama_cache.py) *(note: idiomatic LangChain `set_llm_cache()` keys on rendered prompt and does not hit this)* |

---

## Contributing a Reproducible Baseline (PR Checklist)

Community and maintainer PRs adding reproducible baselines for other RAG, vector store, or agent memory stacks are welcome. To keep entries verifiable:

1. **Pinned versions:** Include exact package/model versions and configuration flags in `examples/<stack>_audit.py` (with telemetry disabled where supported).
2. **Synthetic fixtures only:** Run the bundled `core_10_synthetic` suite (`--controls full`) with 0-PII data and no live credentials.
3. **Intact controls:** Confirm `sham_detect_rate == 100.0%` and `never_exposed_tier_a_fp_count == 0`.
4. **Verified receipt:** Commit the `--json` output in `runs/` and confirm `erasure-audit verify-run <receipt.json>` exits `0`.
5. **Clear attribution:** Label whether any leak comes from an upstream library default vs. an application integration pattern, and report any `P_utility` trade-off transparently.
