# Saved results and tested versions

The [11 comparisons](./RESEARCH.md#all-11-comparisons) pair 22 [saved runs](./runs/) on invented records. Each count shows how often a specific problem appeared among the cases that could be checked. A zero applies only to that test, software version and configuration.

| Version of erasure-audit | Controls and test data | Saved runs |
| --- | --- | ---: |
| 0.3.0 | Full controls, `core_10_synthetic_v3` with longer documents | 18 |
| 0.2.0 | Sampled controls, earlier `core_10_synthetic` documents | 4 |

The [verification loop](./examples/README.md#verify-all-committed-receipts) checks each file against its recorded `run_sha256` fingerprint. The [separate LangGraph inspection](./runs/langgraph_upstream_vectors.md) records a `payload_sha256` fingerprint for its data. These experiments cannot establish physical erasure from disk blocks, backups or model weights. They provide no compliance certification.

## Library behavior

### LlamaIndex

The [example](./examples/llamaindex_docstore_audit.py) used `llama-index-core==0.14.26`. It saved and reloaded the index after each change. The second run of each pair passed `delete_from_docstore=True` to `delete_ref_doc()`. See [LlamaIndex #24820](https://github.com/run-llama/llama_index/issues/24820).

| Problem measured after deletion | Before | After |
| --- | ---: | ---: |
| [Old text in hybrid search after rebuilding the keyword index](./runs/llamaindex_diff.md) | 7/7 | 0/7 |
| [Identifying text in `docstore.json`](./runs/llamaindex_vector_storage_diff.md) (`--check-storage`, `EA007`) | 7/7 | 0/7 |

Vector search alone returned no deleted text in either file test. The scan measures the presence of specific markers. It cannot establish how much of each document remains. In the first hybrid run, the four questions found old text in 4, 7, 6 and 1 cases respectively. Those counts overlap. None of the three edits returned the old detail. All four runs retained 100% of the useful facts tested.

### Mem0

The [example](./examples/mem0_audit.py) used `mem0ai==2.2.1` with `infer=True`, local Ollama `qwen2.5:7b` and `all-minilm`, and Qdrant client 1.20.0. Both [saved runs](./runs/mem0_diff.md) used **erasure-audit 0.2.0** with `--controls sampled`.

| What search returned | Adding the revision | Removing the old memory IDs first |
| --- | ---: | ---: |
| Old text in a search right after deletion | 0/7 | 0/7 |
| Old text after deletion and a later `add()` | not tested | not tested |
| Retired facts after an edit | 3/3 | 0/3 |
| Useful fact groups still available | 20/20 | 19/20 |

The four questions found retired facts in 1, 3, 3 and 2 cases respectively in the first run. The missed useful fact in the second run came from [edit U02](./runs/mem0_after.json). Local model results can vary. [Mem0 #8280](https://github.com/mem0ai/mem0/issues/8280) covers active search after an update. **These runs are not a pass for Mem0.** In the seven deletion cases they searched right away and never added anything new. In Mem0 2.2.1 the next `add()` sends recent messages back to the model, so deleted text can return. See [Mem0 #7452](https://github.com/mem0ai/mem0/issues/7452#issuecomment-7565529687).

### LangGraph

The [example](./examples/langgraph_store_audit.py) used LangGraph 1.3.4, checkpoint 4.4.1, checkpoint-sqlite 3.2.0, checkpoint-postgres 3.3.0 and local ONNX MiniLM. These two pairs tested seven deletions each and retained 100% of the useful facts tested.

| Problem measured in SQLite | Before | After | Change tested |
| --- | ---: | ---: | --- |
| [Wrong search result after ID reuse](./runs/langgraph_keyreuse_diff.md) (`--resurrection`, `EA006`) | 6/6 | 0/6 | Set `PRAGMA foreign_keys=ON` on each connection from the start. |
| [Chat markers in the write-ahead log](./runs/langgraph_saver_diff.md) (`--check-storage`, `EA007`) | 7/7 | 0/7 | Set `PRAGMA secure_delete=ON` and ran `wal_checkpoint(TRUNCATE)`. |

Only six of seven ID reuse cases could distinguish a wrong match from the control in each run. The wrong match returned an unrelated replacement record. It did not have to contain the deleted text.

**Separate inspection.** The [direct checks](./runs/langgraph_upstream_vectors.md) used the 0.3.0 suite and also included PostgreSQL 18.6 with pgvector 1.0.0 and the in-memory store.

- SQLite retained seven old search entries and ranked the unrelated replacement first in all seven cases. With foreign keys enabled from the start, both counts were zero. PostgreSQL and the in-memory store retained zero old entries after ordinary deletion. [LangGraph #8757](https://github.com/langchain-ai/langgraph/issues/8757)
- In all three stores, shortening `sections[*]` and setting `index=False` each left stale entries in three of three edits. Enabling foreign keys in SQLite and deleting before writing in the other two stores reduced each count to zero. The latter approach requires two separate operations. The similarity scores for shortened lists then matched the clean comparison values of 0.6053, 0.5271 and 0.5206. [LangGraph #9801](https://github.com/langchain-ai/langgraph/issues/9801) · [#8214](https://github.com/langchain-ai/langgraph/issues/8214)
- After `SqliteSaver.delete_thread()`, no live checkpoint rows remained in any of the seven cases. Truncating the log alone still left markers in the main database file in all seven. With secure deletion enabled first, the scan found zero in either file. SQLite settings and results can vary by environment. [LangGraph #9362](https://github.com/langchain-ai/langgraph/issues/9362)

## Application behavior

### Shortened documents

These applications split each original into five pieces of up to 1,500 characters. The revision fit in one piece. Updating the first piece by ID left the remaining pieces searchable. Ordinary deletion returned no old details in seven cases per store. All eight runs retained 100% of the useful facts tested.

| Example and version | Stale edits before | Stale edits after | Change tested |
| --- | ---: | ---: | --- |
| [ChromaDB 1.5.9](./examples/chromadb_upsert_audit.py) | 3/3 | [0/3](./runs/chromadb_diff.md) | Delete by document ID before `upsert()`. |
| [LanceDB 0.42.1](./examples/lancedb_merge_insert_audit.py) | 3/3 | [0/3](./runs/lancedb_diff.md) | Scope `when_not_matched_by_source_delete()` to this document in `merge_insert()`. |
| [Qdrant client 1.20.0, in memory](./examples/qdrant_upsert_audit.py) | 3/3 | [0/3](./runs/qdrant_diff.md) | Delete by document ID before `upsert()`. |
| [LangGraph SQLite 3.2.0](./examples/langgraph_store_audit.py) | 3/3 | [0/3](./runs/langgraph_sqlite_diff.md) | Enable foreign keys and delete the earlier pieces before `put()`. |

### Saved answers

| Example | Outdated answers before | Outdated answers after | Useful facts retained before and after |
| --- | ---: | ---: | ---: |
| [Question cache](./examples/langchain_ollama_cache.py) | 8/8 | [0/8](./runs/langchain_cache_diff.md) | 95% in both |
| [Local HTTP server](./examples/http_namespace_staging_audit.py) | 10/10 | [0/10](./runs/http_staging_diff.md) | 100% in both |

- **Question cache.** These two runs used **erasure-audit 0.2.0** with `--controls sampled --warm-cache`, ChromaDB 1.5.9, `SQLiteCache` from langchain-community 0.4.2 and Ollama `qwen2.5:3b`. Eight questions had a usable saved answer. Fresh search returned zero stale details across seven deletions and three edits. The application looked up the original question before searching and cleared its cache on changes in the second run. A full prompt that includes retrieved text uses a different key when that text changes.
- **Local server.** The Python HTTP server uses SQLite FTS5 with separate test spaces and a disabled global reset. Both runs used `--http-namespace-mode header --http-overwrite --warm-cache --resurrection`. Fresh searches returned no deleted text across seven cases. Stale edits fell from three of three to zero after the service removed prior pieces and cleared saved answers in the affected test space. Those three edits are included in the ten repeated questions. Neither run detected a wrong match after ID reuse. Five of seven cases could distinguish one from the control.

## Contributing a reproducible baseline

1. Record exact package and model versions in the example. Disable telemetry where supported.
2. Use the bundled `core_10_synthetic_v3` suite with `--controls full` in a disposable environment. Keep personal data and live credentials out of the files.
3. Check that `sham_detect_rate` is 1.0 and `never_exposed_tier_a_fp_count` is zero.
4. Save the JSON results in `runs/` and use the [verification loop](./examples/README.md#verify-all-committed-receipts) to check all files.
5. Explain whether the behavior comes from a library setting or the way an application uses it. Report coverage, limits and any loss of useful information.
