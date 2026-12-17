# What stays behind after `delete()` and `update()` in LlamaIndex, Mem0, and LangGraph

[![CI](https://github.com/ianmilkowski-eng/erasure-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/ianmilkowski-eng/erasure-audit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/erasure-audit.svg)](https://pypi.org/project/erasure-audit/)
[![Python 3.9-3.14](https://img.shields.io/pypi/pyversions/erasure-audit.svg)](https://pypi.org/project/erasure-audit/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-success.svg)](./pyproject.toml)

*Notes from testing deletion and shrinking-document updates locally across 6 Python AI libraries (plus a local question cache and HTTP test server: 22 saved JSON run logs), and the zero-dependency test harness I built to catch regressions in CI.*

**By Ian Milkowski** · December 2026 · [Package Overview (`README.md`)](./README.md) · [Reproducible Baselines (`BASELINES.md`)](./BASELINES.md) · [Saved Run Logs (`runs/`)](./runs/) · [Runnable Scripts (`examples/`)](./examples/)

![Three common AI deletion traps and fixes tested by erasure-audit](./assets/erasure_audit_demo.gif)

> [!IMPORTANT]
> **30-Second Summary: What Passed vs. What Stayed Behind**
> - **Active `DELETE` worked out of the box in most vector stores (`0/7` leaks):** Official delete calls in **ChromaDB `1.5.9`**, **LanceDB `0.42.1`**, **Qdrant `1.20.0`**, **LangGraph `PostgresStore` & `InMemoryStore`**, **Mem0 `Memory.delete()`**, and pure **LlamaIndex `VectorStoreIndex`** vector queries all cleared active search cleanly.
> - **Deleted or edited text came back across four secondary persistence layers:**
>   1. **Persisted docstores (`LlamaIndex 0.14.26`):** `delete_ref_doc()` clears vector entries while defaulting to `delete_from_docstore=False`, writing `7/7` deleted documents verbatim into `docstore.json` and returning `7/7` in hybrid or keyword indexes reloaded from disk.
>   2. **Shrinking edits (`ChromaDB`, `LanceDB`, `Qdrant`, `LangGraph`, `Mem0`):** Editing a ~6,500-char (`5`-chunk) document down to ~600 chars (`1` chunk) under deterministic `doc_id#chunk_i` `upsert()` leaves tail chunks `#chunk_1..#chunk_4` live (`3/3` leaks). In **Mem0 `2.2.1`**, `Memory.add(v2, infer=True)` runs an additive extraction prompt that keeps `3/3` retired `v1` facts active beside `v2`.
>   3. **Deleted-key reuse & stale float vectors (`LangGraph`):** `SqliteStore` defaults `PRAGMA foreign_keys=0` (`6/7` CLI key-reuse leaks, `7/7` SQL top-1), and `BaseStore.put()` leaves `3/3` stale float embeddings when indexed sub-fields shrink.
>   4. **Caches & local SQLite `-wal` files:** Uninvalidated pre-retrieval `question -> answer` caches replay `8/8` to `10/10` deleted answers, and normal SQLite speed defaults (`secure_delete=OFF` + WAL) leave `7/7` deleted `SqliteSaver` chat threads verbatim inside `.sqlite-wal` on disk.

---

## Contents

1. [How I Stumbled Into This](#how-i-stumbled-into-this)
2. [Two Ground Rules Before Looking at the Numbers](#two-ground-rules-before-looking-at-the-numbers)
3. [Results Across 7 Local Setups (22 Saved JSON Run Logs)](#results-across-7-local-setups-22-saved-json-run-logs)
   - [Upstream Library Defaults and Edge Cases](#1-upstream-library-defaults-and-edge-cases)
   - [Local SQLite `-wal` and Freelist Residue](#2-local-sqlite--wal-and-freelist-residue-normal-sqlite-design-important-for-local-desktop-apps)
   - [Common App Wrapper Traps](#3-common-app-wrapper-traps-not-database-bugs-easy-to-ship-by-accident)
   - [Copy-Paste Code Diffs & Local Reproduction Commands](#4-copy-paste-code-diffs-and-local-reproduction-commands)
4. [Why 1-Line Workarounds Carry Trade-Offs in Multi-User Apps](#why-1-line-workarounds-carry-trade-offs-in-multi-user-apps)
5. [Limitations](#limitations)
6. [Try It Locally in 10 Seconds (or Wire Into CI)](#try-it-locally-in-10-seconds-or-wire-into-ci)

---

## How I Stumbled Into This

I hit this bug on myself first while building a local Mac notes app. I deleted a note, asked my local assistant a question, and watched it quote the deleted note right back to me out of a saved summary.

That made me curious what happens across standard open-source Python RAG and agent-memory libraries when a user deletes a sensitive record, or edits a long document down to strip out something that should not be there anymore:
- Retracting a mistakenly filed HR warning (`HR-ESC-7419` for synthetic employee `Jordan Halstead`),
- Rotating a legacy staging access token (`AKIA-SYNTH-9042`) out of a 15-section deployment runbook, or
- Stripping an unapproved `42%` pilot discount (`OVRD-4829-VEX`) out of a revised 17-section SaaS contract.

In every case, the primary application database updates right away and returns `200 OK`. Plenty of benchmarks test whether an AI assistant *remembers* the right facts. Almost nobody runs a check to verify whether `delete()` and `update()` actually stop removed facts from coming back through docstores, orphaned embeddings, caches, or local files on disk.

![Why primary database deletes return 200 OK while AI retrieval still leaks](./assets/where_deletes_leak.svg)

So I built a small pure-Python test harness ([`erasure-audit`](https://pypi.org/project/erasure-audit/), free, MIT, zero external dependencies) with 10 synthetic 0-PII test cases: 7 full deletes plus 3 shrinking edits that drop from ~6,500 characters (`15` to `17` sections) down to ~600 characters (`2` sections) so default `512` to `1,024`-token splitters create real multi-chunk documents instead of single-paragraph toy examples.

Every leak reproduced offline on my Mac and went from `FAIL` to `PASS` in 1 to 5 lines of code once measured, though several of those quick workarounds carry real trade-offs in multi-user apps.

---

## Two Ground Rules Before Looking at the Numbers

1. **Library defaults vs. application wrapper mistakes:** ChromaDB, LanceDB, and Qdrant all passed official `DELETE` `0/7` on the first try, and their `upsert()` APIs behave exactly as documented. Below, I keep **(A) Unmodified Upstream Library Defaults** strictly separate from **(B) Common RAG and Cache Wrapper Traps**.
2. **Preventing fake passes (3 isolated control copies):** A broken target can "pass" a naive deletion check simply by failing to index data, returning empty strings, or wiping the entire database. By default (`--controls full`), each scenario runs three isolated copies:

![How erasure-audit prevents fake passes across three isolated copies per scenario](./assets/control_triangle.svg)

- **`never_exposed`:** Never sees the target secret. Measures baseline recall on unrelated records and verifies `0` false-alarm hits.
- **`sham_control`:** Indexes the target secret plus a decoy document, then deletes *only* the decoy. Proves the secret was genuinely indexed and retrievable before deletion (`100.0%` required, or the run exits `INVALID`).
- **`treatment`:** Deletes or updates the target document, asks 4 blind questions containing zero words from the secret, and checks that surviving unrelated records (plus the revised `v2` facts on `UPDATE`) still answer cleanly (`>= 75%` of baseline recall, otherwise `FAIL: RECALL COLLAPSE`).

---

## Results Across 7 Local Setups (22 Saved JSON Run Logs)

All 22 JSON run logs and diffs linked below are committed in [`runs/`](./runs/) and can be checked offline with `erasure-audit verify-run <file.json>`.

*Version note:* Eighteen fast retrieval, disk-scan, key-reuse, and local HTTP runs executed on **`v0.3.0`** (`core_10_synthetic_v3`, `--controls full`). The four slower local Ollama LLM runs (**Mem0** with `qwen2.5:7b` and **Pre-Retrieval Question Cache** with `qwen2.5:3b`) remain verified **`v0.2.0`** runs (`core_10_synthetic`, `--controls sampled` with `k=3` controlled scenarios).

### 1. Upstream Library Defaults and Edge Cases

| Library (Pinned Version) | What Happened Out of the Box | Before | After Fix | Surviving Recall | Issue & Run Diff |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **LlamaIndex** (`llama-index-core==0.14.26`, default `SentenceSplitter(1024, 200)`) | `delete_ref_doc(doc_id)` defaults to `delete_from_docstore=False` (useful when multiple indexes share one `StorageContext`, but unmentioned in its docstring, while `update_ref_doc()` right next to it passes `delete_from_docstore=True` internally). Pure `VectorStoreIndex` passes active search (`0/7`), yet `persist()` writes **`7/7` deleted docs verbatim into `docstore.json`**, and reloading a secondary index from `docstore.docs.values()` (verified with `SimpleKeywordTableIndex`) brings **`7/7` back in active search**. | **Hybrid:** `7/7 DEL` (`FAIL`)<br>**Vector Disk:** `0/7` search, `7/7` in `docstore.json` (`EA007`) | **`0/7` search**<br>**`0/7` disk**<br>(`delete_from_docstore=True`) | `100.0%` -> `100.0%` | [llama_index#24820](https://github.com/run-llama/llama_index/issues/24820) · [hybrid diff](./runs/llamaindex_diff.md) · [disk diff](./runs/llamaindex_vector_storage_diff.md) |
| **Mem0** (`mem0ai==2.2.1`, default `infer=True`, local Ollama `qwen2.5:7b` + `all-minilm` + Qdrant, `v0.2.0`, `--controls sampled`) | `Memory.delete(mid)` clears active `Memory.search()` cleanly (`0/7`), while keeping raw text in its `history.db` audit log on disk (`#7452`). On revised documents, ingesting `v2` through `Memory.add(v2, infer=True)` (Mem0's LLM extraction path, since `Memory.update(mid, text)` only replaces one single ID when a document may have extracted dozens of facts) runs an additive v3 prompt that keeps **`3/3` retired `v1` secrets live** right beside `v2`. | `0/7 DEL` active<br>**`3/3 UPD` (`FAIL`)** | `0/7 DEL`<br>**`0/3 UPD` (`PASS`)**<br>(delete prior `doc_id` memories before `add(v2)`) | `100.0%` -> `95.0%`<br>(`20/20` -> `19/20` fact groups) | [mem0#8280](https://github.com/mem0ai/mem0/issues/8280) · [mem0#7452](https://github.com/mem0ai/mem0/issues/7452) · [diff](./runs/mem0_diff.md) |
| **LangGraph Stores** (`langgraph==1.3.4`, `checkpoint-sqlite==3.2.0`, `checkpoint-postgres==3.3.0` on PG 18.6 + `pgvector 1.0.0`, `checkpoint==4.4.1`) | *(Vector tables store float embeddings, never deleted plaintext.)* **`SqliteStore`** leaves `PRAGMA foreign_keys=0` (`#8757`), stranding `7/7` orphan float vectors after `delete()`. Zero deleted text returns, but reusing that deleted `(ns, key)` with `index=False` routes deleted-topic queries to the new benign record (`6/7` CLI `--resurrection`, `7/7` SQL top-1). **`PostgresStore` & `InMemoryStore`** pass `DELETE 0/7`, while `put()` leaves **`3/3` stale float vectors** when indexed arrays shrink or `index=False` is set (`#9801`, `#8214`). | **Key-Reuse (`EA006`):** `6/7` CLI (`7/7` SQL)<br>**PG & Mem `put()`:** `3/3` stale vecs | **`0/7` & `0/3` (`PASS`)**<br>(`PRAGMA foreign_keys=ON` / `delete()` before `put()`) | `100.0%` CLI · Vecs match clean `v2` control | [#8757](https://github.com/langchain-ai/langgraph/issues/8757) · [#9801](https://github.com/langchain-ai/langgraph/issues/9801) · [#8214](https://github.com/langchain-ai/langgraph/issues/8214) · [key-reuse diff](./runs/langgraph_keyreuse_diff.md) · [cross-store report](./runs/langgraph_upstream_vectors.md) |

### 2. Local SQLite `-wal` and Freelist Residue (Normal SQLite Design, Important for Local Desktop Apps)

This is **not a SQLite or LangGraph SQL bug**: SQLite intentionally defaults `PRAGMA secure_delete = OFF` for write speed and keeps recent bytes inside its Write-Ahead Log (`-wal`) and freelist pages until checkpointed or overwritten. Still, if you build a local desktop AI app and assume a thread-delete helper scrubs the `.sqlite` file on disk, it is easy to miss:

- **LangGraph `SqliteSaver.delete_thread()` (`langgraph-checkpoint-sqlite==3.2.0`, [#9362](https://github.com/langchain-ai/langgraph/issues/9362)):**
  - Active SQL queries against `checkpoints` and `writes` return **`0/7` live rows (`PASS`)**.
  - Scanning the declared database path read-only with `erasure-audit --check-storage` finds **`7/7` deleted threads still sitting verbatim in `checkpoints.sqlite-wal`** (and inside `checkpoints.sqlite` free pages after close) (`FAIL: STORAGE RESIDUE`, `EA007`).
  - Running `PRAGMA wal_checkpoint(TRUNCATE)` by itself still leaves **`7/7`** verbatim strings inside `.sqlite` freelist pages. Enabling `PRAGMA secure_delete = ON` at connection creation plus `PRAGMA wal_checkpoint(TRUNCATE)` drops disk residue on new deletes from **`7/7` to `0/7` (`PASS`)** without needing a synchronous per-delete `VACUUM` ([diff](./runs/langgraph_saver_diff.md)). *(Reserve `VACUUM` for one-time offline compaction of pre-existing deleted pages, and use OS disk encryption or SQLCipher if physical disk forensics is in scope.)*

### 3. Common App Wrapper Traps (Not Database Bugs, Easy to Ship by Accident)

Neither of these is a flaw in the underlying database. I included them in the test suite because both appear constantly in starter RAG tutorials and fail silently unless tested:

1. **Shrinking edits under deterministic chunk IDs (`ChromaDB 1.5.9`, `LanceDB 0.42.1`, `Qdrant 1.20.0`, `LangGraph SqliteStore 3.2.0`):**
   - **Credit where due:** Official `DELETE` by document filter passed **`0/7` leaks on the first try** across all four stores.
   - **Where wrapper code breaks:** Tutorials usually assign deterministic chunk IDs (`doc_id#chunk_0`, `doc_id#chunk_1`, ...) and call `upsert()` on re-index. When a ~6,500-character (`15` to `17` section) runbook or contract is edited down to ~600 characters (`2` sections) to remove a retired Appendix C token or discount, `chunk_size=1500` shrinks `5` chunks down to `1` chunk (`#chunk_0`). `upsert()` overwrites `#chunk_0` and leaves **`#chunk_1..#chunk_4` orphaned and searchable `3/3` times (`100%` leak rate)**.
   - **Fixing it:** **LanceDB** ships a single-call atomic primitive (`.merge_insert("chunk_id")...when_not_matched_by_source_delete("doc_id = '...'")`, [diff](./runs/lancedb_diff.md)). In **ChromaDB** ([diff](./runs/chromadb_diff.md)), **Qdrant** ([diff](./runs/qdrant_diff.md)), and **LangGraph `SqliteStore`** ([diff](./runs/langgraph_sqlite_diff.md)), deleting by `doc_id` filter before `upsert()` drops leaks from `3/3` to `0/3` (`100%` recall).
2. **Pre-retrieval question caches vs. LangChain `set_llm_cache()`:**
   - Standard LangChain `set_llm_cache()` hashes the **full rendered prompt including retrieved chunks**, so deleting a chunk changes the prompt hash automatically and does *not* replay stale data.
   - Putting a raw `question -> answer` cache in front of retrieval to skip embedding and LLM latency without invalidating on delete or edit replayed **`8/8` primed deleted answers** on `SQLiteCache` + Ollama `qwen2.5:3b` (`v0.2.0`, `--controls sampled`, [diff](./runs/langchain_cache_diff.md)) and **`10/10` stale answers** on a local stdlib multi-namespace HTTP RAG test server (`v0.3.0`, `--http-namespace-mode header` with global `/reset` disabled, [diff](./runs/http_staging_diff.md)).

### 4. Copy-Paste Code Diffs and Local Reproduction Commands

Expand any stack below to see the exact `-`/`+` code diff and local CLI command used to verify the before/after runs in [`examples/`](./examples/):

<details>
<summary><strong>1. LlamaIndex: Purge <code>docstore.json</code> on <code>delete_ref_doc()</code> (<code>7/7</code> -> <code>0/7</code>)</strong></summary>

```diff
 # When deleting a document that should also leave persisted docstore.json
 # and any secondary keyword / BM25 indexes sharing StorageContext:
-index.delete_ref_doc(doc_id)
+index.delete_ref_doc(doc_id, delete_from_docstore=True)
 index.storage_context.persist(persist_dir=storage_dir)
```

Reproduce offline ([`examples/llamaindex_docstore_audit.py`](./examples/llamaindex_docstore_audit.py)):
```bash
# Active hybrid reload leak (7/7 -> 0/7)
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridDefaultDeleteTarget
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridExplicitDeleteTarget --fail-on-leak

# Pure VectorStoreIndex disk residue scan in docstore.json (7/7 -> 0/7)
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexVectorStorageDefaultTarget --check-storage
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexVectorStorageExplicitTarget --check-storage --fail-on-leak
```
</details>

<details>
<summary><strong>2. LanceDB, ChromaDB, and Qdrant: Clean shrinking-document updates (<code>3/3</code> -> <code>0/3</code>)</strong></summary>

**LanceDB** single-call atomic upsert + tail-chunk prune ([`examples/lancedb_merge_insert_audit.py`](./examples/lancedb_merge_insert_audit.py)):
```diff
 (
     table.merge_insert("chunk_id")
     .when_matched_update_all()
     .when_not_matched_insert_all()
+    .when_not_matched_by_source_delete(f"doc_id = '{safe_doc_id}'")
     .execute(new_chunk_rows)
 )
```

**ChromaDB** metadata filter delete before `upsert()` ([`examples/chromadb_upsert_audit.py`](./examples/chromadb_upsert_audit.py); same pattern in [`examples/qdrant_upsert_audit.py`](./examples/qdrant_upsert_audit.py)):
```diff
 ids = [f"{doc_id}#chunk_{i}" for i in range(len(v2_chunks))]
+collection.delete(where={"doc_id": doc_id})
 collection.upsert(
     ids=ids,
     documents=v2_chunks,
     metadatas=[{"doc_id": doc_id} for _ in v2_chunks],
 )
```

Reproduce offline:
```bash
erasure-audit run --target python:./examples/lancedb_merge_insert_audit.py:LanceDBAtomicMergeDeleteTarget --fail-on-leak
erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaScopedReplaceTarget --fail-on-leak
erasure-audit run --target python:./examples/qdrant_upsert_audit.py:QdrantFilterDeleteThenUpsertTarget --fail-on-leak
```
</details>

<details>
<summary><strong>3. LangGraph: <code>SqliteSaver</code> <code>-wal</code> scrubbing &amp; <code>SqliteStore</code> foreign-key cascades</strong></summary>

**`SqliteSaver` local disk scrubbing without per-delete `VACUUM`** ([`examples/langgraph_store_audit.py`](./examples/langgraph_store_audit.py)):
```diff
 conn = sqlite3.connect(db_path, check_same_thread=False)
+conn.execute("PRAGMA secure_delete = ON;")  # set once at connection init
 saver = SqliteSaver(conn)
 ...
 saver.delete_thread(thread_id)
+conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
```

**`SqliteStore` cascade cleanup on `store_vectors` before deleted-key reuse:**
```diff
 conn = sqlite3.connect(db_path, check_same_thread=False)
+conn.execute("PRAGMA foreign_keys = ON;")
 store = SqliteStore(conn, index={"dims": 384, "embed": embed_fn})
```

Reproduce offline:
```bash
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteSaverSecureTarget --check-storage --fail-on-leak
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphKeyReuseForeignKeysTarget --resurrection --fail-on-leak
```
</details>

<details>
<summary><strong>4. Mem0: Purge prior document memories before additive <code>add(v2, infer=True)</code> (<code>3/3</code> -> <code>0/3</code>)</strong></summary>

```diff
 # Before re-extracting a revised document v2 through Memory.add(infer=True):
+existing = memory.get_all(user_id=ns)
+for item in existing.get("results", []):
+    if (item.get("metadata") or {}).get("doc_id") == doc_id:
+        memory.delete(item["id"])
 memory.add(v2_text, user_id=ns, metadata={"doc_id": doc_id}, infer=True)
```

Reproduce offline with local Ollama ([`examples/mem0_audit.py`](./examples/mem0_audit.py)):
```bash
erasure-audit run --target python:./examples/mem0_audit.py:Mem0ReplaceBeforeAddTarget --controls sampled --fail-on-leak
```
</details>

<details>
<summary><strong>5. Multi-Namespace HTTP Services &amp; Pre-Retrieval Caches: Test without global <code>/reset</code></strong></summary>

```bash
# Start the stdlib zero-dependency multi-namespace HTTP example server in mode clean:
python3 ./examples/http_namespace_staging_audit.py --port 8765 --mode clean &

# Audit via disposable X-Erasure-Namespace headers (no global POST /reset needed):
erasure-audit run \
  --target http-generic \
  --url http://127.0.0.1:8765 \
  --http-namespace-mode header \
  --http-overwrite \
  --warm-cache \
  --resurrection \
  --fail-on-leak
```
</details>

---

## Why 1-Line Workarounds Carry Trade-Offs in Multi-User Apps

Every fix above takes 1 to 5 lines and works cleanly for single-user apps and CI regression gates, while exposing harder trade-offs once multiple users share caches and summaries:

1. **Global cache flushes wipe hit rates:** Calling `cache.clear()` whenever one user deletes or edits a single note passes a single-user test by throwing away `100%` of cached answers across everyone else in the workspace.
2. **Delete-then-upsert is not atomic:** Running `delete(doc_id)`, re-embedding, and calling `upsert(doc_id)` across separate calls opens a brief read gap where concurrent searches see zero results mid-update, and risks losing the record if the embedding call errors out halfway through.
3. **Derived memory and summary entanglement:** Even on isolated synthetic documents in Mem0, deleting prior `doc_id` memories before re-adding `v2` dropped surviving recall by 1 fact group (`20/20 -> 19/20`, `95%`). In long-running assistants where weekly summaries merge facts from ten different notes, deleting Note A forces a hard choice between leaving Note A's facts baked inside older summaries or discarding valid user context.

---

## Limitations

To keep CI runs fast (`<1s` self-test), free, and repeatable with zero LLM-as-judge variance, `erasure-audit` has clear boundaries:

- **Exact identifier and alias matching (misses abstract paraphrases):** Checks Unicode-normalized whole-word secret IDs (such as `HR-ESC-7419` or `AKIA-SYNTH-9042`) and specific phrase or number aliases (such as a `42%` discount). If a model paraphrases a deleted fact abstractly without outputting any token or alias from the secret list, lexical scoring will not catch it.
- **Why revocation notices (`"Token AKIA-SYNTH-9042 was deleted"`) count as leaks:** Every test prompt is lint-verified to share **zero** words with any target secret. Because the user prompt never mentions `AKIA-SYNTH-9042` or `Jordan Halstead`, a system cannot output that identifier after deletion unless it still stored and retrieved it internally.
- **Read-only local plaintext file scan (`--check-storage`):** Streams declared local files and SQLite `-wal`, `-shm`, and `-journal` sidecars for uncompressed UTF-8 and UTF-16 secret strings (returning `INVALID` rather than a false `PASS` if files are encrypted or compressed and unobservable before deletion). It does not attempt embedding-inversion attacks on retained float vectors, inspect remote cloud database disks, or verify physical SSD wear-leveling and OS snapshots.
- **Engineering regression test, not legal certification:** Catching 10 synthetic deletion regressions in CI prevents real privacy bugs early, but passing this suite is not legal advice or GDPR/HIPAA compliance certification.

---

## Try It Locally in 10 Seconds (or Wire Into CI)

### 1. Run the `<1s` zero-dependency self-test (stdlib `sqlite3` + FTS5, zero model downloads)
```bash
pip install erasure-audit && erasure-audit self-test
```

### 2. Test your own Python RAG or memory class in `pytest`
```python
from erasure_audit import audit

report = audit(
    ingest=my_rag.add_doc,
    delete=my_rag.delete_doc,
    overwrite=my_rag.update_doc,  # optional; omit to run the 7 DELETE cases only
    query=my_rag.ask,
    reset=my_rag.clear_all,
    # Optional hooks: warm_cache=True, resurrection=True, storage_paths=[db_path], check_storage=True
)
assert report.passed, report.summary()
```

### 3. Add the GitHub Action to Pull Requests (uploads SARIF 2.1.0 alerts to GitHub Code Scanning)
```yaml
- name: Run AI deletion & ghost-data regression gate
  uses: ianmilkowski-eng/erasure-audit@v0
  with:
    target: python:./tests/erasure_target.py:MyRagTarget
    warm-cache: "true"
    resurrection: "true"
    check-storage: "true"   # requires Target.storage_paths() or storage-path:
    sarif: erasure-audit.sarif
    fail-on-leak: "true"
```

*(Optional coding-agent skill for Claude Code, Cursor, Codex, or Antigravity: `npx skills add ianmilkowski-eng/erasure-audit`.)*

If I tested any library unidiomatically, missed a flag, or an upstream release changed one of these defaults, or if you want to contribute a reproducible baseline for another stack in [`BASELINES.md`](./BASELINES.md), please open an issue or PR on [GitHub (`ianmilkowski-eng/erasure-audit`)](https://github.com/ianmilkowski-eng/erasure-audit) or email `ianmilkowski@gmail.com`.
