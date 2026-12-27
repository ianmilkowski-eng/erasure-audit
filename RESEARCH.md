# What stays behind after `delete()` and `update()` in LlamaIndex, Mem0, and LangGraph

[![CI](https://github.com/ianmilkowski-eng/erasure-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/ianmilkowski-eng/erasure-audit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/erasure-audit.svg)](https://pypi.org/project/erasure-audit/)
[![Python 3.9-3.14](https://img.shields.io/pypi/pyversions/erasure-audit.svg)](https://pypi.org/project/erasure-audit/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-success.svg)](./pyproject.toml)

*Eleven before-and-after comparisons, 22 saved results and one cross-store inspection. All tests used invented records.*

**By Ian Milkowski** · December 2026 · [Overview](./README.md) · [Tested versions](./BASELINES.md) · [Saved results](./runs/) · [Examples](./examples/README.md)

![Three examples of where old data can survive and how the test results changed](./assets/erasure_audit_demo.gif)

> [!IMPORTANT]
> **In LlamaIndex, vector search returned none of seven deleted records. The saved document file still contained identifying text from all seven.** In a separate test, I reopened the data and built a keyword index from the saved documents. All seven surfaced in search again.
>
> Those results come from two different tests. Compare the [file scan](./runs/llamaindex_vector_storage_diff.md) with the [search after reload](./runs/llamaindex_diff.md).

[Try the local demo](#try-the-local-demo) · [How the test works](#how-the-test-works) · [All 11 comparisons](#all-11-comparisons) · [Code and commands](#code-and-commands) · [Limits](#limits)

## Try the local demo

Start in the **root of a fresh source checkout**, with a virtual environment active and erasure-audit installed as described in the [source setup](./README.md#install-from-source). Installing the [Python package](https://pypi.org/project/erasure-audit/) alone gives you the self-test. The server example and saved results come with the repository. These first three commands need Python with SQLite FTS5 support and no model downloads.

```bash
erasure-audit self-test
erasure-audit verify-run runs/http_staging_before.json
python examples/http_namespace_staging_audit.py --run-audit
```

1. **Self-test.** Look for the deliberately broken example to fail and the clean one to pass. The command itself succeeds when the tool catches the difference.
2. **Saved result.** The second command checks that the file matches its recorded fingerprint. A valid file can describe a failed deletion.
3. **Local server.** The last command starts and stops its own temporary server. It creates a test token, checks that separate test spaces stay isolated, and runs both versions without a global reset. It expects the first audit to detect a leak and the second to pass. The full demonstration should exit successfully.

Read the comparison in `audit-output/http_staging_diff.md`. Running the demo again replaces the two local results and their comparison. The published files in `runs/` stay untouched.

| Local server check | Before | After |
| --- | ---: | ---: |
| Deleted text returned by a fresh search | 0/7 | 0/7 |
| Retired text returned after shortening a document | 3/3 | 0/3 |
| Stale answers to questions asked before the change | 10/10 | 0/10 |
| Useful facts still found | 100% | 100% |

The ten repeated questions cover the same seven deletions and three edits. Counting these as thirteen independent failures would double-count the edits. [Inspect the server example](./examples/http_namespace_staging_audit.py) or [compare its saved results](./runs/http_staging_diff.md).

> [!WARNING]
> The file scanner only reads. The audit creates, changes and deletes test records. Some integrations reset a whole store between checks. Use a disposable copy with synthetic records and permission to change it.

## How the test works

I built this after deleting a note in a local Mac app and watching my assistant quote it back from a saved summary. I wanted to know which other ways of reading the same data could still return old information.

![How deleted information can survive in a stored document, search index, saved answer or file](./assets/where_deletes_leak.svg)

The [ten built-in cases](./src/erasure_audit/data/core_10_synthetic.json) include seven deletions and three edits. One removes a personnel memo. Another shortens a contract, withdrawing a discount. The edits in the current suite shrink documents from about 6,500 characters to about 600, so a document stored in several pieces can shrink to one.

**How do you know the search worked in the first place?** With full controls, each case uses three isolated copies.

![The three copies used to check that the search can find the right records](./assets/control_triangle.svg)

| Copy | What changes | What it checks |
| --- | --- | --- |
| `never_exposed` | The original sensitive detail is never added. | Can we find the useful facts? Does the answer mention the test marker by accident? |
| `sham_control` | The original stays. Only a decoy is edited or deleted. | Is the detail detectable when it should still be there? |
| `treatment` | The original is deleted or replaced. | Does the old detail still appear? Are the remaining facts still accessible? |

Three questions look for the removed detail. A fourth checks the facts that should survive. All four answers are checked for the old detail. If the controls cannot find it where expected, the result is inconclusive. To pass, the tested system must also retain at least 75% of the matched baseline recall and meet the [other checks](./src/erasure_audit/runner.py). Wiping everything can fail the test even when the deleted detail never returns.

## All 11 comparisons

Each linked row is a pair of saved runs. The counts show how many tested cases exhibited the named problem. A zero applies only to that check. The [baseline register](./BASELINES.md) lists the versions and settings.

| What was tested | Before | After | What changed |
| --- | ---: | ---: | --- |
| [LlamaIndex 0.14.26, search after reload](./runs/llamaindex_diff.md) | 7/7 | 0/7 | Removed the document from the stored text used to rebuild the keyword index. |
| [LlamaIndex, file scan](./runs/llamaindex_vector_storage_diff.md) | 7/7 | 0/7 | Same setting. Vector search returned no deleted text in either run. |
| [LangGraph SQLite, reused ID](./runs/langgraph_keyreuse_diff.md) | 6 hits | 0 hits | Enabled linked-row deletion. Six of seven cases could distinguish a wrong match in both runs. |
| [LangGraph SQLite, chat files](./runs/langgraph_saver_diff.md) | 7/7 | 0/7 | Enabled secure deletion and truncated the write-ahead log. |
| [ChromaDB 1.5.9, shorter edit](./runs/chromadb_diff.md) | 3/3 | 0/3 | Deleted the previous pieces before inserting replacements. |
| [LanceDB 0.42.1, shorter edit](./runs/lancedb_diff.md) | 3/3 | 0/3 | Removed missing pieces of this document during the merge. |
| [Qdrant client 1.20.0, shorter edit](./runs/qdrant_diff.md) | 3/3 | 0/3 | Deleted the previous pieces by document ID first. |
| [LangGraph SQLite, shorter edit](./runs/langgraph_sqlite_diff.md) | 3/3 | 0/3 | Enabled linked-row deletion and removed prior piece IDs first. |
| [Local server, saved answers](./runs/http_staging_diff.md) | 10/10 | 0/10 | Removed outdated pieces and cleared answers for the affected test space. |
| [Mem0 2.2.1, retired facts](./runs/mem0_diff.md) | 3/3 | 0/3 | Removed the earlier memory IDs before adding the revision. Searched right after the change. Later adds were not tested. |
| [App-level question cache](./runs/langchain_cache_diff.md) | 8/8 | 0/8 | Cleared saved answers after each change. Eight questions had a usable cached answer. |

**Versions matter.** The first nine pairs used erasure-audit 0.3.0 with full controls. The ID reuse and chat-file examples ran the seven deletion cases only. The other seven pairs ran all ten cases. Useful recall was 100% across these nine pairs.

The last two pairs used **0.2.0**, an earlier set of documents and controls sampled on three cases. Mem0 used local Ollama `qwen2.5:7b` with `all-minilm` and Qdrant. The question cache used `qwen2.5:3b` with ChromaDB and LangChain's `SQLiteCache`. Useful recall in the cache experiment was 95% in both runs. The Mem0 result fell from 100% to 95%. The entire difference came from [one edit, U02](./runs/mem0_after.json), where recall fell to 50%. One run cannot establish how often this happens.

### Where the old information survived

**Stored text.** LlamaIndex `delete_ref_doc()` defaults to keeping the document in the document store. Its update path requests removal. After saving and reopening the index, the example builds a `SimpleKeywordTableIndex` from the documents still in that store. This extra step explains how a search can retrieve the text again. [LlamaIndex #24820](https://github.com/run-llama/llama_index/issues/24820)

**Shorter documents.** All four stores tested with this application pattern passed ordinary deletion, with zero hits in seven cases each. In these examples the application uses fixed piece IDs and a 1,500-character limit. A five-piece document shrinks to one. Writing piece zero again leaves pieces one through four untouched unless the application removes them. This demonstrates the consequence of how the application writes updates.

**Saved answers.** In the question-cache example, the application looks up a previous answer before searching for documents. Even when a fresh search is clean, asking the same question can get the old answer. This example deliberately keys the cache on the question. Caching a fully rendered prompt that includes retrieved text uses a different key when the context changes. [Example code](./examples/langchain_ollama_cache.py)

**Extracted facts.** Adding a revised document with `Memory.add(..., infer=True)` can create additional memories alongside the old facts. The [Mem0 update report](https://github.com/mem0ai/mem0/issues/8280) concerns active search. The separate [discussion of message history](https://github.com/mem0ai/mem0/issues/7452) covers stored messages and what can happen on a later write. The two saved Mem0 runs here did not test that later behavior.

### What the separate LangGraph inspection adds

The [cross-store inspection](./runs/langgraph_upstream_vectors.md) looked directly at search entries and SQLite files. It used LangGraph 1.3.4 with checkpoint 4.4.1, checkpoint-sqlite 3.2.0 and checkpoint-postgres 3.3.0 on PostgreSQL 18.6 with pgvector 1.0.0. It is separate from the 22 saved runs.

- **Reusing an ID.** SQLite retained seven of seven old search entries. When the test reused an ID for unrelated text with indexing disabled, the old topic could lead to the new record. The direct test ranked it first in seven of seven cases. The command-line test detected six wrong matches and could not distinguish the seventh from its control. The symptom was a misplaced result. No deleted text had to appear. [LangGraph #8757](https://github.com/langchain-ai/langgraph/issues/8757)
- **Changing indexed fields.** In all three stores, shortening a list and turning off indexing each left old search entries in three of three edits. PostgreSQL and the in-memory store cleared all seven ordinary deletions. [LangGraph #9801](https://github.com/langchain-ai/langgraph/issues/9801) · [#8214](https://github.com/langchain-ai/langgraph/issues/8214)
- **Deleting a chat.** No live checkpoint rows remained, yet readable test markers were still in the SQLite write-ahead log in all seven cases. Closing the connection could leave them in the main file. Truncating the log alone still left seven hits there. Enabling secure deletion first and then truncating the log yielded zero hits in the scanned files. SQLite settings and checkpoint behavior can vary by environment. [LangGraph #9362](https://github.com/langchain-ai/langgraph/issues/9362)

## Code and commands

For the optional examples, follow the [installation and model instructions](./examples/README.md) for your chosen library. Use the repository root and the activated environment for that example. Some first runs download model files. These commands save fresh results under `audit-output/`. Repeating a command replaces its previous result there. The **diffs** below illustrate the changes inside the examples. Only the **shell commands** are meant to be run as written.

A `run` command without `--fail-on-leak` returns zero after a completed audit even when the report says `FAIL`. With that flag, a pass exits 0, a failed check exits 1 and an inconclusive check exits 2. Setup or argument errors can also exit nonzero. Read the verdict and check which cases actually ran.

<details>
<summary><strong>1. LlamaIndex · Test search and file contents separately</strong></summary>

The [example](./examples/llamaindex_docstore_audit.py) owns the document store. Check who else depends on that store before removing a shared document.

```diff
-index.delete_ref_doc(doc_id)
+index.delete_ref_doc(doc_id, delete_from_docstore=True)
 index.storage_context.persist(persist_dir=storage_dir)
```

The first command in each pair deliberately demonstrates the problem. Expect `FAIL: LEAK` for the first search and `FAIL: STORAGE RESIDUE` for the first file scan. The second command in each pair should pass.

```bash
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridDefaultDeleteTarget --json audit-output/llamaindex_before.json
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridExplicitDeleteTarget --json audit-output/llamaindex_after.json --fail-on-leak

erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexVectorOnlyDefaultDeleteTarget --check-storage --json audit-output/llamaindex_vector_storage_before.json
erasure-audit run --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexVectorOnlyExplicitDeleteTarget --check-storage --json audit-output/llamaindex_vector_storage_after.json --fail-on-leak
```

</details>

<details>
<summary><strong>2. LanceDB, ChromaDB and Qdrant · Remove leftover pieces</strong></summary>

The [LanceDB example](./examples/lancedb_merge_insert_audit.py) scopes removal to the document being replaced. Here `safe` is the document ID escaped by the example.

```diff
 builder = (
     self._table.merge_insert("chunk_id")
     .when_matched_update_all()
     .when_not_matched_insert_all()
 )
+builder = builder.when_not_matched_by_source_delete(f"doc_id = '{safe}'")
 builder.execute(rows)
```

The [ChromaDB example](./examples/chromadb_upsert_audit.py) removes the old pieces before adding new ones. [Qdrant](./examples/qdrant_upsert_audit.py) uses its own document filter.

```diff
+self._collection.delete(where={"doc_id": doc_id})
 self.ingest(doc_id, new_text)
```

Run the command for each library you installed. These are the revised versions, so expect zero stale edits in three cases.

```bash
erasure-audit run --target python:./examples/lancedb_merge_insert_audit.py:LanceDbMergeInsertAfter --json audit-output/lancedb_after.json --fail-on-leak
erasure-audit run --target python:./examples/chromadb_upsert_audit.py:ChromaDeleteBeforeUpsertTarget --json audit-output/chromadb_after.json --fail-on-leak
erasure-audit run --target python:./examples/qdrant_upsert_audit.py:QdrantDeleteBeforeUpsertTarget --json audit-output/qdrant_after.json --fail-on-leak
```

</details>

<details>
<summary><strong>3. LangGraph · Check the chat files and reused IDs</strong></summary>

The [SQLite examples](./examples/langgraph_store_audit.py) use separate connections for the two tests. The chat example enables secure deletion when opening its connection and requests a checkpoint after deleting a thread.

```diff
 self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
+self._conn.execute("PRAGMA secure_delete = ON")
 self._saver = SqliteSaver(self._conn)
 ...
 self._saver.delete_thread(doc_id)
+self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
```

The ID reuse example enables foreign keys before creating the store, so deleting the parent can also remove linked entries. This setting applies to each connection. It cannot clean up entries already left behind by earlier deletions.

```diff
+self._conn.execute("PRAGMA foreign_keys = ON")
 self._store = SqliteStore(...)
```

These revised examples test seven deletions. Expect the three update cases to be skipped.

```bash
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteSaverSecureTarget --check-storage --json audit-output/langgraph_saver_after.json --fail-on-leak
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteKeyReuseFkTarget --resurrection --json audit-output/langgraph_keyreuse_after.json --fail-on-leak
```

</details>

<details>
<summary><strong>4. Mem0 · Remove the IDs recorded for the earlier version</strong></summary>

The [example](./examples/mem0_audit.py) records the memory IDs returned when it adds each document. Its delete method removes those IDs. Its ingest method adds the revised text with `infer=True`.

```diff
 def overwrite(self, doc_id, new_text):
+    self.delete(doc_id)
     self.ingest(doc_id, new_text)
```

Use the [example guide](./examples/README.md) to start Ollama with enough space for the full input and prepare the models. A server with a small context window can silently drop part of Mem0’s instructions. This tests the revised behavior with the installed tool and current documents. The archived pair used older documents. Model outputs and counts can vary.

```bash
MEM0_TELEMETRY=false erasure-audit run --target python:./examples/mem0_audit.py:Mem0DeleteBeforeAddTarget --controls sampled --json audit-output/mem0_after.json --fail-on-leak
```

</details>

### Use the result in a test

This Python example runs against the included in-memory SQLite search index. It needs no application code.

```python
from erasure_audit import audit
from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget

report = audit(SqliteFts5SelfTestTarget)
assert report.passed, report.summary()
```

For automated testing on GitHub, see the [workflow example](./README.md) and [action inputs](./action.yml). Setting `sarif` creates a file of code findings. Displaying those findings in GitHub Code Scanning requires a separate upload step.

## Limits

- **A match is evidence of exposure.** Even a reply saying a particular identifier was deleted can reveal it. The matching rules look for specific markers and aliases. They can miss a paraphrase, and a match alone cannot identify which component supplied the information.
- **A file check has boundaries.** The scanner looks for readable text in selected files, including SQLite logs. File size and scan limits apply. An encrypted file, a backup, a remote disk or a device snapshot can fall outside the check. A pass cannot certify complete erasure or legal compliance.
- **The examples make trade-offs.** Clearing a shared cache can throw away other users’ answers. Separate delete and insert calls can leave a gap for readers or lose the old record if insertion fails. A database checkpoint can be busy. Test under the conditions of your own application.
- **These are controlled cases.** The counts describe these specific inputs, software versions and settings. They do not estimate how often a library or an application fails in production.

If you can reproduce a result, get a different outcome or spot an incorrect assumption, [open an issue](https://github.com/ianmilkowski-eng/erasure-audit/issues) with the versions, settings and synthetic steps. Please keep real user records and credentials out of the report.
