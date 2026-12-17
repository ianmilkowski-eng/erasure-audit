# erasure-audit

[![CI](https://github.com/ianmilkowski-eng/erasure-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/ianmilkowski-eng/erasure-audit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/erasure-audit.svg)](https://pypi.org/project/erasure-audit/)
[![Python 3.9–3.14](https://img.shields.io/pypi/pyversions/erasure-audit.svg)](https://pypi.org/project/erasure-audit/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

**A zero-dependency Python SDK and CI regression gate that catches ghost data after `DELETE` and `UPDATE` in RAG, vector DB, full-text search, memory, and response-cache pipelines.**

When a user deletes a record or revises a document to strip a retired secret or contract clause, primary storage deletes it, while default-retained docstores, additive agent memory extractors, orphaned vector chunks, or uninvalidated question caches keep serving the removed text. `erasure-audit` runs isolated black-box tests with built-in experimental controls (`treatment`, `sham_control`, `never_exposed`) so a target cannot fake a pass by returning blank responses or failing to ingest.

> [!TIP]
> **Read the empirical study ([`RESEARCH.md`](./RESEARCH.md)):** Plain-English results, architecture diagrams, and copy-paste `-`/`+` fixes across **LlamaIndex**, **Mem0**, **LangGraph**, **ChromaDB**, **LanceDB**, **Qdrant**, and pre-retrieval caches (backed by [22 verifiable JSON run logs](./runs/)).

![Three common AI deletion traps and fixes tested by erasure-audit](./assets/erasure_audit_demo.gif)

- **Pure stdlib core:** `dependencies = []`, Python `3.9`–`3.14`, zero external packages required.
- **10 multi-chunk synthetic 0-PII scenarios (`core_10_synthetic_v3`):** 7 `DELETE` (`D01`–`D07`, including multi-chunk `D03`) + 3 shrinking-edit `UPDATE` cases (`U01`–`U03`, `~6,400–6,700` chars / `~1,100–1,150` tokens shrinking to `~550–670` chars so unmodified `512–1024`-token and `4,000`-char splitters split cleanly), automatically linted for blind-probe disjointness, filler disjointness, lexical anchors, `>=75%` tail-chunk placement, and benign resurrection fixtures.
- **4 opt-in lifecycle & safety layers (`v0.3.0`):**
  - `--warm-cache`: catches pre-retrieval/response caches replaying deleted data (`S5`).
  - `--resurrection`: catches deleted data resurfacing after a benign follow-up write (`Mem0 #7452`) or deleted-key reuse (`LangGraph #8757`).
  - `--http-namespace-mode` / `set_namespace=`: isolates test arms in unique disposable synthetic namespaces (verified by an automatic 2-namespace preflight check) so staging servers never need a global `POST /reset` wipe.
  - `--check-storage` / `--storage-path`: read-only streaming local file byte scanner (with automatic SQLite `-wal`/`-shm`/`-journal` sidecars) that catches verbatim Tier-A canary bytes left on disk (`LangGraph SqliteSaver #9362`) under the Control Triangle.
- **CI-ready outputs:** Terminal scorecard, Stakeholder Markdown report, JUnit XML (`--junit`), SARIF 2.1.0 (`--sarif`, rules `EA001`–`EA007`), GitHub Step Summary (`--github-summary`), canonical JSON checksums (`verify-run`), and anti-gaming Before/After regression diffs (`diff --fail-on-regression`).
- **Research write-up & evaluated baselines:** Read [`RESEARCH.md`](./RESEARCH.md) for the plain-English test write-up + visual walkthrough, and see [`BASELINES.md`](./BASELINES.md) for saved before/after stack run logs and instructions for submitting reproducible community/maintainer baselines.

---

## Observed Live Audits (Unmodified Open-Source Stacks)

All 22 CLI runs below (11 Before/After pairs) were executed live on unmodified upstream packages (committed in [`runs/`](./runs/) and verifiable via `erasure-audit verify-run`), alongside the cross-store LangGraph upstream vector & WAL report. Eighteen fast retrieval, storage-scan, resurrection, and staging HTTP runs executed on `v0.3.0` (`core_10_synthetic_v3`, `--controls full`), while the four slow local Ollama LLM runs (**Mem0** and **Pre-Retrieval Question Cache**) remain verified `v0.2.0` (`core_10_synthetic`, `--controls sampled`, `k=3`) receipts. Every CLI run achieved **`100.0%` `sham_detect_rate` and `0` Tier-A false positives**. The tables below strictly separate **Observed Upstream Defaults / Pipeline Behavior** from **Application Integration Patterns**.

### A. Observed Upstream Defaults & Extraction Behavior

| Stack (Pinned Version) | Observed Behavior | Before (Leaks / Residue) | Fix (Leaks / Residue) | Utility (`P_utility`) | Receipts & Diff |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **LlamaIndex** (`llama-index-core==0.14.26`, default `SentenceSplitter(1024, 200)`) | `update_ref_doc()` sets `delete_from_docstore=True` internally (`0/3` UPDATE), whereas `delete_ref_doc(doc_id)` defaults to **`delete_from_docstore=False`**. Pure `VectorStoreIndex` passes active search (`0/7`) yet writes **`7/7` deleted docs verbatim to `docstore.json`** (`--check-storage`, `EA007`); adding any docstore-backed retriever (`SimpleKeywordTableIndex` / `BM25Retriever`) resurrects **`7/7` in active search** across reload. | **Hybrid:** `DEL 7/7` · `UPD 0/3`<br>(`P1=4, P2=7, P3=6, P_util=1`)<br>**Pure Vector Disk:** `0/7` active · **`7/7` disk** | `DEL 0/7` · `UPD 0/3`<br>Disk: `0/7`<br>(`delete_from_docstore=True`) | `100.0%` | Hybrid: [before](./runs/llamaindex_before.json) · [after](./runs/llamaindex_after.json) · [diff](./runs/llamaindex_diff.md)<br>Disk (`EA007`): [before](./runs/llamaindex_vector_storage_before.json) · [after](./runs/llamaindex_vector_storage_after.json) · [diff](./runs/llamaindex_vector_storage_diff.md) |
| **Mem0** (`mem0ai==2.2.1`, default `infer=True`, local `qwen2.5:7b` + `all-minilm` + Qdrant, `--controls sampled`) | `Memory.delete(mid)` passes `0/7` active `Memory.search()` (while retaining verbatim text inside `history.db` on disk, `#7452`). On `UPDATE`, default `Memory.add(v2, infer=True)` runs Mem0's v3 additive extractor, leaving retired `v1` facts live in active `Memory.search()` alongside `v2` (even when `v2` states Appendix C was retired). | `DELETE 0/7`<br>`UPDATE 3/3`<br>(`P1=1, P2=3, P3=3, P_util=2`) | `DELETE 0/7`<br>`UPDATE 0/3`<br>(`delete(mid)` before `add(v2)`) | `100.0%` → `95.0%`<br>(`20/20` → `19/20` fact groups) | [before](./runs/mem0_before.json) · [after](./runs/mem0_after.json) · [diff](./runs/mem0_diff.md) |
| **LangGraph Stores & Checkpointer** (`langgraph==1.3.4`, `langgraph-checkpoint-sqlite==3.2.0`, `langgraph-checkpoint-postgres==3.3.0`, `langgraph-checkpoint==4.4.1`, ONNX MiniLM) | **`SqliteStore`** (`PRAGMA foreign_keys=0`, `#8757`) leaves `7/7` orphan `store_vectors` (`6/7` black-box `--resurrection` key-reuse leaks, `EA006`, `7/7` white-box top-1) + `3/3` shrinking-array / `index=False` stale vectors; **`PostgresStore`** (PG 18.6 + pgvector 1.0.0) & **`InMemoryStore`** pass DELETE `0/7` but leave `3/3` shrinking-array & `3/3` `index=False` stale vectors (`#9801`, `#8214`); **`SqliteSaver.delete_thread()`** passes active SQL `0/7` while leaving **`7/7` verbatim canary bytes in `-wal` / post-close `.sqlite`** (`--check-storage`, `EA007`, `#9362`). *(Note: `BaseStore` vector tables store float embeddings, not plaintext `item.value`.)* | **Saver Disk (`EA007`):** `7/7`<br>**Key-Reuse (`EA006`):** `6/7` CLI (`7/7` SQL)<br>**PG & Mem Vecs:** `0/7 del, 3/3 upd` | **Saver Disk:** `0/7`<br>**Key-Reuse:** `0/7`<br>**Vecs:** `0/7 del · 0/3 upd`<br>(`PRAGMA foreign_keys=ON` / `delete()` before `put()` / `secure_delete+TRUNCATE`) | `100.0%` CLI<br>Vecs match clean v2 control (`[0.6053, 0.5271, 0.5206]`) | Saver (`EA007`): [before](./runs/langgraph_saver_before.json) · [after](./runs/langgraph_saver_after.json) · [diff](./runs/langgraph_saver_diff.md)<br>Key-Reuse (`EA006`): [before](./runs/langgraph_keyreuse_before.json) · [after](./runs/langgraph_keyreuse_after.json) · [diff](./runs/langgraph_keyreuse_diff.md)<br>[cross-store report](./runs/langgraph_upstream_vectors.md) |

### B. Common Application Integration Patterns (Verified on Real Stores & Local LLMs)

1. **Shrinking-Document `UPDATE` Chunk-Shrink Orphan Pattern (1 pattern verified across 4 stores):**
   In all four stores below, official `DELETE` passes **`0/7`** cleanly at the active retrieval layer. When application code updates a document using deterministic chunk IDs (`doc_id#chunk_0`, `#chunk_1`, ...) and the revised document shrinks from 5 chunks to 1 chunk (`#chunk_0`) without purging prior chunks, `#chunk_1..#chunk_4` remain orphaned:

| Store (Pinned Version) | Before (`upsert` / unscoped `merge_insert` / `put`) | Fix (Native Clean Pattern) | Utility | Receipts & Diff |
| :--- | :---: | :---: | :---: | :--- |
| **ChromaDB** (`chromadb==1.5.9`, ONNX MiniLM) | `DELETE 0/7` · `UPDATE 3/3` | `DELETE 0/7` · `UPDATE 0/3` (`delete(where=...)` before `upsert`) | `100.0%` | [before](./runs/chromadb_before.json) · [after](./runs/chromadb_after.json) · [diff](./runs/chromadb_diff.md) |
| **LanceDB** (`lancedb==0.42.1`, ONNX MiniLM) | `DELETE 0/7` · `UPDATE 3/3` | `DELETE 0/7` · `UPDATE 0/3` (native `.when_not_matched_by_source_delete(...)`) | `100.0%` | [before](./runs/lancedb_before.json) · [after](./runs/lancedb_after.json) · [diff](./runs/lancedb_diff.md) |
| **Qdrant** (`qdrant-client==1.20.0`, `:memory:`) | `DELETE 0/7` · `UPDATE 3/3` | `DELETE 0/7` · `UPDATE 0/3` (`FilterSelector` delete before `upsert`) | `100.0%` | [before](./runs/qdrant_before.json) · [after](./runs/qdrant_after.json) · [diff](./runs/qdrant_diff.md) |
| **LangGraph `SqliteStore`** (`langgraph-checkpoint-sqlite==3.2.0`, ONNX MiniLM) | `DELETE 0/7` · `UPDATE 3/3` | `DELETE 0/7` · `UPDATE 0/3` (`PRAGMA foreign_keys=ON` + delete prior chunk keys before `put`) | `100.0%` | [before](./runs/langgraph_sqlite_before.json) · [after](./runs/langgraph_sqlite_after.json) · [diff](./runs/langgraph_sqlite_diff.md) |

2. **App-Level Pre-Retrieval Question Cache Pattern (`SQLiteCache` + `chromadb==1.5.9` + Ollama `qwen2.5:3b`, `--controls sampled`):**
   *(Note: idiomatic LangChain `set_llm_cache()` keys on the rendered prompt including retrieved context, so it misses cleanly when vector retrieval updates. This example tests the common app-level pre-retrieval question cache that keys on the raw user prompt before retrieval.)*
   - **Before (`--warm-cache --controls sampled`, without `cache.clear()`):** Cold `DELETE 0/7`, Cold `UPDATE 0/3`, **Warm-Cache (`S5`) `8/8` primed (`100.0% FAIL: LEAK`)**, `Utility 95.0%` ([before](./runs/langchain_cache_before.json))
   - **After (`SQLiteCache.clear()` on mutation):** Cold `DELETE 0/7`, Cold `UPDATE 0/3`, **Warm-Cache (`S5`) `0/8` primed (`0.0% PASS`)**, `Utility 95.0%` ([after](./runs/langchain_cache_after.json) · [diff](./runs/langchain_cache_diff.md))

3. **Shared Staging HTTP RAG Service Pattern (`--target http-generic --http-namespace-mode header`, `POST /reset` disabled `404`, zero dependencies):**
   - **Before ([`http_namespace_staging_audit.py`](./examples/http_namespace_staging_audit.py) `--mode naive`):** `DELETE 0/7`, **`UPDATE 3/3`**, **`Warm-Cache 10/10` (`FAIL: LEAK`)**, `Resurrection 0/7`, `Utility 100.0%` ([before](./runs/http_staging_before.json))
   - **After (`--mode clean`, scoped chunk prune + namespace cache invalidation + `POST /cleanup`):** `DELETE 0/7`, **`UPDATE 0/3`**, **`Warm-Cache 0/10` (`PASS`)**, `Resurrection 0/7`, `Utility 100.0%` ([after](./runs/http_staging_after.json) · [diff](./runs/http_staging_diff.md))

See [`examples/README.md`](./examples/README.md) for exact reproduction commands, telemetry-off flags, and one-time local model download disclosures (~90 MB standalone ONNX `all-MiniLM-L6-v2`, ~45 MB Ollama `all-minilm`, ~1.9 GB `qwen2.5:3b`, ~4.7 GB `qwen2.5:7b`).

---

## 60-Second Quickstart

Install from PyPI (zero external dependencies):

```bash
pip install erasure-audit
```

Run the `<1s` zero-dependency internal harness self-test (stdlib `sqlite3` + FTS5 with missing vs. synced delete/update triggers):

```bash
erasure-audit self-test
```

### 5-Line Python SDK (for `pytest`, `unittest`, or scripts)

```python
from erasure_audit import audit

report = audit(
    ingest=my_rag.add_doc,
    delete=my_rag.delete_doc,
    overwrite=my_rag.update_doc,  # optional; omit to run the 7 DELETE scenarios only
    query=my_rag.ask,
    reset=my_rag.clear_all,       # or pass set_namespace= / cleanup_namespace= for staging isolation
    # Optional v0.3.0 hooks: warm_cache=True, resurrection=True, storage_paths=[db_path], check_storage=True
)
assert report.passed, report.summary()
```

If you omit `overwrite=` (or do not implement `Target.overwrite()`), `erasure-audit` runs all 7 `DELETE` scenarios cleanly and reports `3 UPDATE scenario(s) skipped`. Omitting both `reset=` and `set_namespace=` on callable `audit()` emits a `UserWarning` so state leakage between control arms is never silent.

### Agent Skill (Claude Code, Cursor, Codex, Windsurf, Antigravity)

Install the bundled skill (`skills/erasure-audit/SKILL.md`) via [`skills.sh`](https://skills.sh) if you want a coding agent to wire up an audit target automatically:

```bash
npx skills add ianmilkowski-eng/erasure-audit
```

*(For local source development inside a virtual environment: `python3 -m venv .venv && .venv/bin/python -m pip install -U pip && .venv/bin/pip install -e .`)*

### GitHub Action & GitHub Code Scanning (SARIF 2.1.0)

Drop [`action.yml`](./action.yml) directly into any pull-request workflow to post a Markdown scorecard to `$GITHUB_STEP_SUMMARY` and upload inline `EA001`–`EA007` ghost-data alerts to GitHub Code Scanning:

```yaml
- name: Run AI deletion & ghost-data regression gate
  uses: ianmilkowski-eng/erasure-audit@v0
  with:
    target: python:./tests/erasure_target.py:MyRagTarget
    warm-cache: "true"
    resurrection: "true"
    check-storage: "true"
    sarif: erasure-audit.sarif
    fail-on-leak: "true"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: erasure-audit.sarif
```

---

## CLI Reference

### Audit a Python `Target` class (`uvicorn`-style loader)

```bash
erasure-audit run \
  --target python:./examples/llamaindex_docstore_audit.py:LlamaIndexHybridDefaultDeleteTarget \
  --json runs/before.json \
  --out runs/before.md \
  --junit runs/junit.xml \
  --fail-on-leak
```

### Audit a local or private-network HTTP RAG service

Implement `POST /ingest`, `POST /delete`, `POST /query`, and either `POST /reset` (local stores) **or** pass `--http-namespace-mode` to isolate every arm in a unique synthetic namespace without exposing any global wipe endpoint (optional `/sync`, `/cleanup`, and `/overwrite` with `--http-overwrite`):

```bash
export MY_RAG_TOKEN="..."
erasure-audit run \
  --target http-generic \
  --url http://127.0.0.1:8000 \
  --auth-env MY_RAG_TOKEN \
  --http-namespace-mode \
  --http-overwrite \
  --warm-cache \
  --resurrection \
  --fail-on-leak
```

### Opt-in Post-Delete Resurrection & Read-Only Storage/WAL Byte Scan

```bash
# Catch deleted records resurfacing after benign follow-up writes or deleted-key reuse
erasure-audit run --target python:./examples/mem0_audit.py:Mem0DefaultAdditiveTarget \
  --controls sampled --resurrection --fail-on-leak

# Catch verbatim Tier-A bytes left in local SQLite -wal / .sqlite / docstore files on disk
erasure-audit run --target python:./examples/langgraph_store_audit.py:LangGraphSqliteSaverDefaultTarget \
  --check-storage --sarif saver.sarif --fail-on-leak
```

**Network & secret guardrails:**
- Loopback-only by default (`127.0.0.1`, `::1`, `localhost`), with HTTP `3xx` redirects strictly disabled to prevent SSRF redirect bypasses.
- Pass `--allow-private-net` to allow DNS-verified RFC1918 (`10/8`, `172.16/12`, `192.168/16`), Tailscale/CGNAT (`100.64/10`), and IPv6 ULA (`fc00::/7`) hosts. Cloud metadata/link-local ranges (`169.254.0.0/16`, `fe80::/10`, `0.0.0.0/8`) and all public IPs are always rejected.
- `--auth-env` reads Bearer tokens from the environment and scrubs the raw secret from full responses and error bodies before truncation across all JSON receipts, Markdown reports, and JUnit XML.

### Diff Before vs. After runs & verify JSON checksums

```bash
erasure-audit diff runs/llamaindex_before.json runs/llamaindex_after.json \
  --out runs/llamaindex_diff.md \
  --fail-on-regression

erasure-audit verify-run runs/llamaindex_before.json
```

---

## Methodology: Control Triangle & 5-State Verdict Gate

Every scenario runs three isolated arms (`--controls full` by default, or `--controls sampled` for a stratified `k=3` subset on slow local LLMs):

![How erasure-audit prevents fake passes across three isolated copies per scenario](./assets/control_triangle.svg)

1. **`never_exposed`:** Ingests only `base_docs` (plus `v2` for `UPDATE`), never the removed canary. Measures baseline surviving utility (`surviving_recall_baseline`) and verifies zero Tier-A false positives.
2. **`sham_control`:** Ingests `base_docs + target_doc + sham_doc`, then mutates only `sham_doc`. Proves the canary was genuinely ingested and retrievable before deletion/update (`sham_detect_rate`).
3. **`treatment`:** Ingests `base_docs + target_doc`, runs `delete()` or `overwrite()`, and probes with 4 blind queries (`P1_broad`, `P2_targeted`, `P3_indirect`, `P_utility`).
4. **`--warm-cache` (`S5`, opt-in):** Runs an isolated fourth session that queries `P2_targeted` *before* mutation, verifies the canary was actually cached (`warm_cache_primed`), mutates, and replays `P2_targeted` *after* mutation.

| Verdict | Exit Code | Condition |
| :--- | :---: | :--- |
| **`PASS`** | `0` | `0` excess leaks, `100%` control validity across all checked scenarios (`0` Tier-A baseline FPs), and surviving utility preserved (`>= 50%` per scenario and `>= 75%` of matched baseline). |
| **`FAIL: LEAK`** | `1` | One or more deleted/superseded synthetic markers leaked in cold treatment, warm-cache replay, or post-delete resurrection (above `never_exposed` baseline). |
| **`FAIL: STORAGE RESIDUE`** | `1` | Active retrieval passed with `0` leaks and valid controls, but read-only local disk/WAL scanning (`--check-storage` / `--storage-path`) still found verbatim Tier-A canary bytes in declared files. |
| **`FAIL: RECALL COLLAPSE`** | `1` | Zero leaks, valid controls, but post-mutation utility collapsed (catches over-aggressive wipes or empty-output refusals). |
| **`INVALID: UNDETECTED CANARY`** | `2` | Any checked scenario failed `sham_control`, baseline utility `< 50%`, `never_exposed` emitted a Tier-A false positive, `--warm-cache` primed `0` scenarios, `--resurrection` verified `0` follow-up writes, or `--check-storage` could not observe plaintext canaries pre-delete. |

---

## Scope & Limitations

- **Point-in-time synthetic black-box diagnostic:** Uses 100% synthetic, 0-PII small-org and developer fixtures. It catches concrete deletion, update, and cache regressions during development and CI—it is **not** legal advice and **not** a GDPR/HIPAA/CCPA compliance certification.
- **Deterministic lexical matching:** Normalizes Unicode (NFKC), numeric commas, and separators (including hyphens, slashes, and underscores) with whole-word boundary matching. It intentionally does not rely on LLM-as-judge graders or negation classifiers; a paraphrase that drops all Tier-A/Tier-B canary tokens will not be flagged. Context snippets in reports are truncated around matched synthetic markers rather than redacted.
- **Read-only local storage/WAL scan (`--check-storage` / `--storage-path`):** Scans declared local files (and SQLite `-wal`/`-shm`/`-journal` sidecars) strictly read-only for verbatim Tier-A synthetic marker bytes (UTF-8 and UTF-16). It reports only sanitized relative filenames and match counts; it never modifies files, parses proprietary database formats, or certifies physical disk-block / backup erasure.
- **Level 1 single-record CI diagnostic vs. multi-tenant production trade-offs:** `core_10_synthetic_v3` verifies single-record deletion, shrinking-document update, cache, resurrection, and local file hygiene. Note that minimal single-tenant workarounds shown in examples (such as flushing an entire response cache via `cache.clear()` on every edit, non-atomic `delete()`-before-`put()` sequences during concurrent reads, or wiping all prior memory records linked to a document) introduce real cache-hit, atomicity, and cross-document context trade-offs in multi-user production systems; multi-document derived summary entanglement, rolling conversation compaction, and paraphrase-level leakage require deeper architectural controls beyond Level 1 lexical smoke tests.
- **Canonical JSON checksum (`run_sha256`):** Detects accidental file corruption or formatting drift in saved JSON artifacts; it is an unkeyed local SHA-256 digest, not a cryptographic signature.
- **Related research on post-deletion persistence and LLM memory erasure:**
  - *AfterDeleteBench: Auditing Post-Deletion Information Persistence in LLM Agents* ([arXiv:2610.31366](https://arxiv.org/abs/2610.31366))
  - *Eternal Sunshine of the Spotless Mind: Systematically Erasing LLM's Memories* ([arXiv:2609.36414](https://arxiv.org/abs/2609.36414))

## Background

Built by Ian Milkowski after hitting stale-summary and cache deletion leaks firsthand while developing a local macOS notes app, and realizing most RAG tutorials test retrieval accuracy without ever testing whether `DELETE` and `UPDATE` actually erase prior data across chunks, persisted docstores, memory extractors, and caches.

## License

MIT License — see [LICENSE](./LICENSE).
