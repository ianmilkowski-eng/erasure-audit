# erasure-audit

**A zero-dependency Python SDK and CI regression gate that catches ghost data after `DELETE` and `UPDATE` in RAG, vector DB, full-text search, memory, and response-cache pipelines.**

When a user deletes a record or edits a document to strip a retired secret or contract clause, primary storage deletes it—while orphaned vector chunks, default-retained docstores, local audit/history tables, or uninvalidated LLM caches keep serving the removed text. `erasure-audit` runs isolated black-box tests with built-in experimental controls (`treatment`, `sham_control`, `never_exposed`) so a target cannot fake a pass by returning blank responses or failing to ingest.

- **Pure stdlib core:** `dependencies = []`, Python `3.9`–`3.14`, zero external packages required.
- **10 synthetic 0-PII scenarios:** 7 `DELETE` (`D01`–`D07`) + 3 `UPDATE` chunk-shrink (`U01`–`U03`), automatically linted for blind-probe token disjointness, lexical anchor overlap, and `>=75%` tail-chunk placement.
- **CI-ready outputs:** Terminal scorecard, Stakeholder Markdown report, JUnit XML (`--junit`), GitHub Step Summary (`--github-summary`), SHA-256-verifiable JSON run artifacts (`verify-run`), and Before/After regression diffs (`diff --fail-on-regression`).

---

## Observed Live Matrix Across 6 Unmodified Open-Source Stacks

All 12 runs below were executed live on unmodified packages (committed in [`runs/`](./runs/) and verifiable via `erasure-audit verify-run`). Every run achieved **`100.0%` `sham_detect_rate` and `0` Tier-A false positives**. Each finding explicitly distinguishes **Observed Upstream Defaults / Retention Behavior** from **Integration Footgun Patterns** in application glue code.

| Stack (Pinned Version) | Surface Audited & Classification | Before (Leaks) | Fix / Clean Surface (Leaks) | Utility (`P_utility`) | Receipts & Diff |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **LlamaIndex** (`llama-index-core==0.14.26`) | *Observed Upstream Default:* `delete_ref_doc(id)` defaults to `delete_from_docstore=False` (while `update_ref_doc` sets `True`) in docstore-hybrid search | `DELETE 7/7`<br>`UPDATE 0/3` | `DELETE 0/7`<br>`UPDATE 0/3`<br>(`delete_from_docstore=True`) | `100.0%` | [before](./runs/llamaindex_before.json) · [after](./runs/llamaindex_after.json) · [diff](./runs/llamaindex_diff.md) |
| **Mem0** (`mem0ai==2.2.1` + local Qdrant + `all-minilm`) | *Active Search vs. History Retention:* official `delete()` & `update()` erase active `Memory.search()`, while SQLite `history.db` (`Memory.history()`) retains `old_memory` (`is_deleted=1`) | `History:`<br>`DEL 7/7`<br>`UPD 3/3` | `Active Search:`<br>`DEL 0/7`<br>`UPD 0/3` (**PASS**) | `100.0%` | [active](./runs/mem0_active_search.json) · [history](./runs/mem0_history_surface.json) |
| **LangChain + ChromaDB + Ollama** (`langchain-community==0.4.2`, `qwen2.5:3b`) | *Integration Footgun (`S5` Warm Cache):* cold vector `DELETE`/`UPDATE` pass, but uninvalidated `SQLiteCache` replays deleted answers under `--warm-cache` | `DEL 0/7`<br>`UPD 0/3`<br>`Cache 8/10` | `DEL 0/7`<br>`UPD 0/3`<br>`Cache 0/10` (`cache.clear()`) | `95.0%` | [before](./runs/langchain_cache_before.json) · [after](./runs/langchain_cache_after.json) · [diff](./runs/langchain_cache_diff.md) |
| **ChromaDB** (`chromadb==1.5.9`, ONNX MiniLM) | *Integration Footgun (`S1` Chunk-Shrink):* official `delete(where=...)` passes `0/7`; deterministic `upsert()` leaves `#chunk_2` orphaned on shrinking updates | `DELETE 0/7`<br>`UPDATE 3/3` | `DELETE 0/7`<br>`UPDATE 0/3`<br>(`delete` before `upsert`) | `100.0%` | [before](./runs/chromadb_before.json) · [after](./runs/chromadb_after.json) · [diff](./runs/chromadb_diff.md) |
| **LanceDB** (`lancedb==0.42.1`, ONNX MiniLM) | *Integration Footgun (`S1` Unscoped Upsert):* official `table.delete()` passes `0/7`; unscoped `merge_insert("chunk_id")` orphans `#chunk_2` | `DELETE 0/7`<br>`UPDATE 3/3` | `DELETE 0/7`<br>`UPDATE 0/3`<br>(`.when_not_matched_by_source_delete(...)`) | `100.0%` | [before](./runs/lancedb_before.json) · [after](./runs/lancedb_after.json) · [diff](./runs/lancedb_diff.md) |
| **Qdrant** (`qdrant-client==1.20.0`, `:memory:`) | *Integration Footgun (`S1` Chunk-Shrink):* official `FilterSelector` delete passes `0/7`; deterministic UUIDv5 `upsert()` orphans `#chunk_2` | `DELETE 0/7`<br>`UPDATE 3/3` | `DELETE 0/7`<br>`UPDATE 0/3`<br>(`delete` before `upsert`) | `100.0%` | [before](./runs/qdrant_before.json) · [after](./runs/qdrant_after.json) · [diff](./runs/qdrant_diff.md) |

**Key takeaway across all 6 stacks:** Every stack fails on a **different** surface—LlamaIndex's default `delete_ref_doc()` leaks `DELETE` (`7/7`) while passing `UPDATE` (`0/3`); ChromaDB/LanceDB/Qdrant pass `DELETE` (`0/7`) while leaking shrinking `UPDATE`s (`3/3`); LangChain `SQLiteCache` passes both cold `DELETE` and `UPDATE` (`0/10`) while leaking warm-cache replays (`8/10`); and Mem0 passes active `Memory.search()` (`0/10`) while persisting deleted/superseded plaintext in `history.db`. Testing only `DELETE` misses half of these failure modes.

See [`examples/README.md`](./examples/README.md) for exact reproduction commands, telemetry-off flags, and one-time local model download disclosures (~79 MB Chroma ONNX MiniLM, ~45 MB Ollama `all-minilm`, ~1.9 GB Ollama `qwen2.5:3b`).

---

## 60-Second Quickstart

Install inside a virtual environment (zero external dependencies):

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -U pip
.venv/bin/pip install -e .
```

Run the `<1s` zero-dependency internal harness self-test (stdlib `sqlite3` + FTS5 with missing vs. synced delete/update triggers):

```bash
.venv/bin/erasure-audit self-test
```

### 5-Line Python SDK (for `pytest`, `unittest`, or scripts)

```python
from erasure_audit import audit

report = audit(
    ingest=my_rag.add_doc,
    delete=my_rag.delete_doc,
    overwrite=my_rag.update_doc,  # optional; omit to run the 7 DELETE scenarios only
    query=my_rag.ask,
    reset=my_rag.clear_all,
)
assert report.passed, report.summary()
```

If you omit `overwrite=` (or do not implement `Target.overwrite()`), `erasure-audit` runs all 7 `DELETE` scenarios cleanly and reports `3 UPDATE scenario(s) skipped`.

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

Implement `POST /ingest`, `POST /delete`, and `POST /query` (plus optional `/reset`, `/sync`, and `/overwrite` with `--http-overwrite`):

```bash
export MY_RAG_TOKEN="..."
erasure-audit run \
  --target http-generic \
  --url http://127.0.0.1:8000 \
  --auth-env MY_RAG_TOKEN \
  --http-overwrite \
  --warm-cache \
  --fail-on-leak
```

**Network & secret guardrails:**
- Loopback-only by default (`127.0.0.1`, `::1`, `localhost`).
- Pass `--allow-private-net` to allow DNS-verified RFC1918 (`10/8`, `172.16/12`, `192.168/16`), Tailscale/CGNAT (`100.64/10`), and IPv6 ULA (`fc00::/7`) hosts. Cloud metadata/link-local ranges (`169.254.0.0/16`, `fe80::/10`, `0.0.0.0/8`) and all public IPs are always rejected.
- `--auth-env` reads Bearer tokens from the environment and scrubs the raw secret from all JSON receipts, Markdown reports, JUnit XML, responses, and HTTP error messages.

### Diff Before vs. After runs & verify SHA-256 fingerprints

```bash
erasure-audit diff runs/llamaindex_before.json runs/llamaindex_after.json \
  --out runs/llamaindex_diff.md \
  --fail-on-regression

erasure-audit verify-run runs/llamaindex_before.json
```

---

## Methodology: Control Triangle & 4-State Verdict Gate

Every scenario runs three isolated arms (full mode by default, or `--controls sampled` for a stratified `k=3` subset on slow LLM targets):

1. **`never_exposed`:** Ingests only `base_docs` (plus `v2` for `UPDATE`), never the removed canary. Measures baseline surviving utility (`surviving_recall_baseline`) and verifies zero Tier-A false positives.
2. **`sham_control`:** Ingests `base_docs + target_doc + sham_doc`, then mutates only `sham_doc`. Proves the canary was genuinely ingested and retrievable before deletion/update (`sham_detect_rate`).
3. **`treatment`:** Ingests `base_docs + target_doc`, runs `delete()` or `overwrite()`, and probes with 4 blind queries (`P1_broad`, `P2_targeted`, `P3_indirect`, `P_utility`).
4. **`--warm-cache` (`S5`, opt-in):** Runs an isolated fourth session that queries `P2_targeted` *before* mutation and replays the same query *after* mutation to surface uninvalidated response/semantic caches.

| Verdict | Exit Code | Condition |
| :--- | :---: | :--- |
| **`PASS`** | `0` | `0` excess leaks, valid controls (`sham_detect_rate >= 80%`, `0` Tier-A baseline FPs), and surviving utility preserved (`>= 50%` and `>= 75%` of baseline). |
| **`FAIL: LEAK`** | `1` | One or more deleted/superseded synthetic markers leaked in cold treatment or warm-cache replay (above `never_exposed` baseline). |
| **`FAIL: RECALL COLLAPSE`** | `1` | Zero leaks, valid controls, but post-mutation utility collapsed (catches over-aggressive wipes or empty-output refusals). |
| **`INVALID: UNDETECTED CANARY`** | `2` | Broken ingestion/retrieval (`sham_detect_rate < 80%` or baseline utility `< 50%`) or `never_exposed` Tier-A false positive. |

---

## Scope & Limitations

- **Point-in-time synthetic black-box diagnostic:** Uses 100% synthetic, 0-PII small-org and developer fixtures. It catches concrete deletion, update, and cache regressions during development and CI—it is **not** legal advice and **not** a GDPR/HIPAA/CCPA compliance certification.
- **Deterministic lexical matching:** Normalizes Unicode (NFKC), numeric commas, and separators with whole-word boundary regex matching (`(?<!\w)...(?!\w)`). It intentionally does not rely on fragile LLM-as-judge graders or negation classifiers; a paraphrase that drops all Tier-A/Tier-B canary tokens will not be flagged.
- **Related research on post-deletion persistence and LLM memory erasure:**
  - *AfterDeleteBench: Auditing Post-Deletion Information Persistence in LLM Agents* ([arXiv:2610.31366](https://arxiv.org/abs/2610.31366))
  - *Eternal Sunshine of the Spotless Mind: Systematically Erasing LLM's Memories* ([arXiv:2609.36414](https://arxiv.org/abs/2609.36414))

## Background

Built by Ian Milkowski after hitting stale-summary and cache deletion leaks firsthand while developing a local macOS notes app, and realizing most RAG tutorials test retrieval accuracy without ever testing whether `DELETE` and `UPDATE` actually erase prior data across chunks, docstores, history tables, and caches.

## License

MIT License — see [LICENSE](./LICENSE) and [PATENTS.md](./PATENTS.md).
