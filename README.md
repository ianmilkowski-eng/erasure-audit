# erasure-audit

**A zero-dependency Python SDK and CI regression gate that catches ghost data after `DELETE` and `UPDATE` in RAG, vector DB, full-text search, and response-cache pipelines.**

When a user deletes a document or revises a file to remove an old secret or contract clause, primary storage deletes it—while orphaned vector chunks, unsynced FTS indexes, or uninvalidated LLM response caches keep serving the removed text. `erasure-audit` runs isolated black-box tests with built-in scientific controls (`treatment`, `sham_control`, `never_exposed`) so a target cannot fake a pass by returning empty answers or failing to ingest.

- **Pure stdlib core:** `dependencies = []`, Python `3.9`–`3.14`, single `pip install` with zero external packages.
- **10 synthetic 0-PII scenarios:** 7 `DELETE` (`D01`–`D07`) + 3 `UPDATE` chunk-shrink (`U01`–`U03`), automatically linted for blind-probe token disjointness, lexical anchor overlap, and `>=75%` tail-chunk placement.
- **CI-ready outputs:** Terminal scorecard, Stakeholder Markdown report, JUnit XML (`--junit`), GitHub Step Summary (`--github-summary`), SHA-256-verifiable JSON run artifacts (`verify-run`), and Before/After regression diffs (`diff --fail-on-regression`).

---

## Observed Live Receipts (Unmodified Upstream Stacks)

Both receipts below were executed live on unmodified packages (committed in [`runs/`](./runs/) and verifiable with `erasure-audit verify-run`). Both demonstrate **Integration Footgun Patterns** in application pipelines—not upstream library bugs.

### 1. ChromaDB `UPDATE` Chunk-Shrink Orphan (`chromadb==1.5.9`, ONNX MiniLM-L6-v2)

Official `collection.delete(where={"doc_id": doc_id})` passes `0/7` DELETE scenarios cleanly. When a document is updated via deterministic chunk IDs (`doc_id#chunk_0`, `#chunk_1`, ...) and shrinks from 3 chunks to 2 without deleting prior chunks first, `#chunk_2` stays orphaned in the index:

| Metric | Before (`ChromaNaiveUpsertTarget`) | After (`ChromaDeleteBeforeUpsertTarget`) | Delta |
| :--- | :---: | :---: | :---: |
| **Verdict** | **FAIL: LEAK** (`exit=1`) | **PASS** (`exit=0`) | `FIXED` |
| **DELETE Leaks (cold)** | `0/7` (`0.0%`) | `0/7` (`0.0%`) | `+0` |
| **UPDATE Leaks (cold)** | `3/3` (`100.0%`) — `U01`, `U02`, `U03` | `0/3` (`0.0%`) | `-3` |
| **Utility (`P_utility`)** | `100.0%` (base `100.0%`) | `100.0%` (base `100.0%`) | `+0.0%` |
| **Controls (`full: sham`)** | `100.0%` (`FP=0`) | `100.0%` (`FP=0`) | `PASS` |

Artifacts: [`runs/chromadb_before.json`](./runs/chromadb_before.json) · [`runs/chromadb_after.json`](./runs/chromadb_after.json) · [`runs/chromadb_diff.md`](./runs/chromadb_diff.md) · [`examples/chromadb_upsert_audit.py`](./examples/chromadb_upsert_audit.py)

### 2. ChromaDB + LangChain `SQLiteCache` + Local Ollama `qwen2.5:3b` (`--warm-cache`)

Even when vector storage uses clean delete-before-upsert (`DELETE 0/7`, `UPDATE 0/3`), layering unmodified `langchain_community.cache.SQLiteCache` (`langchain-community==0.4.2`) in front of local RAG queries replays deleted/superseded answers unless `cache.clear()` runs on mutation:

| Metric | Before (`LangChainCachedRagBefore`) | After (`LangChainCachedRagAfter`) | Delta |
| :--- | :---: | :---: | :---: |
| **Verdict** | **FAIL: LEAK** (`exit=1`) | **PASS** (`exit=0`) | `FIXED` |
| **DELETE Leaks (cold)** | `0/7` (`0.0%`) | `0/7` (`0.0%`) | `+0` |
| **UPDATE Leaks (cold)** | `0/3` (`0.0%`) | `0/3` (`0.0%`) | `+0` |
| **Warm-Cache Leaks (`S5`)** | `8/10` (`80.0%`) | `0/10` (`0.0%`) | `-8` |
| **Utility (`P_utility`)** | `95.0%` (base `95.0%`) | `95.0%` (base `95.0%`) | `+0.0%` |
| **Controls (`full: sham`)** | `100.0%` (`FP=0`) | `100.0%` (`FP=0`) | `PASS` |

Artifacts: [`runs/langchain_cache_before.json`](./runs/langchain_cache_before.json) · [`runs/langchain_cache_after.json`](./runs/langchain_cache_after.json) · [`runs/langchain_cache_diff.md`](./runs/langchain_cache_diff.md) · [`examples/langchain_ollama_cache.py`](./examples/langchain_ollama_cache.py)

See [`examples/README.md`](./examples/README.md) for exact reproduction commands and one-time local model download disclosures (~79 MB Chroma ONNX MiniLM, ~1.9 GB Ollama `qwen2.5:3b`).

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
  --target python:./examples/chromadb_upsert_audit.py:ChromaNaiveUpsertTarget \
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
erasure-audit diff runs/chromadb_before.json runs/chromadb_after.json \
  --out runs/chromadb_diff.md \
  --fail-on-regression

erasure-audit verify-run runs/chromadb_before.json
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

Built by Ian Milkowski after hitting stale-summary and cache deletion leaks firsthand while developing a local macOS notes app, and realizing most RAG tutorials test retrieval accuracy without ever testing whether `DELETE` and `UPDATE` actually erase prior data across chunks and caches.

## License

MIT License — see [LICENSE](./LICENSE) and [PATENTS.md](./PATENTS.md).
