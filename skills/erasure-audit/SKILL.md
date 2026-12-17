---
name: erasure-audit
description: Audit RAG, vector DB, full-text search, agent-memory, and response-cache pipelines for ghost data after DELETE or UPDATE using the zero-dependency erasure-audit Python CLI and SDK. Use when verifying whether hitting delete or updating shrinking documents actually clears docstores, orphan chunks, memory extractors, or caches.
license: MIT
compatibility: Requires Python 3.9+ (erasure-audit has zero runtime dependencies).
---

# erasure-audit

Use `erasure-audit` (PyPI, MIT, zero runtime dependencies) to test whether `DELETE` and `UPDATE` in a RAG, vector store, agent memory, or response-cache app actually remove old records without collapsing utility.

## Workflow

1. **Install and smoke-test the harness (`<2s`, zero dependencies):**
   ```bash
   pip install erasure-audit
   erasure-audit self-test
   ```
2. **Locate the target app's storage hooks** (`ingest`, `delete`, optional `overwrite`, `query`, and an isolated `reset` function that clears test state between control arms).
3. **Create a temporary local synthetic adapter** (e.g. `erasure_audit_target.py`) implementing `erasure_audit.Target` (or using `erasure_audit.audit(...)`) pointed strictly at an isolated local/ephemeral store with **0-PII synthetic data** (never run against production databases or live third-party endpoints):
   ```python
   from erasure_audit import audit

   report = audit(
       ingest=app.add_doc,
       delete=app.delete_doc,
       overwrite=app.update_doc,  # optional; omit to run the 7 DELETE scenarios only
       query=app.ask,
       reset=app.clear_test_store,
   )
   assert report.passed, report.summary()
   ```
4. **Run the audit and capture a checksummed receipt + SARIF / diff:**
   ```bash
   erasure-audit run \
     --target python:./erasure_audit_target.py:AppTarget \
     --json erasure_before.json \
     --sarif erasure.sarif \
     --fail-on-leak
   ```
   - Add `--warm-cache` if the app uses a response or pre-retrieval cache.
   - Add `--resurrection` to test whether deleted records resurface after a benign follow-up write or deleted-key reuse.
   - Add `--check-storage` (or `--storage-path <dir>`) to scan local database/WAL/docstore files read-only for leftover verbatim Tier-A canary bytes.
   - For staging HTTP servers without a global `POST /reset` wipe endpoint, pass `--http-namespace-mode` (isolates arms in unique disposable synthetic namespaces verified by a 2-namespace preflight check).
   - Verify controls passed (`sham_detect_rate == 100%` and `never_exposed` Tier-A false positives `== 0`) before trusting any `PASS`.
5. **Fix any leaks and verify zero regressions:**
   - Common root causes: unpurged docstores (`delete_from_docstore=True`), shrinking-doc `upsert()`/`merge_insert()` orphan tail chunks (delete by `doc_id` before `upsert()`, or chain `.when_not_matched_by_source_delete(...)` inside LanceDB `merge_insert()`), additive memory extractors (delete prior `doc_id` memories before `add(v2)`), uninvalidated pre-retrieval caches (`cache.clear()` on mutation), or unenabled SQLite `PRAGMA foreign_keys = ON`.
   - Re-run to `erasure_after.json`, diff, and verify checksums:
     ```bash
     erasure-audit diff erasure_before.json erasure_after.json --fail-on-regression
     erasure-audit verify-run erasure_after.json
     ```

## Guardrails

- **Synthetic local data only:** Use the bundled 0-PII `core_10_synthetic` suite against isolated local/loopback stores (`--target http-generic` blocks non-loopback hosts and HTTP `3xx` redirects by default).
- **Engineering diagnostic, not legal certification:** Passing `erasure-audit` verifies synthetic black-box retrieval behavior only; it does not certify legal compliance or physical disk/weight erasure.
