# erasure-audit

[![CI](https://github.com/ianmilkowski-eng/erasure-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/ianmilkowski-eng/erasure-audit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/erasure-audit.svg)](https://pypi.org/project/erasure-audit/)
[![Python 3.9–3.14](https://img.shields.io/pypi/pyversions/erasure-audit.svg)](https://pypi.org/project/erasure-audit/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

**After you delete a record or shorten a document, can your application still return the old text?**

`erasure-audit` writes invented records, changes or deletes them, then asks questions that could bring the old text back. It also checks that the application could find the text in the first place and still returns useful information afterward.

In one [LlamaIndex test](./runs/llamaindex_vector_storage_diff.md), vector search returned none of the seven deleted records. The saved document file still contained identifying text from all seven. When we rebuilt a [keyword index](./runs/llamaindex_diff.md) from the saved documents, **all seven came back in search**.

**Known gap, December 26, 2026.** By default, no version so far checks whether deleted text comes back after a later write, so a `PASS` can be wrong. In 0.3.0 and later, `--resurrection` turns that check on. It still undercounts on Mem0 2.2.1, which resends only the first 300 characters of an old message, and with `--controls sampled` it can miss it completely. A fix is written and waiting on a review. More on the Mem0 behavior is in [Mem0 #7452](https://github.com/mem0ai/mem0/issues/7452).

[Read the study](./RESEARCH.md) · [Run the examples](./examples/README.md) · [Check the saved results](./BASELINES.md)

## Try it in a minute

Use Python 3.9 or newer with SQLite FTS5. The core package has no third-party runtime dependencies. These commands use a macOS or Linux shell. Choose one installation method.

### Install the published package

Run in an empty folder. This gives you the command, the Python library and the built-in test.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install erasure-audit
erasure-audit self-test
```

Look for `SELF-TEST PASSED`. The test deliberately runs a broken search index first. It succeeds when it catches the leak and the working index passes.

### Install from source

Download and unpack the [source](https://github.com/ianmilkowski-eng/erasure-audit) to get the examples and saved results. Start in the folder containing `pyproject.toml`.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
erasure-audit self-test
python examples/http_namespace_staging_audit.py --run-audit
```

The last command starts and stops two local servers. Expect three stale edits and ten stale cached answers on the first, then zero of each on the second. Read `audit-output/http_staging_diff.md` for the comparison. No model download, account or API key is needed.

**Use a disposable test store.** An audit can add, change, delete and reset records. Only the optional file scan is read-only. Keep customer data and production credentials out of tests and reports.

![Three examples of old text surviving deletion or an edit](./assets/erasure_audit_demo.gif)

## Save and compare two results

The following commands work with either installation. They use the two included SQLite examples. The first finds a leak and writes a result without stopping the shell. The second uses `--fail-on-leak` so automation stops if the fixed example fails.

```bash
python - <<'PYTHON'
from erasure_audit import audit
from erasure_audit.reporters import write_json_receipt
from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget

before = audit(lambda: SqliteFts5SelfTestTarget(with_triggers=False))
print(before.verdict)
write_json_receipt(before, "audit-output/before.json")
PYTHON
erasure-audit run --target python:erasure_audit.selftest_sqlite:SqliteFts5SelfTestTarget \
  --json audit-output/after.json --out audit-output/after.md \
  --junit audit-output/after.xml --sarif audit-output/after.sarif --fail-on-leak
erasure-audit verify-run audit-output/before.json
erasure-audit verify-run audit-output/after.json
erasure-audit diff audit-output/before.json audit-output/after.json \
  --out audit-output/comparison.md --fail-on-regression
```

A verified file can describe a failed audit. `verify-run` checks the file contents against the saved checksum. `diff --fail-on-regression` checks whether the second result got worse. Use `run --fail-on-leak` as well when a failure in either version must stop your build.

### Python

```python
from erasure_audit import audit
from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget

report = audit(SqliteFts5SelfTestTarget)
assert report.passed, report.summary()
```

To test your own application, supply an isolated `Target` or pass `ingest`, `delete`, `query` and a test-only `reset` to `audit`. Add `overwrite` for the three edit cases. Without it the seven deletion cases run and the other three are marked skipped. See the [local adapters](./examples/) for working examples.

### Optional checks

```bash
erasure-audit run --target python:erasure_audit.selftest_sqlite:SqliteFts5SelfTestTarget \
  --warm-cache --resurrection --fail-on-leak
erasure-audit run --help
```

- `--warm-cache` repeats a question asked before the change to catch a saved answer.
- `--resurrection` tests a harmless follow-up write and reuse of a deleted record’s ID. Check how many cases were observable.
- `--check-storage` scans files supplied by a target for exact synthetic markers. `--storage-path` selects files explicitly. The [LlamaIndex and LangGraph examples](./examples/README.md) include working file scans.
- `--target http-generic` calls `/ingest`, `/delete`, `/query` and normally `/reset`. Use `--http-overwrite` for `/overwrite` and `--http-namespace-mode header` to isolate test groups without a global reset. The [local server example](./examples/http_namespace_staging_audit.py) includes both sides of the connection. It checks isolation before the audit.
- HTTP defaults to this machine. The HTTP adapter bypasses system proxies and disables redirects. `--allow-private-net` also permits approved private address ranges. Use `--auth-env` to supply the name of a token variable. Review output before sharing it.

### GitHub Action

Run these steps in a Linux job with Python and pip. The example uses the published `@v0` tag. To test this repository’s checked-out code, run `actions/checkout@v4` first and change `uses: ianmilkowski-eng/erasure-audit@v0` to `uses: ./`. A change to `main` does not move the tag. To test your application, check out its code, install its dependencies and replace `selftest` with an isolated target.

The temporary folder keeps earlier reports out of this run. The audit records its verdict first so the optional upload can include actual findings. **Keep the final step** to fail the job on any result other than `PASS`.

Uploads are off by default. To opt in, review the report, confirm Code Scanning access, grant `security-events: write` and set the repository variable `ERASURE_AUDIT_UPLOAD` to `true`.

```yaml
- name: Create a fresh report folder
  id: reports
  shell: bash
  run: |
    dir="$(mktemp -d "$RUNNER_TEMP/erasure-audit.XXXXXXXX")"
    echo "dir=$dir" >> "$GITHUB_OUTPUT"

- name: Check the example search index
  id: audit
  uses: ianmilkowski-eng/erasure-audit@v0
  with:
    target: selftest
    resurrection: "true"
    json: ${{ steps.reports.outputs.dir }}/run.json
    sarif: ${{ steps.reports.outputs.dir }}/findings.sarif
    fail-on-leak: "false"

- name: Upload findings to GitHub Code Scanning (optional)
  if: >-
    vars.ERASURE_AUDIT_UPLOAD == 'true' &&
    steps.audit.outputs.sarif-path != '' &&
    steps.audit.outputs.verdict != ''
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: ${{ steps.audit.outputs.sarif-path }}

- name: Require a passing audit
  if: steps.audit.outputs.verdict != 'PASS'
  shell: bash
  run: exit 1
```

### Optional agent instructions

The [bundled instructions](./skills/erasure-audit/SKILL.md) work on their own. To install them for Codex in this project, review the file first, then run the following command from the source folder with Node.js and npm installed.

```bash
npx skills add . -a codex -y --no-telemetry
```

## What the saved tests found

The [11 comparisons](./RESEARCH.md#all-11-comparisons) cover 22 [saved results](./runs/). Eighteen used 0.3.0 and full controls. The four Mem0 and question cache results used 0.2.0 with sampled controls. They describe those runs. Model output and coverage can vary across versions.

| Test | Before | After |
| --- | --- | --- |
| LlamaIndex [search after reload](./runs/llamaindex_diff.md) and [document file](./runs/llamaindex_vector_storage_diff.md) | 7 of 7 returned in keyword search. A separate file scan found identifying text in all 7 cases. | 0 in both tests |
| [Mem0 search right after the change](./runs/mem0_diff.md) | 3 of 3 edited facts still found, 20 of 20 useful facts retained | 0 stale facts in that search, 19 of 20 useful facts retained. **Not a pass for Mem0.** Nothing was added after the seven deletions, and in Mem0 2.2.1 the next `add()` can bring deleted text back ([#7452](https://github.com/mem0ai/mem0/issues/7452)). |
| LangGraph [SQLite log](./runs/langgraph_saver_diff.md) and [ID reuse](./runs/langgraph_keyreuse_diff.md) | 7 of 7 left text on disk. Reused IDs gave 6 wrong matches in 6 observable cases. | 0 text matches and 0 wrong matches detected |
| Shortened documents in [Chroma](./runs/chromadb_diff.md), [LanceDB](./runs/lancedb_diff.md), [Qdrant](./runs/qdrant_diff.md) and [LangGraph](./runs/langgraph_sqlite_diff.md) | Each application left old pieces after 3 of 3 edits. Ordinary deletion passed. | 0 of 3 stale edits in each |
| [Question cache](./runs/langchain_cache_diff.md) before retrieval | 8 of 8 saved answers replayed old text | 0 of 8 |
| [Local HTTP service](./runs/http_staging_diff.md) | 3 stale edits and 10 stale answers | 0 of both |

The [separate LangGraph inspection](./runs/langgraph_upstream_vectors.md) examined stored vectors and SQLite logs directly. A wrong search match from an old vector is different from seeing the original text.

## How to read the result

The suite contains seven deletion cases and three edits that shorten a document. By default, the tool compares three separate copies for each case. With `--controls sampled`, it still tests every supported change and checks the extra copies on a subset. The full ten-case suite samples three cases.

![How the three copies help detect misleading results](./assets/control_triangle.svg)

1. **Never exposed** checks what the application can answer without ever seeing the marker.
2. **Sham control** changes an unrelated record. The marker should still be found.
3. **Treatment** changes the actual record. The marker should disappear and useful information should remain.

With `--fail-on-leak` the command returns these exit codes. Without it a completed audit returns zero even if its report contains a finding. A command or setup error can still exit with 2.

| Verdict | Code | Meaning |
| --- | --- | --- |
| `PASS` | 0 | The enabled checks found no leaks, the controls worked and useful information remained. |
| `FAIL: LEAK` | 1 | Old data surfaced after a change, or an old search match pointed to a reused ID. |
| `FAIL: STORAGE RESIDUE` | 1 | The scanner found old text in the selected files. |
| `FAIL: RECALL COLLAPSE` | 1 | Too much useful information disappeared. |
| `INVALID: UNDETECTED CANARY` | 2 | The tool could not establish a trustworthy comparison. Check ingestion, isolation, file visibility and which optional tests actually ran. |

## Limits

- The tests look for specific synthetic text and aliases. A paraphrase can escape detection. A match can also appear in a reply saying the text was deleted. Review the surrounding text before drawing conclusions.
- The scanner checks selected files and SQLite side files, subject to size limits. A pass says nothing about inaccessible backups, physical disk blocks, model weights or legal compliance.
- Saved reports can contain snippets of replies. A checksum can detect a change to the recorded data. It cannot prove who created the file.
- The examples show single-record changes. Clearing a whole cache or deleting before reinserting can affect other users, interrupt reads or lose data on failure. See the [study limits](./RESEARCH.md#limits).

- **Related research on post-deletion persistence and LLM memory erasure:**
  - *AfterDeleteBench: Auditing Post-Deletion Information Persistence in LLM Agents* ([arXiv:2610.31366](https://arxiv.org/abs/2610.31366))
  - *Eternal Sunshine of the Spotless Mind: Systematically Erasing LLM's Memories* ([arXiv:2609.36414](https://arxiv.org/abs/2609.36414))

## Background

Built by Ian Milkowski after hitting stale-summary and cache deletion leaks firsthand while developing a local macOS notes app, and realizing most RAG tutorials test retrieval accuracy without ever testing whether `DELETE` and `UPDATE` actually erase prior data across chunks, persisted docstores, memory extractors, and caches.

## License

MIT License — see [LICENSE](./LICENSE).
