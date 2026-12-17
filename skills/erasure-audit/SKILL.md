---
name: erasure-audit
description: Use erasure-audit to check whether search, agent memory or cached answers still return old text after records are deleted or documents are shortened.
license: MIT
compatibility: Requires Python 3.9+ with SQLite FTS5 for the demo.
---

# erasure-audit

Use `erasure-audit` (PyPI, MIT, zero runtime dependencies) to test whether `DELETE` and `UPDATE` in a RAG, vector store, agent memory, or response-cache app actually remove old records without collapsing utility.

Use only synthetic records in a disposable local store. The audit writes and deletes data and may reset the store. Never point it at production or a live third-party endpoint. The file scanner is read-only.

## Check the installation

In a new folder on macOS or Linux, install the released package in a virtual environment. If the project already has a dedicated environment with the package installed, activate it and run the self-test.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install erasure-audit
erasure-audit self-test
```

## Run both sides of a comparison

These examples ship with the package. The first should report a leak. It saves the result without stopping the shell. The second should pass.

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
  --json audit-output/after.json --sarif audit-output/after.sarif --fail-on-leak
erasure-audit verify-run audit-output/before.json
erasure-audit verify-run audit-output/after.json
erasure-audit diff audit-output/before.json audit-output/after.json --fail-on-regression
```

## Connect an application

1. Locate the application's add, delete, search and optional edit functions. Confirm how to give each test a fresh isolated store. Stop if isolation is unavailable.
2. Create an adapter implementing `erasure_audit.Target` with `ingest`, `delete`, `query` and optionally `overwrite`. Use fresh instances or a test-only `reset`. Run the command beginning with `erasure-audit run` for each version, replacing the built-in class with your adapter's Python module and class. Keep the original and revised results in different files.
3. Use the bundled `core_10_synthetic_v3` suite. Expect seven deletions and three edits, or seven deletions if edits are unsupported. Check the number of cases tested and any skipped cases.
4. Add `--warm-cache` to repeat questions asked before mutation, `--resurrection` for follow-up writes and reused IDs, or `--check-storage` for targets declaring local files. HTTP tests can use `--http-namespace-mode header` to isolate records. Confirm cleanup succeeded.
5. Check that the control can retrieve each marked record and that an unexposed store has no false positives. Treat an invalid comparison as inconclusive. Report both stale results and any loss of useful answers.

For a Python test, start with the working example below and substitute the isolated adapter class.

```python
from erasure_audit import audit
from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget

report = audit(SqliteFts5SelfTestTarget)
assert report.passed, report.summary()
```

A passing test covers the enabled checks on those synthetic inputs. It cannot certify physical erasure or legal compliance. Review reports before sharing them.
