# erasure-audit

**Can your app still return the old text after you delete a record or edit a document?**

`erasure-audit` writes invented records, checks that search can find them, then edits or deletes them and asks again. It also checks whether useful information is still available.

In one [LlamaIndex experiment](https://github.com/ianmilkowski-eng/erasure-audit/blob/main/runs/llamaindex_vector_storage_diff.md), vector search returned **zero of seven** deleted records. The saved document file still held identifying text from all seven. When we [rebuilt a keyword index](https://github.com/ianmilkowski-eng/erasure-audit/blob/main/runs/llamaindex_diff.md) from that file, **all seven came back in search**.

## Try it in an empty folder

Use Python 3.9 or newer with SQLite FTS5. The core package needs no third-party libraries. These commands use a macOS or Linux shell.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install erasure-audit
erasure-audit --version
erasure-audit self-test
```

Look for `SELF-TEST PASSED`. The test deliberately tries a broken search index first. It succeeds when it catches the leak and the working index passes. Both run locally without a model download or an account.

## See what a leak looks like

Run these commands in the same folder. The two examples come with the package.

```bash
erasure-audit run --target python:erasure_audit.selftest_sqlite:SqliteFts5LeakySelfTestTarget \
  --json audit-output/before.json
erasure-audit run --target python:erasure_audit.selftest_sqlite:SqliteFts5SelfTestTarget \
  --json audit-output/after.json --fail-on-leak
erasure-audit diff audit-output/before.json audit-output/after.json \
  --out audit-output/comparison.md --fail-on-regression
```

Open `audit-output/comparison.md` to see what changed. The first command saves the failure so you can compare it. Use `--fail-on-leak` to stop a build on a failed audit. Use `--fail-on-regression` to stop it when results get worse.

## Use it from Python

```python
from erasure_audit import audit
from erasure_audit.selftest_sqlite import SqliteFts5SelfTestTarget

report = audit(SqliteFts5SelfTestTarget)
print(report.verdict, report.scenarios_executed)
```

**Use a disposable test store.** An audit can add, edit, delete and reset records. Only the optional file scan is read-only. Reports can include text from the system you test. Keep customer data and production credentials out of the test.

A pass covers the questions and files you checked. It cannot prove that every copy is gone.

[Connect your own application](https://github.com/ianmilkowski-eng/erasure-audit#readme) · [Run the optional examples](https://github.com/ianmilkowski-eng/erasure-audit/blob/main/examples/README.md) · [Read the study](https://github.com/ianmilkowski-eng/erasure-audit/blob/main/RESEARCH.md) · [Inspect the saved results](https://github.com/ianmilkowski-eng/erasure-audit/blob/main/BASELINES.md)
