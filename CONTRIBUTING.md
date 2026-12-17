# Contributing to `erasure-audit`

Contributions are welcome under the repository's **MIT License** ([LICENSE](./LICENSE)).

## In-Scope Contributions

1. **Synthetic Canary Scenarios (`--scenarios` / `src/erasure_audit/data/`):**
   - Must contain **zero real PII, PHI, or proprietary user text** (`100%` synthetic).
   - Must pass both automated scenario linters (blind-probe token disjointness and blind lexical anchor overlap; `>=75%` tail-chunk canary offset for `UPDATE` scenarios).
2. **Black-Box Target Examples (`examples/`):**
   - Must implement the 3-method `Target` interface (`ingest`, `delete`, `query`, plus optional `overwrite`, `sync`, `reset`) using unmodified official public APIs.
   - Must pin exact package versions (`pkg==X.Y.Z`) and include real executed local JSON receipts (zero untested examples).
   - Must keep core `src/erasure_audit/` at zero external runtime dependencies (Python 3.9+ stdlib only).
3. **Bug Fixes, CLI Ergonomics, and Reporters:**
   - Keep `src/erasure_audit/` pure MIT Python 3.9+ stdlib.

## Out-of-Scope Contributions

- Do not submit external runtime dependencies (`dependencies = []` in `src/erasure_audit/`), LLM-as-judge graders, cloud vendor SDK connectors, >10-case bundled suites, or non-MIT code (`Apache 2.0`, `GPLv3`, `MPL 2.0`).
- Do not submit remediation engines, database scrubbers, or WAL-wiping helpers. The audit changes synthetic records in disposable test stores. The optional file scanner only reads files. Keep PRs focused on reproducible measurement, developer ergonomics, and clean adapter coverage.

## License Confirmation

The [MIT License](./LICENSE) covers copyright in this diagnostic test harness only and grants no separate patent rights. By opening a pull request, you confirm that your contribution is original work (or properly MIT-licensed) that you are authorized to submit under this repository's MIT License.
