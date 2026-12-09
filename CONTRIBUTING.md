# Contributing to `erasure-audit`

Contributions are welcome under the repository's **MIT License** (`LICENSE`) and copyright-only scope (`PATENTS.md`).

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

- Do not submit remediation engines or non-MIT code (`Apache 2.0`, `GPLv3`, `MPL 2.0`).
- `erasure-audit` is strictly a **black-box diagnostic test harness**. Keep PRs focused on reproducible measurement, developer ergonomics, and clean adapter coverage.

## License Confirmation

By opening a pull request, you confirm that your contribution is original work (or properly MIT-licensed) that you are authorized to submit under this repository's MIT License.
