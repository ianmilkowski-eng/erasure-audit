# Patent Notice and Non-Grant Reservation

`erasure-audit` and standard cache-invalidation/full-rebuild testing are 100% free MIT software with zero patent claims over auditing, testing, or rebuilding caches. Separate U.S. Provisional 64/204,846 covers unrelated local-first application internals.

## 1. Diagnostic Test Harness Only (`35 U.S.C. § 292`)

**Author & Applicant of Record:** Ian Milkowski (`U.S. Provisional Patent Application No. 64/204,846`, filed November 23, 2026)

This repository (`erasure-audit`) distributes a standalone, black-box diagnostic Python SDK, CLI, local/private-network target adapters, and synthetic JSON canary scenarios (`0` PII) for measuring whether RAG, vector database, full-text search, response-cache, or agent-memory pipelines retain ghost data after `DELETE` or `UPDATE` operations. It contains no production internals from any separate proprietary application and is **not** a patented article (`35 U.S.C. § 292`).

## 2. Copyright-Only Scope of Accompanying MIT License

The accompanying [MIT License](./LICENSE) governs copyright in the Python scripts, tests, and synthetic JSON fixtures in this repository. No express or implied patent license, covenant not to sue, or exhaustion right is granted under `U.S. Provisional Patent Application No. 64/204,846` or any patent application, continuation, or patent claiming priority thereto. All patent rights outside this copyright-only diagnostic test suite remain reserved.
