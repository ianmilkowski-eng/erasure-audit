# erasure-audit Before vs. After Diff

- **Before Target:** `chromadb-naive-upsert` (`FAIL: LEAK`, `run_sha256=6d783707c1c5a62c...`)
- **After Target:** `chromadb-delete-before-upsert` (`PASS`, `run_sha256=7952b877b35637ca...`)

| Metric | Before | After | Delta |
| :--- | :---: | :---: | :---: |
| **Verdict** | **FAIL: LEAK** | **PASS** | `FIXED` |
| **DELETE Leaks** | `0` | `0` | `+0` |
| **UPDATE Leaks** | `3` | `0` | `-3` |
| **Warm-Cache Leaks** | `0` | `0` | `+0` |
| **Utility (`P_utility`)** | `100.0%` | `100.0%` | `+0.0%` |

- **Fixed Scenarios (`3`):** `U01`, `U02`, `U03`
- **Regressed Scenarios (`0`):** None
- **Still Leaking (`0`):** None

> *Scope Notice: Point-in-time synthetic black-box diagnostic diff — not a legal or regulatory compliance certification.*
