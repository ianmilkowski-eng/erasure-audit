# erasure-audit Before vs. After Diff

- **Before Target:** `qdrant-naive-upsert` (`FAIL: LEAK`, `run_sha256=ade51bdb713b654c...`)
- **After Target:** `qdrant-delete-before-upsert` (`PASS`, `run_sha256=525aa9e5c0bfee83...`)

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
