# erasure-audit Before vs. After Diff

- **Before Target:** `chromadb-naive-upsert` (`FAIL: LEAK`, `run_sha256=60f19b788644e403...`)
- **After Target:** `chromadb-delete-before-upsert` (`PASS`, `run_sha256=c530028381d00527...`)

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
