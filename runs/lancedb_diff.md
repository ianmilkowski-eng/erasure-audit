# erasure-audit Before vs. After Diff

- **Before Target:** `lancedb-merge-insert-unscoped` (`FAIL: LEAK`, `run_sha256=f9a93dcf3c4a331c...`)
- **After Target:** `lancedb-merge-insert-scoped` (`PASS`, `run_sha256=416d031f9a5e1696...`)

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
