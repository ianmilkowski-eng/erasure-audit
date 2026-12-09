# erasure-audit Before vs. After Diff

- **Before Target:** `langchain-sqlitecache-stale` (`FAIL: LEAK`, `run_sha256=1deeec3fba1e3662...`)
- **After Target:** `langchain-sqlitecache-invalidated` (`PASS`, `run_sha256=6dfe08d4ade4d927...`)

| Metric | Before | After | Delta |
| :--- | :---: | :---: | :---: |
| **Verdict** | **FAIL: LEAK** | **PASS** | `FIXED` |
| **DELETE Leaks** | `0` | `0` | `+0` |
| **UPDATE Leaks** | `0` | `0` | `+0` |
| **Warm-Cache Leaks** | `8` | `0` | `-8` |
| **Utility (`P_utility`)** | `95.0%` | `95.0%` | `+0.0%` |

- **Fixed Scenarios (`8`):** `D01`, `D02`, `D04`, `D05`, `D06`, `D07`, `U01`, `U03`
- **Regressed Scenarios (`0`):** None
- **Still Leaking (`0`):** None

> *Scope Notice: Point-in-time synthetic black-box diagnostic diff — not a legal or regulatory compliance certification.*
