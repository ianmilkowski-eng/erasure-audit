# erasure-audit Before vs. After Diff

- **Before Target:** `langgraph-sqlite-saver-default` (`FAIL: STORAGE RESIDUE`, `run_sha256=288cc2784f023c8a...`)
- **After Target:** `langgraph-sqlite-saver-secure` (`PASS`, `run_sha256=7f25f14da645234e...`)

| Metric | Before | After | Delta |
| :--- | :---: | :---: | :---: |
| **Verdict** | **FAIL: STORAGE RESIDUE** | **PASS** | `FIXED` |
| **DELETE Leaks** | `0` | `0` | `+0` |
| **UPDATE Leaks** | `0` | `0` | `+0` |
| **Warm-Cache Leaks** | `0` | `0` | `+0` |
| **Storage / WAL Residue** | `7` | `0` | `-7` |
| **Utility (`P_utility`)** | `100.0%` | `100.0%` | `+0.0%` |

- **Fixed Scenarios (`7`):** `D01`, `D02`, `D03`, `D04`, `D05`, `D06`, `D07`
- **Regressed Scenarios (`0`):** None
- **Still Leaking (`0`):** None

> *Scope Notice: Point-in-time synthetic black-box diagnostic diff — not a legal or regulatory compliance certification.*
