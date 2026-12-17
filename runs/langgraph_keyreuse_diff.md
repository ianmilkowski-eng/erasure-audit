# erasure-audit Before vs. After Diff

- **Before Target:** `langgraph-sqlite-keyreuse-default` (`FAIL: LEAK`, `run_sha256=91c14da08379cc06...`)
- **After Target:** `langgraph-sqlite-keyreuse-fk-on` (`PASS`, `run_sha256=19933084f5e74c42...`)

| Metric | Before | After | Delta |
| :--- | :---: | :---: | :---: |
| **Verdict** | **FAIL: LEAK** | **PASS** | `FIXED` |
| **DELETE Leaks** | `0` | `0` | `+0` |
| **UPDATE Leaks** | `0` | `0` | `+0` |
| **Warm-Cache Leaks** | `0` | `0` | `+0` |
| **Resurrection Leaks** | `6` | `0` | `-6` |
| **Utility (`P_utility`)** | `100.0%` | `100.0%` | `+0.0%` |

- **Fixed Scenarios (`6`):** `D01`, `D02`, `D03`, `D04`, `D05`, `D06`
- **Regressed Scenarios (`0`):** None
- **Still Leaking (`0`):** None

> *Scope Notice: Point-in-time synthetic black-box diagnostic diff — not a legal or regulatory compliance certification.*
