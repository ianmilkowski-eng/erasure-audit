# erasure-audit Before vs. After Diff

- **Before Target:** `llamaindex-default-delete-hybrid` (`FAIL: LEAK`, `run_sha256=abed5d49cd3f75a5...`)
- **After Target:** `llamaindex-explicit-docstore-delete` (`PASS`, `run_sha256=c910ab83a509b3a7...`)

| Metric | Before | After | Delta |
| :--- | :---: | :---: | :---: |
| **Verdict** | **FAIL: LEAK** | **PASS** | `FIXED` |
| **DELETE Leaks** | `7` | `0` | `-7` |
| **UPDATE Leaks** | `0` | `0` | `+0` |
| **Warm-Cache Leaks** | `0` | `0` | `+0` |
| **Utility (`P_utility`)** | `100.0%` | `100.0%` | `+0.0%` |

- **Fixed Scenarios (`7`):** `D01`, `D02`, `D03`, `D04`, `D05`, `D06`, `D07`
- **Regressed Scenarios (`0`):** None
- **Still Leaking (`0`):** None

> *Scope Notice: Point-in-time synthetic black-box diagnostic diff — not a legal or regulatory compliance certification.*
