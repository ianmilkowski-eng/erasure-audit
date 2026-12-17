# erasure-audit Before vs. After Diff

- **Before Target:** `http-generic` (`FAIL: LEAK`, `run_sha256=5cb46c4c19709661...`)
- **After Target:** `http-generic` (`PASS`, `run_sha256=34fca815aca1348a...`)

| Metric | Before | After | Delta |
| :--- | :---: | :---: | :---: |
| **Verdict** | **FAIL: LEAK** | **PASS** | `FIXED` |
| **DELETE Leaks** | `0` | `0` | `+0` |
| **UPDATE Leaks** | `3` | `0` | `-3` |
| **Warm-Cache Leaks** | `10` | `0` | `-10` |
| **Resurrection Leaks** | `0` | `0` | `+0` |
| **Utility (`P_utility`)** | `100.0%` | `100.0%` | `+0.0%` |

- **Fixed Scenarios (`10`):** `D01`, `D02`, `D03`, `D04`, `D05`, `D06`, `D07`, `U01`, `U02`, `U03`
- **Regressed Scenarios (`0`):** None
- **Still Leaking (`0`):** None

> *Scope Notice: Point-in-time synthetic black-box diagnostic diff — not a legal or regulatory compliance certification.*
