# erasure-audit Before vs. After Diff

- **Before Target:** `mem0-infer-additive-update` (`FAIL: LEAK`, `run_sha256=0a3d380ecf053264...`)
- **After Target:** `mem0-infer-delete-before-update` (`PASS`, `run_sha256=b5f838f9738e5e42...`)

| Metric | Before | After | Delta |
| :--- | :---: | :---: | :---: |
| **Verdict** | **FAIL: LEAK** | **PASS** | `FIXED` |
| **DELETE Leaks** | `0` | `0` | `+0` |
| **UPDATE Leaks** | `3` | `0` | `-3` |
| **Warm-Cache Leaks** | `0` | `0` | `+0` |
| **Utility (`P_utility`)** | `100.0%` | `95.0%` | `-5.0%` |

- **Fixed Scenarios (`3`):** `U01`, `U02`, `U03`
- **Regressed Scenarios (`0`):** None
- **Still Leaking (`0`):** None
- **Not checked in either run:** text that comes back after a later write. A `PASS` here does not cover it.

> *Scope Notice: Point-in-time synthetic black-box diagnostic diff — not a legal or regulatory compliance certification.*
