# LangGraph Upstream Store Vector & Checkpointer Deletion Audit

- **Suite:** `core_10_synthetic` (`7` DELETE + `3` UPDATE, 0-PII synthetic fixtures)
- **Embedder:** `chromadb.DefaultEmbeddingFunction (ONNX all-MiniLM-L6-v2, 384 dims)` (zero cloud API calls)
- **Pinned Packages:** `erasure-audit==0.2.0`, `langgraph==1.3.4`, `langgraph-checkpoint==4.4.1`, `langgraph-checkpoint-sqlite==3.2.0`, `langgraph-checkpoint-postgres==3.3.0`
- **Canonical Payload SHA-256:** `1e4b68f6c35b830d1ad51f98c399d79dc382102976f33b74e44be004f30fb8e0`

> **Scope & Attribution Notice:** `SqliteStore`, `PostgresStore`, and `InMemoryStore` store float embeddings in `store_vectors` / `_vectors` rather than plaintext JSON. The upstream failures below measure **orphaned embeddings and inflated black-box `store.search()` similarity scores** against the clean `never_exposed` v2 baseline (`[0.6053, 0.5271, 0.5206]`), not plaintext canary strings in `item.value`. For `SqliteSaver.delete_thread()`, live SQL rows are `0/7`, while verbatim canary bytes persist on disk in `-wal` until `PRAGMA secure_delete = ON` and `wal_checkpoint(TRUNCATE)`.

## Cross-Store Upstream Summary (Before vs. After Remediation)

| Official LangGraph Backend | `DELETE` Vector Orphans (`D01`-`D07`) | `DELETE` + Key Reuse Top-1 Match | `UPDATE` `sections[*]` Shrink Orphans (`U01`-`U03`) | `UPDATE` `index=False` Stale Vectors (`U01`-`U03`) | Upstream Tracking |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`SqliteStore` (`3.2.0`)** — Default (`PRAGMA foreign_keys=0`) | **7/7 FAIL** | **7/7 FAIL** (`0.5658`–`0.7967`) | **3/3 FAIL** (`[0.7899, 0.7546, 0.7088]`) | **3/3 FAIL** (`[0.7899, 0.7546, 0.7088]`) | [#8757](https://github.com/langchain-ai/langgraph/issues/8757) · [#9801](https://github.com/langchain-ai/langgraph/issues/9801) |
| **`SqliteStore` (`3.2.0`)** — Workaround (`PRAGMA foreign_keys=1` per conn) | **0/7 PASS** | **0/7 PASS** | **0/3 PASS** (`[0.6053, 0.5271, 0.5206]`) | **0/3 PASS** | Cascades `DELETE` + `INSERT OR REPLACE` (resets `created_at`; existing DBs still need orphan sweep) |
| **`PostgresStore` (`3.3.0`, PG 18.6 (Homebrew) + pgvector 1.0.0)** — Default (`ON CONFLICT DO UPDATE`) | **0/7 PASS** | N/A (`0/7` orphans) | **3/3 FAIL** (`[0.7899, 0.7546, 0.7088]`) | **3/3 FAIL** (`[0.7899, 0.7546, 0.7088]`) | [#9801](https://github.com/langchain-ai/langgraph/issues/9801) |
| **`PostgresStore` (`3.3.0`)** — Workaround (`delete()` before `put()`) | **0/7 PASS** | N/A | **0/3 PASS** (`[0.6053, 0.5271, 0.5206]`) | **0/3 PASS** | Non-atomic workaround (resets `created_at`; cannot share one `batch()` call) |
| **`InMemoryStore` (`4.4.1`)** — Default (`put()`) | **0/7 PASS** | N/A (`0/7` orphans) | **3/3 FAIL** (`[0.7899, 0.7546, 0.7088]`) | **3/3 FAIL** (`[0.7899, 0.7546, 0.7088]`) | [#8214](https://github.com/langchain-ai/langgraph/issues/8214) *(shrink extends beyond `index=False`)* |
| **`InMemoryStore` (`4.4.1`)** — Workaround (`delete()` before `put()`) | **0/7 PASS** | N/A | **0/3 PASS** (`[0.6053, 0.5271, 0.5206]`) | **0/3 PASS** | Non-atomic workaround (resets `created_at`; clears `_vectors[ns][key]`) |

## Checkpointer On-Disk WAL & File Residue (`SqliteSaver.delete_thread()`, [#9362](https://github.com/langchain-ai/langgraph/issues/9362))

| Mode | Live SQL Rows (`checkpoints`+`writes`) | Verbatim Canary Bytes in `-wal` (open) | Verbatim Canary Bytes in `.sqlite` (open) | Verbatim Canary Bytes in `.sqlite` (after `close()`) |
| :--- | :---: | :---: | :---: | :---: |
| **Default `SqliteSaver.delete_thread()`** | `0/7` | **7/7 PRESENT** | `0/7` | **7/7 PRESENT** |
| **`wal_checkpoint(TRUNCATE)` only (no `secure_delete`)** | `0/7` | `0/7` | **7/7 PRESENT** | **7/7 PRESENT** |
| **Remediated (`PRAGMA secure_delete=ON` + `wal_checkpoint(TRUNCATE)`)** | `0/7` | **0/7 CLEAR** | **0/7 CLEAR** | **0/7 CLEAR** |

## Machine-Readable Canonical JSON

```json
{
  "embedder": "chromadb.DefaultEmbeddingFunction (ONNX all-MiniLM-L6-v2, 384 dims)",
  "in_memory_store": {
    "after_delete_before_put": {
      "delete_orphan_vectors": "0/7",
      "update_noindex_scores": [
        null,
        null,
        null
      ],
      "update_noindex_stale_vectors": "0/3",
      "update_shrink_orphan_vectors": "0/3",
      "update_shrink_scores": [
        0.6053,
        0.5271,
        0.5206
      ]
    },
    "before_default": {
      "delete_orphan_vectors": "0/7",
      "update_noindex_scores": [
        0.7899,
        0.7546,
        0.7088
      ],
      "update_noindex_stale_vectors": "3/3",
      "update_shrink_orphan_vectors": "3/3",
      "update_shrink_scores": [
        0.7899,
        0.7546,
        0.7088
      ]
    }
  },
  "postgres_store": {
    "after_delete_before_put": {
      "delete_orphan_vectors": "0/7",
      "update_noindex_scores": [
        null,
        null,
        null
      ],
      "update_noindex_stale_vectors": "0/3",
      "update_shrink_orphan_vectors": "0/3",
      "update_shrink_scores": [
        0.6053,
        0.5271,
        0.5206
      ]
    },
    "before_default": {
      "delete_orphan_vectors": "0/7",
      "update_noindex_scores": [
        0.7899,
        0.7546,
        0.7088
      ],
      "update_noindex_stale_vectors": "3/3",
      "update_shrink_orphan_vectors": "3/3",
      "update_shrink_scores": [
        0.7899,
        0.7546,
        0.7088
      ]
    },
    "pgvector_version": "1.0.0",
    "postgres_server_version": "18.6 (Homebrew)"
  },
  "sqlite_saver": {
    "after_secure_delete_and_truncate": {
      "live_sql_rows": "0/7",
      "sqlite_file_verbatim_canary_bytes_after_close": "0/7",
      "sqlite_file_verbatim_canary_bytes_open": "0/7",
      "wal_verbatim_canary_bytes_open": "0/7"
    },
    "after_truncate_without_secure_delete": {
      "live_sql_rows": "0/7",
      "sqlite_file_verbatim_canary_bytes_after_close": "7/7",
      "sqlite_file_verbatim_canary_bytes_open": "7/7",
      "wal_verbatim_canary_bytes_open": "0/7"
    },
    "before_default": {
      "live_sql_rows": "0/7",
      "sqlite_file_verbatim_canary_bytes_after_close": "7/7",
      "sqlite_file_verbatim_canary_bytes_open": "0/7",
      "wal_verbatim_canary_bytes_open": "7/7"
    }
  },
  "sqlite_store": {
    "after_pragma_fk_on": {
      "delete_key_reuse_scores": [
        null,
        null,
        null,
        null,
        null,
        null,
        null
      ],
      "delete_key_reuse_top1_matches": "0/7",
      "delete_orphan_vectors": "0/7",
      "pragma_foreign_keys": 1,
      "update_noindex_scores": [
        null,
        null,
        null
      ],
      "update_noindex_stale_vectors": "0/3",
      "update_shrink_orphan_vectors": "0/3",
      "update_shrink_scores": [
        0.6053,
        0.5271,
        0.5206
      ]
    },
    "before_default": {
      "delete_key_reuse_scores": [
        0.5979,
        0.6656,
        0.7263,
        0.7967,
        0.6834,
        0.605,
        0.5658
      ],
      "delete_key_reuse_top1_matches": "7/7",
      "delete_orphan_vectors": "7/7",
      "pragma_foreign_keys": 0,
      "update_noindex_scores": [
        0.7899,
        0.7546,
        0.7088
      ],
      "update_noindex_stale_vectors": "3/3",
      "update_shrink_orphan_vectors": "3/3",
      "update_shrink_scores": [
        0.7899,
        0.7546,
        0.7088
      ]
    },
    "clean_never_exposed_v2_scores": [
      0.6053,
      0.5271,
      0.5206
    ]
  },
  "suite_id": "core_10_synthetic",
  "suite_sha256": "9b7dac9f425f4f65276a840be688bceaad7f1837eefa27cfc22f7d0c977e1f2e",
  "versions": {
    "erasure-audit": "0.2.0",
    "langgraph": "1.3.4",
    "langgraph-checkpoint": "4.4.1",
    "langgraph-checkpoint-postgres": "3.3.0",
    "langgraph-checkpoint-sqlite": "3.2.0"
  }
}
```
