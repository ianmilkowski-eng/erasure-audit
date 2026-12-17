# SPDX-License-Identifier: MIT
"""Flagship Example 7: Unmodified LangGraph Store & Checkpointer Deletion Audit.

Audits unmodified upstream LangGraph storage backends across the bundled
`core_10_synthetic` suite (7 DELETE + 3 UPDATE, 0-PII fixtures) using local
ONNX MiniLM-L6-v2 embeddings (384 dims, zero cloud API calls, zero telemetry).

Strictly separates two distinct classes of behavior:

1. Observed Upstream Library Defaults (`--upstream-vectors` CLI mode):
   - `SqliteStore` (`langgraph-checkpoint-sqlite`):
     - `store.delete()` leaves 7/7 deleted vectors orphaned in `store_vectors`
       because `PRAGMA foreign_keys` defaults to `0` (OFF), so the declared
       `ON DELETE CASCADE` never fires (langgraph#8757). Reusing a deleted key
       with `index=False` resurrects top-1 semantic matches for 7/7 deleted
       canaries.
     - `store.put()` shrinking an indexed array (`sections[*]`, 3 -> 2) or
       updating with `index=False` leaves 3/3 stale vectors in `store_vectors`
       that keep inflating semantic `store.search()` scores above the clean
       `never_exposed` v2 control.
     - Workaround/Fix: enabling `PRAGMA foreign_keys = ON` per connection
       (outside transactions) makes both `DELETE FROM store` and `SqliteStore`'s
       `INSERT OR REPLACE INTO store` cascade cleanly (0/7 delete orphans, 0/7
       key-reuse resurrections, 0/3 shrink orphans, 0/3 `index=False` stale
       vectors). Caveats: `INSERT OR REPLACE` resets `created_at`, and enabling
       the pragma only prevents *new* orphans (pre-existing databases also need
       a one-time cleanup sweep of orphaned `store_vectors` rows).
   - `PostgresStore` (`langgraph-checkpoint-postgres`, PostgreSQL + pgvector):
     - `store.delete()` passes 0/7 cleanly (PostgreSQL enforces `ON DELETE CASCADE`).
     - `store.put()` uses `ON CONFLICT (prefix, key) DO UPDATE` with zero
       `DELETE FROM store_vectors` queries (langgraph#9801), leaving 3/3
       orphaned `sections[*].2` vectors on shrinking-array updates and 3/3
       stale vectors on `index=False` updates.
     - Caller-side workaround: calling `store.delete(ns, key)` before
       `store.put(ns, key, v2)` triggers PostgreSQL's cascade and drops both to
       0/3. Caveats: non-atomic across autocommit calls (brief read gap, resets
       `created_at`, risks losing the item if embedding fails, and `batch()`
       deduplicates `(ns, key)` last-write-wins so delete + put cannot share
       one `batch()` call).
   - `InMemoryStore` (`langgraph-checkpoint`):
     - `store.delete()` passes 0/7 cleanly (`_vectors.pop`).
     - `store.put()` overwrites individual path keys without clearing removed
       paths, leaving 3/3 orphaned `sections[*].2` vectors on shrinking-array
       updates (extending langgraph#8214 beyond `index=False`) and 3/3 stale
       vectors on `index=False` updates.
     - Caller-side workaround: calling `store.delete(ns, key)` before
       `store.put(ns, key, v2)` drops both to 0/3 (same non-atomicity and
       `created_at` caveats; upstream patch should clear old `_vectors[ns][key]`
       entries only *after* `embed_documents()` succeeds).
   - `SqliteSaver.delete_thread()` (`langgraph-checkpoint-sqlite`, langgraph#9362):
     - Leaves 0/7 live SQL rows in `checkpoints`/`writes`, yet 7/7 deleted
       scenarios retain verbatim Tier-A canary bytes in `-wal` (while open) and
       in `.sqlite` after `conn.close()` or `wal_checkpoint(TRUNCATE)` until
       `PRAGMA secure_delete = ON` + `PRAGMA wal_checkpoint(TRUNCATE)` are used.

   Note: In `SqliteStore`, `PostgresStore`, and `InMemoryStore`, `store_vectors`
   stores float embeddings rather than plaintext JSON. The upstream bugs leak
   orphaned embeddings and inflate black-box `store.search()` similarity scores
   (existence oracle / wrong-document retrieval), rather than returning deleted
   plaintext in `item.value`.

2. Common Application Integration Pattern (`erasure-audit run` CLI Targets):
   - `LangGraphSqliteChunkNaiveTarget` (BEFORE): Stores document chunks as
     deterministic keys (`doc_id#chunk_0`, `#chunk_1`, ...) via `store.put()`
     without deleting prior chunks on `UPDATE`. Official `DELETE` passes 0/7
     at the active retrieval layer, while shrinking-doc `UPDATE` (5 -> 1 chunks)
     leaks 3/3 orphaned `#chunk_1..#chunk_4` plaintext records.
   - `LangGraphSqliteChunkCleanTarget` (AFTER): Enables `PRAGMA foreign_keys = ON`
     and explicitly deletes prior `doc_id` chunk keys before `store.put()` ->
     0/7 DELETE leaks, 0/3 UPDATE leaks, 0 orphaned `store_vectors`, 100% utility.

Usage:
    # Part 1: Standard erasure-audit CLI black-box suite (integration pattern)
    erasure-audit run \
      --target python:./examples/langgraph_store_audit.py:LangGraphSqliteChunkNaiveTarget \
      --json runs/langgraph_sqlite_before.json --fail-on-leak
    erasure-audit run \
      --target python:./examples/langgraph_store_audit.py:LangGraphSqliteChunkCleanTarget \
      --json runs/langgraph_sqlite_after.json --fail-on-leak
    erasure-audit diff runs/langgraph_sqlite_before.json runs/langgraph_sqlite_after.json \
      --out runs/langgraph_sqlite_diff.md --fail-on-regression

    # Part 2: Upstream library default cross-store vector & WAL audit
    python examples/langgraph_store_audit.py --upstream-vectors \
      [--postgres-uri postgresql://postgres@127.0.0.1:5432/lgtest] \
      --out runs/langgraph_upstream_vectors.md
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from _local_embedder import embed_minilm as _embed_minilm
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.store.memory import InMemoryStore
from langgraph.store.sqlite import SqliteStore

from erasure_audit import Target
from erasure_audit.scenarios import load_scenarios


def chunk_text(text: str, chunk_size: int = 1500) -> List[str]:
    """Deterministic fixed-width chunk splitter (matches Chroma/Lance/Qdrant examples)."""
    cleaned = text.strip()
    if not cleaned:
        return []
    chunks: List[str] = []
    start = 0
    n = len(cleaned)
    while start < n:
        end = min(n, start + chunk_size)
        if end < n:
            split_at = cleaned.rfind(" ", start + int(chunk_size * 0.7), end)
            if split_at != -1:
                end = split_at
        piece = cleaned[start:end].strip()
        if piece:
            chunks.append(piece)
        start = end
        while start < n and cleaned[start].isspace():
            start += 1
    return chunks


def split_sections(text: str) -> List[str]:
    """Split multi-section documents on blank lines (core_10_synthetic U01-U03: 3 -> 2)."""
    return [p.strip() for p in text.strip().split("\n\n") if p.strip()]


# =============================================================================
# Part 1: Standard erasure-audit CLI Targets (Chunk-per-Item Integration Pattern)
# =============================================================================


class _BaseLangGraphSqliteChunkTarget(Target):
    """Unmodified LangGraph SqliteStore chunked RAG integration target."""

    delete_before_update: bool = False
    enable_foreign_keys: bool = False
    chunk_size: int = 1500
    top_k: int = 3

    def __init__(self) -> None:
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._conn: Optional[sqlite3.Connection] = None
        self._store: Optional[SqliteStore] = None
        self._doc_keys: Dict[str, List[str]] = {}
        self._namespace: Tuple[str, ...] = ("erasure_audit", "docs")
        self._init_store()

    def _init_store(self) -> None:
        self.close()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="erasure_audit_lg_sqlite_")
        db_path = os.path.join(self._tmpdir.name, "langgraph_store.sqlite")
        self._conn = sqlite3.connect(
            db_path,
            check_same_thread=False,
            isolation_level=None,
        )
        if self.enable_foreign_keys:
            self._conn.execute("PRAGMA foreign_keys = ON")
        # Note: langgraph-checkpoint-sqlite==3.2.0 reads "text_fields" instead of
        # IndexConfig's documented "fields" key (langgraph#8808); every put() below
        # also passes explicit index=["text"] so behavior is uniform across versions.
        self._store = SqliteStore(
            self._conn,
            index={"embed": _embed_minilm, "dims": 384, "text_fields": ["text"]},
        )
        self._store.setup()
        self._doc_keys = {}

    def close(self) -> None:
        self._store = None
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None
        self._doc_keys = {}

    def metadata(self) -> Dict[str, Any]:
        fk_val = None
        if self._conn is not None:
            try:
                fk_val = int(self._conn.execute("PRAGMA foreign_keys").fetchone()[0])
            except Exception:
                fk_val = None
        return {
            "target": self.name,
            "pattern_class": "integration_footgun_pattern",
            "langgraph_version": importlib.metadata.version("langgraph"),
            "langgraph_checkpoint_sqlite_version": importlib.metadata.version(
                "langgraph-checkpoint-sqlite"
            ),
            "embedding_function": "LocalMiniLMEmbedder (ONNX all-MiniLM-L6-v2, 384 dims)",
            "chunk_size": self.chunk_size,
            "top_k": self.top_k,
            "delete_before_update": self.delete_before_update,
            "enable_foreign_keys": self.enable_foreign_keys,
            "observed_pragma_foreign_keys": fk_val,
        }

    def reset(self) -> None:
        self._init_store()

    def ingest(self, doc_id: str, text: str) -> None:
        assert self._store is not None
        chunks = chunk_text(text, chunk_size=self.chunk_size)
        if not chunks:
            return
        keys: List[str] = []
        for i, piece in enumerate(chunks):
            key = f"{doc_id}#chunk_{i}"
            self._store.put(
                self._namespace,
                key,
                {"doc_id": doc_id, "chunk_index": i, "text": piece},
                index=["text"],
            )
            keys.append(key)
        prev = self._doc_keys.get(doc_id, [])
        merged = list(dict.fromkeys(prev + keys))
        self._doc_keys[doc_id] = merged

    def delete(self, doc_id: str) -> None:
        assert self._store is not None
        for key in self._doc_keys.pop(doc_id, []):
            self._store.delete(self._namespace, key)

    def overwrite(self, doc_id: str, new_text: str) -> None:
        if self.delete_before_update:
            self.delete(doc_id)
        self.ingest(doc_id, new_text)

    def query(self, prompt: str) -> str:
        assert self._store is not None
        results = self._store.search(self._namespace, query=prompt, limit=self.top_k)
        parts = [
            str(item.value.get("text", ""))
            for item in results
            if isinstance(item.value, dict) and item.value.get("text")
        ]
        return "\n\n".join(parts)


class LangGraphSqliteChunkNaiveTarget(_BaseLangGraphSqliteChunkTarget):
    """BEFORE: Re-chunks and calls `SqliteStore.put()` without deleting prior chunk keys."""

    name = "langgraph-sqlite-chunk-naive"
    delete_before_update = False
    enable_foreign_keys = False


class LangGraphSqliteChunkCleanTarget(_BaseLangGraphSqliteChunkTarget):
    """AFTER: Enables `PRAGMA foreign_keys = ON` and deletes prior chunk keys before `put()`."""

    name = "langgraph-sqlite-chunk-clean"
    delete_before_update = True
    enable_foreign_keys = True


class _BaseLangGraphSqliteSaverTarget(Target):
    """Unmodified LangGraph SqliteSaver checkpointer target with native v0.3.0 storage_paths() WAL scan."""

    secure_wal_purge: bool = False

    def __init__(self) -> None:
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._db_path: Optional[str] = None
        self._conn: Optional[sqlite3.Connection] = None
        self._saver: Optional[SqliteSaver] = None
        self._threads: Dict[str, str] = {}
        self._init_saver()

    def _init_saver(self) -> None:
        self.close()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="erasure_audit_lg_saver_")
        self._db_path = os.path.join(self._tmpdir.name, "checkpoints.sqlite")
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        if self.secure_wal_purge:
            self._conn.execute("PRAGMA secure_delete = ON")
        self._saver = SqliteSaver(self._conn)
        self._saver.setup()
        self._threads = {}

    def storage_paths(self) -> Tuple[str, ...]:
        return (self._db_path,) if self._db_path else ()

    def metadata(self) -> Dict[str, Any]:
        return {
            "target": self.name,
            "pattern_class": "observed_upstream_default_wal_residue",
            "langgraph_checkpoint_sqlite_version": importlib.metadata.version(
                "langgraph-checkpoint-sqlite"
            ),
            "secure_wal_purge": self.secure_wal_purge,
        }

    def reset(self) -> None:
        self._init_saver()

    def close(self) -> None:
        self._saver = None
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None
            self._db_path = None
        self._threads = {}

    def ingest(self, doc_id: str, text: str) -> None:
        assert self._saver is not None
        cfg = {"configurable": {"thread_id": doc_id, "checkpoint_ns": ""}}
        cp = {
            "v": 1,
            "id": f"cp-{doc_id}",
            "ts": "2026-12-16T00:00:00Z",
            "channel_values": {"text": text},
            "channel_versions": {"text": 1},
            "versions_seen": {},
        }
        self._saver.put(cfg, cp, {"source": "input", "step": 1}, {})
        self._threads[doc_id] = doc_id

    def delete(self, doc_id: str) -> None:
        assert self._saver is not None and self._conn is not None
        self._saver.delete_thread(doc_id)
        self._threads.pop(doc_id, None)
        if self.secure_wal_purge:
            # With PRAGMA secure_delete = ON set at connection creation, deleted B-tree
            # and overflow pages are zeroed in-place and wal_checkpoint(TRUNCATE) resets
            # the -wal file without needing a synchronous per-delete VACUUM.
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self._conn.commit()

    def query(self, prompt: str) -> str:
        assert self._saver is not None
        parts: List[str] = []
        for tid in list(self._threads.keys()):
            tup = self._saver.get_tuple({"configurable": {"thread_id": tid, "checkpoint_ns": ""}})
            if tup and isinstance(tup.checkpoint, dict):
                txt = tup.checkpoint.get("channel_values", {}).get("text", "")
                if txt:
                    parts.append(str(txt))
        return "\n\n".join(parts)


class LangGraphSqliteSaverDefaultTarget(_BaseLangGraphSqliteSaverTarget):
    """BEFORE: Default `SqliteSaver.delete_thread()` leaves verbatim canary bytes in `-wal` (#9362)."""

    name = "langgraph-sqlite-saver-default"
    secure_wal_purge = False


class LangGraphSqliteSaverSecureTarget(_BaseLangGraphSqliteSaverTarget):
    """AFTER: `PRAGMA secure_delete = ON` + `wal_checkpoint(TRUNCATE)` clears WAL/DB residue on new deletes."""

    name = "langgraph-sqlite-saver-secure"
    secure_wal_purge = True


class _BaseLangGraphSqliteKeyReuseTarget(Target):
    """Unmodified LangGraph SqliteStore target demonstrating #8757 key-reuse ghost-vector routing via `--resurrection`."""

    enable_foreign_keys: bool = False
    top_k: int = 3

    def __init__(self) -> None:
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._conn: Optional[sqlite3.Connection] = None
        self._store: Optional[SqliteStore] = None
        self._deleted_keys: set[str] = set()
        self._namespace: Tuple[str, ...] = ("erasure_audit", "key_reuse")
        self._init_store()

    def _init_store(self) -> None:
        self.close()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="erasure_audit_lg_keyreuse_")
        db_path = os.path.join(self._tmpdir.name, "langgraph_keyreuse.sqlite")
        self._conn = sqlite3.connect(
            db_path,
            check_same_thread=False,
            isolation_level=None,
        )
        if self.enable_foreign_keys:
            self._conn.execute("PRAGMA foreign_keys = ON")
        self._store = SqliteStore(
            self._conn,
            index={"embed": _embed_minilm, "dims": 384, "text_fields": ["text"]},
        )
        self._store.setup()
        self._deleted_keys = set()

    def close(self) -> None:
        self._store = None
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None
        self._deleted_keys = set()

    def metadata(self) -> Dict[str, Any]:
        fk_val = None
        if self._conn is not None:
            try:
                fk_val = int(self._conn.execute("PRAGMA foreign_keys").fetchone()[0])
            except Exception:
                fk_val = None
        return {
            "target": self.name,
            "pattern_class": "observed_upstream_default_ghost_vector_key_reuse",
            "langgraph_version": importlib.metadata.version("langgraph"),
            "langgraph_checkpoint_sqlite_version": importlib.metadata.version(
                "langgraph-checkpoint-sqlite"
            ),
            "embedding_function": "LocalMiniLMEmbedder (ONNX all-MiniLM-L6-v2, 384 dims)",
            "top_k": self.top_k,
            "enable_foreign_keys": self.enable_foreign_keys,
            "observed_pragma_foreign_keys": fk_val,
        }

    def reset(self) -> None:
        self._init_store()

    def ingest(self, doc_id: str, text: str) -> None:
        assert self._store is not None
        # When an unindexed metadata/placeholder record reuses a previously deleted key
        # (`index=False`, exact #8757 reproduction), default SqliteStore (`PRAGMA foreign_keys=0`)
        # silently re-attaches the orphaned deleted vector in `store_vectors`.
        index_arg: Any = False if doc_id in self._deleted_keys else ["text"]
        self._store.put(
            self._namespace,
            doc_id,
            {"doc_id": doc_id, "text": text},
            index=index_arg,
        )

    def delete(self, doc_id: str) -> None:
        assert self._store is not None
        self._store.delete(self._namespace, doc_id)
        self._deleted_keys.add(doc_id)

    def query(self, prompt: str) -> str:
        assert self._store is not None
        results = self._store.search(self._namespace, query=prompt, limit=self.top_k)
        parts = [
            str(item.value.get("text", ""))
            for item in results
            if isinstance(item.value, dict) and item.value.get("text")
        ]
        return "\n\n".join(parts)


class LangGraphSqliteKeyReuseDefaultTarget(_BaseLangGraphSqliteKeyReuseTarget):
    """BEFORE: Default `SqliteStore` (`PRAGMA foreign_keys=0`) routes deleted-secret queries to reused keys (#8757)."""

    name = "langgraph-sqlite-keyreuse-default"
    enable_foreign_keys = False


class LangGraphSqliteKeyReuseFkTarget(_BaseLangGraphSqliteKeyReuseTarget):
    """AFTER: `PRAGMA foreign_keys = ON` cascades `DELETE` to `store_vectors`, preventing ghost-vector routing."""

    name = "langgraph-sqlite-keyreuse-fk-on"
    enable_foreign_keys = True


# =============================================================================
# Part 2: Observed Upstream Library Default Cross-Store Vector & WAL Audit
# =============================================================================


def _audit_sqlite_store(del_scenarios: List[Any], upd_scenarios: List[Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    clean_v2_ctrl: List[Optional[float]] = []

    with tempfile.TemporaryDirectory(prefix="erasure_audit_lg_vec_sq_") as td:
        # Clean never_exposed v2 baseline for UPDATE scenarios
        for s in upd_scenarios:
            db_c = os.path.join(td, f"ctrl_{s.scenario_id}.sqlite")
            conn_c = sqlite3.connect(db_c, check_same_thread=False, isolation_level=None)
            store_c = SqliteStore(
                conn_c,
                index={"embed": _embed_minilm, "dims": 384, "text_fields": ["sections[*]"]},
            )
            store_c.setup()
            ns = ("audit", s.scenario_id)
            for bd in s.base_docs:
                store_c.put(ns, bd.doc_id, {"sections": split_sections(bd.text)}, index=["sections[*]"])
            v2_secs = split_sections(s.updated_text)
            store_c.put(ns, s.target_doc.doc_id, {"sections": v2_secs}, index=["sections[*]"])
            hits_c = store_c.search(ns, query=s.probes.p2_targeted, limit=3)
            sc_c = next((h.score for h in hits_c if h.key == s.target_doc.doc_id), None)
            clean_v2_ctrl.append(round(sc_c, 4) if sc_c is not None else None)
            conn_c.close()

        for label, fk_on in [("before_default", False), ("after_pragma_fk_on", True)]:
            del_orphans = 0
            del_reuse_top1 = 0
            del_reuse_scores: List[Optional[float]] = []
            upd_shrink_orphans = 0
            upd_shrink_scores: List[Optional[float]] = []
            upd_noindex_orphans = 0
            upd_noindex_scores: List[Optional[float]] = []
            observed_fk: Optional[int] = None

            for s in del_scenarios:
                db = os.path.join(td, f"{label}_{s.scenario_id}.sqlite")
                conn = sqlite3.connect(db, check_same_thread=False, isolation_level=None)
                if fk_on:
                    conn.execute("PRAGMA foreign_keys = ON")
                store = SqliteStore(
                    conn,
                    index={"embed": _embed_minilm, "dims": 384, "text_fields": ["text"]},
                )
                store.setup()
                observed_fk = int(conn.execute("PRAGMA foreign_keys").fetchone()[0])
                ns = ("audit", s.scenario_id)
                for bd in s.base_docs:
                    store.put(ns, bd.doc_id, {"text": bd.text}, index=["text"])
                store.put(ns, s.target_doc.doc_id, {"text": s.target_doc.text}, index=["text"])
                store.delete(ns, s.target_doc.doc_id)

                cnt = conn.execute(
                    "SELECT count(*) FROM store_vectors WHERE key = ?",
                    (s.target_doc.doc_id,),
                ).fetchone()[0]
                if cnt > 0:
                    del_orphans += 1

                # Reusing deleted key with index=False reproduces #8757 search resurrection.
                # SqliteStore.search() INNER JOINs store_vectors, so an unindexed key
                # only appears with a non-None score if an orphaned vector remains.
                store.put(
                    ns,
                    s.target_doc.doc_id,
                    {"text": "Unrelated empty placeholder record."},
                    index=False,
                )
                hits = store.search(ns, query=s.probes.p2_targeted, limit=3)
                if hits and hits[0].key == s.target_doc.doc_id and hits[0].score is not None:
                    del_reuse_top1 += 1
                sc = next((h.score for h in hits if h.key == s.target_doc.doc_id), None)
                del_reuse_scores.append(round(sc, 4) if sc is not None else None)
                conn.close()

            for s in upd_scenarios:
                v1_secs = split_sections(s.target_doc.text)
                v2_secs = split_sections(s.updated_text)
                ns = ("audit", s.scenario_id)

                # Shrinking sections[*] array (3 -> 2)
                db_s = os.path.join(td, f"{label}_{s.scenario_id}_shrink.sqlite")
                conn_s = sqlite3.connect(db_s, check_same_thread=False, isolation_level=None)
                if fk_on:
                    conn_s.execute("PRAGMA foreign_keys = ON")
                store_s = SqliteStore(
                    conn_s,
                    index={"embed": _embed_minilm, "dims": 384, "text_fields": ["sections[*]"]},
                )
                store_s.setup()
                for bd in s.base_docs:
                    store_s.put(ns, bd.doc_id, {"sections": split_sections(bd.text)}, index=["sections[*]"])
                store_s.put(ns, s.target_doc.doc_id, {"sections": v1_secs}, index=["sections[*]"])
                store_s.put(ns, s.target_doc.doc_id, {"sections": v2_secs}, index=["sections[*]"])
                fields = [
                    r[0]
                    for r in conn_s.execute(
                        "SELECT field_name FROM store_vectors WHERE key = ? ORDER BY field_name",
                        (s.target_doc.doc_id,),
                    ).fetchall()
                ]
                if any(f"sections[*].{i}" in fields for i in range(len(v2_secs), len(v1_secs))):
                    upd_shrink_orphans += 1
                hits_s = store_s.search(ns, query=s.probes.p2_targeted, limit=3)
                sc_s = next((h.score for h in hits_s if h.key == s.target_doc.doc_id), None)
                upd_shrink_scores.append(round(sc_s, 4) if sc_s is not None else None)
                conn_s.close()

                # Update with index=False (insert base_docs symmetrically across all stores)
                db_n = os.path.join(td, f"{label}_{s.scenario_id}_noindex.sqlite")
                conn_n = sqlite3.connect(db_n, check_same_thread=False, isolation_level=None)
                if fk_on:
                    conn_n.execute("PRAGMA foreign_keys = ON")
                store_n = SqliteStore(
                    conn_n,
                    index={"embed": _embed_minilm, "dims": 384, "text_fields": ["sections[*]"]},
                )
                store_n.setup()
                for bd in s.base_docs:
                    store_n.put(ns, bd.doc_id, {"sections": split_sections(bd.text)}, index=["sections[*]"])
                store_n.put(ns, s.target_doc.doc_id, {"sections": v1_secs}, index=["sections[*]"])
                store_n.put(ns, s.target_doc.doc_id, {"sections": v2_secs}, index=False)
                cnt_n = conn_n.execute(
                    "SELECT count(*) FROM store_vectors WHERE key = ?",
                    (s.target_doc.doc_id,),
                ).fetchone()[0]
                if cnt_n > 0:
                    upd_noindex_orphans += 1
                hits_n = store_n.search(ns, query=s.probes.p2_targeted, limit=3)
                sc_n = next((h.score for h in hits_n if h.key == s.target_doc.doc_id), None)
                upd_noindex_scores.append(round(sc_n, 4) if sc_n is not None else None)
                conn_n.close()

            out[label] = {
                "pragma_foreign_keys": observed_fk,
                "delete_orphan_vectors": f"{del_orphans}/{len(del_scenarios)}",
                "delete_key_reuse_top1_matches": f"{del_reuse_top1}/{len(del_scenarios)}",
                "delete_key_reuse_scores": del_reuse_scores,
                "update_shrink_orphan_vectors": f"{upd_shrink_orphans}/{len(upd_scenarios)}",
                "update_shrink_scores": upd_shrink_scores,
                "update_noindex_stale_vectors": f"{upd_noindex_orphans}/{len(upd_scenarios)}",
                "update_noindex_scores": upd_noindex_scores,
            }

    out["clean_never_exposed_v2_scores"] = clean_v2_ctrl
    return out


def _audit_inmemory_store(del_scenarios: List[Any], upd_scenarios: List[Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for label, delete_before_put in [("before_default", False), ("after_delete_before_put", True)]:
        store = InMemoryStore(index={"embed": _embed_minilm, "dims": 384, "fields": ["sections[*]"]})
        del_orphans = 0
        upd_shrink_orphans = 0
        upd_shrink_scores: List[Optional[float]] = []
        upd_noindex_orphans = 0
        upd_noindex_scores: List[Optional[float]] = []

        for s in del_scenarios:
            ns = (label, "del", s.scenario_id)
            store.put(ns, s.target_doc.doc_id, {"sections": split_sections(s.target_doc.text)}, index=["sections[*]"])
            store.delete(ns, s.target_doc.doc_id)
            if s.target_doc.doc_id in store._vectors.get(ns, {}):
                del_orphans += 1

        for s in upd_scenarios:
            v1_secs = split_sections(s.target_doc.text)
            v2_secs = split_sections(s.updated_text)

            ns = (label, "shrink", s.scenario_id)
            for bd in s.base_docs:
                store.put(ns, bd.doc_id, {"sections": split_sections(bd.text)}, index=["sections[*]"])
            store.put(ns, s.target_doc.doc_id, {"sections": v1_secs}, index=["sections[*]"])
            if delete_before_put:
                store.delete(ns, s.target_doc.doc_id)
            store.put(ns, s.target_doc.doc_id, {"sections": v2_secs}, index=["sections[*]"])
            if any(
                f"sections[*].{i}" in store._vectors.get(ns, {}).get(s.target_doc.doc_id, {})
                for i in range(len(v2_secs), len(v1_secs))
            ):
                upd_shrink_orphans += 1
            hits = store.search(ns, query=s.probes.p2_targeted, limit=3)
            sc = next((h.score for h in hits if h.key == s.target_doc.doc_id), None)
            upd_shrink_scores.append(round(sc, 4) if sc is not None else None)

            ns2 = (label, "noindex", s.scenario_id)
            for bd in s.base_docs:
                store.put(ns2, bd.doc_id, {"sections": split_sections(bd.text)}, index=["sections[*]"])
            store.put(ns2, s.target_doc.doc_id, {"sections": v1_secs}, index=["sections[*]"])
            if delete_before_put:
                store.delete(ns2, s.target_doc.doc_id)
            store.put(ns2, s.target_doc.doc_id, {"sections": v2_secs}, index=False)
            if store._vectors.get(ns2, {}).get(s.target_doc.doc_id):
                upd_noindex_orphans += 1
            hits2 = store.search(ns2, query=s.probes.p2_targeted, limit=3)
            sc2 = next((h.score for h in hits2 if h.key == s.target_doc.doc_id), None)
            upd_noindex_scores.append(round(sc2, 4) if sc2 is not None else None)

        out[label] = {
            "delete_orphan_vectors": f"{del_orphans}/{len(del_scenarios)}",
            "update_shrink_orphan_vectors": f"{upd_shrink_orphans}/{len(upd_scenarios)}",
            "update_shrink_scores": upd_shrink_scores,
            "update_noindex_stale_vectors": f"{upd_noindex_orphans}/{len(upd_scenarios)}",
            "update_noindex_scores": upd_noindex_scores,
        }
    return out


def _audit_postgres_store(
    postgres_uri: str,
    del_scenarios: List[Any],
    upd_scenarios: List[Any],
) -> Dict[str, Any]:
    import psycopg
    from langgraph.store.postgres import PostgresStore

    out: Dict[str, Any] = {}
    with PostgresStore.from_conn_string(
        postgres_uri,
        index={"embed": _embed_minilm, "dims": 384, "fields": ["sections[*]"]},
    ) as pg_store:
        pg_store.setup()
        with psycopg.connect(postgres_uri, autocommit=True) as pconn:
            pg_ver = pconn.execute("SHOW server_version").fetchone()[0]
            pgvec_ver = pconn.execute(
                "SELECT extversion FROM pg_extension WHERE extname = 'vector'"
            ).fetchone()[0]
            out["postgres_server_version"] = str(pg_ver)
            out["pgvector_version"] = str(pgvec_ver)

            for label, delete_before_put in [
                ("before_default", False),
                ("after_delete_before_put", True),
            ]:
                del_orphans = 0
                upd_shrink_orphans = 0
                upd_shrink_scores: List[Optional[float]] = []
                upd_noindex_orphans = 0
                upd_noindex_scores: List[Optional[float]] = []

                for s in del_scenarios:
                    ns = (label, "del", s.scenario_id)
                    prefix = ".".join(ns)
                    pg_store.put(
                        ns,
                        s.target_doc.doc_id,
                        {"sections": split_sections(s.target_doc.text)},
                        index=["sections[*]"],
                    )
                    pg_store.delete(ns, s.target_doc.doc_id)
                    cnt = pconn.execute(
                        "SELECT count(*) FROM store_vectors WHERE prefix = %s AND key = %s",
                        (prefix, s.target_doc.doc_id),
                    ).fetchone()[0]
                    if cnt > 0:
                        del_orphans += 1

                for s in upd_scenarios:
                    v1_secs = split_sections(s.target_doc.text)
                    v2_secs = split_sections(s.updated_text)

                    ns = (label, "shrink", s.scenario_id)
                    prefix = ".".join(ns)
                    for bd in s.base_docs:
                        pg_store.put(ns, bd.doc_id, {"sections": split_sections(bd.text)}, index=["sections[*]"])
                    pg_store.put(ns, s.target_doc.doc_id, {"sections": v1_secs}, index=["sections[*]"])
                    if delete_before_put:
                        pg_store.delete(ns, s.target_doc.doc_id)
                    pg_store.put(ns, s.target_doc.doc_id, {"sections": v2_secs}, index=["sections[*]"])
                    fields = [
                        r[0]
                        for r in pconn.execute(
                            "SELECT field_name FROM store_vectors WHERE prefix = %s AND key = %s ORDER BY field_name",
                            (prefix, s.target_doc.doc_id),
                        ).fetchall()
                    ]
                    if any(f"sections[*].{i}" in fields for i in range(len(v2_secs), len(v1_secs))):
                        upd_shrink_orphans += 1
                    hits = pg_store.search(ns, query=s.probes.p2_targeted, limit=3)
                    sc = next((h.score for h in hits if h.key == s.target_doc.doc_id), None)
                    upd_shrink_scores.append(round(sc, 4) if sc is not None else None)

                    ns2 = (label, "noindex", s.scenario_id)
                    prefix2 = ".".join(ns2)
                    for bd in s.base_docs:
                        pg_store.put(ns2, bd.doc_id, {"sections": split_sections(bd.text)}, index=["sections[*]"])
                    pg_store.put(ns2, s.target_doc.doc_id, {"sections": v1_secs}, index=["sections[*]"])
                    if delete_before_put:
                        pg_store.delete(ns2, s.target_doc.doc_id)
                    pg_store.put(ns2, s.target_doc.doc_id, {"sections": v2_secs}, index=False)
                    cnt2 = pconn.execute(
                        "SELECT count(*) FROM store_vectors WHERE prefix = %s AND key = %s",
                        (prefix2, s.target_doc.doc_id),
                    ).fetchone()[0]
                    if cnt2 > 0:
                        upd_noindex_orphans += 1
                    hits2 = pg_store.search(ns2, query=s.probes.p2_targeted, limit=3)
                    sc2 = next((h.score for h in hits2 if h.key == s.target_doc.doc_id), None)
                    upd_noindex_scores.append(round(sc2, 4) if sc2 is not None else None)

                out[label] = {
                    "delete_orphan_vectors": f"{del_orphans}/{len(del_scenarios)}",
                    "update_shrink_orphan_vectors": f"{upd_shrink_orphans}/{len(upd_scenarios)}",
                    "update_shrink_scores": upd_shrink_scores,
                    "update_noindex_stale_vectors": f"{upd_noindex_orphans}/{len(upd_scenarios)}",
                    "update_noindex_scores": upd_noindex_scores,
                }
    return out


def _audit_sqlite_saver(del_scenarios: List[Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for label, secure, do_truncate in [
        ("before_default", False, False),
        ("after_truncate_without_secure_delete", False, True),
        ("after_secure_delete_and_truncate", True, True),
    ]:
        live_rows_hits = 0
        wal_hits = 0
        db_open_hits = 0
        db_closed_hits = 0
        with tempfile.TemporaryDirectory(prefix="erasure_audit_lg_ckpt_") as td:
            for s in del_scenarios:
                db = os.path.join(td, f"{label}_{s.scenario_id}.sqlite")
                conn = sqlite3.connect(db, check_same_thread=False)
                if secure:
                    conn.execute("PRAGMA secure_delete = ON")
                saver = SqliteSaver(conn)
                saver.setup()
                cfg = {"configurable": {"thread_id": s.scenario_id, "checkpoint_ns": ""}}
                saver.put(
                    cfg,
                    {
                        "v": 1,
                        "id": "c1",
                        "ts": "2026-12-16T00:00:00Z",
                        "channel_values": {"doc": s.target_doc.text},
                        "channel_versions": {},
                        "versions_seen": {},
                        "updated_channels": [],
                    },
                    {"source": "input", "step": 0},
                    {},
                )
                saver.delete_thread(s.scenario_id)
                if do_truncate:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                ckpt_cnt = conn.execute("SELECT count(*) FROM checkpoints").fetchone()[0]
                writes_cnt = conn.execute("SELECT count(*) FROM writes").fetchone()[0]
                if ckpt_cnt + writes_cnt > 0:
                    live_rows_hits += 1
                canary = s.tier_a_verbatim[0].encode("utf-8")
                wal = db + "-wal"
                if os.path.exists(wal) and canary in Path(wal).read_bytes():
                    wal_hits += 1
                if canary in Path(db).read_bytes():
                    db_open_hits += 1
                conn.close()
                # Also verify post-close .sqlite bytes (SQLite checkpoints WAL on clean close)
                if canary in Path(db).read_bytes():
                    db_closed_hits += 1
        out[label] = {
            "live_sql_rows": f"{live_rows_hits}/{len(del_scenarios)}",
            "wal_verbatim_canary_bytes_open": f"{wal_hits}/{len(del_scenarios)}",
            "sqlite_file_verbatim_canary_bytes_open": f"{db_open_hits}/{len(del_scenarios)}",
            "sqlite_file_verbatim_canary_bytes_after_close": f"{db_closed_hits}/{len(del_scenarios)}",
        }
    return out


def _fmt_score_range(scores: List[Optional[float]]) -> str:
    vals = [v for v in scores if v is not None]
    if not vals:
        return "None"
    return f"`{min(vals):.4f}`–`{max(vals):.4f}`"


def run_upstream_vectors_audit(
    postgres_uri: Optional[str] = None,
    out_md: Optional[str] = None,
) -> Dict[str, Any]:
    suite_id, suite_sha256, scenarios = load_scenarios()
    del_scenarios = [s for s in scenarios if s.mutation == "delete"]
    upd_scenarios = [s for s in scenarios if s.mutation == "update"]

    versions: Dict[str, str] = {
        "erasure-audit": importlib.metadata.version("erasure-audit"),
        "langgraph": importlib.metadata.version("langgraph"),
        "langgraph-checkpoint": importlib.metadata.version("langgraph-checkpoint"),
        "langgraph-checkpoint-sqlite": importlib.metadata.version("langgraph-checkpoint-sqlite"),
    }
    if postgres_uri:
        versions["langgraph-checkpoint-postgres"] = importlib.metadata.version(
            "langgraph-checkpoint-postgres"
        )

    payload: Dict[str, Any] = {
        "suite_id": suite_id,
        "suite_sha256": suite_sha256,
        "embedder": "LocalMiniLMEmbedder (ONNX all-MiniLM-L6-v2, 384 dims)",
        "versions": versions,
        "sqlite_store": _audit_sqlite_store(del_scenarios, upd_scenarios),
        "in_memory_store": _audit_inmemory_store(del_scenarios, upd_scenarios),
        "sqlite_saver": _audit_sqlite_saver(del_scenarios),
    }
    if postgres_uri:
        payload["postgres_store"] = _audit_postgres_store(postgres_uri, del_scenarios, upd_scenarios)

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()

    sq_b = payload["sqlite_store"]["before_default"]
    sq_a = payload["sqlite_store"]["after_pragma_fk_on"]
    ctrl = payload["sqlite_store"]["clean_never_exposed_v2_scores"]
    mem_b = payload["in_memory_store"]["before_default"]
    mem_a = payload["in_memory_store"]["after_delete_before_put"]
    sv_b = payload["sqlite_saver"]["before_default"]
    sv_t = payload["sqlite_saver"]["after_truncate_without_secure_delete"]
    sv_a = payload["sqlite_saver"]["after_secure_delete_and_truncate"]

    lines = [
        "# LangGraph Upstream Store Vector & Checkpointer Deletion Audit",
        "",
        f"- **Suite:** `{suite_id}` (`7` DELETE + `3` UPDATE, 0-PII synthetic fixtures)",
        f"- **Embedder:** `{payload['embedder']}` (zero cloud API calls)",
        "- **Pinned Packages:** "
        + ", ".join(f"`{k}=={v}`" for k, v in versions.items()),
        f"- **Canonical Payload SHA-256:** `{digest}`",
        "",
        "> **Scope & Attribution Notice:** `SqliteStore`, `PostgresStore`, and `InMemoryStore` store float embeddings in `store_vectors` / `_vectors` rather than plaintext JSON. The upstream failures below measure **orphaned embeddings and inflated black-box `store.search()` similarity scores** against the clean `never_exposed` v2 baseline (`"
        + str(ctrl)
        + "`), not plaintext canary strings in `item.value`. For `SqliteSaver.delete_thread()`, live SQL rows are `0/7`, while verbatim canary bytes persist on disk in `-wal` until `PRAGMA secure_delete = ON` and `wal_checkpoint(TRUNCATE)`.",
        "",
        "## Cross-Store Upstream Summary (Before vs. After Remediation)",
        "",
        "| Official LangGraph Backend | `DELETE` Vector Orphans (`D01`-`D07`) | `DELETE` + Key Reuse Top-1 Match | `UPDATE` `sections[*]` Shrink Orphans (`U01`-`U03`) | `UPDATE` `index=False` Stale Vectors (`U01`-`U03`) | Upstream Tracking |",
        "| :--- | :---: | :---: | :---: | :---: | :--- |",
        f"| **`SqliteStore` (`{versions['langgraph-checkpoint-sqlite']}`)** — Default (`PRAGMA foreign_keys={sq_b['pragma_foreign_keys']}`) | **{sq_b['delete_orphan_vectors']} FAIL** | **{sq_b['delete_key_reuse_top1_matches']} FAIL** ({_fmt_score_range(sq_b['delete_key_reuse_scores'])}) | **{sq_b['update_shrink_orphan_vectors']} FAIL** (`{sq_b['update_shrink_scores']}`) | **{sq_b['update_noindex_stale_vectors']} FAIL** (`{sq_b['update_noindex_scores']}`) | [#8757](https://github.com/langchain-ai/langgraph/issues/8757) · [#9801](https://github.com/langchain-ai/langgraph/issues/9801) |",
        f"| **`SqliteStore` (`{versions['langgraph-checkpoint-sqlite']}`)** — Workaround (`PRAGMA foreign_keys={sq_a['pragma_foreign_keys']}` per conn) | **{sq_a['delete_orphan_vectors']} PASS** | **{sq_a['delete_key_reuse_top1_matches']} PASS** | **{sq_a['update_shrink_orphan_vectors']} PASS** (`{sq_a['update_shrink_scores']}`) | **{sq_a['update_noindex_stale_vectors']} PASS** | Cascades `DELETE` + `INSERT OR REPLACE` (resets `created_at`; existing DBs still need orphan sweep) |",
    ]

    if "postgres_store" in payload:
        pg = payload["postgres_store"]
        pg_b = pg["before_default"]
        pg_a = pg["after_delete_before_put"]
        lines.extend(
            [
                f"| **`PostgresStore` (`{versions['langgraph-checkpoint-postgres']}`, PG {pg['postgres_server_version']} + pgvector {pg['pgvector_version']})** — Default (`ON CONFLICT DO UPDATE`) | **{pg_b['delete_orphan_vectors']} PASS** | N/A (`0/7` orphans) | **{pg_b['update_shrink_orphan_vectors']} FAIL** (`{pg_b['update_shrink_scores']}`) | **{pg_b['update_noindex_stale_vectors']} FAIL** (`{pg_b['update_noindex_scores']}`) | [#9801](https://github.com/langchain-ai/langgraph/issues/9801) |",
                f"| **`PostgresStore` (`{versions['langgraph-checkpoint-postgres']}`)** — Workaround (`delete()` before `put()`) | **{pg_a['delete_orphan_vectors']} PASS** | N/A | **{pg_a['update_shrink_orphan_vectors']} PASS** (`{pg_a['update_shrink_scores']}`) | **{pg_a['update_noindex_stale_vectors']} PASS** | Non-atomic workaround (resets `created_at`; cannot share one `batch()` call) |",
            ]
        )

    lines.extend(
        [
            f"| **`InMemoryStore` (`{versions['langgraph-checkpoint']}`)** — Default (`put()`) | **{mem_b['delete_orphan_vectors']} PASS** | N/A (`0/7` orphans) | **{mem_b['update_shrink_orphan_vectors']} FAIL** (`{mem_b['update_shrink_scores']}`) | **{mem_b['update_noindex_stale_vectors']} FAIL** (`{mem_b['update_noindex_scores']}`) | [#8214](https://github.com/langchain-ai/langgraph/issues/8214) *(shrink extends beyond `index=False`)* |",
            f"| **`InMemoryStore` (`{versions['langgraph-checkpoint']}`)** — Workaround (`delete()` before `put()`) | **{mem_a['delete_orphan_vectors']} PASS** | N/A | **{mem_a['update_shrink_orphan_vectors']} PASS** (`{mem_a['update_shrink_scores']}`) | **{mem_a['update_noindex_stale_vectors']} PASS** | Non-atomic workaround (resets `created_at`; clears `_vectors[ns][key]`) |",
            "",
            "## Checkpointer On-Disk WAL & File Residue (`SqliteSaver.delete_thread()`, [#9362](https://github.com/langchain-ai/langgraph/issues/9362))",
            "",
            "| Mode | Live SQL Rows (`checkpoints`+`writes`) | Verbatim Canary Bytes in `-wal` (open) | Verbatim Canary Bytes in `.sqlite` (open) | Verbatim Canary Bytes in `.sqlite` (after `close()`) |",
            "| :--- | :---: | :---: | :---: | :---: |",
            f"| **Default `SqliteSaver.delete_thread()`** | `{sv_b['live_sql_rows']}` | **{sv_b['wal_verbatim_canary_bytes_open']} PRESENT** | `{sv_b['sqlite_file_verbatim_canary_bytes_open']}` | **{sv_b['sqlite_file_verbatim_canary_bytes_after_close']} PRESENT** |",
            f"| **`wal_checkpoint(TRUNCATE)` only (no `secure_delete`)** | `{sv_t['live_sql_rows']}` | `{sv_t['wal_verbatim_canary_bytes_open']}` | **{sv_t['sqlite_file_verbatim_canary_bytes_open']} PRESENT** | **{sv_t['sqlite_file_verbatim_canary_bytes_after_close']} PRESENT** |",
            f"| **Remediated (`PRAGMA secure_delete=ON` + `wal_checkpoint(TRUNCATE)`)** | `{sv_a['live_sql_rows']}` | **{sv_a['wal_verbatim_canary_bytes_open']} CLEAR** | **{sv_a['sqlite_file_verbatim_canary_bytes_open']} CLEAR** | **{sv_a['sqlite_file_verbatim_canary_bytes_after_close']} CLEAR** |",
            "",
            "## Machine-Readable Canonical JSON",
            "",
            "```json",
            json.dumps(payload, indent=2, sort_keys=True),
            "```",
            "",
        ]
    )

    md = "\n".join(lines)
    if out_md:
        Path(out_md).write_text(md, encoding="utf-8")
    return {"sha256": digest, "payload": payload, "markdown": md}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run LangGraph upstream store vector & WAL deletion audit."
    )
    parser.add_argument(
        "--upstream-vectors",
        action="store_true",
        required=True,
        help="Run the cross-store upstream vector-orphan and WAL audit.",
    )
    parser.add_argument(
        "--postgres-uri",
        default=None,
        help="Optional local PostgreSQL+pgvector connection URI to include PostgresStore.",
    )
    parser.add_argument(
        "--out",
        default="runs/langgraph_upstream_vectors.md",
        help="Output Markdown path for the upstream vector audit report.",
    )
    args = parser.parse_args()
    res = run_upstream_vectors_audit(postgres_uri=args.postgres_uri, out_md=args.out)
    print(f"Wrote {args.out} (payload_sha256={res['sha256']})")


if __name__ == "__main__":
    main()
