# SPDX-License-Identifier: MIT
"""Test LangGraph stores and SQLite chat files with synthetic records.

The command-line targets exercise retrieval after edits, thread deletion and
ID reuse. The separate --upstream-vectors report inspects the search indexes
and SQLite files directly. Its counts depend on the local software and settings.
See examples/README.md for installation, commands and expected results.

Only use --postgres-uri with a fresh, disposable local database. LangGraph
creates tables, can enable pgvector and leaves test data in that database.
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
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from _local_embedder import embed_minilm as _embed_minilm

from erasure_audit import Target
from erasure_audit.scenarios import load_scenarios

if TYPE_CHECKING:
    from langgraph.checkpoint.sqlite import SqliteSaver
    from langgraph.store.sqlite import SqliteStore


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
    """Split multi-section documents on blank lines."""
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
        from langgraph.store.sqlite import SqliteStore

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
        from langgraph.checkpoint.sqlite import SqliteSaver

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
    """BEFORE: Check for saved text in SQLite files after deleting a thread (#9362)."""

    name = "langgraph-sqlite-saver-default"
    secure_wal_purge = False


class LangGraphSqliteSaverSecureTarget(_BaseLangGraphSqliteSaverTarget):
    """AFTER: Enable secure deletion and request a truncated write-ahead log."""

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
        from langgraph.store.sqlite import SqliteStore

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
    """BEFORE: Test ID reuse with the local SQLite foreign key default (#8757)."""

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
    from langgraph.store.sqlite import SqliteStore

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

                # Shrinking sections[*] array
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
    from langgraph.store.memory import InMemoryStore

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


def _check_postgres_database(cursor: Any) -> None:
    """Reject existing user relations before LangGraph creates tables or writes records."""
    cursor.execute(
        """
        SELECT 1
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
          AND c.relkind IN ('r', 'p', 'f', 'v', 'm', 'S')
          AND (
              c.relname IN ('store', 'store_vectors', 'store_migrations', 'vector_migrations')
              OR NOT EXISTS (
                  SELECT 1 FROM pg_catalog.pg_depend AS d
                  WHERE d.classid = 'pg_catalog.pg_class'::regclass
                    AND d.objid = c.oid AND d.deptype = 'e'
              )
          )
        LIMIT 1
        """
    )
    if cursor.fetchone() is not None:
        raise ValueError(
            "The PostgreSQL database already contains tables, views or sequences. "
            "Use --postgres-uri with a fresh, disposable local database."
        )
    cursor.execute("SELECT 1 FROM pg_catalog.pg_available_extensions WHERE name = 'vector'")
    if cursor.fetchone() is None:
        raise ValueError("The PostgreSQL server needs pgvector for this example. See examples/README.md.")


def _audit_postgres_store(
    postgres_uri: str,
    del_scenarios: List[Any],
    upd_scenarios: List[Any],
) -> Dict[str, Any]:
    from langgraph.store.postgres import PostgresStore
    from psycopg.rows import tuple_row

    out: Dict[str, Any] = {}
    with PostgresStore.from_conn_string(
        postgres_uri,
        index={"embed": _embed_minilm, "dims": 384, "fields": ["sections[*]"]},
    ) as pg_store:
        # Check the same connection LangGraph will use, before its first migration.
        with pg_store.conn.cursor(row_factory=tuple_row) as pconn:
            _check_postgres_database(pconn)
            pg_store.setup()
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
    from langgraph.checkpoint.sqlite import SqliteSaver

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


def _store_row(name: str, result: Dict[str, Any]) -> str:
    return (
        f"| {name} | {result['delete_orphan_vectors']} "
        f"| {result.get('delete_key_reuse_top1_matches', 'Not tested')} "
        f"| {result['update_shrink_orphan_vectors']} | {result['update_noindex_stale_vectors']} |"
    )


def _render_report(payload: Dict[str, Any], digest: str, deletions: int, edits: int) -> str:
    sqlite = payload["sqlite_store"]
    lines = [
        "# LangGraph search indexes and SQLite files after deletion",
        "",
        f"- **Suite** `{payload['suite_id']}` with {deletions} deletions and {edits} edits of synthetic records",
        f"- **Embedding model** `{payload['embedder']}`",
        "- **Packages** " + ", ".join(f"`{k}=={v}`" for k, v in payload["versions"].items()),
        f"- **SHA-256 of the canonical JSON** `{digest}`",
    ]
    if "postgres_store" in payload:
        pg = payload["postgres_store"]
        lines.append(f"- **PostgreSQL** {pg['postgres_server_version']} with pgvector {pg['pgvector_version']}")
    else:
        lines.append("- PostgreSQL was skipped. Use `--postgres-uri` to include it.")
    lines.extend([
        "",
        "## Search indexes",
        "",
        "Each count shows how many cases had the named result out of all cases tested. "
        "A zero means the check found no instances. A leftover vector can affect search "
        "without exposing the original text. The ID reuse check asks whether an unrelated, "
        "unindexed replacement ranked first when searching for the deleted record.",
        "",
        "| Store and settings | Vectors left after deletion | Reused ID ranked first "
        "| Vectors left after shortening a list | Vectors left after setting `index=False` |",
        "| --- | ---: | ---: | ---: | ---: |",
    ])
    for key, mode in [("before_default", "default"), ("after_pragma_fk_on", "foreign keys requested")]:
        result = sqlite[key]
        name = f"`SqliteStore` {mode} (`foreign_keys={result['pragma_foreign_keys']}`)"
        lines.append(_store_row(name, result))
    for key, name in [("postgres_store", "PostgresStore"), ("in_memory_store", "InMemoryStore")]:
        if key in payload:
            lines.append(_store_row(f"`{name}` default", payload[key]["before_default"]))
            lines.append(_store_row(f"`{name}` delete before put", payload[key]["after_delete_before_put"]))
    lines.extend([
        "",
        "For comparison, the SQLite search scores when only the revised documents were added "
        f"were `{sqlite['clean_never_exposed_v2_scores']}`. See the JSON below for each run's scores. "
        "A null score means no score was found for the record in the first three results.",
        "",
        "Related LangGraph issues include [#8757](https://github.com/langchain-ai/langgraph/issues/8757), "
        "[#9801](https://github.com/langchain-ai/langgraph/issues/9801) and "
        "[#8214](https://github.com/langchain-ai/langgraph/issues/8214).",
        "",
        "## SQLite chat files after `SqliteSaver.delete_thread()`",
        "",
        "The first count checks for any rows left in `checkpoints` or `writes`. "
        "The file checks search for the first exact test marker from each deleted record. "
        "SQLite settings can differ between installations. "
        "See [LangGraph #9362](https://github.com/langchain-ai/langgraph/issues/9362).",
        "",
        "| Settings | Cases with live rows | Marker in open write-ahead log "
        "| Marker in open database | Marker after closing the database |",
        "| --- | ---: | ---: | ---: | ---: |",
    ])
    for key, mode in [
        ("before_default", "Default"),
        ("after_truncate_without_secure_delete", "Truncate log with default secure deletion setting"),
        ("after_secure_delete_and_truncate", "Enable secure deletion and truncate log"),
    ]:
        result = payload["sqlite_saver"][key]
        lines.append(
            f"| {mode} | {result['live_sql_rows']} | {result['wal_verbatim_canary_bytes_open']} "
            f"| {result['sqlite_file_verbatim_canary_bytes_open']} "
            f"| {result['sqlite_file_verbatim_canary_bytes_after_close']} |"
        )
    lines.extend([
        "", "## Results as JSON", "", "```json",
        json.dumps(payload, indent=2, sort_keys=True),
        "```", "",
    ])
    return "\n".join(lines)


def run_upstream_vectors_audit(
    postgres_uri: Optional[str] = None,
    out_md: Optional[str] = None,
) -> Dict[str, Any]:
    output = Path(out_md).expanduser().resolve() if out_md is not None else None
    if output is not None:
        published = (Path(__file__).resolve().parents[1] / "runs").resolve()
        linked_to_archive = (
            output.is_file() and output.stat().st_nlink > 1
            and any(output.samefile(path) for path in published.glob("*") if path.is_file())
        )
        if output == published or published in output.parents or linked_to_archive:
            raise ValueError("Choose a different --out path to preserve the published results in runs/.")
        if output.is_dir():
            raise ValueError("--out requires a file name, not a directory.")
        output.parent.mkdir(parents=True, exist_ok=True)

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

    md = _render_report(payload, digest, len(del_scenarios), len(upd_scenarios))
    if output is not None:
        output.write_text(md, encoding="utf-8")
    return {"sha256": digest, "payload": payload, "markdown": md}


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Inspect LangGraph search indexes and SQLite files after deletions and edits."
    )
    parser.add_argument(
        "--upstream-vectors",
        action="store_true",
        required=True,
        help="Run the local checks and generate the report.",
    )
    parser.add_argument(
        "--postgres-uri",
        default=None,
        help="Include PostgreSQL with pgvector. Creates tables and writes test data in a fresh disposable database.",
    )
    parser.add_argument(
        "--out",
        default="audit-output/langgraph_upstream_vectors.md",
        help="Write or replace the Markdown report (default: %(default)s).",
    )
    args = parser.parse_args()
    try:
        res = run_upstream_vectors_audit(postgres_uri=args.postgres_uri, out_md=args.out)
    except ImportError as exc:
        parser.error(f"{exc}. See examples/README.md for the optional dependencies.")
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(f"Wrote {args.out} (payload_sha256={res['sha256']})")


if __name__ == "__main__":
    main()
