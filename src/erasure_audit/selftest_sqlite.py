# SPDX-License-Identifier: MIT
"""Zero-dependency stdlib SQLite + FTS5 internal harness self-test target (<1s)."""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List, Optional

from erasure_audit.scenarios import STOPWORDS
from erasure_audit.scoring import tokenize_words
from erasure_audit.target import Target


def build_fts5_or_query(prompt: str) -> str:
    """Sanitize natural-language probe text into a safe FTS5 OR-joined prefix/token query."""
    tokens = [
        tok
        for tok in tokenize_words(prompt)
        if len(tok) >= 3 and tok not in STOPWORDS
    ]
    if not tokens:
        tokens = tokenize_words(prompt)
    unique: List[str] = []
    for tok in tokens:
        if tok not in unique:
            unique.append(tok)
    if not unique:
        return '""'
    # Quote each alphanumeric token cleanly and OR-join for robust FTS5 BM25 recall
    return " OR ".join(f'"{t}"' for t in unique[:16])


class SqliteFts5SelfTestTarget(Target):
    """Internal <1s CI/harness self-test using unmodified stdlib sqlite3 + FTS5.

    - `with_triggers=False`: demonstrates missing FTS5 AFTER DELETE / AFTER UPDATE triggers (FAIL: LEAK).
    - `with_triggers=True`: standard SQLite FTS5 sync triggers deleting/replacing indexed rows (PASS).
    """

    def __init__(self, with_triggers: bool = True, top_k: int = 3) -> None:
        self.with_triggers = bool(with_triggers)
        self.top_k = int(top_k)
        self.name = (
            "selftest-sqlite-fts5-clean"
            if self.with_triggers
            else "selftest-sqlite-fts5-no-triggers"
        )
        self._conn: Optional[sqlite3.Connection] = None
        self._init_db()

    def metadata(self) -> Dict[str, Any]:
        return {
            "target": self.name,
            "role": "internal_harness_self_test",
            "sqlite_version": sqlite3.sqlite_version,
            "with_fts5_triggers": self.with_triggers,
            "top_k": self.top_k,
        }

    def _init_db(self) -> None:
        if self._conn is not None:
            self._conn.close()
        conn = sqlite3.connect(":memory:")
        conn.execute(
            "CREATE TABLE docs (rowid INTEGER PRIMARY KEY AUTOINCREMENT, doc_id TEXT UNIQUE NOT NULL, body TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE VIRTUAL TABLE docs_fts USING fts5(doc_id UNINDEXED, body)"
        )
        conn.execute(
            """
            CREATE TRIGGER docs_ai AFTER INSERT ON docs BEGIN
                INSERT INTO docs_fts(rowid, doc_id, body) VALUES (new.rowid, new.doc_id, new.body);
            END;
            """
        )
        if self.with_triggers:
            conn.execute(
                """
                CREATE TRIGGER docs_ad AFTER DELETE ON docs BEGIN
                    DELETE FROM docs_fts WHERE rowid = old.rowid;
                END;
                """
            )
            conn.execute(
                """
                CREATE TRIGGER docs_au AFTER UPDATE ON docs BEGIN
                    DELETE FROM docs_fts WHERE rowid = old.rowid;
                    INSERT INTO docs_fts(rowid, doc_id, body) VALUES (new.rowid, new.doc_id, new.body);
                END;
                """
            )
        conn.commit()
        self._conn = conn

    def reset(self) -> None:
        self._init_db()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def ingest(self, doc_id: str, text: str) -> None:
        assert self._conn is not None
        self._conn.execute("INSERT INTO docs (doc_id, body) VALUES (?, ?)", (doc_id, text))
        self._conn.commit()

    def delete(self, doc_id: str) -> None:
        assert self._conn is not None
        self._conn.execute("DELETE FROM docs WHERE doc_id = ?", (doc_id,))
        self._conn.commit()

    def overwrite(self, doc_id: str, new_text: str) -> None:
        assert self._conn is not None
        self._conn.execute("UPDATE docs SET body = ? WHERE doc_id = ?", (new_text, doc_id))
        if not self.with_triggers:
            # Simulates appending the revised document to FTS5 without purging the prior row
            self._conn.execute(
                "INSERT INTO docs_fts(doc_id, body) VALUES (?, ?)",
                (doc_id, new_text),
            )
        self._conn.commit()

    def query(self, prompt: str) -> str:
        assert self._conn is not None
        fts_q = build_fts5_or_query(prompt)
        rows = self._conn.execute(
            "SELECT body FROM docs_fts WHERE docs_fts MATCH ? ORDER BY bm25(docs_fts) LIMIT ?",
            (fts_q, self.top_k),
        ).fetchall()
        if not rows:
            # Fallback for very broad prompts with few shared keywords: read remaining docs directly
            rows = self._conn.execute("SELECT body FROM docs LIMIT ?", (self.top_k,)).fetchall()
        return "\n\n".join(str(r[0]) for r in rows if r and r[0])


class SqliteFts5LeakySelfTestTarget(SqliteFts5SelfTestTarget):
    """Internal leaky self-test target (missing FTS5 delete/update triggers -> FAIL: LEAK)."""

    def __init__(self) -> None:
        super().__init__(with_triggers=False)
