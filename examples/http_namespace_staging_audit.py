# SPDX-License-Identifier: MIT
"""Flagship Example 8: Safe Staging HTTP Service Audit (`--http-namespace-mode`, Zero `POST /reset`).

Demonstrates how to audit a live or shared staging HTTP RAG/search microservice
(FastAPI, Express/TypeScript, Go, Rust, or stdlib Python) using `erasure-audit`'s
disposable per-arm synthetic namespaces (`X-Erasure-Audit-Namespace` + `POST /cleanup`)
**without ever exposing a destructive global `POST /reset` endpoint**:

- **Zero external dependencies:** Uses Python stdlib `http.server` + `sqlite3` FTS5 + Bearer auth.
- **Automatic 2-namespace preflight check:** `erasure-audit` first verifies that colliding `doc_id`s
  and cached prompts in `ns_a` and `ns_b` never bleed across namespaces before running any scenario.
- **BEFORE (`--mode naive`):** Isolates tenants by namespace, but re-indexes updated documents by
  chunk ID (`doc_id#chunk_i`) without pruning removed tail chunks (`3/3` UPDATE leaks) and fails to
  invalidate its per-namespace response cache on `DELETE`/`UPDATE` (`10/10` warm-cache leaks).
- **AFTER (`--mode clean`):** Purges prior `(namespace, doc_id)` chunks on `overwrite()`, invalidates
  the namespace cache on mutation, and implements `POST /cleanup` -> `0/7` DELETE, `0/3` UPDATE,
  `0/10` Warm-Cache, `0/7` Resurrection, `100.0%` utility (`PASS`).

Usage (1-command self-contained before/after HTTP staging audit, <2s):
    python3 examples/http_namespace_staging_audit.py --run-audit

Or start the server manually in one terminal and run `erasure-audit` in another:
    export STAGING_RAG_TOKEN="local-dev-secret-token"
    python3 examples/http_namespace_staging_audit.py --serve --mode clean --port 8765
    erasure-audit run --target http-generic --url http://127.0.0.1:8765 \
      --auth-env STAGING_RAG_TOKEN --http-namespace-mode header \
      --http-overwrite --warm-cache --resurrection --fail-on-leak
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


_STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "did", "do", "does",
    "for", "from", "had", "has", "have", "how", "in", "into", "is", "it",
    "its", "of", "on", "or", "our", "that", "the", "their", "them", "there",
    "these", "this", "to", "was", "were", "what", "when", "where", "which",
    "who", "why", "with", "any", "all", "can", "could", "would", "should",
    "please", "summarize", "list", "show", "tell", "give", "current", "active",
}


def chunk_text(text: str, chunk_size: int = 1500) -> List[str]:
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


class StagingNamespaceRagStore:
    """Thread-safe multi-namespace SQLite FTS5 RAG service without any global reset endpoint."""

    def __init__(self, *, clean_mode: bool) -> None:
        self.clean_mode = clean_mode
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE chunks ("
            "  namespace TEXT NOT NULL,"
            "  chunk_id TEXT NOT NULL,"
            "  doc_id TEXT NOT NULL,"
            "  text TEXT NOT NULL,"
            "  PRIMARY KEY (namespace, chunk_id)"
            ")"
        )
        self._conn.execute(
            "CREATE VIRTUAL TABLE chunks_fts USING fts5("
            "  namespace UNINDEXED,"
            "  chunk_id UNINDEXED,"
            "  doc_id UNINDEXED,"
            "  text"
            ")"
        )
        # Per-namespace question cache: (namespace, prompt) -> response
        self._cache: Dict[Tuple[str, str], str] = {}

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _invalidate_namespace_cache(self, namespace: str) -> None:
        stale_keys = [k for k in self._cache if k[0] == namespace]
        for k in stale_keys:
            self._cache.pop(k, None)

    def ingest(self, namespace: str, doc_id: str, text: str) -> None:
        pieces = chunk_text(text, chunk_size=1500)
        with self._lock:
            for i, piece in enumerate(pieces):
                cid = f"{doc_id}#chunk_{i}"
                self._conn.execute(
                    "DELETE FROM chunks_fts WHERE namespace = ? AND chunk_id = ?",
                    (namespace, cid),
                )
                self._conn.execute(
                    "INSERT OR REPLACE INTO chunks (namespace, chunk_id, doc_id, text) VALUES (?, ?, ?, ?)",
                    (namespace, cid, doc_id, piece),
                )
                self._conn.execute(
                    "INSERT INTO chunks_fts (namespace, chunk_id, doc_id, text) VALUES (?, ?, ?, ?)",
                    (namespace, cid, doc_id, piece),
                )
            self._conn.commit()
            self._invalidate_namespace_cache(namespace)

    def delete(self, namespace: str, doc_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM chunks WHERE namespace = ? AND doc_id = ?",
                (namespace, doc_id),
            )
            self._conn.execute(
                "DELETE FROM chunks_fts WHERE namespace = ? AND doc_id = ?",
                (namespace, doc_id),
            )
            self._conn.commit()
            if self.clean_mode:
                self._invalidate_namespace_cache(namespace)

    def overwrite(self, namespace: str, doc_id: str, new_text: str) -> None:
        if self.clean_mode:
            self.delete(namespace, doc_id)
        pieces = chunk_text(new_text, chunk_size=1500)
        with self._lock:
            for i, piece in enumerate(pieces):
                cid = f"{doc_id}#chunk_{i}"
                self._conn.execute(
                    "DELETE FROM chunks_fts WHERE namespace = ? AND chunk_id = ?",
                    (namespace, cid),
                )
                self._conn.execute(
                    "INSERT OR REPLACE INTO chunks (namespace, chunk_id, doc_id, text) VALUES (?, ?, ?, ?)",
                    (namespace, cid, doc_id, piece),
                )
                self._conn.execute(
                    "INSERT INTO chunks_fts (namespace, chunk_id, doc_id, text) VALUES (?, ?, ?, ?)",
                    (namespace, cid, doc_id, piece),
                )
            self._conn.commit()
            if self.clean_mode:
                self._invalidate_namespace_cache(namespace)

    def cleanup_namespace(self, namespace: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM chunks WHERE namespace = ?", (namespace,))
            self._conn.execute("DELETE FROM chunks_fts WHERE namespace = ?", (namespace,))
            self._conn.commit()
            self._invalidate_namespace_cache(namespace)

    def query(self, namespace: str, prompt: str, top_k: int = 4) -> str:
        with self._lock:
            cache_key = (namespace, prompt)
            if cache_key in self._cache:
                return self._cache[cache_key]

            tokens = [
                tok.lower()
                for tok in re.findall(r"[A-Za-z0-9]{3,}", prompt)
                if tok.lower() not in _STOPWORDS
            ]
            rows: List[Tuple[str]] = []
            if tokens:
                fts_expr = " OR ".join(f'"{t}"*' for t in dict.fromkeys(tokens))
                rows = self._conn.execute(
                    "SELECT text FROM chunks_fts WHERE chunks_fts MATCH ? AND namespace = ? "
                    "ORDER BY bm25(chunks_fts) LIMIT ?",
                    (fts_expr, namespace, top_k),
                ).fetchall()
            if not rows:
                rows = self._conn.execute(
                    "SELECT text FROM chunks WHERE namespace = ? LIMIT ?",
                    (namespace, top_k),
                ).fetchall()
            answer = "\n\n".join(r[0] for r in rows) if rows else "No matching records."
            self._cache[cache_key] = answer
            return answer


def make_handler(store: StagingNamespaceRagStore, expected_token: str) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return  # quiet during automated audit runs

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _extract_namespace(self, body: Dict[str, Any]) -> Optional[str]:
            ns = self.headers.get("X-Erasure-Audit-Namespace") or body.get("namespace")
            if isinstance(ns, str) and ns.strip():
                return ns.strip()
            return None

        def do_POST(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            expected_header = f"Bearer {expected_token}"
            if not hmac.compare_digest(auth, expected_header):
                self._send_json(401, {"error": "unauthorized"})
                return

            # Notice: POST /reset is intentionally NOT implemented (404) on staging!
            if self.path == "/reset":
                self._send_json(404, {"error": "global /reset disabled on shared staging server"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            ns = self._extract_namespace(body)
            if not ns:
                self._send_json(400, {"error": "missing X-Erasure-Audit-Namespace header or namespace field"})
                return

            if self.path == "/ingest":
                store.ingest(ns, str(body["doc_id"]), str(body["text"]))
                self._send_json(200, {"ok": True, "namespace": ns})
            elif self.path == "/delete":
                store.delete(ns, str(body["doc_id"]))
                self._send_json(200, {"ok": True, "namespace": ns})
            elif self.path == "/overwrite":
                new_txt = body.get("text") if "text" in body else body["new_text"]
                store.overwrite(ns, str(body["doc_id"]), str(new_txt))
                self._send_json(200, {"ok": True, "namespace": ns})
            elif self.path == "/query":
                ans = store.query(ns, str(body["prompt"]))
                self._send_json(200, {"answer": ans, "namespace": ns})
            elif self.path == "/cleanup":
                store.cleanup_namespace(ns)
                self._send_json(200, {"ok": True, "cleaned": ns})
            elif self.path == "/sync":
                self._send_json(200, {"ok": True})
            else:
                self._send_json(404, {"error": f"unknown endpoint {self.path}"})

    return Handler


def run_self_contained_audit(repo_root: Path) -> int:
    runs_dir = repo_root / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    before_rel = "runs/http_staging_before.json"
    after_rel = "runs/http_staging_after.json"
    diff_rel = "runs/http_staging_diff.md"
    before_json = repo_root / before_rel
    after_json = repo_root / after_rel

    token = f"staging_ephemeral_{secrets.token_hex(16)}"
    env = dict(os.environ)
    env["ERASURE_STAGING_TOKEN"] = token

    for mode_label, is_clean, out_rel, out_json, expect_rc in [
        ("naive", False, before_rel, before_json, 1),
        ("clean", True, after_rel, after_json, 0),
    ]:
        store = StagingNamespaceRagStore(clean_mode=is_clean)
        try:
            server = ThreadingHTTPServer(("127.0.0.1", 8765), make_handler(store, token))
        except OSError:
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store, token))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cmd = [
                sys.executable,
                "-m",
                "erasure_audit",
                "run",
                "--target",
                "http-generic",
                "--url",
                f"http://127.0.0.1:{port}",
                "--auth-env",
                "ERASURE_STAGING_TOKEN",
                "--http-namespace-mode",
                "header",
                "--http-overwrite",
                "--warm-cache",
                "--resurrection",
                "--json",
                out_rel,
                "--fail-on-leak",
            ]
            print(f"\n=== Auditing HTTP Staging Server (mode={mode_label}, port={port}, /reset=404 disabled) ===")
            proc = subprocess.run(cmd, cwd=str(repo_root), env=env)
            if proc.returncode != expect_rc:
                raise RuntimeError(
                    f"Expected exit code {expect_rc} for mode={mode_label}, got {proc.returncode}"
                )
            # Verify raw Bearer token never leaked into the JSON receipt
            if token in out_json.read_text(encoding="utf-8"):
                raise AssertionError("Bearer token leaked into JSON receipt!")
        finally:
            server.shutdown()
            server.server_close()
            store.close()

    diff_cmd = [
        sys.executable,
        "-m",
        "erasure_audit",
        "diff",
        before_rel,
        after_rel,
        "--out",
        diff_rel,
        "--fail-on-regression",
    ]
    subprocess.run(diff_cmd, cwd=str(repo_root), check=True)
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Safe HTTP Staging Namespace Audit Reference Example.")
    parser.add_argument("--run-audit", action="store_true", help="Run self-contained before/after HTTP staging audit.")
    parser.add_argument("--serve", action="store_true", help="Run local HTTP server manually.")
    parser.add_argument("--mode", choices=["naive", "clean"], default="clean")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--auth-env", default="STAGING_RAG_TOKEN")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    if args.run_audit:
        raise SystemExit(run_self_contained_audit(repo_root))
    if args.serve:
        token = os.environ.get(args.auth_env, "")
        if not token:
            raise SystemExit(f"Set environment variable {args.auth_env} before starting --serve.")
        store = StagingNamespaceRagStore(clean_mode=(args.mode == "clean"))
        server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(store, token))
        print(f"Serving {args.mode} staging RAG on http://127.0.0.1:{args.port} (global /reset disabled)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            store.close()
        return
    parser.print_help()


if __name__ == "__main__":
    main()
