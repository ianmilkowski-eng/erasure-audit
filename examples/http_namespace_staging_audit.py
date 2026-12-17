# SPDX-License-Identifier: MIT
r"""Try a deletion check on a temporary local HTTP server.

From the source folder, with erasure-audit installed in the active environment:

    python3 examples/http_namespace_staging_audit.py --run-audit

The first server deliberately leaves old document pieces and saved answers in
place. Expect FAIL: LEAK (three edits and ten saved answers), then PASS on the
second server. The demo exits successfully when both outcomes are as expected.
It writes two JSON results and a Markdown comparison to ./audit-output/.
Use --output-dir to keep a separate copy. Each run replaces the three files
in the selected folder.

The server uses invented records in memory. Each test gets a separate space
with its own cleanup. The server has no global reset endpoint.

To run manually, use the same temporary token in both terminals. In terminal 1:

    export STAGING_RAG_TOKEN="local-demo-only"
    python3 examples/http_namespace_staging_audit.py --serve --mode clean --port 18765

If the port is busy, use --port 0 and copy the printed URL into the next command.
In terminal 2, with the same environment activated:

    export STAGING_RAG_TOKEN="local-demo-only"
    erasure-audit run --target http-generic --url http://127.0.0.1:18765 \
      --auth-env STAGING_RAG_TOKEN --http-namespace-mode header \
      --http-overwrite --warm-cache --resurrection --fail-on-leak

Stop the server with Ctrl+C in terminal 1.
"""

from __future__ import annotations

import argparse
import hmac
import importlib.util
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


def run_self_contained_audit(output_dir: Path) -> int:
    if importlib.util.find_spec("erasure_audit") is None:
        raise SystemExit("Install erasure-audit in this Python environment first. See examples/README.md.")
    output_dir = output_dir.expanduser().resolve()
    before_json = output_dir / "http_staging_before.json"
    after_json = output_dir / "http_staging_after.json"
    diff_path = output_dir / "http_staging_diff.md"
    published = (Path(__file__).resolve().parents[1] / "runs").resolve()
    if any(path.resolve().parent == published for path in (before_json, after_json, diff_path)):
        raise SystemExit("Choose a different --output-dir to preserve the published results in runs/.")
    output_dir.mkdir(parents=True, exist_ok=True)
    print(f"Saving the local demo results in {output_dir}", flush=True)

    token = f"staging_ephemeral_{secrets.token_hex(16)}"
    env = dict(os.environ)
    env["ERASURE_STAGING_TOKEN"] = token
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1"

    for mode_label, is_clean, out_json, expect_rc in [
        ("naive", False, before_json, 1),
        ("clean", True, after_json, 0),
    ]:
        store = StagingNamespaceRagStore(clean_mode=is_clean)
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
                str(out_json),
                "--fail-on-leak",
            ]
            expected = "PASS" if is_clean else "FAIL: LEAK"
            print(f"\nTesting the {mode_label} server on port {port}. Expect {expected}.", flush=True)
            proc = subprocess.run(cmd, env=env)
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
        str(before_json),
        str(after_json),
        "--out",
        str(diff_path),
        "--fail-on-regression",
    ]
    subprocess.run(diff_cmd, check=True)
    print(f"Demo complete. Read the comparison in {diff_path}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Try a deletion check on a temporary local HTTP server.")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--run-audit", action="store_true", help="Run both versions and compare their results.")
    action.add_argument("--serve", action="store_true", help="Run the local HTTP server manually.")
    parser.add_argument(
        "--output-dir", type=Path, help="Write or replace the three demo results here (default: ./audit-output/)."
    )
    parser.add_argument("--mode", choices=["naive", "clean"], default="clean", help="Server version (default: clean).")
    parser.add_argument("--port", type=int, default=18765, help="Server port (default: 18765, 0 picks a free port).")
    parser.add_argument(
        "--auth-env", default="STAGING_RAG_TOKEN", help="Server token variable (default: STAGING_RAG_TOKEN)."
    )
    args = parser.parse_args()

    if args.run_audit:
        raise SystemExit(run_self_contained_audit(args.output_dir or Path("audit-output")))
    if args.output_dir:
        parser.error("--output-dir requires --run-audit")
    token = os.environ.get(args.auth_env, "").strip()
    if not token:
        raise SystemExit(f"Set environment variable {args.auth_env} before starting --serve.")
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    store = StagingNamespaceRagStore(clean_mode=(args.mode == "clean"))
    try:
        with ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(store, token)) as server:
            print(f"Serving {args.mode} on http://127.0.0.1:{server.server_port} (global /reset disabled)", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        raise SystemExit(f"Cannot serve on port {args.port} ({exc}). Try --port 0 and use the printed URL.") from exc
    finally:
        store.close()


if __name__ == "__main__":
    main()
