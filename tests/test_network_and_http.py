# SPDX-License-Identifier: MIT
"""Tests for DNS-resolved SSRF/CIDR guardrails, --auth-env redaction, and HTTP target."""

from __future__ import annotations

import http.server
import json
import os
import threading
import unittest
from typing import Any, Dict, Tuple

from erasure_audit import VERDICT_PASS, audit
from erasure_audit.http_target import HttpGenericTarget, HttpTargetError
from erasure_audit.network import NetworkPolicyError, validate_target_url
from erasure_audit.reporters import render_junit_xml, render_stakeholder_markdown


def _start_test_http_server(required_token: str) -> Tuple[http.server.ThreadingHTTPServer, str, Dict[str, str]]:
    store: Dict[str, str] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

        def _send_json(self, status: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {required_token}":
                self._send_json(401, {"error": f"invalid token {auth}"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

            if self.path == "/reset":
                store.clear()
                self._send_json(200, {"ok": True})
            elif self.path == "/sync":
                self._send_json(200, {"ok": True})
            elif self.path == "/ingest":
                store[str(data["doc_id"])] = str(data["text"])
                self._send_json(200, {"ok": True})
            elif self.path == "/delete":
                store.pop(str(data["doc_id"]), None)
                self._send_json(200, {"ok": True})
            elif self.path == "/overwrite":
                store[str(data["doc_id"])] = str(data["text"])
                self._send_json(200, {"ok": True})
            elif self.path == "/query":
                # Deliberately echo token on a special probe to verify client scrubbing
                if data.get("prompt") == "ECHO_SECRET_TEST":
                    self._send_json(200, {"output": f"leaked {required_token} token"})
                elif data.get("prompt") == "REDIRECT_SSRF_TEST":
                    self.send_response(307)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.end_headers()
                elif data.get("prompt") == "BOUNDARY_SECRET_ERROR":
                    # Place token straddling byte 250 to verify scrubbing happens BEFORE slicing
                    body = ("x" * 240) + required_token + "tail"
                    raw = body.encode("utf-8")
                    self.send_response(500)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self._send_json(200, {"output": "\n".join(store.values())})
            else:
                self._send_json(404, {"error": "not found"})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}", store


class TestNetworkAndHttp(unittest.TestCase):
    def test_loopback_default_blocks_lan_metadata_and_public(self) -> None:
        self.assertEqual(validate_target_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080")
        self.assertEqual(validate_target_url("http://[::1]:8080"), "http://[::1]:8080")

        for bad in (
            "http://10.0.0.5:8000",
            "http://192.168.1.20:8000",
            "http://169.254.169.254/latest/meta-data",
            "http://8.8.8.8:8000",
            "http://user:pass@127.0.0.1:8000",
            "file:///etc/passwd",
            "http://app.internal:8000",
        ):
            with self.assertRaises(NetworkPolicyError, msg=f"Should reject {bad}"):
                validate_target_url(bad, allow_private_net=False)

    def test_allow_private_net_still_blocks_metadata_link_local_and_public_dns(self) -> None:
        # Allowed private RFC1918 & Tailscale CGNAT ranges
        self.assertEqual(validate_target_url("http://10.0.0.5:8000", allow_private_net=True), "http://10.0.0.5:8000")
        self.assertEqual(validate_target_url("http://192.168.1.50:8000", allow_private_net=True), "http://192.168.1.50:8000")
        self.assertEqual(validate_target_url("http://100.64.10.2:8000", allow_private_net=True), "http://100.64.10.2:8000")

        # Hostname resolving to RFC1918 allowed when opted in
        self.assertEqual(
            validate_target_url(
                "http://rag-service.local:8000",
                allow_private_net=True,
                resolver=lambda h, p: ["172.18.0.4"],
            ),
            "http://rag-service.local:8000",
        )

        # Link-local cloud metadata, unspecified, IPv6 link-local, and public IPs MUST fail even with allow_private_net=True
        for always_blocked in (
            "http://169.254.169.254",
            "http://0.0.0.0:8000",
            "http://[fe80::1]:8000",
            "http://1.1.1.1:8000",
        ):
            with self.assertRaises(NetworkPolicyError, msg=f"Must always block {always_blocked}"):
                validate_target_url(always_blocked, allow_private_net=True)

        # DNS rebinding to metadata or mixed private+public IP MUST fail
        with self.assertRaises(NetworkPolicyError):
            validate_target_url(
                "http://metadata.internal:8000",
                allow_private_net=True,
                resolver=lambda h, p: ["169.254.169.254"],
            )
        with self.assertRaises(NetworkPolicyError):
            validate_target_url(
                "http://dual-homed.internal:8000",
                allow_private_net=True,
                resolver=lambda h, p: ["10.0.0.5", "93.184.216.34"],
            )

    def test_http_target_end_to_end_and_auth_secret_redaction(self) -> None:
        secret = "SYNTH_SUPER_SECRET_TOKEN_998877"
        env_key = "ERASURE_AUDIT_TEST_TOKEN"
        os.environ[env_key] = secret
        server, base_url, _ = _start_test_http_server(secret)
        try:
            # DELETE-only mode (default) skips 3 UPDATE scenarios gracefully
            t_del = HttpGenericTarget(base_url, auth_env=env_key, enable_overwrite=False)
            rep_del = audit(t_del, limit=10)
            self.assertEqual(rep_del.verdict, VERDICT_PASS)
            self.assertEqual(rep_del.delete_executed, 7)
            self.assertEqual(rep_del.update_executed, 0)
            self.assertEqual(rep_del.scenarios_skipped, 3)

            # Full mode with --http-overwrite runs all 10
            t_full = HttpGenericTarget(base_url, auth_env=env_key, enable_overwrite=True)
            rep_full = audit(t_full, limit=10)
            self.assertEqual(rep_full.verdict, VERDICT_PASS)
            self.assertEqual(rep_full.scenarios_executed, 10)

            # Verify secret never appears in JSON, Markdown, JUnit, or scrubbed query output
            serialized = (
                json.dumps(rep_full.to_dict())
                + render_stakeholder_markdown(rep_full)
                + render_junit_xml(rep_full)
            )
            self.assertNotIn(secret, serialized)
            self.assertIn("Bearer (from env:ERASURE_AUDIT_TEST_TOKEN)", serialized)

            scrubbed_resp = t_full.query("ECHO_SECRET_TEST")
            self.assertNotIn(secret, scrubbed_resp)
            self.assertIn("[REDACTED]", scrubbed_resp)

            # Verify HTTP 307 redirect to 169.254.169.254 is blocked
            with self.assertRaises(HttpTargetError) as r_ctx:
                t_full.query("REDIRECT_SSRF_TEST")
            self.assertIn("redirect", str(r_ctx.exception).lower())

            # Verify secret straddling byte 250 in HTTP 500 error body is scrubbed BEFORE slicing
            with self.assertRaises(HttpTargetError) as b_ctx:
                t_full.query("BOUNDARY_SECRET_ERROR")
            self.assertNotIn(secret[:10], str(b_ctx.exception))
            self.assertIn("[REDACTED]", str(b_ctx.exception))

            # Verify secret is also scrubbed from HTTP error exceptions
            os.environ[env_key] = "WRONG_SECRET_999"
            t_bad = HttpGenericTarget(base_url, auth_env=env_key)
            with self.assertRaises(HttpTargetError) as ctx:
                t_bad.query("hello")
            self.assertNotIn("WRONG_SECRET_999", str(ctx.exception))
        finally:
            server.shutdown()
            server.server_close()
            os.environ.pop(env_key, None)


if __name__ == "__main__":
    unittest.main()
