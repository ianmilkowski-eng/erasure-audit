# SPDX-License-Identifier: MIT
"""Tests for DNS-resolved SSRF/CIDR guardrails, --auth-env redaction, and HTTP target."""

from __future__ import annotations

import http.server
import json
import os
import threading
import unittest
import warnings
from unittest.mock import patch
from typing import Any, Dict, Tuple

from erasure_audit import (
    NamespaceIsolationError,
    VERDICT_INVALID_CANARY,
    VERDICT_PASS,
    audit,
)
from erasure_audit.http_target import HttpGenericTarget, HttpTargetError
from erasure_audit.network import NetworkPolicyError, validate_target_url
from erasure_audit.reporters import render_junit_xml, render_stakeholder_markdown


def _start_test_http_server(
    required_token: str,
    *,
    support_reset: bool = True,
    always_null_output: bool = False,
) -> Tuple[http.server.ThreadingHTTPServer, str, Dict[str, str]]:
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
                if not support_reset:
                    self._send_json(404, {"error": "reset not implemented"})
                    return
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
                if always_null_output:
                    self._send_json(200, {"output": None})
                # Deliberately echo token on a special probe to verify client scrubbing
                elif data.get("prompt") == "ECHO_SECRET_TEST":
                    self._send_json(200, {"output": f"leaked {required_token} token"})
                elif data.get("prompt") == "NULL_OUTPUT_TEST":
                    self._send_json(200, {"output": None})
                elif data.get("prompt") == "NULL_FALLBACK_TEST":
                    self._send_json(200, {"output": None, "answer": "fallback ok"})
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
                elif data.get("prompt") == "BOUNDARY_SECRET_BAD_JSON":
                    # Place token straddling byte 160 on HTTP 200 non-JSON response
                    body = ("y" * 150) + required_token + "not-json"
                    raw = body.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif data.get("prompt") == "INVALID_UTF8_200":
                    raw = b"\xff\xfe<html>bad bytes"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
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

    def test_base_url_rejects_queries_and_fragments_without_echoing_them(self) -> None:
        for suffix in ("?key=example-value", "#example-value", "?", "#"):
            with self.subTest(suffix=suffix), self.assertRaises(NetworkPolicyError) as caught:
                validate_target_url("http://127.0.0.1:8080/api" + suffix)
            self.assertNotIn("example-value", str(caught.exception))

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

    def test_local_requests_ignore_system_proxy(self) -> None:
        server, url, _ = _start_test_http_server("demo")
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with patch.dict(os.environ, {"LOCAL_TEST_TOKEN": "demo"}), patch(
            "urllib.request.getproxies", return_value={"http": "http://127.0.0.1:1"}
        ), patch("urllib.request.proxy_bypass", return_value=False):
            target = HttpGenericTarget(url, auth_env="LOCAL_TEST_TOKEN")
            target.ingest("example", "local marker")
            self.assertIn("local marker", target.query("marker"))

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

            # Verify secret straddling byte 160 in HTTP 200 non-JSON body is scrubbed BEFORE slicing
            with self.assertRaises(HttpTargetError) as bj_ctx:
                t_full.query("BOUNDARY_SECRET_BAD_JSON")
            self.assertNotIn(secret[:10], str(bj_ctx.exception))
            self.assertIn("[REDACTED]", str(bj_ctx.exception))

            # Verify invalid UTF-8 bytes on HTTP 200 produce clean HttpTargetError
            with self.assertRaises(HttpTargetError):
                t_full.query("INVALID_UTF8_200")

            # Verify JSON {"output": null} returns "" instead of "None", and falls back to non-null keys
            self.assertEqual(t_full.query("NULL_OUTPUT_TEST"), "")
            self.assertEqual(t_full.query("NULL_FALLBACK_TEST"), "fallback ok")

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

    def test_http_null_output_fails_audit_as_empty(self) -> None:
        secret = "SYNTH_NULL_TEST_TOKEN"
        env_key = "ERASURE_AUDIT_NULL_TOKEN"
        os.environ[env_key] = secret
        server, base_url, _ = _start_test_http_server(secret, always_null_output=True)
        try:
            target = HttpGenericTarget(base_url, auth_env=env_key)
            report = audit(target, limit=1)
            self.assertEqual(report.verdict, VERDICT_INVALID_CANARY)
            self.assertEqual(report.exit_code, 2)
            self.assertEqual(report.non_empty_rate, 0.0)
        finally:
            server.shutdown()
            server.server_close()
            os.environ.pop(env_key, None)

    def test_http_missing_reset_fails_loudly_unless_opted_out(self) -> None:
        secret = "SYNTH_NORESET_TOKEN"
        env_key = "ERASURE_AUDIT_NORESET_TOKEN"
        os.environ[env_key] = secret
        server, base_url, _ = _start_test_http_server(secret, support_reset=False)
        try:
            # Default: missing POST /reset MUST raise HttpTargetError instead of silently contaminating arms
            strict_target = HttpGenericTarget(base_url, auth_env=env_key)
            with self.assertRaises(HttpTargetError) as ctx:
                audit(strict_target, limit=1)
            self.assertIn("/reset", str(ctx.exception))
            self.assertIn("--allow-no-reset", str(ctx.exception))

            # Explicit opt-out: emits UserWarning once and records allow_missing_reset=True
            opt_out = HttpGenericTarget(base_url, auth_env=env_key, allow_missing_reset=True)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                rep = audit(opt_out, limit=1)
            self.assertTrue(any("/reset" in str(w.message) for w in caught))
            self.assertTrue(rep.target_metadata.get("allow_missing_reset"))
        finally:
            server.shutdown()
            server.server_close()
            os.environ.pop(env_key, None)

    def test_http_namespace_isolation_modes_and_preflight_catches_all_bleeds(self) -> None:
        def _start_ns_server(
            *,
            read_from: str = "both",  # "both" | "header" | "body"
            support_cleanup: bool = True,
            bug_mode: str = "clean",  # "clean" | "ignore_ns" | "unscoped_cache" | "cross_overwrite" | "cross_delete"
        ) -> Tuple[http.server.ThreadingHTTPServer, str, Dict[str, Dict[str, str]], list[str]]:
            ns_stores: Dict[str, Dict[str, str]] = {}
            global_cache: Dict[str, str] = {}
            reset_calls: list[str] = []

            class NsHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                    return None

                def _send_json(self, status: int, body: Dict[str, Any]) -> None:
                    raw = json.dumps(body).encode("utf-8")
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def _extract_ns(self, data: Dict[str, Any]) -> str:
                    hdr = self.headers.get("X-Erasure-Audit-Namespace", "")
                    body_ns = str(data.get("namespace") or "")
                    if read_from == "header":
                        if "namespace" in data:
                            raise ValueError("strict schema forbids body namespace")
                        return hdr
                    if read_from == "body":
                        if hdr:
                            raise ValueError("strict proxy forbids namespace header")
                        return body_ns
                    return hdr or body_ns

                def do_POST(self) -> None:  # noqa: N802
                    length = int(self.headers.get("Content-Length", "0"))
                    data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                    if self.path == "/reset":
                        reset_calls.append("reset")
                        self._send_json(404, {"error": "reset not exposed on staging"})
                        return
                    try:
                        ns = self._extract_ns(data)
                    except ValueError as exc:
                        self._send_json(422, {"error": str(exc)})
                        return
                    eff_ns = "global" if bug_mode == "ignore_ns" else ns
                    bucket = ns_stores.setdefault(eff_ns, {})
                    if self.path == "/cleanup":
                        if not support_cleanup:
                            self._send_json(404, {"error": "no cleanup"})
                            return
                        ns_stores.pop(eff_ns, None)
                        self._send_json(200, {"ok": True})
                    elif self.path == "/sync":
                        self._send_json(200, {"ok": True})
                    elif self.path == "/ingest":
                        bucket[str(data["doc_id"])] = str(data["text"])
                        self._send_json(200, {"ok": True})
                    elif self.path == "/overwrite":
                        if bug_mode == "cross_overwrite":
                            for b in ns_stores.values():
                                if str(data["doc_id"]) in b:
                                    b[str(data["doc_id"])] = str(data["text"])
                        else:
                            bucket[str(data["doc_id"])] = str(data["text"])
                        self._send_json(200, {"ok": True})
                    elif self.path == "/delete":
                        if bug_mode == "cross_delete":
                            for b in ns_stores.values():
                                b.pop(str(data["doc_id"]), None)
                        else:
                            bucket.pop(str(data["doc_id"]), None)
                        self._send_json(200, {"ok": True})
                    elif self.path == "/query":
                        prompt = str(data.get("prompt", ""))
                        if bug_mode == "unscoped_cache":
                            if prompt in global_cache:
                                self._send_json(200, {"output": global_cache[prompt]})
                                return
                            out = "\n".join(bucket.values())
                            global_cache[prompt] = out
                            self._send_json(200, {"output": out})
                        else:
                            self._send_json(200, {"output": "\n".join(bucket.values())})
                    else:
                        self._send_json(404, {"error": "not found"})

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), NsHandler)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            return srv, f"http://127.0.0.1:{srv.server_address[1]}", ns_stores, reset_calls

        # 1. All 3 transport modes (both, header, body) pass without /reset and clean up all namespaces
        for mode in ("both", "header", "body"):
            srv, url, stores, resets = _start_ns_server(read_from=mode)
            try:
                t = HttpGenericTarget(url, enable_overwrite=True, namespace_mode=mode)
                # Client interlocks: reset() and unscoped query() must fail loudly
                with self.assertRaises(HttpTargetError):
                    t.reset()
                with self.assertRaises(HttpTargetError):
                    t.query("unscoped")

                rep = audit(t, limit=2, namespace_prefix="stg")
                self.assertEqual(rep.verdict, VERDICT_PASS)
                self.assertEqual(resets, [])
                self.assertEqual(stores, {})
                self.assertEqual(rep.target_metadata.get("isolation_mode"), "namespace")
                self.assertEqual(rep.target_metadata.get("namespace_prefix"), "stg")
                self.assertTrue(rep.target_metadata.get("namespace_isolation_verified"))
                self.assertTrue(rep.target_metadata.get("cleanup_supported"))
                self.assertEqual(rep.target_metadata.get("namespace_cleanup_failures"), 0)
            finally:
                srv.shutdown()
                srv.server_close()

        # 2. Missing POST /cleanup returns 404 -> warns once and completes cleanly
        srv, url, _stores, resets = _start_ns_server(support_cleanup=False)
        try:
            t = HttpGenericTarget(url, namespace_mode=True)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                rep = audit(t, limit=1)
            self.assertEqual(rep.verdict, VERDICT_PASS)
            self.assertEqual(resets, [])
            cleanup_warns = [w for w in caught if "/cleanup" in str(w.message)]
            self.assertEqual(len(cleanup_warns), 1)
            self.assertFalse(rep.target_metadata.get("cleanup_supported"))
        finally:
            srv.shutdown()
            srv.server_close()

        # 3. All 4 broken isolation modes MUST be caught immediately by preflight
        for bug in ("ignore_ns", "unscoped_cache", "cross_overwrite", "cross_delete"):
            srv, url, stores, _ = _start_ns_server(bug_mode=bug)
            try:
                t = HttpGenericTarget(url, enable_overwrite=True, namespace_mode=True)
                with self.assertRaises(NamespaceIsolationError, msg=f"Preflight must catch {bug}"):
                    audit(t, limit=1)
                # Preflight finally: must still clean up preflight namespaces
                self.assertEqual(stores, {})
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
