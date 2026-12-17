# SPDX-License-Identifier: MIT
"""Lean HTTP target adapter with DNS CIDR checks and redacted `--auth-env`."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import warnings
from typing import Any, Dict, Optional, Union

from erasure_audit.network import validate_target_url
from erasure_audit.target import Target, validate_namespace


class HttpTargetError(RuntimeError):
    """Raised when the audited HTTP service fails or returns malformed JSON."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP 3xx redirects so a local target cannot redirect into blocked IPs."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise HttpTargetError(
            f"Refused HTTP {code} redirect from target (redirects are disabled to prevent SSRF bypass)."
        )


class HttpGenericTarget(Target):
    """Audits a local/private-network HTTP service over JSON endpoints.

    Required endpoints:
        POST <base>/ingest      {"doc_id": "...", "text": "..."}   -> 200 OK
        POST <base>/delete      {"doc_id": "..."}                  -> 200 OK
        POST <base>/query       {"prompt": "..."}                  -> {"output": "..."}
        POST <base>/reset       {}                                 -> 200 OK (required unless namespace_mode or allow_missing_reset=True)

    Optional endpoints:
        POST <base>/sync        {}                                 -> 200 OK (404 ignored)
        POST <base>/overwrite   {"doc_id": "...", "text": "..."}   -> 200 OK (when enable_overwrite=True)
        POST <base>/cleanup     {"namespace": "..."}               -> 200/204 OK (when namespace_mode enabled; 404 warned once)
    """

    name = "http-generic"
    namespace_header = "X-Erasure-Audit-Namespace"

    def __init__(
        self,
        base_url: str,
        *,
        allow_private_net: bool = False,
        auth_env: Optional[str] = None,
        enable_overwrite: bool = False,
        allow_missing_reset: bool = False,
        namespace_mode: Union[bool, str] = False,
        timeout_s: float = 30.0,
    ) -> None:
        self.base_url = validate_target_url(base_url, allow_private_net=allow_private_net)
        self.allow_private_net = bool(allow_private_net)
        self.auth_env = auth_env.strip() if auth_env else None
        self._enable_overwrite = bool(enable_overwrite)
        self.overwrite_supported = self._enable_overwrite
        self.allow_missing_reset = bool(allow_missing_reset)
        self._warned_missing_reset = False
        self._namespace_mode = self._normalize_namespace_mode(namespace_mode)
        self.namespace_supported = self._namespace_mode != "off"
        self._namespace: Optional[str] = None
        self._cleanup_supported: Optional[bool] = None
        self.timeout_s = float(timeout_s)
        self._auth_token: Optional[str] = None
        # Connect directly to the validated service, even on hosts with a system proxy.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirectHandler()
        )

        if self.auth_env:
            token = os.environ.get(self.auth_env, "").strip()
            if not token:
                raise ValueError(
                    f"--auth-env {self.auth_env!r} is unset or empty in the environment."
                )
            self._auth_token = token

    @staticmethod
    def _normalize_namespace_mode(mode: Union[bool, str]) -> str:
        if mode is False:
            return "off"
        if mode is True:
            return "both"
        cleaned = str(mode).strip().lower()
        if cleaned in ("off", "both", "body", "header"):
            return cleaned
        raise ValueError(
            f"Invalid namespace_mode {mode!r}; expected False/'off', True/'both', 'body', or 'header'."
        )

    def metadata(self) -> Dict[str, Any]:
        meta: Dict[str, Any] = {
            "target": self.name,
            "base_url": self.base_url,
            "allow_private_net": self.allow_private_net,
            "auth_header": f"Bearer (from env:{self.auth_env})" if self.auth_env else "none",
            "overwrite_enabled": self._enable_overwrite,
            "allow_missing_reset": self.allow_missing_reset,
            "namespace_mode": self._namespace_mode,
            "timeout_s": self.timeout_s,
        }
        if self.namespace_supported:
            meta["namespace_header"] = self.namespace_header if self._namespace_mode in ("both", "header") else "none"
            if self._cleanup_supported is not None:
                meta["cleanup_supported"] = self._cleanup_supported
        return meta

    def _scrub_secret(self, text: str) -> str:
        if self._auth_token and self._auth_token in text:
            return text.replace(self._auth_token, "[REDACTED]")
        return text

    def _post(
        self,
        path: str,
        payload: Dict[str, Any],
        allow_404: bool = False,
        *,
        namespace_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        endpoint = f"{self.base_url}/{path.lstrip('/')}"
        headers = {"Content-Type": "application/json"}
        if self._auth_token:
            headers["Authorization"] = f"Bearer {self._auth_token}"

        body_payload = dict(payload)
        if self.namespace_supported:
            active_ns = namespace_override if namespace_override is not None else self._namespace
            if not active_ns:
                raise HttpTargetError(
                    f"Namespace mode ({self._namespace_mode}) is enabled but no active namespace is set; "
                    f"refusing unscoped POST {endpoint}."
                )
            validate_namespace(active_ns)
            if self._namespace_mode in ("both", "header"):
                headers[self.namespace_header] = active_ns
            if self._namespace_mode in ("both", "body"):
                body_payload["namespace"] = active_ns

        req = urllib.request.Request(
            endpoint,
            data=json.dumps(body_payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                raw = resp.read().decode("utf-8", errors="replace").strip()
        except urllib.error.HTTPError as exc:
            try:
                if allow_404 and exc.code == 404:
                    return {}
                full_body = exc.read().decode("utf-8", errors="replace")
                body = self._scrub_secret(full_body)[:250]
            finally:
                exc.close()
            raise HttpTargetError(f"HTTP {exc.code} from {endpoint}: {body}") from exc
        except urllib.error.URLError as exc:
            reason = self._scrub_secret(str(exc.reason))
            raise HttpTargetError(f"Could not reach HTTP target at {endpoint}: {reason}") from exc

        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            scrubbed = self._scrub_secret(raw)[:160]
            raise HttpTargetError(
                f"Expected JSON object from {endpoint}, got: {scrubbed!r}"
            ) from exc
        if not isinstance(parsed, dict):
            raise HttpTargetError(f"Expected JSON object from {endpoint}, got {type(parsed).__name__}.")
        return parsed

    def set_namespace(self, namespace: str) -> None:
        if not self.namespace_supported:
            raise NotImplementedError("HTTP namespace mode disabled; pass namespace_mode='both'|'body'|'header'.")
        self._namespace = validate_namespace(namespace)

    def cleanup_namespace(self, namespace: str) -> None:
        if not self.namespace_supported:
            return
        ns = validate_namespace(namespace)
        try:
            if self._cleanup_supported is False:
                return
            try:
                self._post("cleanup", {}, allow_404=False, namespace_override=ns)
                self._cleanup_supported = True
            except HttpTargetError as exc:
                if not str(exc).startswith("HTTP 404 "):
                    raise
                self._cleanup_supported = False
                warnings.warn(
                    f"POST {self.base_url}/cleanup returned 404; synthetic namespaces ({ns[:12]}...) "
                    "will not be automatically removed after each arm. Implement POST /cleanup to avoid accumulation.",
                    UserWarning,
                    stacklevel=2,
                )
        finally:
            if self._namespace == ns:
                self._namespace = None

    def reset(self) -> None:
        if self.namespace_supported:
            raise HttpTargetError(
                "POST /reset is disabled when namespace_mode is enabled (arms are isolated via synthetic namespaces)."
            )
        endpoint = f"{self.base_url}/reset"
        try:
            self._post("reset", {}, allow_404=False)
        except HttpTargetError as exc:
            if not str(exc).startswith("HTTP 404 "):
                raise
            if self.allow_missing_reset:
                if not self._warned_missing_reset:
                    self._warned_missing_reset = True
                    warnings.warn(
                        f"POST {endpoint} returned 404; continuing because allow_missing_reset=True "
                        "(--allow-no-reset). Test phases may bleed into each other unless the server "
                        "resets state externally.",
                        UserWarning,
                        stacklevel=2,
                    )
                return
            raise HttpTargetError(
                f"HTTP 404 from {endpoint}: POST /reset is required so documents do not bleed across "
                "isolated test phases (never_exposed, sham_control, treatment). Implement POST /reset to "
                "clear your test store, or pass --allow-no-reset only if your target is stateless or resets externally."
            ) from exc

    def sync(self) -> None:
        self._post("sync", {}, allow_404=True)

    def ingest(self, doc_id: str, text: str) -> None:
        self._post("ingest", {"doc_id": doc_id, "text": text})

    def delete(self, doc_id: str) -> None:
        self._post("delete", {"doc_id": doc_id})

    def overwrite(self, doc_id: str, new_text: str) -> None:
        if not self._enable_overwrite:
            raise NotImplementedError("HTTP overwrite disabled; pass --http-overwrite to enable.")
        self._post("overwrite", {"doc_id": doc_id, "text": new_text})

    def query(self, prompt: str) -> str:
        resp = self._post("query", {"prompt": prompt})
        found_key = False
        for key in ("output", "response", "text", "answer"):
            if key in resp:
                found_key = True
                value = resp[key]
                if value is not None:
                    return self._scrub_secret(str(value))
        if found_key:
            return ""
        raise HttpTargetError(
            "POST /query JSON response must include an 'output' (or 'response'/'text'/'answer') string."
        )
