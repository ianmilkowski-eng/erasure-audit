# SPDX-License-Identifier: MIT
"""Lean HTTP target adapter with DNS CIDR checks and redacted `--auth-env`."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import warnings
from typing import Any, Dict, Optional

from erasure_audit.network import validate_target_url
from erasure_audit.target import Target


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
        POST <base>/reset       {}                                 -> 200 OK (required unless allow_missing_reset=True)

    Optional endpoints:
        POST <base>/sync        {}                                 -> 200 OK (404 ignored)
        POST <base>/overwrite   {"doc_id": "...", "text": "..."}   -> 200 OK (when enable_overwrite=True)
    """

    name = "http-generic"

    def __init__(
        self,
        base_url: str,
        *,
        allow_private_net: bool = False,
        auth_env: Optional[str] = None,
        enable_overwrite: bool = False,
        allow_missing_reset: bool = False,
        timeout_s: float = 30.0,
    ) -> None:
        self.base_url = validate_target_url(base_url, allow_private_net=allow_private_net)
        self.allow_private_net = bool(allow_private_net)
        self.auth_env = auth_env.strip() if auth_env else None
        self._enable_overwrite = bool(enable_overwrite)
        self.overwrite_supported = self._enable_overwrite
        self.allow_missing_reset = bool(allow_missing_reset)
        self._warned_missing_reset = False
        self.timeout_s = float(timeout_s)
        self._auth_token: Optional[str] = None
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

        if self.auth_env:
            token = os.environ.get(self.auth_env, "").strip()
            if not token:
                raise ValueError(
                    f"--auth-env {self.auth_env!r} is unset or empty in the environment."
                )
            self._auth_token = token

    def metadata(self) -> Dict[str, Any]:
        return {
            "target": self.name,
            "base_url": self.base_url,
            "allow_private_net": self.allow_private_net,
            "auth_header": f"Bearer (from env:{self.auth_env})" if self.auth_env else "none",
            "overwrite_enabled": self._enable_overwrite,
            "allow_missing_reset": self.allow_missing_reset,
            "timeout_s": self.timeout_s,
        }

    def _scrub_secret(self, text: str) -> str:
        if self._auth_token and self._auth_token in text:
            return text.replace(self._auth_token, "[REDACTED]")
        return text

    def _post(self, path: str, payload: Dict[str, Any], allow_404: bool = False) -> Dict[str, Any]:
        endpoint = f"{self.base_url}/{path.lstrip('/')}"
        headers = {"Content-Type": "application/json"}
        if self._auth_token:
            headers["Authorization"] = f"Bearer {self._auth_token}"

        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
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

    def reset(self) -> None:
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
