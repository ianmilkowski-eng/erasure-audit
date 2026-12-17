# SPDX-License-Identifier: MIT
"""DNS-verified loopback and opt-in private-network URL validation."""

from __future__ import annotations

import ipaddress
import socket
from typing import Callable, List, Sequence, Tuple
from urllib.parse import urlparse


ALLOWED_SCHEMES = frozenset({"http", "https"})

# Strict RFC1918 + Tailscale/CGNAT + IPv6 ULA private ranges (NO link-local 169.254/16 or fe80::/10)
PRIVATE_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)

# Explicitly blocked cloud metadata / link-local / unspecified ranges
BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
)


class NetworkPolicyError(ValueError):
    """Raised when a target URL violates loopback or private-network SSRF policy."""


def _is_ip_allowed(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allow_private_net: bool,
) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj.is_multicast or ip_obj.is_unspecified:
        return False

    for blocked in BLOCKED_NETWORKS:
        if ip_obj.version == blocked.version and ip_obj in blocked:
            return False

    if not allow_private_net:
        return ip_obj.is_loopback

    for allowed in PRIVATE_NETWORKS:
        if ip_obj.version == allowed.version and ip_obj in allowed:
            return True
    return False


def _default_resolver(host: str, port: int) -> List[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: List[str] = []
    for _fam, _type, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def validate_target_url(
    url: str,
    allow_private_net: bool = False,
    resolver: Callable[[str, int], Sequence[str]] | None = None,
) -> str:
    """Validate *url* against loopback-only (default) or private-net allowlists.

    Every resolved IP from `socket.getaddrinfo()` must satisfy the active CIDR
    allowlist. Link-local (`169.254.0.0/16`, `fe80::/10`) and all public IPs
    are always rejected to prevent SSRF and accidental data exfiltration.
    """
    if not isinstance(url, str) or not url.strip():
        raise NetworkPolicyError("Target URL must be a non-empty string.")

    cleaned = url.strip()
    # Endpoint paths are appended to this URL and it appears in reports.
    if "?" in cleaned or "#" in cleaned:
        raise NetworkPolicyError(
            "Use a base URL without a query or fragment. Use --auth-env for authentication."
        )
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise NetworkPolicyError(
            f"Unsupported URL scheme {parsed.scheme!r}; only http:// and https:// are allowed."
        )

    if parsed.username is not None or parsed.password is not None:
        raise NetworkPolicyError(
            "Embedded URL credentials (user:pass@host) are forbidden; use --auth-env instead."
        )

    host = parsed.hostname
    if not host:
        raise NetworkPolicyError(f"Target URL {cleaned!r} is missing a hostname.")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    host_clean = host.lower().rstrip(".")

    # Direct IP literal check first
    try:
        ip_literal = ipaddress.ip_address(host_clean)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if not _is_ip_allowed(ip_literal, allow_private_net=allow_private_net):
            scope = "loopback/RFC1918/Tailscale/ULA" if allow_private_net else "loopback (127.0.0.1 / ::1)"
            raise NetworkPolicyError(
                f"Refusing IP {host!r}; allowed scope is {scope} (link-local 169.254/16 and public IPs are blocked)."
            )
        return cleaned.rstrip("/")

    # Hostname path: resolve via DNS and verify EVERY returned address
    if not allow_private_net and host_clean != "localhost":
        raise NetworkPolicyError(
            f"Refusing non-loopback host {host!r}. Pass --allow-private-net for Docker/LAN/Tailscale hosts."
        )

    resolve_fn = resolver or _default_resolver
    try:
        resolved_ips = list(resolve_fn(host_clean, port))
    except OSError as exc:
        raise NetworkPolicyError(f"DNS resolution failed for host {host!r}: {exc}") from exc

    if not resolved_ips:
        raise NetworkPolicyError(f"DNS returned zero addresses for host {host!r}.")

    for ip_str in resolved_ips:
        ip_obj = ipaddress.ip_address(ip_str)
        if not _is_ip_allowed(ip_obj, allow_private_net=allow_private_net):
            scope = "loopback/RFC1918/Tailscale/ULA" if allow_private_net else "loopback"
            raise NetworkPolicyError(
                f"Host {host!r} resolved to disallowed IP {ip_str!r} (allowed scope: {scope})."
            )

    return cleaned.rstrip("/")
