"""Outbound HTTP to administrator-configured destinations (connectors, webhooks).

Every destination is resolved once and checked: link-local addresses (cloud metadata),
multicast, reserved and unspecified addresses are always refused; private and loopback
addresses only for hosts the operator allowlisted. The connection is then pinned to the
address that was checked: the URL is rewritten to the IP literal, the original name goes into
the ``Host`` header and the TLS SNI/certificate check, so a second DNS answer cannot move the
request elsewhere (DNS rebinding).

Because a pinned URL names an address, a connection pool would key its connections by address
alone and reuse a connection whose certificate was checked for one name for any other name
that resolves to the same address (two services behind one load balancer or CDN, or a forged
DNS answer pointing at a server the gateway is already connected to): the second name's
certificate would never be checked. ``pinned_http_client`` therefore never reuses a connection:
every request is sent on a connection of its own, after a TLS handshake for its own name. That
costs a TCP and TLS handshake per call, and also keeps one call's connection state (a
response left over by a confused upstream, say) out of the next caller's call.

The allowlists are operator configuration (environment), never tenant configuration, so a
tenant administrator cannot point the platform at the operator's internal network.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str], Awaitable[list[str]]]

# No keep-alive (see the module docstring); HTTP/1.1 only, so no connection is shared either.
PINNED_LIMITS = httpx.Limits(max_connections=100, max_keepalive_connections=0)


def pinned_http_client(ssl_context: ssl.SSLContext | None = None) -> httpx.AsyncClient:
    """The client for pinned requests: no redirects, no proxy from the environment, no reuse.

    ``ssl_context`` defaults to httpx's (the public roots); see ``honeybee.tls``.
    """
    return httpx.AsyncClient(
        follow_redirects=False, trust_env=False, verify=ssl_context or True, limits=PINNED_LIMITS
    )


class EgressError(Exception):
    """A destination was refused or could not be resolved. ``code`` is safe to show."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def is_blocked_ip(ip: IPAddress) -> tuple[bool, bool]:
    """Return (always_blocked, non_public). Link-local covers cloud metadata (169.254.169.254)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_blocked_ip(ip.ipv4_mapped)
    if ip.is_loopback:  # asked first: Python counts ::1 among the reserved addresses too
        return False, True
    if ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True, True
    return False, not ip.is_global


@dataclass(frozen=True, slots=True)
class PinnedTarget:
    """A request target bound to one checked address."""

    url: str
    host_header: str | None = None
    extensions: dict[str, Any] = field(default_factory=dict)

    def headers(self) -> dict[str, str]:
        return {"Host": self.host_header} if self.host_header else {}


async def system_resolver(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


class EgressGuard:
    def __init__(
        self, *, private_host_allowlist: frozenset[str] = frozenset(), resolver: Resolver | None = None
    ):
        self._allow_private = {h.lower().rstrip(".") for h in private_host_allowlist}
        self._resolve = resolver or system_resolver

    async def check(self, host: str) -> IPAddress:
        """Resolve once, refuse non-public answers, return the address to connect to."""
        host = host.lower().rstrip(".")
        try:
            addresses: list[IPAddress] = [ipaddress.ip_address(host.strip("[]"))]
        except ValueError:
            try:
                addresses = [ipaddress.ip_address(a) for a in await self._resolve(host)]
            except (OSError, ValueError) as exc:
                raise EgressError("upstream_unreachable", "name resolution failed") from exc
        if not addresses:
            raise EgressError("upstream_unreachable", "name resolution failed")
        for ip in addresses:  # every answer must be acceptable, not just the first
            always, private = is_blocked_ip(ip)
            if always or (private and host not in self._allow_private):
                raise EgressError("destination_not_allowed", f"{host} resolves to a non-public address")
        return addresses[0]

    async def pin(self, url: str) -> PinnedTarget:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise EgressError("destination_not_allowed", "only absolute http(s) URLs are allowed")
        hostname = parts.hostname
        pinned = await self.check(hostname)
        if pinned.compressed == hostname.strip("[]"):  # already an IP literal
            return PinnedTarget(url)
        ip_host = f"[{pinned.compressed}]" if pinned.version == 6 else pinned.compressed
        port = f":{parts.port}" if parts.port else ""
        target = urlunsplit((parts.scheme, ip_host + port, parts.path, parts.query, parts.fragment))
        extensions = (
            {"sni_hostname": hostname} if parts.scheme == "https" else {}
        )  # TLS still checks the name
        return PinnedTarget(target, hostname + port, extensions)
