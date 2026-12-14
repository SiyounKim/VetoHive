"""Connectors: how the gateway executes an authorized tool call (credential brokering, ADR-0002).

The agent never holds the credentials of protected resources. A connector configuration
names a secret; the gateway decrypts it only at execution time and attaches it to the
outbound request. Protected services are reachable only from the gateway's network.

Outbound HTTP safety:

* Placeholders may only appear in the URL path; values are percent-encoded, so arguments
  cannot change the host or inject path segments.
* Redirects are not followed; responses are size-limited; timeouts are enforced.
* Destinations resolving to private, loopback or link-local addresses are refused unless the
  host is explicitly allowlisted (self-hosted deployments with internal services). Cloud
  metadata addresses are always refused.
* The connection is pinned to the address that was checked (the URL is rewritten to the IP,
  with the original ``Host`` header and TLS SNI/certificate name), so a second DNS answer
  cannot redirect the request (DNS rebinding). Production deployments should still restrict
  gateway egress at the network layer as defence in depth.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from honeybee.canonical import CanonicalizationError, parse_json_strict

MAX_RESPONSE_BYTES = 1024 * 1024
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,63})\}")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
_FORBIDDEN_STATIC_HEADERS = {"host", "authorization", "cookie", "content-length", "transfer-encoding"}


class ConnectorConfigError(ValueError):
    pass


class ConnectorError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class ExecutionContext:
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    tool_call_id: uuid.UUID
    tool_name: str
    user_subject: str | None
    receipt: str | None = None


SecretResolver = Callable[[str], Awaitable[str]]
BuiltinHandler = Callable[[dict[str, Any], ExecutionContext], Awaitable[Any]]


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, bool]:
    """Return (always_blocked, non_public). Link-local covers cloud metadata (169.254.169.254)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_blocked_ip(ip.ipv4_mapped)
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return True, True
    return False, not ip.is_global


def validate_connector(config: dict[str, Any], schema_properties: set[str]) -> None:
    kind = config.get("type")
    if kind in (None, "none"):
        return
    if kind == "mock":
        if "response" in config:
            try:
                json.dumps(config["response"])
            except (TypeError, ValueError) as exc:
                raise ConnectorConfigError("mock response must be JSON") from exc
        return
    if kind == "builtin":
        if not isinstance(config.get("handler"), str):
            raise ConnectorConfigError("builtin connector needs a handler name")
        return
    if kind != "http":
        raise ConnectorConfigError(f"unknown connector type {kind!r}")
    method = str(config.get("method", "POST")).upper()
    if method not in _METHODS:
        raise ConnectorConfigError("unsupported HTTP method")
    url = config.get("url")
    if not isinstance(url, str) or len(url) > 2048:
        raise ConnectorConfigError("url is required")
    probe = urlsplit(_PLACEHOLDER.sub("x", url))
    if probe.scheme not in ("http", "https") or not probe.hostname:
        raise ConnectorConfigError("url must be an absolute http(s) URL")
    host_part = url.split("://", 1)[1].split("/", 1)[0]
    if "{" in host_part or "}" in host_part:
        raise ConnectorConfigError("placeholders are only allowed in the URL path")
    if probe.username or probe.password:
        raise ConnectorConfigError("credentials in URLs are not allowed; use a connector secret")
    for name in _PLACEHOLDER.findall(url):
        if name not in schema_properties:
            raise ConnectorConfigError(f"url placeholder '{name}' is not a declared argument")
    for name in config.get("query", []) or []:
        if name not in schema_properties:
            raise ConnectorConfigError(f"query argument '{name}' is not declared")
    auth = config.get("auth") or {"type": "none"}
    if auth.get("type") not in ("none", "bearer", "header"):
        raise ConnectorConfigError("auth.type must be none, bearer or header")
    if auth.get("type") != "none" and not isinstance(auth.get("secret"), str):
        raise ConnectorConfigError("auth.secret must name a connector secret")
    if auth.get("type") == "header" and not _HEADER_NAME.fullmatch(str(auth.get("header", ""))):
        raise ConnectorConfigError("auth.header must be a valid header name")
    for name in config.get("headers") or {}:
        if not _HEADER_NAME.fullmatch(name) or name.lower() in _FORBIDDEN_STATIC_HEADERS:
            raise ConnectorConfigError(f"static header {name!r} is not allowed")
    timeout = config.get("timeout_seconds", 10)
    if not isinstance(timeout, int | float) or not 0 < timeout <= 60:
        raise ConnectorConfigError("timeout_seconds must be in (0, 60]")


def public_connector_view(config: dict[str, Any]) -> dict[str, Any]:
    """Connector configuration as shown in the admin API (contains secret *names* only)."""
    return {k: v for k, v in config.items() if k != "response"} | (
        {"response": "<configured>"} if "response" in config else {}
    )


class ConnectorRegistry:
    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        private_host_allowlist: frozenset[str] = frozenset(),
        default_timeout: float = 10.0,
        builtins: dict[str, BuiltinHandler] | None = None,
        resolver: Callable[[str], Awaitable[list[str]]] | None = None,
    ):
        self._client = http_client or httpx.AsyncClient(follow_redirects=False, trust_env=False)
        self._allow_private = {h.lower() for h in private_host_allowlist}
        self._timeout = default_timeout
        self.builtins: dict[str, BuiltinHandler] = dict(builtins or {})
        self._resolve = resolver or _resolve_host

    async def aclose(self) -> None:
        await self._client.aclose()

    async def execute(
        self, config: dict[str, Any], args: dict[str, Any], ctx: ExecutionContext, secrets: SecretResolver
    ) -> Any:
        kind = config.get("type")
        if kind == "mock":
            return await self._mock(config, args)
        if kind == "builtin":
            handler = self.builtins.get(str(config.get("handler")))
            if handler is None:
                raise ConnectorError("connector_unavailable", "unknown builtin handler")
            return await handler(args, ctx)
        if kind == "http":
            return await self._http(config, args, ctx, secrets)
        raise ConnectorError("connector_unavailable", "tool has no executable connector")

    async def _mock(self, config: dict[str, Any], args: dict[str, Any]) -> Any:
        delay = float(config.get("delay_seconds", 0))
        if delay:
            await asyncio.sleep(delay)
        if config.get("fail"):
            raise ConnectorError("upstream_error", "mock failure")
        if config.get("echo"):
            return {"echo": args}
        return config.get("response", {"ok": True})

    async def _check_destination(self, host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
        """Resolve once, refuse non-public answers, return the address to connect to."""
        host = host.lower().rstrip(".")
        try:
            literal = ipaddress.ip_address(host.strip("[]"))
            addresses = [literal]
        except ValueError:
            try:
                addresses = [ipaddress.ip_address(a) for a in await self._resolve(host)]
            except (OSError, ValueError) as exc:
                raise ConnectorError("upstream_unreachable", "name resolution failed") from exc
        if not addresses:
            raise ConnectorError("upstream_unreachable", "name resolution failed")
        for ip in addresses:
            always, private = _is_blocked_ip(ip)
            if always or (private and host not in self._allow_private):
                raise ConnectorError("destination_not_allowed", f"{host} resolves to a non-public address")
        return addresses[0]

    async def _http(
        self, config: dict[str, Any], args: dict[str, Any], ctx: ExecutionContext, secrets: SecretResolver
    ) -> Any:
        method = str(config.get("method", "POST")).upper()
        used: set[str] = set()

        def fill(m: re.Match[str]) -> str:
            used.add(m.group(1))
            value = args.get(m.group(1))
            if value is None or isinstance(value, dict | list):
                raise ConnectorError("invalid_arguments", f"'{m.group(1)}' cannot be used in a URL")
            return quote(str(value), safe="")

        url = _PLACEHOLDER.sub(fill, str(config["url"]))
        parts = urlsplit(url)
        hostname = parts.hostname or ""
        pinned = await self._check_destination(hostname)
        extensions: dict[str, Any] = {}
        host_header: str | None = None
        if pinned.compressed != hostname.strip("[]"):  # a name, not an IP literal: pin the address
            ip_host = f"[{pinned.compressed}]" if pinned.version == 6 else pinned.compressed
            netloc = ip_host + (f":{parts.port}" if parts.port else "")
            host_header = hostname + (f":{parts.port}" if parts.port else "")
            url = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
            if parts.scheme == "https":
                extensions["sni_hostname"] = hostname  # TLS still verifies the certificate name

        query_names = list(config.get("query", []) or [])
        params = {n: args[n] for n in query_names if n in args and not isinstance(args[n], dict | list)}
        used |= set(query_names)
        body_mode = config.get("body", "none" if method in ("GET", "DELETE") else "arguments")
        body = None
        if body_mode == "arguments":
            body = {k: v for k, v in args.items() if k not in used}

        headers = {
            "X-Honeybee-Tool-Call": str(ctx.tool_call_id),
            "X-Honeybee-Agent": str(ctx.agent_id),
            "User-Agent": "honeybee-gateway/1.0",
            **{str(k): str(v) for k, v in (config.get("headers") or {}).items()},
        }
        if host_header:
            headers["Host"] = host_header
        if ctx.receipt:
            headers["X-Honeybee-Receipt"] = ctx.receipt
        if ctx.user_subject and config.get("forward_user", True):
            headers["X-Honeybee-User"] = ctx.user_subject
        auth = config.get("auth") or {"type": "none"}
        if auth.get("type") == "bearer":
            headers["Authorization"] = "Bearer " + await secrets(str(auth["secret"]))
        elif auth.get("type") == "header":
            headers[str(auth["header"])] = await secrets(str(auth["secret"]))

        timeout = float(config.get("timeout_seconds", self._timeout))
        try:
            async with self._client.stream(
                method,
                url,
                params=params or None,
                json=body,
                headers=headers,
                timeout=timeout,
                extensions=extensions or None,
            ) as response:
                chunks: list[bytes] = []
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        raise ConnectorError("upstream_response_too_large")
                    chunks.append(chunk)
                status = response.status_code
                content_type = response.headers.get("content-type", "")
        except httpx.TimeoutException as exc:
            raise ConnectorError("upstream_timeout") from exc
        except httpx.HTTPError as exc:
            raise ConnectorError("upstream_unreachable", type(exc).__name__) from exc

        raw = b"".join(chunks)
        if status >= 500:
            raise ConnectorError("upstream_error", f"status {status}")
        payload: Any
        if "json" in content_type:
            try:
                payload = parse_json_strict(raw, max_bytes=MAX_RESPONSE_BYTES, max_depth=64)
            except CanonicalizationError as exc:
                raise ConnectorError("upstream_invalid_response", exc.code) from exc
        else:
            payload = {"text": raw.decode("utf-8", errors="replace")[:100_000]}
        if status >= 400:
            return {"error": {"status": status, "body": payload}}
        return payload


async def _resolve_host(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})
