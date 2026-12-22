"""Connectors: how the gateway executes an authorized tool call (credential brokering, ADR-0002).

The agent never holds the credentials of protected resources. A connector configuration
names a secret; the gateway decrypts it only at execution time and attaches it to the
outbound request. Protected services are reachable only from the gateway's network.

Outbound HTTP safety:

* Placeholders may only appear in the URL path; values are percent-encoded, so arguments
  cannot change the host or inject path segments.
* Redirects are not followed; responses are size-limited; timeouts are enforced.
* Destinations are checked and pinned by :mod:`honeybee.egress`: private and loopback addresses
  only for allowlisted hosts, link-local/metadata never, and the connection is bound to the
  checked address (no DNS rebinding). Production deployments should still restrict gateway
  egress at the network layer as defence in depth.

The request is built in full first; its decision receipt is then signed over the method,
request target and body bytes that are about to be sent (``X-Honeybee-Receipt``), so a
resource that verifies receipts accepts the request only as the gateway sent it.

What the resource answered comes back as an :class:`Answer` with its HTTP status: a 2xx
answer means the resource performed the call, a 3xx or 4xx answer that it did not (RR-24). The
status decides even when the body cannot be read (malformed, too large, cut off): the answer
then has no payload, and says why. A 5xx answer, a timeout before any answer, or an
unreachable resource raise :class:`ConnectorError`.
"""

from __future__ import annotations

import asyncio
import json
import re
import ssl
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from honeybee.canonical import CanonicalizationError, parse_json_strict
from honeybee.egress import EgressError, EgressGuard, Resolver, pinned_http_client
from honeybee.security.receipts import RequestBinding

MAX_RESPONSE_BYTES = 1024 * 1024
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,63})\}")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
_FORBIDDEN_STATIC_HEADERS = {"host", "authorization", "cookie", "content-length", "transfer-encoding"}


class ConnectorConfigError(ValueError):
    pass


class ConnectorError(Exception):
    def __init__(self, code: str, detail: str = "", *, status: int | None = None):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.status = status  # the resource's HTTP status, when it answered (5xx)


@dataclass(frozen=True, slots=True)
class Answer:
    """A resource's answer to an executed call: its payload, and its HTTP status if it speaks HTTP."""

    payload: Any
    status: int | None = None
    unreadable: str | None = None  # why the body could not be read; the payload is then None

    @property
    def rejected(self) -> bool:
        """The resource answered without success (3xx or 4xx): it reports it did not perform the call."""
        return self.status is not None and not 200 <= self.status < 300

    @property
    def refused_authorization(self) -> bool:
        """401 or 403: the resource did not accept the gateway's credential, receipt or authority."""
        return self.status in (401, 403)


@dataclass(frozen=True, slots=True)
class ExecutionContext:
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    tool_call_id: uuid.UUID
    tool_name: str
    user_subject: str | None
    # Signs this call's decision receipt for the exact HTTP request about to be sent.
    sign_receipt: Callable[[RequestBinding], str] | None = None


SecretResolver = Callable[[str], Awaitable[str]]
BuiltinHandler = Callable[[dict[str, Any], ExecutionContext], Awaitable[Any]]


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
        resolver: Resolver | None = None,
        ssl_context: ssl.SSLContext | None = None,  # default: httpx's (public roots); see honeybee.tls
    ):
        # A client passed in (tests, the evaluation's in-process transport) is used as given.
        self._client = http_client or pinned_http_client(ssl_context)
        self._egress = EgressGuard(private_host_allowlist=private_host_allowlist, resolver=resolver)
        self._timeout = default_timeout
        self.builtins: dict[str, BuiltinHandler] = dict(builtins or {})

    async def aclose(self) -> None:
        await self._client.aclose()

    async def execute(
        self, config: dict[str, Any], args: dict[str, Any], ctx: ExecutionContext, secrets: SecretResolver
    ) -> Answer:
        kind = config.get("type")
        if kind == "mock":
            return Answer(await self._mock(config, args))
        if kind == "builtin":
            handler = self.builtins.get(str(config.get("handler")))
            if handler is None:
                raise ConnectorError("connector_unavailable", "unknown builtin handler")
            return Answer(await handler(args, ctx))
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

    async def _http(
        self, config: dict[str, Any], args: dict[str, Any], ctx: ExecutionContext, secrets: SecretResolver
    ) -> Answer:
        method = str(config.get("method", "POST")).upper()
        used: set[str] = set()

        def fill(m: re.Match[str]) -> str:
            used.add(m.group(1))
            value = args.get(m.group(1))
            if value is None or isinstance(value, dict | list):
                raise ConnectorError("invalid_arguments", f"'{m.group(1)}' cannot be used in a URL")
            return quote(str(value), safe="")

        url = _PLACEHOLDER.sub(fill, str(config["url"]))
        try:
            target = await self._egress.pin(url)
        except EgressError as exc:
            raise ConnectorError(exc.code, exc.detail) from exc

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
        headers.update(target.headers())
        if ctx.user_subject and config.get("forward_user", True):
            headers["X-Honeybee-User"] = ctx.user_subject
        auth = config.get("auth") or {"type": "none"}
        if auth.get("type") == "bearer":
            headers["Authorization"] = "Bearer " + await secrets(str(auth["secret"]))
        elif auth.get("type") == "header":
            headers[str(auth["header"])] = await secrets(str(auth["secret"]))

        timeout = float(config.get("timeout_seconds", self._timeout))
        status: int | None = None  # set once the resource has answered
        try:
            request = self._client.build_request(
                method,
                target.url,
                params=params or None,
                json=body,
                headers=headers,
                timeout=timeout,
                extensions=target.extensions or None,
            )
            if ctx.sign_receipt is not None:  # over the bytes that go on the wire, after encoding
                binding = RequestBinding(request.method, request.url.raw_path, request.content)
                request.headers["X-Honeybee-Receipt"] = ctx.sign_receipt(binding)
            response = await self._client.send(request, stream=True)
            status = response.status_code
            content_type = response.headers.get("content-type", "")
            try:
                chunks: list[bytes] = []
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        return _unreadable("upstream_response_too_large", status)
                    chunks.append(chunk)
            finally:
                await response.aclose()
        except httpx.TimeoutException as exc:
            if status is not None:  # it answered, then its body stalled
                return _unreadable("upstream_timeout", status)
            raise ConnectorError("upstream_timeout") from exc
        except httpx.HTTPError as exc:
            if status is not None:  # it answered, then its body broke off
                return _unreadable("upstream_invalid_response", status)
            raise ConnectorError("upstream_unreachable", type(exc).__name__) from exc

        raw = b"".join(chunks)
        if status >= 500:
            raise ConnectorError("upstream_error", f"status {status}", status=status)
        if "json" not in content_type:
            return Answer(_as_text(raw), status)
        try:
            return Answer(parse_json_strict(raw, max_bytes=MAX_RESPONSE_BYTES, max_depth=64), status)
        except CanonicalizationError:
            if 200 <= status < 300:  # it performed the call, but its answer cannot be read
                return _unreadable("upstream_invalid_response", status)
            return Answer(_as_text(raw), status)  # a refusal: its status says what matters


def _as_text(raw: bytes) -> dict[str, str]:
    return {"text": raw.decode("utf-8", errors="replace")[:100_000]}


def _unreadable(code: str, status: int) -> Answer:
    """The resource answered ``status``, but its body cannot be read. Below 500 the status still
    says whether it performed the call; a 5xx is a failure whatever its body."""
    if status >= 500:
        raise ConnectorError("upstream_error", f"status {status}", status=status)
    return Answer(None, status, unreadable=code)
