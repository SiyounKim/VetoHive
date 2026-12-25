"""Connectors: how the gateway executes an authorized tool call (credential brokering, ADR-0002).

The agent never holds the credentials of protected resources. A connector configuration
names a secret; the gateway decrypts it only at execution time and attaches it to the
outbound request. Protected services are reachable only from the gateway's network.

Outbound HTTP safety:

* Placeholders may only appear in the URL path; values are percent-encoded, and the few that would
  still change the path (nothing at all, ``.`` and ``..``) are refused, so arguments cannot change
  the host or reach another path (:func:`fill_url`).
* The request carries every argument of the call, in its path, its query or its body. An argument with
  no place there is refused and never left out: people approve a call by its arguments, and a limit that
  the resource does not hear of is no limit (:func:`unsendable_arguments`).
* Redirects are not followed, and responses are size-limited.
* ``timeout_seconds`` limits the whole call, from resolving the destination and the credential
  to the last byte of the answer. A resource that answers a byte at a time cannot hold a call
  longer, so a call without an outcome after that is not running any more (RR-25).
* Destinations are checked and pinned by :mod:`honeybee.egress`: private and loopback addresses
  only for allowlisted hosts, link-local/metadata never, and the connection is bound to the
  checked address (no DNS rebinding). Production deployments should still restrict gateway
  egress at the network layer as defence in depth.

The request is built in full first; its decision receipt is then signed over the origin, method,
request target and body bytes that are about to be sent, and over the user and the idempotency key
in its headers (``X-Honeybee-Receipt``), so a resource that verifies receipts accepts the request
only as the gateway sent it. A connector's own static headers can never replace the gateway's.

What the resource answered comes back as an :class:`Answer` with its HTTP status: a 2xx
answer means the resource performed the call, a 3xx or 4xx answer that it did not (RR-24). The
status decides even when the body cannot be read (malformed, too large, cut off): the answer
then has no payload, and says why. Everything else raises :class:`ConnectorError`, whose ``sent``
tells two very different failures apart (RR-25): the request never left (no such host, connection
refused, missing credential), so the resource did nothing; or it left, and a 5xx answer, a timeout
or a lost connection does not say what the resource did with it. Nor does the refusal of a receipt
that was already used (``X-Honeybee-Receipt-Error: receipt_replayed``): the gateway sends a request
once, so something in between delivered it twice, and the first delivery may have run. For the
second kind, a connector may say how to ask the resource (``outcome_lookup``,
:meth:`ConnectorRegistry.look_up`): a GET on the connector's own origin, with its credential and a
receipt of its own that authorizes nothing but the question. The question about a call's trusted
records (:meth:`ConnectorRegistry.ask`) is another such GET, before the decision.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import ssl
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import httpx

from honeybee.canonical import CanonicalizationError, parse_json_strict
from honeybee.egress import EgressError, EgressGuard, Resolver, pinned_http_client
from honeybee.security.receipts import CLOCK_TOLERANCE_SECONDS, RequestBinding

log = logging.getLogger("honeybee.connectors")

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_TIMEOUT_SECONDS = 60.0  # also the limit of HONEYBEE_CONNECTOR_TIMEOUT_SECONDS
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,63})\}")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
_FIELD_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
LOOKUP_PLACEHOLDERS = frozenset({"idempotency_key", "tool_call_id"})
LOOKUP_TIMEOUT_SECONDS = 10.0
_FORBIDDEN_STATIC_HEADERS = {"host", "authorization", "cookie", "content-length", "transfer-encoding"}
IDEMPOTENCY_HEADER = "Idempotency-Key"
RECEIPT_ERROR_HEADER = "X-Honeybee-Receipt-Error"  # why a resource refused a receipt, in its answer
RECEIPT_REPLAYED = "receipt_replayed"
# Visible ASCII goes into X-Honeybee-User as it is; anything else, and "%", percent-encoded as UTF-8.
_PLAIN_IN_HEADER = "".join(chr(c) for c in range(0x21, 0x7F) if chr(c) != "%")


class ConnectorConfigError(ValueError):
    pass


class ConnectorError(Exception):
    def __init__(self, code: str, detail: str = "", *, status: int | None = None, sent: bool = False):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.status = status  # the resource's HTTP status, when it answered (5xx)
        self.sent = sent  # the request may have reached the resource, so it may have run


@dataclass(frozen=True, slots=True)
class Answer:
    """A resource's answer to an executed call: its payload, and its HTTP status if it speaks HTTP."""

    payload: Any
    status: int | None = None
    unreadable: str | None = None  # why the body could not be read; the payload is then None
    is_json: bool = False  # the resource sent JSON; otherwise the payload only wraps its text

    @property
    def rejected(self) -> bool:
        """The resource answered without success (3xx or 4xx): it reports it did not perform the call."""
        return self.status is not None and not 200 <= self.status < 300

    @property
    def refused_authorization(self) -> bool:
        """401 or 403: the resource did not accept the gateway's credential, receipt or authority."""
        return self.status in (401, 403)


# Signs a call's decision receipt for the exact HTTP request about to be sent, valid for so many seconds.
SignReceipt = Callable[[RequestBinding, float], str]


@dataclass(frozen=True, slots=True)
class ExecutionContext:
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    tool_call_id: uuid.UUID
    tool_name: str
    user_subject: str | None
    # What the resource can recognise a repeated operation by; only for calls that can change something.
    idempotency_key: str | None = None
    sign_receipt: SignReceipt | None = None
    provenance: str | None = None  # the label a memory store keeps with what this call writes


@dataclass(slots=True)
class _Progress:
    sent: bool = False  # the request may have reached the resource
    status: int | None = None  # the resource's HTTP status, once it has answered


SecretResolver = Callable[[str], Awaitable[str]]
BuiltinHandler = Callable[[dict[str, Any], ExecutionContext], Awaitable[Any]]


def _reserved(header: str) -> bool:
    """Headers only the gateway sets: a connector configuration can neither add nor replace them."""
    name = header.lower()
    return name in _FORBIDDEN_STATIC_HEADERS or name.startswith("x-honeybee-")


def user_header(subject: str) -> str:
    """The delegated user as ``X-Honeybee-User`` carries it: a header holds only ASCII."""
    return quote(subject, safe=_PLAIN_IN_HEADER)


def subject_from_header(value: str) -> str:
    return unquote(value, errors="strict")


def unusable_in_url(template: str, args: Mapping[str, Any]) -> list[str]:
    """The arguments that cannot take the place of their placeholder. A value is percent-encoded, but
    an empty one, ``.`` and ``..`` would change the path all the same, and the request would go to
    an endpoint that the tool's definition does not name."""

    def usable(value: Any) -> bool:
        return isinstance(value, str | int | float) and str(value) not in ("", ".", "..")

    return sorted({name for name in _PLACEHOLDER.findall(template) if not usable(args.get(name))})


def _arguments_in_url(config: Mapping[str, Any]) -> set[str]:
    return {*_PLACEHOLDER.findall(str(config.get("url", ""))), *(config.get("query") or [])}


def _sends_body(config: Mapping[str, Any]) -> bool:
    """Whether the arguments that are not in the URL go into a JSON body: by default, except for GET and
    DELETE."""
    without = str(config.get("method", "POST")).upper() in ("GET", "DELETE")
    return bool(config.get("body", "none" if without else "arguments") == "arguments")


def unsendable_arguments(config: Mapping[str, Any], args: Mapping[str, Any]) -> dict[str, str]:
    """The arguments that the request of an HTTP connector would not carry as they are, and why."""
    if config.get("type") != "http":
        return {}
    unusable = unusable_in_url(str(config.get("url", "")), args)
    unusable += [name for name in config.get("query") or [] if isinstance(args.get(name), dict | list)]
    left_out = set() if _sends_body(config) else set(args) - _arguments_in_url(config)
    return dict.fromkeys(left_out, "is not sent by the tool's connector") | dict.fromkeys(
        unusable, "cannot be used in a URL"
    )


def fill_url(template: str, args: Mapping[str, Any]) -> str:
    """The URL with its placeholders filled in."""
    unusable = unusable_in_url(
        template, args
    )  # refused before the decision already (service.argument_errors)
    if unusable:
        raise ConnectorError("invalid_arguments", f"'{unusable[0]}' cannot be used in a URL")
    return _PLACEHOLDER.sub(lambda m: quote(str(args[m.group(1)]), safe=""), template)


def origin_of(url: str) -> str:
    """Scheme, host and port of a connector's URL, as a receipt names them (default port left out)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    host = f"[{host}]" if ":" in host else host
    default = {"http": 80, "https": 443}.get(parts.scheme)
    return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port not in (None, default) else "")


def check_auth(auth: Any, where: str) -> None:
    """How a request authenticates: with a connector secret that is named, never given."""
    auth = {"type": "none"} if auth is None else auth
    if not isinstance(auth, dict) or auth.get("type") not in ("none", "bearer", "header"):
        raise ConnectorConfigError(f"{where}.type must be none, bearer or header")
    if auth["type"] != "none" and not isinstance(auth.get("secret"), str):
        raise ConnectorConfigError(f"{where}.secret must name a connector secret")
    if auth["type"] == "header":
        name = str(auth.get("header", ""))
        if not _HEADER_NAME.fullmatch(name) or name.lower().startswith("x-honeybee-"):
            raise ConnectorConfigError(f"{where}.header must be a valid header name, and not X-Honeybee-*")


def _validate_lookup(lookup: Any, connector_url: str) -> None:
    if not isinstance(lookup, dict) or not set(lookup) <= {
        "url", "field", "executed", "not_executed", "not_found"
    }:  # fmt: skip
        raise ConnectorConfigError("outcome_lookup has url, field, executed, not_executed and not_found")
    url = lookup.get("url")
    if not isinstance(url, str) or len(url) > 2048:
        raise ConnectorConfigError("outcome_lookup.url is required")
    names = set(_PLACEHOLDER.findall(url))
    if not names or not names <= LOOKUP_PLACEHOLDERS:
        raise ConnectorConfigError(
            "outcome_lookup.url must name the call with {idempotency_key} or {tool_call_id}"
        )
    # The connector's credential goes along, so the question may only go where the calls go.
    fixed = _PLACEHOLDER.sub("x", url)
    if not fixed.startswith(("http://", "https://")) or origin_of(fixed) != origin_of(
        _PLACEHOLDER.sub("x", connector_url)
    ):
        raise ConnectorConfigError("outcome_lookup.url must have the connector's scheme, host and port")
    parts = urlsplit(fixed)
    if parts.username or parts.password or parts.fragment:
        raise ConnectorConfigError("outcome_lookup.url must be a plain URL")
    if not _FIELD_NAME.fullmatch(str(lookup.get("field", ""))):
        raise ConnectorConfigError("outcome_lookup.field must name a field of the answer")
    executed, not_executed = lookup.get("executed"), lookup.get("not_executed", [])
    for values in (executed, not_executed):
        if not isinstance(values, list) or not all(isinstance(v, str | bool) for v in values):
            raise ConnectorConfigError("outcome_lookup.executed and not_executed are lists of values")
    if not executed or set(executed) & set(not_executed):
        raise ConnectorConfigError("outcome_lookup.executed needs values, and not those of not_executed")
    if lookup.get("not_found", "unknown") not in ("unknown", "not_executed"):
        raise ConnectorConfigError("outcome_lookup.not_found must be unknown or not_executed")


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
    if config.get("body", "none") not in ("arguments", "none"):
        raise ConnectorConfigError("body must be arguments or none")
    left_out = set() if _sends_body(config) else schema_properties - _arguments_in_url(config)
    if left_out:
        raise ConnectorConfigError(
            f"argument '{min(left_out)}' would not be sent: name it in the URL's path or in query, "
            "or set body to arguments"
        )
    check_auth(config.get("auth") or None, "auth")
    idempotency_header = config.get("idempotency_header", IDEMPOTENCY_HEADER)
    if not isinstance(idempotency_header, str) or not _HEADER_NAME.fullmatch(idempotency_header):
        raise ConnectorConfigError("idempotency_header must be a valid header name")
    if _reserved(idempotency_header):
        raise ConnectorConfigError(f"idempotency_header {idempotency_header!r} is not allowed")
    for name in config.get("headers") or {}:
        if not _HEADER_NAME.fullmatch(name) or _reserved(name) or name.lower() == idempotency_header.lower():
            raise ConnectorConfigError(f"static header {name!r} is not allowed")
    timeout = config.get("timeout_seconds", 10)
    if not isinstance(timeout, int | float) or not 0 < timeout <= MAX_TIMEOUT_SECONDS:
        raise ConnectorConfigError(f"timeout_seconds must be in (0, {MAX_TIMEOUT_SECONDS:g}]")
    if config.get("outcome_lookup") is not None:
        _validate_lookup(config["outcome_lookup"], url)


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
        # A client passed in (tests, the evaluation's in-process transport) is used as given. It may
        # not report when a request leaves, so whatever is handed to it counts as sent.
        self._reports_sending = http_client is None
        self._client = http_client or pinned_http_client(ssl_context)
        self._egress = EgressGuard(private_host_allowlist=private_host_allowlist, resolver=resolver)
        self._timeout = default_timeout
        self.builtins: dict[str, BuiltinHandler] = dict(builtins or {})

    async def aclose(self) -> None:
        await self._client.aclose()

    async def execute(
        self, config: dict[str, Any], args: dict[str, Any], ctx: ExecutionContext, secrets: SecretResolver
    ) -> Answer:
        progress = _Progress()
        try:
            async with asyncio.timeout(float(config.get("timeout_seconds", self._timeout))):
                return await self._run(config, args, ctx, secrets, progress)
        except TimeoutError as exc:
            if progress.status is not None:  # it answered, then its body took too long
                return _unreadable("upstream_timeout", progress.status)
            raise ConnectorError("upstream_timeout", sent=progress.sent) from exc
        except ConnectorError:
            raise
        except Exception as exc:  # a failed secret lookup, a broken handler: the call still gets an outcome
            log.exception("connector of tool call %s failed", ctx.tool_call_id)
            raise ConnectorError("connector_error", type(exc).__name__, sent=progress.sent) from exc

    async def _run(
        self,
        config: dict[str, Any],
        args: dict[str, Any],
        ctx: ExecutionContext,
        secrets: SecretResolver,
        progress: _Progress,
    ) -> Answer:
        kind = config.get("type")
        if kind == "mock":
            progress.sent = True
            return Answer(await self._mock(config, args))
        if kind == "builtin":
            handler = self.builtins.get(str(config.get("handler")))
            if handler is None:
                raise ConnectorError("connector_unavailable", "unknown builtin handler")
            progress.sent = True
            return Answer(await handler(args, ctx))
        if kind == "http":
            return await self._http(config, args, ctx, secrets, progress)
        raise ConnectorError("connector_unavailable", "tool has no executable connector")

    async def _mock(self, config: dict[str, Any], args: dict[str, Any]) -> Any:
        delay = float(config.get("delay_seconds", 0))
        if delay:
            await asyncio.sleep(delay)
        if config.get("fail"):
            raise ConnectorError("upstream_error", "mock failure", sent=True)
        if config.get("echo"):
            return {"echo": args}
        return config.get("response", {"ok": True})

    async def _http(
        self,
        config: dict[str, Any],
        args: dict[str, Any],
        ctx: ExecutionContext,
        secrets: SecretResolver,
        progress: _Progress,
    ) -> Answer:
        # Refused before the decision already (service.argument_errors); checked again where it counts.
        for name, problem in sorted(unsendable_arguments(config, args).items()):
            raise ConnectorError("invalid_arguments", f"'{name}' {problem}")
        method = str(config.get("method", "POST")).upper()
        url = fill_url(str(config["url"]), args)
        params = {n: args[n] for n in config.get("query") or [] if n in args}
        body = None
        if _sends_body(config):
            in_url = _arguments_in_url(config)
            body = {k: v for k, v in args.items() if k not in in_url}
        timeout = float(config.get("timeout_seconds", self._timeout))
        return await self._send(config, method, url, params, body, timeout, ctx, secrets, progress)

    async def look_up(
        self, config: dict[str, Any], ctx: ExecutionContext, secrets: SecretResolver
    ) -> bool | None:
        """Ask the resource what became of the call ``ctx`` names: True when it performed it, False
        when it did not, None when its answer does not settle that. A read without side effects, so
        it may be repeated; raises :class:`ConnectorError` when the resource cannot be asked."""
        lookup = config["outcome_lookup"]
        names = {"tool_call_id": str(ctx.tool_call_id), "idempotency_key": ctx.idempotency_key or ""}
        url = _PLACEHOLDER.sub(lambda m: quote(names[m.group(1)], safe=""), str(lookup["url"]))
        progress = _Progress()
        try:
            async with asyncio.timeout(LOOKUP_TIMEOUT_SECONDS):
                answer = await self._send(
                    config, "GET", url, {}, None, LOOKUP_TIMEOUT_SECONDS, ctx, secrets, progress
                )
        except TimeoutError as exc:
            raise ConnectorError("upstream_timeout") from exc
        if answer.status == 404:
            return False if lookup.get("not_found") == "not_executed" else None
        if answer.rejected or answer.unreadable or not isinstance(answer.payload, dict):
            return None
        value = answer.payload.get(str(lookup["field"]))
        for finding, values in ((True, lookup["executed"]), (False, lookup.get("not_executed") or [])):
            if any(type(value) is type(known) and value == known for known in values):
                return finding
        return None

    async def ask(
        self,
        config: dict[str, Any],
        args: dict[str, Any],
        ctx: ExecutionContext,
        secrets: SecretResolver,
        seconds: float,
    ) -> Answer:
        """What the customer's records answer about a call (``facts`` of its tool): a GET without side
        effects, with the credential the tool names for it and never the connector's by itself, as the
        records may be another system. Raises :class:`ConnectorError` when there is no answer."""
        url = fill_url(str(config["url"]), args)
        question = {"auth": config.get("auth"), "forward_user": False}
        try:
            async with asyncio.timeout(seconds):
                return await self._send(question, "GET", url, {}, None, seconds, ctx, secrets, _Progress())
        except TimeoutError as exc:
            raise ConnectorError("upstream_timeout") from exc

    async def _send(
        self,
        config: dict[str, Any],
        method: str,
        url: str,
        params: dict[str, Any],
        body: dict[str, Any] | None,
        seconds: float,
        ctx: ExecutionContext,
        secrets: SecretResolver,
        progress: _Progress,
    ) -> Answer:
        try:
            target = await self._egress.pin(url)
        except EgressError as exc:
            raise ConnectorError(exc.code, exc.detail) from exc
        headers = {"User-Agent": "honeybee-gateway/1.0"}
        # Checked when the tool is registered; checked again for tools registered before that rule.
        headers |= {str(k): str(v) for k, v in (config.get("headers") or {}).items() if not _reserved(k)}
        headers["X-Honeybee-Tool-Call"] = str(ctx.tool_call_id)
        headers["X-Honeybee-Agent"] = str(ctx.agent_id)
        headers.update(target.headers())
        user = ctx.user_subject if config.get("forward_user", True) else None
        if user is not None:
            headers["X-Honeybee-User"] = user_header(user)
        if ctx.idempotency_key is not None:
            headers[str(config.get("idempotency_header", IDEMPOTENCY_HEADER))] = ctx.idempotency_key
        if ctx.provenance is not None:
            headers["X-Honeybee-Provenance"] = ctx.provenance
        auth = config.get("auth") or {"type": "none"}
        if auth.get("type") == "bearer":
            headers["Authorization"] = "Bearer " + await secrets(str(auth["secret"]))
        elif auth.get("type") == "header":
            headers[str(auth["header"])] = await secrets(str(auth["secret"]))

        async def trace(event: str, info: dict[str, Any]) -> None:
            if event.endswith(".send_request_headers.started"):  # connected; the request goes out now
                progress.sent = True

        try:
            request = self._client.build_request(
                method,
                target.url,
                params=params or None,
                json=body,
                headers=headers,
                timeout=seconds,  # of each step; the callers limit the whole exchange
                extensions={**target.extensions, "trace": trace},
            )
            if ctx.sign_receipt is not None:  # over the bytes that go on the wire, after encoding
                binding = RequestBinding(
                    method=request.method,
                    target=request.url.raw_path,
                    body=request.content,
                    origin=origin_of(url),
                    user=user,
                    idempotency_key=ctx.idempotency_key,
                )
                receipt = ctx.sign_receipt(binding, seconds + CLOCK_TOLERANCE_SECONDS)
                request.headers["X-Honeybee-Receipt"] = receipt
            progress.sent = not self._reports_sending
            response = await self._client.send(request, stream=True)
            status = progress.status = response.status_code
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
            if isinstance(exc, httpx.ConnectTimeout | httpx.PoolTimeout):
                progress.sent = False
            raise TimeoutError from exc  # of one step; execute() answers it like its own limit
        except httpx.HTTPError as exc:
            if progress.status is not None:  # it answered, then its body broke off
                return _unreadable("upstream_invalid_response", progress.status)
            if not progress.sent or isinstance(exc, httpx.ConnectError | httpx.UnsupportedProtocol):
                raise ConnectorError("upstream_unreachable", type(exc).__name__) from exc
            raise ConnectorError("upstream_connection_lost", type(exc).__name__, sent=True) from exc

        raw = b"".join(chunks)
        if status >= 500:
            raise ConnectorError("upstream_error", f"status {status}", status=status, sent=True)
        if response.headers.get(RECEIPT_ERROR_HEADER) == RECEIPT_REPLAYED:
            raise ConnectorError(
                "upstream_duplicate_delivery", "the request arrived twice", status=status, sent=True
            )
        if "json" not in content_type:
            return Answer(_as_text(raw), status)
        try:
            payload = parse_json_strict(raw, max_bytes=MAX_RESPONSE_BYTES, max_depth=64)
            return Answer(payload, status, is_json=True)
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
        raise ConnectorError("upstream_error", f"status {status}", status=status, sent=True)
    return Answer(None, status, unreadable=code)
