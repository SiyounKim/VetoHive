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

**Another company's API** (``third_party``, always so for the hosts that :mod:`honeybee.records` knows)
gets the request that its documentation describes and nothing of ours: no receipt and none of the
``X-Honeybee-*`` headers, which name the tenant, the agent and the user. It cannot check a receipt, so it
does not know what was decided. What protects the operation there is the provider's own limits, the
idempotency key, and that nobody else has the credential.

Nor does its status alone say that an operation is off. Stripe answers with an error when a rule of the
company's own puts a refund before a person there, and makes the refund when they approve it. Such an
answer (:func:`honeybee.records.left_open`), and a refusal that cannot be read, leave the outcome open.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import ssl
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import httpx

from honeybee.canonical import CanonicalizationError, parse_json_strict
from honeybee.egress import EgressError, EgressGuard, Resolver, pinned_http_client
from honeybee.records import (
    HELD_BACK,
    NONCE_HEADER,
    UNDER_WAY,
    RecordRequest,
    acting_problem,
    is_provider_host,
    left_open,
    value_at,
)
from honeybee.security.receipts import CLOCK_TOLERANCE_SECONDS, RequestBinding

log = logging.getLogger("honeybee.connectors")

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_TIMEOUT_SECONDS = 60.0  # also the limit of HONEYBEE_CONNECTOR_TIMEOUT_SECONDS
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,63})\}")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
_FIELD_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_FIELD_PATH = re.compile(r"[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,3}")
_PARAMETER = re.compile(r"[A-Za-z0-9_-]{1,64}(\[[A-Za-z0-9_-]{1,64}\])?")
CALL_PLACEHOLDERS = frozenset({"idempotency_key", "tool_call_id"})  # they name one call
LOOKUP_PLACEHOLDERS = CALL_PLACEHOLDERS | {"decided_at"}
MAX_CONSTANTS = 20
LOOKUP_TIMEOUT_SECONDS = 10.0
_FORBIDDEN_STATIC_HEADERS = {"host", "authorization", "cookie", "content-length", "transfer-encoding"}
IDEMPOTENCY_HEADER = "Idempotency-Key"
RECEIPT_ERROR_HEADER = "X-Honeybee-Receipt-Error"  # why a resource refused a receipt, in its answer
RECEIPT_REPLAYED = "receipt_replayed"
_STILL_OPEN = {HELD_BACK: "somebody there has to approve it first", UNDER_WAY: "the request arrived twice"}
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
    # When the answer was made, as far as its headers say: ``Date``, and ``Age`` when a cache kept it.
    date: str | None = None
    age: str | None = None
    number: str | None = None  # its provider's own number for it (RecordRequest.numbered_by)

    @property
    def kept_by_a_cache(self) -> bool:
        """By its own word it is a copy of an earlier answer. A cache that has asked the system itself says 0,
        or nothing (RFC 9111, 5.1)."""
        return self.age is not None and self.age.strip() != "0"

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
    # Not sent any more after this (time.monotonic()): what it rests on was confirmed too long ago.
    send_before: float | None = None
    decided_at: int | None = None  # of an earlier call that is looked up, in seconds since 1970


@dataclass(slots=True)
class _Progress:
    sent: bool = False  # the request may have reached the resource
    status: int | None = None  # the resource's HTTP status, once it has answered


# The connector secret of this name, for a request to this host. Raises ConnectorError when there is
# none, or when it is not meant for that host.
SecretResolver = Callable[[str, str], Awaitable[str]]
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


def _body_kind(config: Mapping[str, Any]) -> str:
    """Where the arguments go that are not in the URL: into a JSON object (``arguments``, the default
    except for GET and DELETE), into a ``form``, or nowhere."""
    without = str(config.get("method", "POST")).upper() in ("GET", "DELETE")
    return str(config.get("body", "none" if without else "arguments"))


def _sends_body(config: Mapping[str, Any]) -> bool:
    return _body_kind(config) != "none"


def _form(config: Mapping[str, Any], args: Mapping[str, Any], ctx: ExecutionContext) -> dict[str, str]:
    """The fields of a form, by the names that the resource gives them, with the connector's constants."""
    names, in_url = config.get("names") or {}, _arguments_in_url(config)
    fields = {
        str(names.get(name, name)): str(value).lower() if isinstance(value, bool) else str(value)
        for name, value in args.items()
        if name not in in_url
    }
    ours = {"tool_call_id": str(ctx.tool_call_id), "idempotency_key": ctx.idempotency_key or ""}
    constants = config.get("constants") or {}
    return fields | {k: _PLACEHOLDER.sub(lambda m: ours[m.group(1)], v) for k, v in constants.items()}


def unsendable_arguments(config: Mapping[str, Any], args: Mapping[str, Any]) -> dict[str, str]:
    """The arguments that the request of an HTTP connector would not carry as they are, and why."""
    if config.get("type") != "http":
        return {}
    unusable = unusable_in_url(str(config.get("url", "")), args)
    unusable += [name for name in config.get("query") or [] if isinstance(args.get(name), dict | list)]
    beside_url = set(args) - _arguments_in_url(config)
    left_out = set() if _sends_body(config) else beside_url
    nested = {name for name in beside_url if not isinstance(args[name], str | int | float)}
    return (
        dict.fromkeys(left_out, "is not sent by the tool's connector")
        | dict.fromkeys(nested if _body_kind(config) == "form" else (), "cannot be sent in a form")
        | dict.fromkeys(unusable, "cannot be used in a URL")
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
    known = {"url", "field", "executed", "not_executed", "not_found", "list", "match", "more"}
    if not isinstance(lookup, dict) or not set(lookup) <= known:
        raise ConnectorConfigError(
            "outcome_lookup has url, field, executed, not_executed and not_found, and for a list of "
            "operations list, match and more"
        )
    url = lookup.get("url")
    if not isinstance(url, str) or len(url) > 2048:
        raise ConnectorConfigError("outcome_lookup.url is required")
    # A list of operations is asked for as a whole: ``match`` then finds the call in it.
    match = lookup.get("match", {})
    if ("list" in lookup) != bool(match) or ("more" in lookup and "list" not in lookup):
        raise ConnectorConfigError("outcome_lookup.list and match belong together, and more to them")
    if not isinstance(match, dict) or not all(isinstance(text, str) for text in match.values()):
        raise ConnectorConfigError("outcome_lookup.match names fields and what they have to say")
    for path in (*match, *(lookup[name] for name in ("list", "more") if name in lookup)):
        if not _FIELD_PATH.fullmatch(str(path)):
            raise ConnectorConfigError(
                "outcome_lookup: list, match and more take paths such as metadata.call"
            )
    names = set(_PLACEHOLDER.findall(url))
    # What the call is recognized by: its place in the URL, or in the entry of the list.
    named = {name for text in match.values() for name in _PLACEHOLDER.findall(text)} if match else names
    if not names | named <= LOOKUP_PLACEHOLDERS or not named & CALL_PLACEHOLDERS:
        raise ConnectorConfigError(
            f"outcome_lookup.{'match' if match else 'url'} must name the call with {{idempotency_key}} or "
            "{tool_call_id}"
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
    if config.get("body", "none") not in ("arguments", "form", "none"):
        raise ConnectorConfigError("body must be arguments, form or none")
    _validate_form(config, schema_properties - _arguments_in_url(config))
    if not isinstance(config.get("third_party", False), bool):
        raise ConnectorConfigError("third_party must be true or false")
    if is_provider_host(probe.hostname) and config.get("third_party") is not True:
        raise ConnectorConfigError(f"{probe.hostname} belongs to another company: set third_party to true")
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


def _validate_form(config: Mapping[str, Any], sent: set[str]) -> None:
    """``names``: what the resource calls the arguments. ``constants``: what goes along with every call."""
    names, constants = config.get("names") or {}, config.get("constants") or {}
    if (names or constants) and _body_kind(config) != "form":
        raise ConnectorConfigError("names and constants belong to body form")
    if not isinstance(names, dict) or not isinstance(constants, dict) or len(constants) > MAX_CONSTANTS:
        raise ConnectorConfigError(f"names and constants are objects, with at most {MAX_CONSTANTS} constants")
    if not set(names) <= sent:
        raise ConnectorConfigError(f"names: '{min(set(names) - sent)}' is no argument that the form sends")
    fields = [*(names.get(name, name) for name in sent), *constants]
    if not all(isinstance(f, str) and _PARAMETER.fullmatch(f) for f in (*names.values(), *constants)):
        raise ConnectorConfigError("names and constants take field names such as amount or metadata[ticket]")
    if (names or constants) and len(fields) != len(set(fields)):
        raise ConnectorConfigError("two arguments or constants have the same field of the form")
    for name, value in constants.items():
        if not isinstance(value, str) or len(value) > 500:
            raise ConnectorConfigError(f"constants.{name} must be a text")
        if not set(_PLACEHOLDER.findall(value)) <= CALL_PLACEHOLDERS:
            raise ConnectorConfigError(f"constants.{name} can name the call only: {{tool_call_id}}")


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
                answer = await self._run(config, args, ctx, secrets, progress)
        except TimeoutError as exc:
            if progress.status is None:
                raise ConnectorError("upstream_timeout", sent=progress.sent) from exc
            answer = _unreadable("upstream_timeout", progress.status)  # it answered, its body took too long
        except ConnectorError:
            raise
        except Exception as exc:  # a failed secret lookup, a broken handler: the call still gets an outcome
            log.exception("connector of tool call %s failed", ctx.tool_call_id)
            raise ConnectorError("connector_error", type(exc).__name__, sent=progress.sent) from exc
        if answer.rejected and config.get("third_party"):
            _refused_for_good(answer)
        return answer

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
        content: dict[str, Any] = {}
        if _body_kind(config) == "form":
            content = {"data": _form(config, args, ctx)}
        elif _sends_body(config):
            in_url = _arguments_in_url(config)
            content = {"json": {k: v for k, v in args.items() if k not in in_url}}
        timeout = float(config.get("timeout_seconds", self._timeout))
        return await self._send(config, method, url, params, content, timeout, ctx, secrets, progress)

    async def look_up(
        self, config: dict[str, Any], ctx: ExecutionContext, secrets: SecretResolver
    ) -> bool | None:
        """Ask the resource what became of the call ``ctx`` names: True when it performed it, False
        when it did not, None when its answer does not settle that. A read without side effects, so
        it may be repeated; raises :class:`ConnectorError` when the resource cannot be asked."""
        lookup = config["outcome_lookup"]
        names = {
            "tool_call_id": str(ctx.tool_call_id),
            "idempotency_key": ctx.idempotency_key or "",
            "decided_at": str(ctx.decided_at or 0),
        }
        url = _PLACEHOLDER.sub(lambda m: quote(names[m.group(1)], safe=""), str(lookup["url"]))
        progress = _Progress()
        try:
            async with asyncio.timeout(LOOKUP_TIMEOUT_SECONDS):
                answer = await self._send(
                    config, "GET", url, {}, {}, LOOKUP_TIMEOUT_SECONDS, ctx, secrets, progress, fresh=True
                )
        except TimeoutError as exc:
            raise ConnectorError("upstream_timeout") from exc
        if answer.status == 404:
            return False if lookup.get("not_found") == "not_executed" else None
        if answer.rejected or answer.unreadable or not isinstance(answer.payload, dict):
            return None
        if "list" not in lookup:
            return _finding(lookup, answer.payload)
        wanted = {
            path: _PLACEHOLDER.sub(lambda m: names[m.group(1)], text)
            for path, text in lookup["match"].items()
        }
        listed = value_at(answer.payload, str(lookup["list"]))
        if not isinstance(listed, list):
            return None
        findings = {
            _finding(lookup, item)
            for item in listed
            if all(value_at(item, path) == text for path, text in wanted.items())
        }
        if findings:  # should it be there twice, one that ran decides
            return True if True in findings else None if None in findings else False
        if "more" in lookup and value_at(answer.payload, str(lookup["more"])) is not False:
            return None  # it may be on another page
        return False if lookup.get("not_found") == "not_executed" else None

    async def ask(
        self,
        config: dict[str, Any],
        args: dict[str, Any],
        ctx: ExecutionContext,
        secrets: SecretResolver,
        seconds: float,
        nonce: str | None = None,
    ) -> Answer:
        """What the customer's records answer about a call (``facts`` of its tool): a GET without side
        effects, with the credential the tool names for it and never the connector's by itself, as the
        records may be another system. Raises :class:`ConnectorError` when there is no answer."""
        url = fill_url(str(config["url"]), args)
        question = {"auth": config.get("auth"), "forward_user": False,
                    "headers": {NONCE_HEADER: nonce} if nonce is not None else {}}  # fmt: skip
        try:
            async with asyncio.timeout(seconds):
                return await self._send(
                    question, "GET", url, {}, {}, seconds, ctx, secrets, _Progress(), fresh=True
                )
        except TimeoutError as exc:
            raise ConnectorError("upstream_timeout") from exc

    async def read(self, request: RecordRequest, secrets: SecretResolver, seconds: float) -> Answer:
        """Read a record at the system that keeps it (:mod:`honeybee.records`). It learns which record is
        wanted and nothing about the call. Raises :class:`ConnectorError` when there is no answer."""
        config = {"auth": request.auth, "headers": request.headers, "third_party": True,
                  "numbered_by": request.numbered_by}  # fmt: skip
        try:
            async with asyncio.timeout(seconds):
                return await self._send(
                    config,
                    "GET",
                    request.url,
                    request.params,
                    {},
                    seconds,
                    None,
                    secrets,
                    _Progress(),
                    fresh=True,
                )
        except TimeoutError as exc:
            raise ConnectorError("upstream_timeout") from exc

    async def _send(
        self,
        config: dict[str, Any],
        method: str,
        url: str,
        params: dict[str, Any] | tuple[tuple[str, str], ...],
        content: Mapping[str, Any],  # {"json": ...}, {"data": ...} or nothing
        seconds: float,
        ctx: ExecutionContext | None,  # None: there is no call that the receiver should know of
        secrets: SecretResolver,
        progress: _Progress,
        *,
        fresh: bool = False,  # a question about what is true now
    ) -> Answer:
        try:
            target = await self._egress.pin(url)
        except EgressError as exc:
            raise ConnectorError(exc.code, exc.detail) from exc
        headers = {"User-Agent": "honeybee-gateway/1.0"}
        # Checked when the tool is registered; checked again for tools registered before that rule.
        headers |= {str(k): str(v) for k, v in (config.get("headers") or {}).items() if not _reserved(k)}
        headers.update(target.headers())
        if fresh:  # a cache on the way has to ask the system itself before it answers
            headers["Cache-Control"] = "no-cache"
        idempotency_key = ctx.idempotency_key if ctx is not None else None
        if idempotency_key is not None:
            headers[str(config.get("idempotency_header", IDEMPOTENCY_HEADER))] = idempotency_key
        ours = None if config.get("third_party") else ctx  # another company learns nothing about us
        user = ours.user_subject if ours is not None and config.get("forward_user", True) else None
        if ours is not None:
            headers["X-Honeybee-Tool-Call"] = str(ours.tool_call_id)
            headers["X-Honeybee-Agent"] = str(ours.agent_id)
            if user is not None:
                headers["X-Honeybee-User"] = user_header(user)
            if ours.provenance is not None:
                headers["X-Honeybee-Provenance"] = ours.provenance
        auth = config.get("auth") or {"type": "none"}
        if auth.get("type") in ("bearer", "header"):
            host = urlsplit(url).hostname or ""
            secret = await secrets(str(auth["secret"]), host)
            problem = acting_problem(host, secret)
            if problem is not None:  # each time, so that no rotation brings in a key that can do everything
                raise ConnectorError("credential_refused", problem)
            if auth["type"] == "bearer":
                headers["Authorization"] = f"Bearer {secret}"
            else:
                headers[str(auth["header"])] = secret

        def still_in_time() -> None:
            if ctx is not None and ctx.send_before is not None and time.monotonic() > ctx.send_before:
                raise ConnectorError("decision_expired", "not sent: too long after it was confirmed")

        async def trace(event: str, info: dict[str, Any]) -> None:
            if event.endswith(".send_request_headers.started"):  # connected; the request goes out now
                still_in_time()  # finding the resource and connecting to it can take a while
                progress.sent = True

        try:
            request = self._client.build_request(
                method,
                target.url,
                params=params or None,
                **content,
                headers=headers,
                timeout=seconds,  # of each step; the callers limit the whole exchange
                extensions={**target.extensions, "trace": trace},
            )
            if ours is not None and ours.sign_receipt is not None:
                # Over the bytes that go on the wire, after encoding.
                binding = RequestBinding(
                    method=request.method,
                    target=request.url.raw_path,
                    body=request.content,
                    origin=origin_of(url),
                    user=user,
                    idempotency_key=idempotency_key,
                )
                receipt = ours.sign_receipt(binding, seconds + CLOCK_TOLERANCE_SECONDS)
                request.headers["X-Honeybee-Receipt"] = receipt
            still_in_time()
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
            raise ConnectorError(UNDER_WAY, _STILL_OPEN[UNDER_WAY], status=status, sent=True)
        dated = {"date": response.headers.get("date"), "age": response.headers.get("age"),
                 "number": response.headers.get(config.get("numbered_by") or "")}  # fmt: skip
        if "json" not in content_type:
            return Answer(_as_text(raw), status, **dated)
        try:
            payload = parse_json_strict(raw, max_bytes=MAX_RESPONSE_BYTES, max_depth=64)
            return Answer(payload, status, is_json=True, **dated)
        except CanonicalizationError:
            if 200 <= status < 300:  # it performed the call, but its answer cannot be read
                return _unreadable("upstream_invalid_response", status)
            return Answer(_as_text(raw), status)  # a refusal: its status says what matters


def gets_receipt(connector: Mapping[str, Any] | None) -> bool:
    """Whether whoever performs the operation learns what the decision about it rests on, and so can compare
    that with its own record. Another company does not."""
    return (connector or {}).get("third_party") is not True


def _finding(lookup: Mapping[str, Any], operation: Any) -> bool | None:
    """Whether the resource's record of an operation says that it ran."""
    value = operation.get(str(lookup["field"])) if isinstance(operation, dict) else None
    for finding, values in ((True, lookup["executed"]), (False, lookup.get("not_executed") or [])):
        if any(type(value) is type(known) and value == known for known in values):
            return finding
    return None


def _refused_for_good(answer: Answer) -> None:
    """Raises when another company's refusal of an operation does not say that it is off."""
    if answer.unreadable is not None:
        problem = "it refused, and it cannot be read whether for good"
        raise ConnectorError(answer.unreadable, problem, status=answer.status, sent=True)
    code = left_open(answer.payload)
    if code is not None:
        raise ConnectorError(code, _STILL_OPEN[code], status=answer.status, sent=True)


def _as_text(raw: bytes) -> dict[str, str]:
    return {"text": raw.decode("utf-8", errors="replace")[:100_000]}


def _unreadable(code: str, status: int) -> Answer:
    """The resource answered ``status``, but its body cannot be read. Below 500 the status still
    says whether it performed the call; a 5xx is a failure whatever its body."""
    if status >= 500:
        raise ConnectorError("upstream_error", f"status {status}", status=status, sent=True)
    return Answer(None, status, unreadable=code)
