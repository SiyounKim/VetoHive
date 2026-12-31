"""HTTP connector safety without a database: destination checks, address pinning, time limits, the
gateway's own headers, whether a request left (RR-25), and asking a resource for an outcome."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import replace
from datetime import timedelta
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from honeybee.config import Settings
from honeybee.gateway.connectors import (
    MAX_TIMEOUT_SECONDS,
    Answer,
    ConnectorConfigError,
    ConnectorError,
    ConnectorRegistry,
    ExecutionContext,
    fill_url,
    origin_of,
    subject_from_header,
    user_header,
    validate_connector,
)
from honeybee.gateway.outcomes import OVERDUE_AFTER, SEND_WITHIN, SETTLED_AFTER
from honeybee.records import RecordRequest
from honeybee.security.receipts import CLOCK_TOLERANCE_SECONDS, RECEIPT_TTL_SECONDS, RequestBinding

CTX = ExecutionContext(
    tenant_id=uuid.uuid4(), agent_id=uuid.uuid4(), tool_call_id=uuid.uuid4(), tool_name="t", user_subject=None
)


async def _no_secrets(name: str, host: str) -> str:
    raise AssertionError("no secret expected")


def _registry(dns: dict[str, list[str]], seen: list[httpx.Request], **kw: Any) -> ConnectorRegistry:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    async def resolver(host: str) -> list[str]:
        return dns[host]

    return ConnectorRegistry(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)), resolver=resolver, **kw
    )


async def test_ipv6_destination_is_pinned_with_brackets() -> None:
    seen: list[httpx.Request] = []
    reg = _registry({"v6.example": ["2606:4700:4700::1111"]}, seen)
    cfg = {"type": "http", "method": "GET", "url": "https://v6.example:8443/x"}
    assert await reg.execute(cfg, {}, CTX, _no_secrets) == Answer({"ok": True}, 200, is_json=True)
    assert seen[0].url.host == "2606:4700:4700::1111"
    assert seen[0].url.port == 8443
    assert seen[0].headers["host"] == "v6.example:8443"
    assert seen[0].extensions["sni_hostname"] == "v6.example"


async def test_ip_literal_urls_are_not_rewritten() -> None:
    seen: list[httpx.Request] = []
    reg = _registry({}, seen)
    await reg.execute(
        {"type": "http", "method": "GET", "url": "http://93.184.216.34/x"}, {}, CTX, _no_secrets
    )
    assert seen[0].url.host == "93.184.216.34"
    assert "sni_hostname" not in seen[0].extensions


@pytest.mark.parametrize(
    "answers",
    [
        ["127.0.0.1"],
        ["10.1.2.3"],
        ["169.254.169.254"],
        ["93.184.216.34", "192.168.1.1"],
        ["::1"],
        ["fe80::1"],
    ],
)
async def test_any_non_public_answer_refuses_the_destination(answers: list[str]) -> None:
    seen: list[httpx.Request] = []
    reg = _registry({"svc.example": answers}, seen)
    with pytest.raises(ConnectorError) as exc:
        await reg.execute(
            {"type": "http", "method": "GET", "url": "https://svc.example/"}, {}, CTX, _no_secrets
        )
    assert exc.value.code == "destination_not_allowed"
    assert seen == []


async def test_allowlisted_internal_host_is_permitted_but_metadata_never_is() -> None:
    seen: list[httpx.Request] = []
    reg = _registry(
        {"crm.internal": ["10.0.0.7"], "meta.internal": ["169.254.169.254"]},
        seen,
        private_host_allowlist=frozenset({"crm.internal", "meta.internal"}),
    )
    await reg.execute({"type": "http", "method": "GET", "url": "http://crm.internal/x"}, {}, CTX, _no_secrets)
    assert seen[0].url.host == "10.0.0.7"
    with pytest.raises(ConnectorError):
        await reg.execute(
            {"type": "http", "method": "GET", "url": "http://meta.internal/x"}, {}, CTX, _no_secrets
        )


async def test_an_allowed_host_may_have_an_ipv6_loopback_address_too() -> None:
    """Many machines answer ``localhost`` with both. The second one was refused whatever was allowed."""
    seen: list[httpx.Request] = []
    dns = {
        "sidecar.internal": ["127.0.0.1", "::1"], "v6.internal": ["::1"], "mapped.internal": ["::ffff:127.0.0.1"],
        "odd.internal": ["::1", "fe80::1"], "any.internal": ["::1", "::"], "nat64.internal": ["64:ff9b::a9fe:a9fe"],
    }  # fmt: skip
    reg = _registry(dns, seen, private_host_allowlist=frozenset(dns))

    async def call(host: str) -> None:
        await reg.execute({"type": "http", "method": "GET", "url": f"http://{host}/x"}, {}, CTX, _no_secrets)

    for host in ("sidecar.internal", "v6.internal", "mapped.internal"):
        await call(host)
    reached = [ipaddress.ip_address(request.url.host) for request in seen]
    assert reached == [ipaddress.ip_address(a) for a in ("127.0.0.1", "::1", "::ffff:127.0.0.1")]
    for host in ("odd.internal", "any.internal", "nat64.internal"):  # allowed, and still not those
        with pytest.raises(ConnectorError, match="non-public"):
            await call(host)
    assert len(seen) == 3


ACCOUNT = "https://billing.internal/accounts/{account_id}/close"


def test_an_argument_takes_its_place_in_the_url_and_no_other() -> None:
    """``..`` closed something else before: the client normalizes ``/accounts/../close`` to ``/close``."""
    for value, path in (
        ("a-1", "/accounts/a-1/close"),
        ("a/../../admin", "/accounts/a%2F..%2F..%2Fadmin/close"),
        ("a?x=1#y", "/accounts/a%3Fx%3D1%23y/close"),
        ("%2e%2e", "/accounts/%252e%252e/close"),
        ("...", "/accounts/.../close"),
        (7, "/accounts/7/close"),
    ):
        url = fill_url(ACCOUNT, {"account_id": value})
        assert url == f"https://billing.internal{path}"
        assert httpx.URL(url).raw_path.decode() == path  # what goes out is what was built
    for value in ("..", ".", "", None, ["a-1"], {"a": 1}):
        with pytest.raises(ConnectorError) as exc:
            fill_url(ACCOUNT, {"account_id": value})
        assert exc.value.code == "invalid_arguments"
    with pytest.raises(ConnectorError):
        fill_url(ACCOUNT, {})


async def test_a_call_whose_argument_would_change_the_endpoint_is_not_sent() -> None:
    seen: list[httpx.Request] = []
    reg = _registry({"billing.internal": ["93.184.216.34"]}, seen)
    with pytest.raises(ConnectorError) as exc:
        await reg.execute({"type": "http", "url": ACCOUNT}, {"account_id": ".."}, CTX, _no_secrets)
    assert (exc.value.code, seen) == ("invalid_arguments", [])


ERASE = {"type": "http", "method": "DELETE", "url": "https://crm.internal/records/{customer_id}"}
SEARCH = {"type": "http", "method": "GET", "url": "https://crm.internal/records", "query": ["ids", "limit"]}


@pytest.mark.parametrize(
    ("config", "args", "problem"),
    [
        (ERASE, {"customer_id": "c-1", "only": "drafts"}, "'only' is not sent by the tool's connector"),
        (ERASE | {"method": "POST", "body": "none"}, {"customer_id": "c-1", "only": "drafts"}, "'only' is not"),
        (ERASE | {"method": "DELETE", "url": "https://crm.internal/records", "query": ["ids"]},
         {"ids": ["r-1", "r-2"]}, "'ids' cannot be used in a URL"),
        (SEARCH, {"ids": {"from": "r-1"}, "limit": 5}, "'ids' cannot be used in a URL"),
        (SEARCH, {"limit": 5, "fields": "name"}, "'fields' is not sent"),
    ],
)  # fmt: skip
async def test_a_call_is_not_sent_without_one_of_its_arguments(
    config: dict[str, Any], args: dict[str, Any], problem: str
) -> None:
    """The first used to erase everything about the customer, whoever had approved "only": "drafts"."""
    seen: list[httpx.Request] = []
    reg = _registry({"crm.internal": ["93.184.216.34"]}, seen)
    with pytest.raises(ConnectorError) as exc:
        await reg.execute(config, args, CTX, _no_secrets)
    assert (exc.value.code, exc.value.sent, seen) == ("invalid_arguments", False, [])
    assert problem in exc.value.detail


async def test_every_argument_reaches_the_resource_in_its_path_query_or_body() -> None:
    seen: list[httpx.Request] = []
    reg = _registry({"crm.internal": ["93.184.216.34"]}, seen)
    args = {"customer_id": "c-1", "only": "drafts", "ids": ["r-1", "r-2"], "limit": 5}
    config = ERASE | {"query": ["only", "limit"], "body": "arguments"}
    await reg.execute(config, args, CTX, _no_secrets)
    (request,) = seen
    assert request.url.raw_path == b"/records/c-1?only=drafts&limit=5"
    assert json.loads(request.content) == {"ids": ["r-1", "r-2"]}


def test_a_tool_whose_request_would_leave_an_argument_out_is_refused() -> None:
    for config in (ERASE, ERASE | {"method": "PUT", "body": "none"}, SEARCH | {"query": ["customer_id"]}):
        with pytest.raises(ConnectorConfigError, match="argument 'only' would not be sent"):
            validate_connector(config, {"customer_id", "only"})
    for more in ({"query": ["only"]}, {"body": "arguments"}, {"method": "POST"}):
        validate_connector(ERASE | more, {"customer_id", "only"})
    with pytest.raises(ConnectorConfigError, match="body must be"):
        validate_connector(POST | {"body": "json"}, {"text"})


RECORDS = {
    "url": "https://payments.internal/requests/{payment_id}",
    "auth": {"type": "bearer", "secret": "reader"},
}


async def test_records_are_asked_with_their_own_credential_and_name_no_user() -> None:
    seen: list[httpx.Request] = []
    reg = _registry({"payments.internal": ["93.184.216.34"]}, seen)
    asked: list[str] = []

    async def secrets(name: str, host: str) -> str:
        asked.append(name)
        return "read-only"

    ctx = replace(CTX, user_subject="zoe", idempotency_key="k-1", sign_receipt=lambda request, ttl: "receipt")
    answer = await reg.ask(RECORDS, {"payment_id": "p-1", "amount": 7}, ctx, secrets, 3.0)
    assert answer == Answer({"ok": True}, 200, is_json=True)
    (request,) = seen
    assert (request.method, request.url.path, request.url.query, request.content) == (
        "GET", "/requests/p-1", b"", b"",
    )  # fmt: skip
    assert (request.headers["authorization"], asked) == ("Bearer read-only", ["reader"])
    assert "x-honeybee-user" not in request.headers


async def test_a_question_about_what_is_true_now_goes_past_the_caches_on_the_way() -> None:
    """The date of an answer says how old it is. This asks for one that is not old to begin with."""

    async def secret(name: str, host: str) -> str:
        return "read-only"

    seen: list[httpx.Request] = []
    reg = _registry({"payments.internal": ["93.184.216.34"], "pay.example": ["93.184.216.34"]}, seen)
    # Whatever a source or a tool says about caches in its own headers.
    stale = {"cache-control": "max-stale=3600"}
    await reg.ask(RECORDS, {"payment_id": "p-1"}, CTX, secret, 3.0)
    await reg.read(
        RecordRequest("https://pay.example/v1/p-1", auth=RECORDS["auth"], headers=stale), secret, 3.0
    )
    await reg.look_up(POST | {"headers": stale, "outcome_lookup": LOOKUP}, CTX, secret)
    for request in seen:
        assert "no-cache" in request.headers.get_list("cache-control", split_commas=True)
    assert len(seen) == 3
    await reg.execute(POST, {}, CTX, secret)
    assert "cache-control" not in seen[-1].headers  # an operation is no question


async def test_records_at_a_private_address_or_too_slow_give_no_answer() -> None:
    seen: list[httpx.Request] = []

    async def secret(name: str, host: str) -> str:
        return "read-only"

    reg = _registry({"payments.internal": ["10.0.0.7"]}, seen)
    with pytest.raises(ConnectorError) as refused:
        await reg.ask(RECORDS, {"payment_id": "p-1"}, CTX, secret, 3.0)
    assert (refused.value.code, seen) == ("destination_not_allowed", [])

    async def never(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        raise AssertionError("not reached")

    async def resolver(host: str) -> list[str]:
        return ["93.184.216.34"]

    client = httpx.AsyncClient(transport=httpx.MockTransport(never))
    slow = ConnectorRegistry(http_client=client, resolver=resolver)
    start = time.monotonic()
    with pytest.raises(ConnectorError) as late:
        await slow.ask(RECORDS, {"payment_id": "p-1"}, CTX, secret, 0.05)
    assert late.value.code == "upstream_timeout" and time.monotonic() - start < 5


def _answering(response: httpx.Response | Exception) -> ConnectorRegistry:
    def handler(request: httpx.Request) -> httpx.Response:
        if isinstance(response, Exception):
            raise response
        return response

    async def resolver(host: str) -> list[str]:
        return ["93.184.216.34"]

    return ConnectorRegistry(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)), resolver=resolver
    )


GET = {"type": "http", "method": "GET", "url": "https://svc.example/x"}


@pytest.mark.parametrize(
    ("status", "rejected", "refused"),
    [(200, False, False), (201, False, False), (204, False, False), (302, True, False),
     (400, True, False), (401, True, True), (403, True, True), (404, True, False), (409, True, False)],
)  # fmt: skip
async def test_the_status_says_whether_the_resource_performed_the_call(
    status: int, rejected: bool, refused: bool
) -> None:
    answer = await _answering(httpx.Response(status, json={"n": 1})).execute(GET, {}, CTX, _no_secrets)
    assert (answer.status, answer.payload, answer.unreadable) == (status, {"n": 1}, None)
    assert (answer.rejected, answer.refused_authorization) == (rejected, refused)


async def test_answers_without_a_status_are_successes() -> None:
    answer = await ConnectorRegistry().execute({"type": "mock", "response": {"a": 1}}, {}, CTX, _no_secrets)
    assert answer == Answer({"a": 1})
    assert not answer.rejected and not answer.refused_authorization


@pytest.mark.parametrize("status", [500, 502, 503])
async def test_a_5xx_is_a_failure_that_keeps_its_status(status: int) -> None:
    with pytest.raises(ConnectorError) as exc:
        await _answering(httpx.Response(status, json={"e": 1})).execute(GET, {}, CTX, _no_secrets)
    assert (exc.value.code, exc.value.status) == ("upstream_error", status)


async def test_a_success_the_gateway_cannot_read_is_still_a_success() -> None:
    garbled = httpx.Response(200, content=b'{"a": ', headers={"content-type": "application/json"})
    answer = await _answering(garbled).execute(GET, {}, CTX, _no_secrets)
    assert answer == Answer(None, 200, unreadable="upstream_invalid_response")
    assert not answer.rejected

    deep = b"[" * 100 + b"]" * 100  # deeper than the parser accepts
    answer = await _answering(httpx.Response(200, content=deep, headers={"content-type": "application/json"})
                              ).execute(GET, {}, CTX, _no_secrets)  # fmt: skip
    assert answer.unreadable == "upstream_invalid_response"


async def test_a_rejection_with_an_unparseable_body_keeps_it_as_text() -> None:
    garbled = httpx.Response(404, content=b"<html>nope", headers={"content-type": "application/json"})
    answer = await _answering(garbled).execute(GET, {}, CTX, _no_secrets)
    assert answer == Answer({"text": "<html>nope"}, 404)
    text = await _answering(httpx.Response(200, text="plain")).execute(GET, {}, CTX, _no_secrets)
    assert text == Answer({"text": "plain"}, 200)


async def test_an_oversized_answer_is_unreadable_and_its_status_still_decides() -> None:
    big = b'{"x": "' + b"a" * (2 * 1024 * 1024) + b'"}'
    ok = await _answering(httpx.Response(200, content=big)).execute(GET, {}, CTX, _no_secrets)
    assert ok == Answer(None, 200, unreadable="upstream_response_too_large")
    refused = await _answering(httpx.Response(403, content=big)).execute(GET, {}, CTX, _no_secrets)
    assert (refused.status, refused.unreadable, refused.refused_authorization) == (
        403, "upstream_response_too_large", True,
    )  # fmt: skip
    with pytest.raises(ConnectorError) as exc:
        await _answering(httpx.Response(503, content=big)).execute(GET, {}, CTX, _no_secrets)
    assert (exc.value.code, exc.value.status) == ("upstream_error", 503)


async def test_no_answer_at_all_is_a_failure_without_a_status() -> None:
    for error, code in (
        (httpx.ConnectTimeout("slow"), "upstream_timeout"),
        (httpx.ConnectError("down"), "upstream_unreachable"),
    ):
        with pytest.raises(ConnectorError) as exc:
            await _answering(error).execute(GET, {}, CTX, _no_secrets)
        assert (exc.value.code, exc.value.status) == (code, None)


class _Stalls(httpx.AsyncByteStream):
    """A body that starts, then times out or breaks off."""

    def __init__(self, error: Exception):
        self.error = error

    async def __aiter__(self):  # type: ignore[override]
        yield b'{"partial": '
        raise self.error


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (httpx.ReadTimeout("stalled"), "upstream_timeout"),
        (httpx.ReadError("reset"), "upstream_invalid_response"),
    ],
)
async def test_a_body_that_breaks_off_after_the_status_keeps_the_status(error: Exception, code: str) -> None:
    for status in (200, 404):
        response = httpx.Response(status, stream=_Stalls(error), headers={"content-type": "application/json"})
        answer = await _answering(response).execute(GET, {}, CTX, _no_secrets)
        assert (answer.status, answer.payload, answer.unreadable) == (status, None, code)


# ------------------------------------------------------------------ the time limit of a whole call


class _Dribbles(httpx.AsyncByteStream):
    """A body that sends a byte every 20 ms, for as long as anyone listens."""

    def __init__(self) -> None:
        self.sent = 0
        self.closed = False

    async def __aiter__(self):  # type: ignore[override]
        while True:
            await asyncio.sleep(0.02)
            self.sent += 1
            yield b" "

    async def aclose(self) -> None:
        self.closed = True


QUICK = {**GET, "timeout_seconds": 0.2}


@pytest.mark.parametrize("status", [200, 404])
async def test_a_dribbling_answer_does_not_hold_a_call_past_its_limit(status: int) -> None:
    body = _Dribbles()  # no single wait is near the limit, so only a limit on the whole call ends it
    started = time.monotonic()
    answer = await _answering(httpx.Response(status, stream=body)).execute(QUICK, {}, CTX, _no_secrets)
    assert 0.2 <= time.monotonic() - started < 2
    assert (answer.status, answer.payload, answer.unreadable) == (status, None, "upstream_timeout")
    assert body.sent > 3 and body.closed  # the connection is released


async def test_a_dribbling_5xx_is_a_failure() -> None:
    with pytest.raises(ConnectorError) as exc:
        await _answering(httpx.Response(503, stream=_Dribbles())).execute(QUICK, {}, CTX, _no_secrets)
    assert (exc.value.code, exc.value.status) == ("upstream_error", 503)


async def test_every_step_of_a_call_counts_toward_its_limit() -> None:
    async def never(*args: Any) -> Any:
        await asyncio.sleep(30)

    bearer = {**QUICK, "auth": {"type": "bearer", "secret": "crm-token"}}
    answering = _answering(httpx.Response(200, json={}))
    unresolved = ConnectorRegistry(resolver=never)
    handler = ConnectorRegistry(builtins={"slow": never})
    for registry, config, secrets in (
        (answering, bearer, never),  # the credential
        (unresolved, QUICK, _no_secrets),  # the destination's address
        (handler, {"type": "builtin", "handler": "slow", "timeout_seconds": 0.2}, _no_secrets),
        (ConnectorRegistry(), {"type": "mock", "delay_seconds": 30, "timeout_seconds": 0.2}, _no_secrets),
    ):
        started = time.monotonic()
        with pytest.raises(ConnectorError) as exc:
            await registry.execute(config, {}, CTX, secrets)
        assert (exc.value.code, exc.value.status) == ("upstream_timeout", None)
        assert time.monotonic() - started < 2


def test_a_call_that_still_runs_is_never_taken_for_one_without_an_outcome() -> None:
    longest = SEND_WITHIN + timedelta(seconds=MAX_TIMEOUT_SECONDS)
    assert 2 * longest < OVERDUE_AFTER
    # "It did not run" counts only when no receipt for the request could still be accepted.
    margin = RECEIPT_TTL_SECONDS - MAX_TIMEOUT_SECONDS
    assert margin >= CLOCK_TOLERANCE_SECONDS
    last_valid_receipt = SEND_WITHIN + timedelta(seconds=RECEIPT_TTL_SECONDS)
    assert last_valid_receipt + timedelta(seconds=CLOCK_TOLERANCE_SECONDS) <= SETTLED_AFTER
    assert Settings(env="test", connector_timeout_seconds=MAX_TIMEOUT_SECONDS).connector_timeout_seconds == 60
    for seconds in (0, MAX_TIMEOUT_SECONDS + 1):
        with pytest.raises(ValidationError):
            Settings(env="test", connector_timeout_seconds=seconds)
        with pytest.raises(ConnectorConfigError):
            validate_connector({**GET, "timeout_seconds": seconds}, set())


# ------------------------------------------------------------------ did the request leave? (RR-25)

Behaviour = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


@contextlib.asynccontextmanager
async def _tcp_server(behave: Behaviour) -> AsyncIterator[tuple[int, list[bytes]]]:
    """A server that reads one request and then behaves as told: its port, and what it received."""
    received: list[bytes] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError):
            received.append(await reader.readuntil(b"\r\n\r\n"))
            await behave(reader, writer)
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1], received
    finally:
        server.close()


async def test_nothing_is_sent_once_the_time_for_it_is_over() -> None:
    """What a call rests on was confirmed a moment ago (ADR-0027). To find the resource and to connect to it
    can take longer than that is worth, and then the call has not been made."""
    seen: list[httpx.Request] = []

    def due(seconds: float) -> ExecutionContext:
        return replace(CTX, send_before=time.monotonic() + seconds)

    async def slowly(host: str) -> list[str]:
        await asyncio.sleep(0.05)
        return ["93.184.216.34"]

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    registry = ConnectorRegistry(http_client=client, resolver=slowly)
    cfg = {"type": "http", "method": "POST", "url": "https://pay.example/refunds"}
    with pytest.raises(ConnectorError) as late:
        await registry.execute(cfg, {}, due(0.01), _no_secrets)
    assert (late.value.code, late.value.sent, seen) == ("decision_expired", False, [])
    assert (await registry.execute(cfg, {}, due(5), _no_secrets)).status == 200

    class Connecting(httpx.AsyncBaseTransport):
        """Takes its time to connect, and says when the request leaves, as the gateway's own client does."""

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            await asyncio.sleep(0.05)
            await request.extensions["trace"]("http11.send_request_headers.started", {})
            return handler(request)

    registry = ConnectorRegistry(resolver=slowly)
    await registry.aclose()
    registry._client = httpx.AsyncClient(transport=Connecting())
    seen.clear()
    with pytest.raises(ConnectorError) as late:
        await registry.execute(cfg, {}, due(0.08), _no_secrets)
    assert (late.value.code, late.value.sent, seen) == ("decision_expired", False, [])
    assert (await registry.execute(cfg, {}, due(5), _no_secrets)).status == 200


async def _loopback(host: str) -> list[str]:
    return ["127.0.0.1"]


async def _call(port: int, *, scheme: str = "http", **config: Any) -> Answer:
    """One call with the gateway's own HTTP client, over a real connection."""
    registry = ConnectorRegistry(private_host_allowlist=frozenset({"pay.internal"}), resolver=_loopback)
    url = f"{scheme}://pay.internal:{port}/refunds"
    try:
        return await registry.execute(
            {"type": "http", "method": "POST", "url": url, "timeout_seconds": 0.5} | config,
            {"amount": 10}, CTX, _no_secrets,
        )  # fmt: skip
    finally:
        await registry.aclose()


async def _hang(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await asyncio.sleep(5)


async def _hang_up(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    return


def _say(data: bytes) -> Behaviour:
    async def behave(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(data)
        await writer.drain()

    return behave


@pytest.mark.parametrize(
    ("behaviour", "code", "status"),
    [
        (_hang, "upstream_timeout", None),
        (_hang_up, "upstream_connection_lost", None),
        (_say(b"HTTP/1.1 503 Busy\r\ncontent-length: 0\r\n\r\n"), "upstream_error", 503),
        (_say(b"HTTP/1.1 504 Gateway Timeout\r\ncontent-length: 0\r\n\r\n"), "upstream_error", 504),
        (_say(b"this is not HTTP\r\n\r\n"), "upstream_connection_lost", None),
        (_say(b"HTTP/1.1 500 Oops\r\ncontent-length: 100\r\n\r\nbroken off"), "upstream_error", 500),
    ],
    ids=["no answer", "connection closed", "503", "504 from a proxy", "not HTTP", "500 broken off"],
)
async def test_a_request_that_left_may_have_had_its_effect(
    behaviour: Behaviour, code: str, status: int | None
) -> None:
    async with _tcp_server(behaviour) as (port, received):
        with pytest.raises(ConnectorError) as err:
            await _call(port)
        assert (err.value.code, err.value.status, err.value.sent) == (code, status, True)
        assert received and received[0].startswith(b"POST /refunds ")  # it did arrive


async def test_a_request_that_never_left_had_none() -> None:
    async with _tcp_server(_hang) as (port, received):
        # Connected, but the TLS handshake gets no answer: the request is never written.
        with pytest.raises(ConnectorError) as err:
            await _call(port, scheme="https")
        assert (err.value.code, err.value.sent, received) == ("upstream_timeout", False, [])
    with pytest.raises(ConnectorError) as err:  # nobody listens there any more
        await _call(port)
    assert (err.value.code, err.value.sent) == ("upstream_unreachable", False)

    async def missing(name: str, host: str) -> str:
        raise ConnectorError("connector_unavailable", "connector secret is not configured")

    async def broken(name: str, host: str) -> str:
        raise OSError("the database is gone")

    bearer = GET | {"auth": {"type": "bearer", "secret": "s"}}
    for secrets, code in ((missing, "connector_unavailable"), (broken, "connector_error")):
        seen: list[httpx.Request] = []
        with pytest.raises(ConnectorError) as err:
            await _registry({"svc.example": ["93.184.216.34"]}, seen).execute(bearer, {}, CTX, secrets)
        assert (err.value.code, err.value.sent, seen) == (code, False, [])
    for config in ({"type": "none"}, {"type": "builtin", "handler": "gone"}):
        with pytest.raises(ConnectorError) as err:
            await ConnectorRegistry().execute(config, {}, CTX, _no_secrets)
        assert (err.value.code, err.value.sent) == ("connector_unavailable", False)


async def test_an_answer_that_breaks_off_after_a_success_is_a_success() -> None:
    cut = _say(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 99\r\n\r\n{")
    async with _tcp_server(cut) as (port, _):
        assert await _call(port) == Answer(None, 200, unreadable="upstream_invalid_response")


async def test_a_handler_that_fails_midway_may_have_had_its_effect() -> None:
    async def breaks(args: dict[str, Any], ctx: ExecutionContext) -> Any:
        raise RuntimeError("after the first of two writes")

    registry = ConnectorRegistry(builtins={"two-writes": breaks})
    with pytest.raises(ConnectorError) as err:
        await registry.execute({"type": "builtin", "handler": "two-writes"}, {}, CTX, _no_secrets)
    assert (err.value.code, err.value.sent) == ("connector_error", True)
    with pytest.raises(ConnectorError) as err:
        await registry.execute({"type": "mock", "fail": True}, {}, CTX, _no_secrets)
    assert (err.value.code, err.value.sent) == ("upstream_error", True)


async def test_a_client_that_does_not_report_sending_counts_as_having_sent() -> None:
    """The evaluation's in-process transport, say: the careful assumption is that it arrived."""
    for error, code, sent in (
        (httpx.ReadTimeout("slow"), "upstream_timeout", True),
        (httpx.WriteError("reset"), "upstream_connection_lost", True),
        (httpx.RemoteProtocolError("closed"), "upstream_connection_lost", True),
        (httpx.ConnectTimeout("slow"), "upstream_timeout", False),
        (httpx.PoolTimeout("busy"), "upstream_timeout", False),
        (httpx.ConnectError("down"), "upstream_unreachable", False),
    ):
        with pytest.raises(ConnectorError) as err:
            await _answering(error).execute(GET, {}, CTX, _no_secrets)
        assert (err.value.code, err.value.sent) == (code, sent), error


async def test_a_request_that_arrived_twice_may_have_run_the_first_time() -> None:
    """The gateway sends a request once. A resource that has seen its receipt before says so."""
    replayed = {"X-Honeybee-Receipt-Error": "receipt_replayed"}
    with pytest.raises(ConnectorError) as err:
        await _answering(httpx.Response(403, json={}, headers=replayed)).execute(GET, {}, CTX, _no_secrets)
    assert (err.value.code, err.value.status, err.value.sent) == ("upstream_duplicate_delivery", 403, True)
    # Any other reason for refusing a receipt is a refusal.
    other = {"X-Honeybee-Receipt-Error": "receipt_expired"}
    answer = await _answering(httpx.Response(403, json={}, headers=other)).execute(GET, {}, CTX, _no_secrets)
    assert answer.refused_authorization


WAITS = {
    "error": {"type": "invalid_request_error", "code": "approval_required", "message": "Needs approval."}
}


async def test_an_operation_that_another_company_puts_before_somebody_is_not_off() -> None:
    """Stripe answers such a refund with an error and makes it when it is approved there. Its documentation
    does not say with which status, so none may matter."""
    theirs = POST | {"third_party": True}
    for status in (400, 402, 403, 409, 424):
        with pytest.raises(ConnectorError) as err:
            await _answering(httpx.Response(status, json=WAITS)).execute(theirs, {}, CTX, _no_secrets)
        assert (err.value.code, err.value.status, err.value.sent) == ("upstream_held_back", status, True)
    # The gateway sends a key once. So this is the same request again, and the first one is being worked on.
    busy = httpx.Response(409, json={"error": {"code": "idempotency_key_in_use", "message": "In use."}})
    with pytest.raises(ConnectorError) as err:
        await _answering(busy).execute(theirs, {}, CTX, _no_secrets)
    assert (err.value.code, err.value.sent) == ("upstream_duplicate_delivery", True)
    # Any other error of theirs is a refusal, one by a rule that blocks included.
    for code in ("action_blocked", "charge_already_refunded", None):
        said = httpx.Response(400, json={"error": {"code": code, "message": "approval_required"}})
        assert (await _answering(said).execute(theirs, {}, CTX, _no_secrets)).rejected, code
    # A service of the company's own says with its status whether it did it (docs/api.md).
    assert (await _answering(httpx.Response(402, json=WAITS)).execute(POST, {}, CTX, _no_secrets)).rejected


async def test_another_companys_refusal_that_cannot_be_read_may_be_no_refusal() -> None:
    head = b"HTTP/1.1 402 Payment Required\r\ncontent-type: application/json\r\n"
    cut = head + b"content-length: 99\r\n\r\n{"
    huge = head + b"content-length: 2000000\r\n\r\n" + b" " * 2_000_000
    for says, code in ((cut, "upstream_invalid_response"), (huge, "upstream_response_too_large")):
        async with _tcp_server(_say(says)) as (port, _):
            with pytest.raises(ConnectorError) as err:
                await _call(port, third_party=True)
            assert (err.value.code, err.value.status, err.value.sent) == (code, 402, True)
        async with _tcp_server(_say(says)) as (port, _):
            assert await _call(port) == Answer(None, 402, unreadable=code)


# ------------------------------------------------------------------ what the gateway sends


async def _sent(config: dict[str, Any], ctx: ExecutionContext, args: dict[str, Any] | None = None) -> Any:
    """(the request as sent, what its receipt was signed for, the receipt's lifetime)"""
    seen: list[httpx.Request] = []
    signed: list[tuple[RequestBinding, float]] = []

    def sign(binding: RequestBinding, ttl_seconds: float) -> str:
        signed.append((binding, ttl_seconds))
        return "receipt"

    async def secret(name: str, host: str) -> str:
        return "s3cret"

    registry = _registry({"pay.example": ["93.184.216.34"]}, seen)
    await registry.execute(config, args or {}, replace(ctx, sign_receipt=sign), secret)
    return seen[0], *signed[0]


POST = {"type": "http", "method": "POST", "url": "https://pay.example/refunds"}


async def test_the_receipt_is_signed_for_the_request_as_it_leaves() -> None:
    ctx = replace(CTX, user_subject="fm-1", idempotency_key="k-1")
    config = POST | {"url": "https://pay.example:8443/refunds/{id}", "query": ["mode"], "timeout_seconds": 7}
    request, binding, lifetime = await _sent(config, ctx, {"id": "a/b c", "mode": "x y", "amount": 10})
    assert binding == RequestBinding(
        "POST", b"/refunds/a%2Fb%20c?mode=x+y", b'{"amount":10}', "https://pay.example:8443", "fm-1", "k-1"
    )
    assert (request.method, request.url.raw_path, request.content) == (
        binding.method, binding.target, binding.body,
    )  # fmt: skip
    headers = {k: request.headers.get(k) for k in ("X-Honeybee-User", "Idempotency-Key", "X-Honeybee-Agent")}
    assert headers == {
        "X-Honeybee-User": "fm-1", "Idempotency-Key": "k-1", "X-Honeybee-Agent": str(CTX.agent_id),
    }  # fmt: skip
    assert lifetime == 7 + CLOCK_TOLERANCE_SECONDS  # no longer than the call may take


async def test_the_receipt_says_what_the_resource_is_told_about_the_user() -> None:
    ctx = replace(CTX, user_subject="fm-1")
    request, binding, _ = await _sent(POST | {"forward_user": False}, ctx)
    assert "X-Honeybee-User" not in request.headers and binding.user is None
    request, binding, _ = await _sent(POST, CTX)
    assert "X-Honeybee-User" not in request.headers and "Idempotency-Key" not in request.headers
    assert (binding.user, binding.idempotency_key) == (None, None)


async def test_the_idempotency_header_can_have_another_name() -> None:
    ctx = replace(CTX, idempotency_key="k-1")
    request, binding, _ = await _sent(POST | {"idempotency_header": "X-Request-Id"}, ctx)
    assert (request.headers["X-Request-Id"], binding.idempotency_key) == ("k-1", "k-1")
    assert "Idempotency-Key" not in request.headers


@pytest.mark.parametrize(
    "header",
    ["X-Honeybee-User", "x-honeybee-agent", "X-Honeybee-Receipt", "Authorization", "Idempotency-Key"],
)
async def test_a_connectors_own_headers_cannot_replace_the_gateways(header: str) -> None:
    config = POST | {"headers": {header: "forged", "X-Api-Version": "2"}}
    with pytest.raises(ConnectorConfigError, match="not allowed"):
        validate_connector(config, set())
    # Tools registered before that rule existed: the header is dropped, or the gateway's value wins.
    ctx = replace(CTX, user_subject="fm-1", idempotency_key="k-1")
    request, _, _ = await _sent(config | {"auth": {"type": "bearer", "secret": "s"}}, ctx)
    assert "forged" not in request.headers.values()
    assert request.headers["X-Api-Version"] == "2"


@pytest.mark.parametrize("name", ["X-Honeybee-Key", "Authorization", "not a header", ""])
def test_reserved_names_cannot_carry_the_credential_or_the_key(name: Any) -> None:
    with pytest.raises(ConnectorConfigError):
        validate_connector(POST | {"idempotency_header": name}, set())
    if name != "Authorization":  # the usual place for a credential
        with pytest.raises(ConnectorConfigError):
            validate_connector(POST | {"auth": {"type": "header", "header": name, "secret": "s"}}, set())


@pytest.mark.parametrize(
    "subject", ["fm-1", "Jürgen Müller", "100%", "a%20b", "姓名", "x\ty", "plain@example.com"]
)
async def test_any_user_name_travels_in_a_header(subject: str) -> None:
    """A name outside ASCII used to make every call for that user fail."""
    request, binding, _ = await _sent(POST, replace(CTX, user_subject=subject))
    value = request.headers["X-Honeybee-User"]
    assert value.isascii() and value == user_header(subject)
    assert subject_from_header(value) == subject == binding.user
    if subject in ("fm-1", "plain@example.com"):
        assert value == subject  # the usual case stays readable


def test_origins_are_written_one_way() -> None:
    assert origin_of("https://Pay.Example:443/x?y") == "https://pay.example"
    assert origin_of("http://pay.example:80") == "http://pay.example"
    assert origin_of("http://pay.example:443/") == "http://pay.example:443"
    assert origin_of("https://[2606:4700::1111]:8443/x") == "https://[2606:4700::1111]:8443"


# ------------------------------------------------------------------ asking for an outcome

LOOKUP = {
    "url": "https://pay.example/refunds/{idempotency_key}",
    "field": "status",
    "executed": ["completed", True],
    "not_executed": ["cancelled"],
}


@pytest.mark.parametrize(
    ("answer", "finding"),
    [
        (httpx.Response(200, json={"status": "completed"}), True),
        (httpx.Response(200, json={"status": True}), True),
        (httpx.Response(200, json={"status": 1}), None),  # not the value the tool names
        (httpx.Response(200, json={"status": "cancelled"}), False),
        (httpx.Response(200, json={"status": "pending"}), None),
        (httpx.Response(200, json={}), None),
        (httpx.Response(200, json=["completed"]), None),
        (httpx.Response(200, text="completed"), None),
        (httpx.Response(200, content=b"{", headers={"content-type": "application/json"}), None),
        (httpx.Response(404, json={"status": "completed"}), None),
        (httpx.Response(403, json={"status": "completed"}), None),
        (httpx.Response(302, headers={"location": "https://elsewhere.example"}), None),
    ],
)
async def test_only_an_answer_the_tool_declared_settles_a_call(
    answer: httpx.Response, finding: bool | None
) -> None:
    config = POST | {"outcome_lookup": LOOKUP}
    ctx = replace(CTX, idempotency_key="k 1")
    assert await _answering(answer).look_up(config, ctx, _no_secrets) is finding


async def test_a_resource_can_say_that_it_records_everything_it_performs() -> None:
    config = POST | {"outcome_lookup": LOOKUP | {"not_found": "not_executed"}}
    registry = _answering(httpx.Response(404, json={}))
    assert await registry.look_up(config, CTX, _no_secrets) is False
    registry = _answering(httpx.Response(403, json={}))  # a refused question is no answer
    assert await registry.look_up(config, CTX, _no_secrets) is None


async def test_a_question_that_gets_no_answer_is_an_error() -> None:
    config = POST | {"outcome_lookup": LOOKUP}
    for failure, code in (
        (httpx.Response(500, json={}), "upstream_error"),
        (httpx.ConnectError("down"), "upstream_unreachable"),
        (httpx.ReadTimeout("slow"), "upstream_timeout"),
    ):
        with pytest.raises(ConnectorError) as err:
            await _answering(failure).look_up(config, CTX, _no_secrets)
        assert err.value.code == code


async def test_the_question_names_the_call_and_carries_its_own_receipt() -> None:
    seen: list[httpx.Request] = []
    signed: list[RequestBinding] = []

    def sign(binding: RequestBinding, ttl_seconds: float) -> str:
        signed.append(binding)
        return "receipt"

    async def secret(name: str, host: str) -> str:
        return "s3cret"

    ctx = replace(CTX, idempotency_key="k/1", sign_receipt=sign)
    url = "https://pay.example/refunds/{idempotency_key}?call={tool_call_id}"
    config = POST | {
        "body": "arguments", "auth": {"type": "bearer", "secret": "s"}, "outcome_lookup": LOOKUP | {"url": url},
    }  # fmt: skip
    await _registry({"pay.example": ["93.184.216.34"]}, seen).look_up(config, ctx, secret)
    (request,) = seen
    assert request.method == "GET" and request.content == b""
    assert request.url.raw_path == f"/refunds/k%2F1?call={CTX.tool_call_id}".encode()
    assert request.headers["Authorization"] == "Bearer s3cret"
    assert signed == [RequestBinding("GET", request.url.raw_path, b"", "https://pay.example", None, "k/1")]


@pytest.mark.parametrize(
    "change",
    [
        {"url": "https://pay.example/refunds"},  # does not name the call
        {"url": "https://pay.example/refunds/{payment_id}"},
        {"url": "https://other.example/refunds/{idempotency_key}"},  # would send the credential elsewhere
        {"url": "http://pay.example/refunds/{idempotency_key}"},
        {"url": "https://pay.example:8443/refunds/{idempotency_key}"},
        {"url": "https://{idempotency_key}.example/refunds"},
        {"url": "https://user:pw@pay.example/refunds/{idempotency_key}"},
        {"url": None},
        {"field": ""},
        {"field": "a.b"},
        {"executed": []},
        {"executed": "completed"},
        {"executed": [1]},
        {"not_executed": ["completed"]},  # one value cannot mean both
        {"not_found": "executed"},
        {"method": "POST"},  # a question changes nothing
    ],
)
def test_an_unsafe_or_unclear_lookup_is_refused(change: dict[str, Any]) -> None:
    validate_connector(POST | {"outcome_lookup": LOOKUP}, set())
    with pytest.raises(ConnectorConfigError):
        validate_connector(POST | {"outcome_lookup": LOOKUP | change}, set())
