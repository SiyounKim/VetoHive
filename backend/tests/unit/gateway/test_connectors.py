"""HTTP connector safety without a database: destination checks and address pinning."""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest

from honeybee.gateway.connectors import Answer, ConnectorError, ConnectorRegistry, ExecutionContext

CTX = ExecutionContext(
    tenant_id=uuid.uuid4(), agent_id=uuid.uuid4(), tool_call_id=uuid.uuid4(), tool_name="t", user_subject=None
)


async def _no_secrets(name: str) -> str:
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
    assert await reg.execute(cfg, {}, CTX, _no_secrets) == Answer({"ok": True}, 200)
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
