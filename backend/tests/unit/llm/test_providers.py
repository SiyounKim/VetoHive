"""Provider adapters against mocked HTTP transports: no network, no API keys.

These pin down the request each adapter sends and how it maps responses and failures onto
the provider-neutral types. They do not show compatibility with the live APIs, which these
tests never call.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

import httpx
import httpx2
import pytest

from honeybee.llm import openai_compat
from honeybee.llm.anthropic_api import AnthropicProvider
from honeybee.llm.base import ChatMessage, ChatRequest, ProviderError
from honeybee.llm.gemini import GeminiProvider
from honeybee.llm.openai_compat import OpenAICompatibleProvider


def req(**overrides: Any) -> ChatRequest:
    fields: dict[str, Any] = {"model": "m-1", "messages": (ChatMessage("user", "hello"),), "max_tokens": 64}
    fields.update(overrides)
    return ChatRequest(**fields)


class Upstream:
    """A mock transport handler: records each request and answers from a queue."""

    def __init__(self, *answers: Any):
        self.requests: list[Any] = []
        self.answers = list(answers)

    def __call__(self, request: Any) -> Any:
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def body(self, index: int = 0) -> dict[str, Any]:
        return dict(json.loads(self.requests[index].content))


class Sleeps:
    def __init__(self) -> None:
        self.calls: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)


# ======================================================================================
# OpenAI and OpenAI-compatible local servers
# ======================================================================================

OPENAI_OK = {
    "id": "chatcmpl-1",
    "model": "m-1-2026",
    "choices": [
        {"index": 0, "message": {"role": "assistant", "content": "Hello there"}, "finish_reason": "stop"}
    ],
    "usage": {"prompt_tokens": 12, "completion_tokens": 3},
}


def openai(upstream: Upstream, **kwargs: Any) -> OpenAICompatibleProvider:
    options: dict[str, Any] = {
        "base_url": "https://api.openai.test/v1/",
        "api_key": "sk-test",
        "json_mode": True,
        "sleep": Sleeps(),
        "client": httpx.AsyncClient(transport=httpx.MockTransport(upstream)),
    }
    options.update(kwargs)
    return OpenAICompatibleProvider("openai", **options)


async def test_openai_request_shape_and_response() -> None:
    upstream = Upstream(httpx.Response(200, json=OPENAI_OK))
    conversation = (ChatMessage("user", "hi"), ChatMessage("assistant", "yo"), ChatMessage("user", "again"))
    r = await openai(upstream).chat(
        req(system="be terse", messages=conversation, temperature=0.2, json_output=True, effort="high")
    )
    sent = upstream.requests[0]
    assert sent.method == "POST" and str(sent.url) == "https://api.openai.test/v1/chat/completions"
    assert sent.headers["authorization"] == "Bearer sk-test"
    assert upstream.body() == {
        "model": "m-1",
        "messages": [
            {"role": "system", "content": "be terse"},
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "yo"},
            {"role": "user", "content": "again"},
        ],
        "max_completion_tokens": 64,
        "temperature": 0.2,
        "response_format": {"type": "json_object"},
    }  # effort has no Chat Completions equivalent and is not sent
    assert (r.text, r.model, r.provider, r.response_id) == ("Hello there", "m-1-2026", "openai", "chatcmpl-1")
    assert (r.input_tokens, r.output_tokens, r.finish_reason) == (12, 3, "stop")


async def test_local_server_uses_max_tokens_and_sends_no_credentials_when_none_configured() -> None:
    upstream = Upstream(httpx.Response(200, json=OPENAI_OK))
    local = OpenAICompatibleProvider(
        "local",
        base_url="http://llm.internal:8000/v1",
        api_key=None,
        max_tokens_field="max_tokens",
        client=httpx.AsyncClient(transport=httpx.MockTransport(upstream)),
    )
    await local.chat(req(json_output=True))
    body = upstream.body()
    assert body["max_tokens"] == 64 and "max_completion_tokens" not in body
    assert "response_format" not in body and "temperature" not in body
    assert "authorization" not in upstream.requests[0].headers


@pytest.mark.parametrize(
    ("choice", "expected"),
    [
        ({"message": {"content": "x"}, "finish_reason": "length"}, "length"),
        ({"message": {"content": ""}, "finish_reason": "content_filter"}, "refusal"),
        ({"message": {"content": None, "refusal": "I can't help"}, "finish_reason": "stop"}, "refusal"),
        ({"message": {"content": ""}, "finish_reason": "tool_calls"}, "tool_use"),
        ({"message": {"content": "x"}, "finish_reason": None}, None),
    ],
)
def test_openai_finish_reasons(choice: dict[str, Any], expected: str | None) -> None:
    r = openai(Upstream()).parse({"choices": [choice]}, req())
    assert r.finish_reason == expected


def test_openai_usage_falls_back_to_estimates_when_missing_or_malformed() -> None:
    data = {
        "choices": [{"message": {"content": "x" * 40}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": True, "completion_tokens": -3},
    }
    r = openai(Upstream()).parse(data, req(messages=(ChatMessage("user", "y" * 400),)))
    assert (r.input_tokens, r.output_tokens) == (100, 10)


@pytest.mark.parametrize("data", [{}, {"choices": []}, {"choices": "nope"}, {"choices": ["nope"]}])
def test_openai_responses_without_choices_are_invalid(data: dict[str, Any]) -> None:
    with pytest.raises(ProviderError) as e:
        openai(Upstream()).parse(data, req())
    assert e.value.kind == "invalid_response"


async def test_retryable_statuses_are_retried_with_backoff() -> None:
    sleeps = Sleeps()
    upstream = Upstream(
        httpx.Response(503, json={"error": {"message": "overloaded"}}), httpx.Response(200, json=OPENAI_OK)
    )
    r = await openai(upstream, max_retries=2, sleep=sleeps).chat(req())
    assert r.text == "Hello there" and len(upstream.requests) == 2 and sleeps.calls == [0.5]


async def test_retries_are_bounded() -> None:
    sleeps = Sleeps()
    upstream = Upstream(*[httpx.Response(429, json={"error": {"message": "slow down"}}) for _ in range(3)])
    with pytest.raises(ProviderError) as e:
        await openai(upstream, max_retries=2, sleep=sleeps).chat(req())
    assert len(upstream.requests) == 3 and sleeps.calls == [0.5, 1.0]
    assert (e.value.status, e.value.retryable, e.value.kind) == (429, True, "http")
    assert "slow down" in str(e.value)


async def test_client_errors_are_not_retried() -> None:
    upstream = Upstream(httpx.Response(400, json={"error": {"message": "unknown model"}}))
    with pytest.raises(ProviderError) as e:
        await openai(upstream, max_retries=3).chat(req())
    assert len(upstream.requests) == 1
    assert (e.value.status, e.value.retryable, e.value.kind) == (400, False, "http")
    assert "unknown model" in str(e.value)


async def test_redirects_are_not_followed() -> None:
    upstream = Upstream(httpx.Response(307, headers={"location": "http://169.254.169.254/latest/meta-data"}))
    with pytest.raises(ProviderError) as e:
        await openai(upstream, max_retries=3).chat(req())
    assert len(upstream.requests) == 1 and e.value.status == 307 and not e.value.retryable
    # The provider's own client (used outside tests) is built with redirects off as well.
    default = OpenAICompatibleProvider("openai", base_url="https://api.openai.test/v1", api_key="k")
    assert default._client.follow_redirects is False
    await default.aclose()


@pytest.mark.parametrize(
    ("failure", "kind", "retryable", "attempts"),
    [
        # Never sent: nothing can have been processed, so retrying is safe.
        (httpx.ConnectError("connection refused"), "unreachable", True, 2),
        (httpx.ConnectTimeout("connect timed out"), "unreachable", True, 2),
        # Sent: the provider may still process and bill it, so it is not retried.
        (httpx.ReadTimeout("read timed out"), "timeout", False, 1),
        (httpx.RemoteProtocolError("connection reset mid-response"), "invalid_response", False, 1),
    ],
)
async def test_transport_failures(failure: Exception, kind: str, retryable: bool, attempts: int) -> None:
    upstream = Upstream(failure, failure)
    with pytest.raises(ProviderError) as e:
        await openai(upstream, max_retries=1).chat(req())
    assert (e.value.kind, e.value.retryable, len(upstream.requests)) == (kind, retryable, attempts)


@pytest.mark.parametrize("content", [b"<html>not json</html>", b"[1, 2, 3]"])
async def test_unparseable_responses_are_invalid(content: bytes) -> None:
    upstream = Upstream(httpx.Response(200, content=content))
    with pytest.raises(ProviderError) as e:
        await openai(upstream).chat(req())
    assert e.value.kind == "invalid_response" and not e.value.retryable


async def test_oversized_responses_are_cut_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(openai_compat, "MAX_RESPONSE_BYTES", 1024)
    upstream = Upstream(httpx.Response(200, content=b'{"choices": "' + b"x" * 4096 + b'"}'))
    with pytest.raises(ProviderError) as e:
        await openai(upstream).chat(req())
    assert e.value.kind == "invalid_response" and "too large" in str(e.value)


# ======================================================================================
# Gemini
# ======================================================================================

GEMINI_OK = {
    "candidates": [
        {
            "content": {
                "role": "model",
                "parts": [{"text": "Let me think about this.", "thought": True}, {"text": "Answer"}],
            },
            "finishReason": "STOP",
        }
    ],
    "usageMetadata": {"promptTokenCount": 20, "candidatesTokenCount": 5, "thoughtsTokenCount": 30},
    "modelVersion": "gemini-x-pro-001",
    "responseId": "resp-1",
}


def gemini(upstream: Upstream) -> GeminiProvider:
    return GeminiProvider(
        api_key="g-key",
        base_url="https://gemini.test/v1beta/",
        client=httpx.AsyncClient(transport=httpx.MockTransport(upstream)),
        sleep=Sleeps(),
    )


async def test_gemini_request_shape_and_response() -> None:
    upstream = Upstream(httpx.Response(200, json=GEMINI_OK))
    conversation = (
        ChatMessage("system", "more rules"),
        ChatMessage("user", "hi"),
        ChatMessage("assistant", "hello"),
        ChatMessage("user", "bye"),
    )
    r = await gemini(upstream).chat(
        req(model="gemini-x-pro", system="sys", messages=conversation, temperature=0.1, json_output=True)
    )
    sent = upstream.requests[0]
    assert str(sent.url) == "https://gemini.test/v1beta/models/gemini-x-pro:generateContent"
    assert sent.headers["x-goog-api-key"] == "g-key" and "key" not in sent.url.params  # never in the URL
    assert upstream.body() == {
        "contents": [
            {"role": "user", "parts": [{"text": "hi"}]},
            {"role": "model", "parts": [{"text": "hello"}]},
            {"role": "user", "parts": [{"text": "bye"}]},
        ],
        "generationConfig": {
            "maxOutputTokens": 64,
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
        "systemInstruction": {"parts": [{"text": "sys\n\nmore rules"}]},
    }
    assert r.text == "Answer"  # the thought summary is not part of the answer
    assert (r.input_tokens, r.output_tokens) == (20, 35)  # thinking tokens are billed as output
    assert (r.finish_reason, r.model, r.response_id) == ("stop", "gemini-x-pro-001", "resp-1")


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ({"candidates": [{"content": {"parts": []}, "finishReason": "SAFETY"}]}, "refusal"),
        ({"candidates": [{"content": {"parts": [{"text": "x"}]}, "finishReason": "MAX_TOKENS"}]}, "length"),
        ({"candidates": [{"content": {"parts": [{"text": "x"}]}, "finishReason": "OTHER"}]}, "other"),
        ({"promptFeedback": {"blockReason": "PROHIBITED_CONTENT"}}, "refusal"),
    ],
)
def test_gemini_finish_reasons_and_blocked_prompts(data: dict[str, Any], expected: str) -> None:
    r = gemini(Upstream()).parse(data, req())
    assert r.finish_reason == expected


def test_gemini_responses_without_candidates_are_invalid() -> None:
    with pytest.raises(ProviderError) as e:
        gemini(Upstream()).parse({"candidates": []}, req())
    assert e.value.kind == "invalid_response"


@pytest.mark.parametrize("model", ["../../v1/files", "gemini?alt=sse", "a/b", "gemini pro", "x" * 200, ""])
async def test_gemini_rejects_model_names_that_would_change_the_url(model: str) -> None:
    upstream = Upstream()
    with pytest.raises(ProviderError) as e:
        await gemini(upstream).chat(req(model=model))
    assert e.value.kind == "config" and upstream.requests == []


# ======================================================================================
# Anthropic (official SDK over a mocked transport)
# ======================================================================================

ANTHROPIC_OK = {
    "id": "msg_01",
    "type": "message",
    "role": "assistant",
    "model": "claude-opus-5-5",
    "content": [
        {"type": "thinking", "thinking": "", "signature": "sig"},
        {"type": "text", "text": "Hello"},
        {"type": "text", "text": " world"},
    ],
    "stop_reason": "end_turn",
    "stop_sequence": None,
    "usage": {
        "input_tokens": 10,
        "output_tokens": 7,
        "cache_creation_input_tokens": 100,
        "cache_read_input_tokens": 1000,
    },
}


def anthropic_error(status: int, message: str) -> httpx2.Response:
    return httpx2.Response(status, json={"type": "error", "error": {"type": "api_error", "message": message}})


def claude(upstream: Upstream, **kwargs: Any) -> AnthropicProvider:
    options: dict[str, Any] = {
        "api_key": "sk-ant-test",
        "base_url": "https://anthropic.test",
        "http_client": httpx2.AsyncClient(transport=httpx2.MockTransport(upstream)),
        "sleep": Sleeps(),
    }
    options.update(kwargs)
    return AnthropicProvider(**options)


async def test_anthropic_request_shape_and_response() -> None:
    upstream = Upstream(httpx2.Response(200, json=ANTHROPIC_OK))
    r = await claude(upstream).chat(
        req(
            model="claude-opus-5-5",
            system="be terse",
            messages=(ChatMessage("system", "extra rule"), ChatMessage("user", "hi")),
            temperature=0.7,
            effort="low",
            json_output=True,
        )
    )
    sent = upstream.requests[0]
    assert str(sent.url) == "https://anthropic.test/v1/messages"
    assert sent.headers["authorization"] == "Bearer sk-ant-test"  # how this SDK version sends API keys
    assert "anthropic-version" in sent.headers
    assert upstream.body() == {
        "model": "claude-opus-5-5",
        "max_tokens": 64,
        "messages": [{"role": "user", "content": "hi"}],
        "system": "be terse\n\nextra rule",
        "output_config": {"effort": "low"},
    }  # no sampling parameters: current Claude models reject them
    assert r.text == "Hello world"  # text blocks only; the thinking block is not part of the answer
    assert (r.input_tokens, r.output_tokens) == (1110, 7)  # cache writes and reads are input tokens
    assert (r.finish_reason, r.model, r.response_id) == ("stop", "claude-opus-5-5", "msg_01")


@pytest.mark.parametrize(
    ("stop_reason", "expected"),
    [
        ("max_tokens", "length"),
        ("refusal", "refusal"),
        ("stop_sequence", "stop"),
        ("pause_turn", "pause_turn"),
    ],
)
async def test_anthropic_stop_reasons(stop_reason: str, expected: str) -> None:
    upstream = Upstream(httpx2.Response(200, json={**ANTHROPIC_OK, "stop_reason": stop_reason}))
    assert (await claude(upstream).chat(req())).finish_reason == expected


async def test_anthropic_sdk_does_not_retry_on_its_own() -> None:
    upstream = Upstream(anthropic_error(529, "Overloaded"), httpx2.Response(200, json=ANTHROPIC_OK))
    with pytest.raises(ProviderError) as e:
        await claude(upstream, max_retries=0).chat(req())
    assert len(upstream.requests) == 1
    assert (e.value.status, e.value.retryable, e.value.kind) == (529, True, "http")


async def test_anthropic_retryable_statuses_follow_the_shared_policy() -> None:
    sleeps = Sleeps()
    upstream = Upstream(anthropic_error(529, "Overloaded"), httpx2.Response(200, json=ANTHROPIC_OK))
    r = await claude(upstream, max_retries=1, sleep=sleeps).chat(req())
    assert r.text == "Hello world" and len(upstream.requests) == 2 and sleeps.calls == [0.5]


async def test_anthropic_client_errors_are_not_retried() -> None:
    upstream = Upstream(anthropic_error(400, "max_tokens: too large"))
    with pytest.raises(ProviderError) as e:
        await claude(upstream, max_retries=3).chat(req())
    assert len(upstream.requests) == 1
    assert (e.value.status, e.value.retryable, e.value.kind) == (400, False, "http")
    assert "max_tokens: too large" in str(e.value)


@pytest.mark.parametrize(
    ("failure", "kind", "retryable", "attempts"),
    [
        (httpx2.ConnectError("connection refused"), "unreachable", True, 2),
        (httpx2.ConnectTimeout("connect timed out"), "unreachable", True, 2),
        (httpx2.ReadTimeout("read timed out"), "timeout", False, 1),
        (httpx2.RemoteProtocolError("connection reset mid-response"), "invalid_response", False, 1),
    ],
)
async def test_anthropic_transport_failures(
    failure: Exception, kind: str, retryable: bool, attempts: int
) -> None:
    upstream = Upstream(failure, failure)
    with pytest.raises(ProviderError) as e:
        await claude(upstream, max_retries=1).chat(req())
    assert (e.value.kind, e.value.retryable, len(upstream.requests)) == (kind, retryable, attempts)


async def test_anthropic_ignores_ambient_credentials_and_base_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-from-env")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "token-from-env")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://elsewhere.test")
    upstream = Upstream(httpx2.Response(200, json=ANTHROPIC_OK))
    await claude(upstream).chat(req())
    sent = upstream.requests[0]
    assert sent.url.host == "anthropic.test"
    assert sent.headers["authorization"] == "Bearer sk-ant-test" and "x-api-key" not in sent.headers


def test_anthropic_refuses_ambient_custom_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", "x-api-key: sk-other")
    with pytest.raises(ValueError, match="ANTHROPIC_CUSTOM_HEADERS"):
        claude(Upstream())


def test_sdk_debug_logging_cannot_be_switched_on_by_the_environment() -> None:
    for name in ("anthropic", "httpx2"):
        assert logging.getLogger(name).getEffectiveLevel() >= logging.WARNING


# ======================================================================================
# All adapters
# ======================================================================================

ADAPTERS: list[tuple[str, Callable[[Upstream], Any], Any]] = [
    ("openai", openai, httpx.Response(200, json=OPENAI_OK)),
    ("gemini", gemini, httpx.Response(200, json=GEMINI_OK)),
    ("anthropic", claude, httpx2.Response(200, json=ANTHROPIC_OK)),
]


@pytest.mark.parametrize(("name", "make", "answer"), ADAPTERS, ids=[a[0] for a in ADAPTERS])
async def test_adapters_send_no_metadata_and_close_cleanly(name: str, make: Any, answer: Any) -> None:
    upstream = Upstream(answer)
    provider = make(upstream)
    r = await provider.chat(req(model="model-1", metadata={"tenant": "t-1", "agent": "a-1"}))
    assert r.provider == name
    raw = upstream.requests[0].content.decode()
    assert "t-1" not in raw and "a-1" not in raw  # internal identifiers never reach the provider
    await provider.aclose()
