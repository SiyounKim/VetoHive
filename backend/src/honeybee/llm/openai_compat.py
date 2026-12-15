"""Chat Completions over plain HTTP: OpenAI itself and OpenAI-compatible local servers.

Local inference servers (vLLM, Ollama, llama.cpp, LM Studio) implement the same endpoint, so
one adapter serves both. The base URL comes from operator configuration, never from a tenant
or an agent. Redirects are not followed and response bodies are capped.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from honeybee.llm.base import (
    RETRYABLE_STATUS,
    ChatRequest,
    ChatResponse,
    ProviderError,
    count,
    estimate_tokens,
    items,
    obj,
    with_retries,
)

MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_FINISH = {"stop": "stop", "length": "length", "content_filter": "refusal", "tool_calls": "tool_use"}
# Failures before the request left this process: nothing can have been processed or billed.
NOT_SENT = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    httpx.ProxyError,
    httpx.UnsupportedProtocol,
)


def provider_error_message(body: bytes) -> str:
    """A short, provider-supplied reason (never the whole body)."""
    try:
        data = json.loads(body)
    except ValueError:
        return ""
    err = data.get("error") if isinstance(data, dict) else None
    if isinstance(err, dict):
        message = err.get("message")
        return str(message)[:300] if message else ""
    if isinstance(err, str):
        return err[:300]
    return ""


async def post_json(
    client: httpx.AsyncClient, provider: str, url: str, headers: dict[str, str], body: dict[str, Any],
    timeout_seconds: float,
) -> dict[str, Any]:  # fmt: skip
    """POST once; map transport failures and HTTP errors to :class:`ProviderError`."""
    try:
        async with client.stream(
            "POST", url, json=body, headers=headers, timeout=timeout_seconds
        ) as response:
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                raw.extend(chunk)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise ProviderError(
                        provider, "response too large", status=response.status_code, kind="invalid_response"
                    )
            status = response.status_code
    except NOT_SENT as exc:
        raise ProviderError(
            provider, f"unreachable ({type(exc).__name__})", retryable=True, kind="unreachable"
        ) from exc
    except httpx.TimeoutException as exc:  # sent: the provider may still process (and bill) it
        raise ProviderError(provider, "timeout", kind="timeout") from exc
    except httpx.HTTPError as exc:  # the exchange broke after the request was sent
        raise ProviderError(
            provider, f"transport error ({type(exc).__name__})", kind="invalid_response"
        ) from exc
    if status >= 400 or 300 <= status < 400:
        reason = provider_error_message(bytes(raw))
        raise ProviderError(
            provider,
            f"HTTP {status}" + (f": {reason}" if reason else ""),
            status=status,
            retryable=status in RETRYABLE_STATUS,
        )
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ProviderError(provider, "response is not JSON", status=status, kind="invalid_response") from exc
    if not isinstance(data, dict):
        raise ProviderError(provider, "unexpected response shape", status=status, kind="invalid_response")
    return data


class RetryingHTTPProvider:
    """Bounded retries with exponential backoff for retryable provider errors (see ``with_retries``)."""

    name = "http"

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 60.0,
        max_retries: int = 1,
        backoff_seconds: float = 0.5,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ):
        self._own_client = client is None
        self._client = client or httpx.AsyncClient(follow_redirects=False)
        self._timeout = timeout
        self._max_retries = max(0, max_retries)
        self._backoff = backoff_seconds
        self._sleep = sleep

    async def _post(self, url: str, headers: dict[str, str], body: dict[str, Any]) -> dict[str, Any]:
        return await with_retries(
            lambda: post_json(self._client, self.name, url, headers, body, self._timeout),
            max_retries=self._max_retries,
            backoff_seconds=self._backoff,
            sleep=self._sleep,
        )

    async def aclose(self) -> None:
        if self._own_client:
            await self._client.aclose()


class OpenAICompatibleProvider(RetryingHTTPProvider):
    def __init__(
        self,
        name: str,
        *,
        base_url: str,
        api_key: str | None,
        max_tokens_field: str = "max_completion_tokens",
        json_mode: bool = False,
        **kwargs: Any,
    ):
        super().__init__(**kwargs)
        self.name = name
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._api_key = api_key
        self._max_tokens_field = max_tokens_field
        self._json_mode = json_mode

    def build_body(self, request: ChatRequest) -> dict[str, Any]:
        messages: list[dict[str, str]] = []
        if request.system:
            messages.append({"role": "system", "content": request.system})
        messages.extend({"role": m.role, "content": m.content} for m in request.messages)
        body: dict[str, Any] = {
            "model": request.model,
            "messages": messages,
            self._max_tokens_field: request.max_tokens,
        }
        if request.temperature is not None:
            body["temperature"] = request.temperature
        if request.json_output and self._json_mode:
            body["response_format"] = {"type": "json_object"}
        return body

    async def chat(self, request: ChatRequest) -> ChatResponse:
        headers = {"Content-Type": "application/json", "User-Agent": "honeybee-llm-proxy/1.0"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        data = await self._post(self._url, headers, self.build_body(request))
        return self.parse(data, request)

    def parse(self, data: dict[str, Any], request: ChatRequest) -> ChatResponse:
        choices = items(data.get("choices"))
        if not choices or not isinstance(choices[0], dict):
            raise ProviderError(self.name, "response has no choices", kind="invalid_response")
        choice = choices[0]
        message = obj(choice.get("message"))
        content = message.get("content")
        text = content if isinstance(content, str) else ""
        raw_finish = choice.get("finish_reason")
        finish = _FINISH.get(str(raw_finish), str(raw_finish)) if raw_finish is not None else None
        if message.get("refusal"):
            finish = "refusal"
        usage = obj(data.get("usage"))
        prompt_text = (request.system or "") + "".join(m.content for m in request.messages)
        return ChatResponse(
            text=text,
            model=str(data.get("model") or request.model),
            provider=self.name,
            input_tokens=count(usage.get("prompt_tokens"), estimate_tokens(prompt_text)),
            output_tokens=count(usage.get("completion_tokens"), estimate_tokens(text)),
            finish_reason=finish,
            response_id=str(data["id"]) if data.get("id") else None,
        )
