"""Anthropic Messages API through the official SDK.

* Credentials and the base URL are passed explicitly, so the SDK never falls back to ambient
  environment credentials, profiles or a base URL taken from the environment.
* SDK tracing records metadata only (never prompt or completion content), and trace context
  is not propagated to the provider.
* Sampling parameters are not sent: current Claude models reject them. ``effort`` maps to
  ``output_config.effort``.
* System-role messages inside the conversation are folded into the top-level system prompt.
* The SDK's own retries are off: it would also retry timeouts, which may already have been
  billed. Retries follow the shared policy in ``with_retries`` instead.
* Server-side refusal fallbacks are not enabled: the fallback model would be one the tenant's
  model allowlist never approved.
* Ambient SDK configuration is neutralized: environment credentials and ``ANTHROPIC_BASE_URL``
  are ignored because both are passed explicitly, tracing settings are explicit, the SDK's
  loggers are held at WARNING (its DEBUG output includes request bodies, i.e. prompts), and
  the provider refuses to start while ``ANTHROPIC_CUSTOM_HEADERS`` would add headers to every
  proxied request.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Awaitable, Callable
from typing import Any

import anthropic
import httpx2
from anthropic.types import Message, TextBlock

from honeybee.llm.base import RETRYABLE_STATUS, ChatRequest, ChatResponse, ProviderError, with_retries

DEFAULT_BASE_URL = "https://api.anthropic.com"
# ANTHROPIC_LOG=debug would log request options, prompts included. Pinned after the SDK's own
# import-time logging setup.
for _logger in ("anthropic", "httpx2"):
    logging.getLogger(_logger).setLevel(logging.WARNING)
_FINISH = {"end_turn": "stop", "stop_sequence": "stop", "max_tokens": "length", "refusal": "refusal"}
_TRACING: Any = {"traces": {"enabled": True, "content_mode": "metadata_only"}, "propagation": False}
# Failures before the request left this process: nothing can have been processed or billed.
_NOT_SENT = (
    httpx2.ConnectError,
    httpx2.ConnectTimeout,
    httpx2.PoolTimeout,
    httpx2.ProxyError,
    httpx2.UnsupportedProtocol,
)


class AnthropicProvider:
    name = "anthropic"

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 60.0,
        max_retries: int = 1,
        backoff_seconds: float = 0.5,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        http_client: httpx2.AsyncClient | None = None,
    ):
        if os.environ.get("ANTHROPIC_CUSTOM_HEADERS"):
            raise ValueError(
                "ANTHROPIC_CUSTOM_HEADERS is set: the Anthropic SDK would add those headers to every "
                "proxied request. Unset it for the Honeybee process."
            )
        self._client = anthropic.AsyncAnthropic(
            api_key=api_key,
            base_url=base_url,
            timeout=timeout,
            max_retries=0,
            http_client=http_client,
            open_telemetry=_TRACING,
        )
        self._max_retries = max(0, max_retries)
        self._backoff = backoff_seconds
        self._sleep = sleep

    def build_kwargs(self, request: ChatRequest) -> dict[str, Any]:
        system = [request.system] if request.system else []
        system += [m.content for m in request.messages if m.role == "system"]
        kwargs: dict[str, Any] = {
            "model": request.model,
            "max_tokens": request.max_tokens,
            "messages": [
                {"role": m.role, "content": m.content} for m in request.messages if m.role != "system"
            ],
        }
        if system:
            kwargs["system"] = "\n\n".join(system)
        if request.effort is not None:
            kwargs["output_config"] = {"effort": request.effort}
        return kwargs

    async def _create(self, kwargs: dict[str, Any]) -> Message:
        try:
            message = await self._client.messages.create(**kwargs)
        except anthropic.APIStatusError as exc:
            raise ProviderError(
                self.name,
                f"HTTP {exc.status_code}: {str(exc.message)[:300]}",
                status=exc.status_code,
                retryable=exc.status_code in RETRYABLE_STATUS,
            ) from exc
        except anthropic.APIConnectionError as exc:  # includes APITimeoutError
            if isinstance(exc.__cause__, _NOT_SENT):
                raise ProviderError(self.name, "unreachable", retryable=True, kind="unreachable") from exc
            if isinstance(exc, anthropic.APITimeoutError):  # sent: it may still be processed (and billed)
                raise ProviderError(self.name, "timeout", kind="timeout") from exc
            raise ProviderError(self.name, "transport error", kind="invalid_response") from exc
        except anthropic.AnthropicError as exc:  # e.g. a response that fails validation
            raise ProviderError(self.name, type(exc).__name__, kind="invalid_response") from exc
        if not isinstance(message, Message):  # requests are never streamed
            raise ProviderError(self.name, "unexpected response type", kind="invalid_response")
        return message

    async def chat(self, request: ChatRequest) -> ChatResponse:
        kwargs = self.build_kwargs(request)
        message = await with_retries(
            lambda: self._create(kwargs),
            max_retries=self._max_retries,
            backoff_seconds=self._backoff,
            sleep=self._sleep,
        )
        # Text blocks only: thinking blocks and server-tool blocks are not part of the answer.
        text = "".join(block.text for block in message.content if isinstance(block, TextBlock))
        usage = message.usage
        input_tokens = (
            usage.input_tokens
            + (usage.cache_creation_input_tokens or 0)
            + (usage.cache_read_input_tokens or 0)
        )
        reason = message.stop_reason
        return ChatResponse(
            text=text,
            model=message.model,
            provider=self.name,
            input_tokens=input_tokens,
            output_tokens=usage.output_tokens,
            finish_reason=_FINISH.get(reason, reason) if reason else None,
            response_id=message.id,
        )

    async def aclose(self) -> None:
        await self._client.close()
