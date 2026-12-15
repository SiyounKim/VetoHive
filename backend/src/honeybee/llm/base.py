"""Provider-independent LLM interface.

Everything above this layer (the LLM proxy, the optional LLM classifier) speaks only these
types, so OpenAI, Anthropic, Gemini and local OpenAI-compatible servers are interchangeable
and no feature depends on a single vendor.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

Role = Literal["system", "user", "assistant"]
Effort = Literal["low", "medium", "high"]


ErrorKind = Literal["http", "timeout", "unreachable", "invalid_response", "config"]


class ProviderError(Exception):
    """A failed provider call.

    ``kind`` says whether the provider may have processed (and billed) the request: after a
    ``timeout`` or an ``invalid_response`` it may have; after ``unreachable`` or an ``http``
    error status it did not.
    """

    def __init__(
        self,
        provider: str,
        message: str,
        *,
        status: int | None = None,
        retryable: bool = False,
        kind: ErrorKind = "http",
    ):
        super().__init__(f"{provider}: {message}")
        self.provider = provider
        self.status = status
        self.retryable = retryable
        self.kind: ErrorKind = kind


@dataclass(frozen=True, slots=True)
class ChatMessage:
    role: Role
    content: str


@dataclass(frozen=True, slots=True)
class ChatRequest:
    """A provider-neutral chat request.

    ``temperature`` and ``effort`` are hints: an adapter sends them only where the provider
    accepts them (current Claude models reject sampling parameters; OpenAI-compatible servers
    take ``temperature`` but no effort level).
    """

    model: str
    messages: tuple[ChatMessage, ...]
    max_tokens: int = 512
    temperature: float | None = None
    effort: Effort | None = None
    system: str | None = None
    json_output: bool = False
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ChatResponse:
    text: str
    model: str
    provider: str
    input_tokens: int
    output_tokens: int
    finish_reason: str | None = None
    response_id: str | None = None


class LLMProvider(Protocol):
    name: str

    async def chat(self, request: ChatRequest) -> ChatResponse: ...

    async def aclose(self) -> None: ...


RETRYABLE_STATUS = frozenset({408, 409, 425, 429, 500, 502, 503, 504, 529})


async def with_retries[T](
    attempt_once: Callable[[], Awaitable[T]],
    *,
    max_retries: int,
    backoff_seconds: float,
    sleep: Callable[[float], Awaitable[None]],
) -> T:
    """Retry ``retryable`` provider errors with exponential backoff.

    Adapters mark an error retryable only when the provider cannot have processed the request
    (it was never sent, or the provider answered with a retryable error status). A timeout or
    an exchange that broke after sending is never retried: the provider may still process and
    bill the first attempt, and the token budget could not account for both.
    """
    attempt = 0
    while True:
        try:
            return await attempt_once()
        except ProviderError as exc:
            if not exc.retryable or attempt >= max_retries:
                raise
        await sleep(backoff_seconds * (2**attempt))
        attempt += 1


def obj(value: Any) -> dict[str, Any]:
    """``value`` if it is a JSON object, else an empty one (provider responses are untrusted)."""
    return value if isinstance(value, dict) else {}


def items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def count(value: Any, fallback: int) -> int:
    """A provider-reported token count, or ``fallback`` when absent or malformed."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else fallback


def estimate_tokens(text: str) -> int:
    """Conservative token estimate (~4 chars/token for English, denser for CJK)."""
    cjk = sum(1 for c in text if "　" <= c <= "鿿" or "가" <= c <= "힯")
    return max(1, (len(text) - cjk) // 4 + cjk)


class MockProvider:
    """Deterministic provider for tests, demos and offline evaluation."""

    name = "mock"

    def __init__(self, responder: Callable[[ChatRequest], str | Awaitable[str]] | None = None):
        self._responder = responder

    async def chat(self, request: ChatRequest) -> ChatResponse:
        if self._responder is None:
            last = request.messages[-1].content if request.messages else ""
            text = f"[mock completion] received {len(last)} characters"
        else:
            result = self._responder(request)
            text = result if isinstance(result, str) else await result
        prompt = (request.system or "") + "".join(m.content for m in request.messages)
        return ChatResponse(
            text=text,
            model=request.model,
            provider=self.name,
            input_tokens=estimate_tokens(prompt),
            output_tokens=min(request.max_tokens, estimate_tokens(text)),
            finish_reason="stop",
        )

    async def aclose(self) -> None:
        return None
