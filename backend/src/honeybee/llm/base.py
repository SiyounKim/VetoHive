"""Provider-independent LLM interface.

Everything above this layer (the LLM proxy, the optional LLM classifier) speaks only these
types, so OpenAI, Anthropic, Gemini and local OpenAI-compatible servers are interchangeable
and no feature depends on a single vendor.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Literal, Protocol

Role = Literal["system", "user", "assistant"]


class ProviderError(Exception):
    def __init__(self, provider: str, message: str, *, status: int | None = None, retryable: bool = False):
        super().__init__(f"{provider}: {message}")
        self.provider = provider
        self.status = status
        self.retryable = retryable


@dataclass(frozen=True, slots=True)
class ChatMessage:
    role: Role
    content: str


@dataclass(frozen=True, slots=True)
class ChatRequest:
    model: str
    messages: tuple[ChatMessage, ...]
    max_tokens: int = 512
    temperature: float = 0.0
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
