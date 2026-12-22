"""Agent-facing LLM proxy API.

* ``POST /v1/llm/chat``: a chat completion through the LLM proxy (API key scope ``llm:proxy``)

The provider and model are named explicitly and checked against the tenant's allowlist; the
deployment, not the caller, decides where each provider's requests go (ADR-0009).
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from honeybee.api.deps import agent_scope, client_ip, get_services
from honeybee.api.errors import ApiError
from honeybee.api.gateway import read_body_limited, user_context_token
from honeybee.auth.agents import AgentPrincipal
from honeybee.canonical import CanonicalizationError, parse_json_strict
from honeybee.gateway.service import PrincipalGoneError
from honeybee.llm.base import ChatMessage
from honeybee.llm.proxy import LLMCallInput, LLMProxyService
from honeybee.llm.registry import PROVIDER_NAMES

router = APIRouter(prefix="/v1/llm", tags=["llm"])

MODEL_NAME = r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$"
MAX_TEXT = 4_000_000  # characters; the policy's max_prompt_chars is the effective limit


def _no_surrogates(value: str | None) -> str | None:
    # Lone surrogates cannot be encoded for any provider and would break digests.
    if value is not None and any(0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ValueError("text contains unpaired surrogate code points")
    return value


class MessageBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "assistant"]
    content: str = Field(max_length=MAX_TEXT)

    _v = field_validator("content")(_no_surrogates)


class ChatBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str = Field(max_length=32)
    model: str = Field(pattern=MODEL_NAME)
    messages: list[MessageBody] = Field(min_length=1, max_length=1_000)
    system: str | None = Field(default=None, max_length=MAX_TEXT)
    max_tokens: int = Field(default=1024, ge=1, le=128_000)
    temperature: float | None = Field(default=None, ge=0, le=2)
    effort: Literal["low", "medium", "high"] | None = None
    json_output: bool = False
    session_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    user_context: str | None = Field(default=None, max_length=4096)

    _v = field_validator("system")(_no_surrogates)

    @field_validator("provider")
    @classmethod
    def _provider(cls, v: str) -> str:
        if v not in PROVIDER_NAMES:
            raise ValueError(f"provider must be one of {list(PROVIDER_NAMES)}")
        return v


def _proxy(request: Request) -> LLMProxyService:
    proxy: LLMProxyService = request.app.state.llm_proxy
    return proxy


@router.post("/chat", summary="Chat completion through the LLM proxy")
async def chat(
    request: Request, principal: AgentPrincipal = Depends(agent_scope("llm:proxy"))
) -> JSONResponse:
    settings = get_services(request).settings
    if "application/json" not in request.headers.get("content-type", ""):
        raise ApiError(415, "unsupported_media_type", "Content-Type must be application/json")
    raw = await read_body_limited(request, settings.llm_max_request_bytes)
    try:
        parsed = parse_json_strict(raw, max_bytes=settings.llm_max_request_bytes, max_depth=8)
    except CanonicalizationError as exc:
        raise ApiError(400, "invalid_json", f"Request body rejected: {exc.code}") from exc
    try:
        body = ChatBody.model_validate(parsed)
    except ValidationError as exc:
        details = [{"loc": [str(p) for p in e["loc"]], "type": e["type"]} for e in exc.errors()[:20]]
        raise ApiError(422, "validation_error", "Invalid chat request", details=details) from exc
    call = LLMCallInput(
        provider=body.provider,
        model=body.model,
        messages=tuple(ChatMessage(m.role, m.content) for m in body.messages),
        system=body.system,
        max_tokens=body.max_tokens,
        temperature=body.temperature,
        effort=body.effort,
        json_output=body.json_output,
        session_id=body.session_id,
        user_context=user_context_token(request, body.user_context),
    )
    try:
        result = await _proxy(request).chat(
            principal, call, source_ip=client_ip(request), request_id=str(request.state.request_id)
        )
    except PrincipalGoneError as exc:
        raise ApiError(401, "unauthorized", "Invalid agent credentials") from exc
    body_out: dict[str, Any] = result.body
    body_out["request_id"] = str(request.state.request_id)
    return JSONResponse(body_out, status_code=result.http_status, headers=result.headers)
