"""Google Gemini (``models/{model}:generateContent``) over plain HTTP."""

from __future__ import annotations

import re
from typing import Any

from honeybee.llm.base import ChatRequest, ChatResponse, ProviderError, count, estimate_tokens, items, obj
from honeybee.llm.openai_compat import RetryingHTTPProvider

# The model name becomes part of the URL path: letters, digits, dot, dash and underscore only.
MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_REFUSALS = {"SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY"}
_FINISH = {"STOP": "stop", "MAX_TOKENS": "length"}


class GeminiProvider(RetryingHTTPProvider):
    name = "gemini"

    def __init__(self, *, api_key: str, base_url: str, **kwargs: Any):
        super().__init__(**kwargs)
        self._api_key = api_key
        self._base = base_url.rstrip("/")

    def build_body(self, request: ChatRequest) -> dict[str, Any]:
        system_parts = [request.system] if request.system else []
        contents: list[dict[str, Any]] = []
        for m in request.messages:
            if m.role == "system":
                system_parts.append(m.content)
                continue
            contents.append(
                {"role": "model" if m.role == "assistant" else "user", "parts": [{"text": m.content}]}
            )
        generation: dict[str, Any] = {"maxOutputTokens": request.max_tokens}
        if request.temperature is not None:
            generation["temperature"] = request.temperature
        if request.json_output:
            generation["responseMimeType"] = "application/json"
        body: dict[str, Any] = {"contents": contents, "generationConfig": generation}
        if system_parts:
            body["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        return body

    async def chat(self, request: ChatRequest) -> ChatResponse:
        if not MODEL_NAME.fullmatch(request.model):
            raise ProviderError(self.name, "invalid model name", kind="config")
        url = f"{self._base}/models/{request.model}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "honeybee-llm-proxy/1.0",
            "x-goog-api-key": self._api_key,
        }
        data = await self._post(url, headers, self.build_body(request))
        return self.parse(data, request)

    def parse(self, data: dict[str, Any], request: ChatRequest) -> ChatResponse:
        usage = obj(data.get("usageMetadata"))
        prompt_text = (request.system or "") + "".join(m.content for m in request.messages)
        input_tokens = count(usage.get("promptTokenCount"), estimate_tokens(prompt_text))
        candidates = items(data.get("candidates"))
        if not candidates:
            if obj(data.get("promptFeedback")).get("blockReason"):  # the provider blocked the prompt
                return ChatResponse("", request.model, self.name, input_tokens, 0, "refusal")
            raise ProviderError(self.name, "response has no candidates", kind="invalid_response")
        first = obj(candidates[0])
        parts = items(obj(first.get("content")).get("parts"))
        # Thought summaries are not part of the answer.
        text = "".join(
            p["text"]
            for p in parts
            if isinstance(p, dict) and isinstance(p.get("text"), str) and not p.get("thought")
        )
        reason = str(first.get("finishReason") or "")
        finish = "refusal" if reason in _REFUSALS else _FINISH.get(reason, reason.lower() or None)
        # Thinking tokens are billed as output.
        output_tokens = count(usage.get("candidatesTokenCount"), estimate_tokens(text)) + count(
            usage.get("thoughtsTokenCount"), 0
        )
        return ChatResponse(
            text=text,
            model=str(data.get("modelVersion") or request.model),
            provider=self.name,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            finish_reason=finish,
            response_id=str(data["responseId"]) if data.get("responseId") else None,
        )
