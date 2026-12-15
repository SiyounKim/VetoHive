"""Configured LLM providers, by name.

Only providers with configured credentials are registered, so an allowlisted model whose
provider is not configured fails with ``provider_unavailable`` instead of reaching anything.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

from honeybee.config import Settings
from honeybee.llm.base import LLMProvider, MockProvider

log = logging.getLogger("honeybee.llm")

PROVIDER_NAMES = ("openai", "anthropic", "gemini", "local", "mock")


class ProviderRegistry:
    def __init__(self, providers: dict[str, LLMProvider] | None = None):
        self._providers: dict[str, LLMProvider] = dict(providers or {})

    def get(self, name: str) -> LLMProvider | None:
        return self._providers.get(name)

    def names(self) -> list[str]:
        return sorted(self._providers)

    def register(self, name: str, provider: LLMProvider) -> None:
        self._providers[name] = provider

    async def aclose(self) -> None:
        for name, provider in self._providers.items():
            try:
                await provider.aclose()
            except Exception:  # closing one provider must not prevent closing the others
                log.warning("closing LLM provider %s failed", name, exc_info=True)


def build_registry(settings: Settings, *, only: Iterable[str] | None = None) -> ProviderRegistry:
    wanted = set(only) if only is not None else set(PROVIDER_NAMES)
    timeout = settings.llm_timeout_seconds
    retries = settings.llm_max_retries
    providers: dict[str, LLMProvider] = {}
    if "openai" in wanted and settings.openai_api_key is not None:
        from honeybee.llm.openai_compat import OpenAICompatibleProvider

        providers["openai"] = OpenAICompatibleProvider(
            "openai",
            base_url=settings.openai_base_url,
            api_key=settings.openai_api_key.get_secret_value(),
            max_tokens_field="max_completion_tokens",
            json_mode=True,
            timeout=timeout,
            max_retries=retries,
        )
    if "anthropic" in wanted and settings.anthropic_api_key is not None:
        from honeybee.llm.anthropic_api import AnthropicProvider

        providers["anthropic"] = AnthropicProvider(
            api_key=settings.anthropic_api_key.get_secret_value(),
            base_url=settings.anthropic_base_url,
            timeout=timeout,
            max_retries=retries,
        )
    if "gemini" in wanted and settings.gemini_api_key is not None:
        from honeybee.llm.gemini import GeminiProvider

        providers["gemini"] = GeminiProvider(
            api_key=settings.gemini_api_key.get_secret_value(),
            base_url=settings.gemini_base_url,
            timeout=timeout,
            max_retries=retries,
        )
    if "local" in wanted and settings.local_llm_base_url:
        from honeybee.llm.openai_compat import OpenAICompatibleProvider

        if settings.env == "production" and not settings.local_llm_base_url.startswith("https://"):
            log.warning("local_llm_base_url is not https: prompts and completions travel unencrypted")
        key = settings.local_llm_api_key.get_secret_value() if settings.local_llm_api_key else None
        providers["local"] = OpenAICompatibleProvider(
            "local",
            base_url=settings.local_llm_base_url,
            api_key=key,
            max_tokens_field="max_tokens",
            timeout=timeout,
            max_retries=retries,
        )
    if "mock" in wanted and settings.llm_mock_enabled:
        providers["mock"] = MockProvider()
    return ProviderRegistry(providers)
