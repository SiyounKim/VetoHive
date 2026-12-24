"""Which providers exist, and the configuration rules around them."""

from __future__ import annotations

import base64
import os
from typing import Any

import pytest

from honeybee.config import Settings
from honeybee.detection.llm_classifier import LLMClassifierDetector
from honeybee.llm.base import ChatRequest, ChatResponse, MockProvider
from honeybee.llm.registry import ProviderRegistry, build_registry
from honeybee.services import Services, _llm_classifier

NO_PROVIDERS: dict[str, Any] = {
    "openai_api_key": None,
    "anthropic_api_key": None,
    "gemini_api_key": None,
    "local_llm_base_url": None,
}


def settings(**overrides: Any) -> Settings:
    return Settings(**{"env": "test", **NO_PROVIDERS, **overrides})


def production(**overrides: Any) -> Settings:
    secret = "s" * 40
    fields: dict[str, Any] = {
        "env": "production",
        "api_key_pepper": secret,
        "audit_hmac_key": secret,
        "honeytoken_hmac_key": secret,
        "encryption_keys": "1:" + base64.b64encode(os.urandom(32)).decode(),
        "cookie_secure": True,
        "database_url": "postgresql+asyncpg://honeybee_app:not-the-dev-password@db:5432/honeybee",
        **NO_PROVIDERS,
    }
    fields.update(overrides)
    return Settings(**fields)


async def test_only_configured_providers_are_registered() -> None:
    assert build_registry(settings()).names() == ["mock"]
    assert build_registry(settings(llm_mock_enabled=False)).names() == []
    full = build_registry(
        settings(
            openai_api_key="sk-1",
            anthropic_api_key="sk-ant-1",
            gemini_api_key="g-1",
            local_llm_base_url="http://llm.internal:8000/v1",
        )
    )
    assert full.names() == ["anthropic", "gemini", "local", "mock", "openai"]
    await full.aclose()
    only = build_registry(settings(openai_api_key="sk-1", gemini_api_key="g-1"), only=["openai"])
    assert only.names() == ["openai"]
    await only.aclose()


def test_production_disables_the_mock_provider_by_default() -> None:
    assert production().llm_mock_enabled is False
    assert settings().llm_mock_enabled is True


@pytest.mark.parametrize(
    ("overrides", "problem"),
    [
        ({"llm_mock_enabled": True}, "llm_mock_enabled must be false in production"),
        ({"openai_base_url": "http://api.openai.test/v1"}, "openai_base_url must use https in production"),
        ({"anthropic_base_url": "http://anthropic.test"}, "anthropic_base_url must use https in production"),
        ({"gemini_base_url": "http://gemini.test"}, "gemini_base_url must use https in production"),
    ],
)
def test_production_refuses_unsafe_provider_settings(overrides: dict[str, Any], problem: str) -> None:
    with pytest.raises(ValueError, match=problem):
        production(**overrides)


def test_llm_classifier_wiring() -> None:
    registry = ProviderRegistry({"mock": MockProvider()})
    assert _llm_classifier(settings(), registry) is None
    with pytest.raises(ValueError, match="set both"):
        _llm_classifier(settings(llm_classifier_provider="mock"), registry)
    with pytest.raises(ValueError, match="not configured"):
        # Configured but unusable: refusing to start beats silently running without it.
        _llm_classifier(settings(llm_classifier_provider="openai", llm_classifier_model="m"), registry)
    detector = _llm_classifier(settings(llm_classifier_provider="mock", llm_classifier_model="m"), registry)
    assert isinstance(detector, LLMClassifierDetector)


@pytest.mark.parametrize(("configured", "engine_waits"), [(4.0, 4.5), (1.0, 4.0), (10.0, 10.5)])
def test_the_classifiers_time_limit_is_the_one_configured(configured: float, engine_waits: float) -> None:
    """The engine's own limit for asynchronous detectors comes later, so it never cuts this one short."""
    services = Services.from_settings(
        settings(
            llm_classifier_provider="mock",
            llm_classifier_model="m",
            llm_classifier_timeout_seconds=configured,
        )
    )
    (classifier,) = [d for d in services.detection.async_detectors if isinstance(d, LLMClassifierDetector)]
    assert (classifier.timeout, services.detection.async_timeout) == (configured, engine_waits)


class Failing:
    name = "failing"

    def __init__(self) -> None:
        self.closed = False

    async def chat(self, request: ChatRequest) -> ChatResponse:
        raise NotImplementedError

    async def aclose(self) -> None:
        self.closed = True
        raise RuntimeError("close failed")


async def test_closing_one_provider_does_not_stop_the_others() -> None:
    first, second = Failing(), Failing()
    await ProviderRegistry({"a": first, "b": second}).aclose()
    assert first.closed and second.closed
