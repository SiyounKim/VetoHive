"""A production gateway refuses to start without a receipt signing key (RR-37, H2)."""

from __future__ import annotations

import base64
import logging
import secrets

import pytest

from honeybee.config import Settings
from honeybee.services import Services


def _production(**overrides: object) -> Settings:
    """Settings that pass every other production check."""
    values: dict[str, object] = {
        "env": "production",
        "api_key_pepper": secrets.token_urlsafe(48),
        "audit_hmac_key": secrets.token_urlsafe(48),
        "honeytoken_hmac_key": secrets.token_urlsafe(48),
        "encryption_keys": "1:" + base64.b64encode(secrets.token_bytes(32)).decode(),
        "cookie_secure": True,
        "database_url": "postgresql+asyncpg://honeybee_app:unit-test-only@db.invalid:5432/honeybee",
        "redis_url": None,
        "receipt_signing_key": None,
    }
    return Settings(**(values | overrides))  # type: ignore[arg-type]


@pytest.mark.parametrize("surface", ["gateway", "all"])
def test_a_production_gateway_refuses_to_start_without_a_receipt_key(surface: str) -> None:
    with pytest.raises(ValueError, match="HONEYBEE_RECEIPT_SIGNING_KEY is not set"):
        Services.from_settings(_production(api_surface=surface))


async def test_the_admin_surface_signs_no_receipts_and_needs_no_key() -> None:
    services = Services.from_settings(_production(api_surface="admin"))
    await services.aclose()


async def test_a_configured_key_gives_every_process_the_same_verification_key() -> None:
    settings = _production(
        api_surface="gateway", receipt_signing_key=base64.b64encode(secrets.token_bytes(32)).decode()
    )
    first, second = Services.from_settings(settings), Services.from_settings(settings)
    try:
        # A receipt signed by one replica, or before a restart, verifies against the other's key.
        assert first.receipts.public_jwk() == second.receipts.public_jwk()
    finally:
        await first.aclose()
        await second.aclose()


async def test_outside_production_the_gateway_falls_back_to_a_key_per_process(
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(env="test", api_surface="gateway", redis_url=None, receipt_signing_key=None)
    with caplog.at_level(logging.WARNING, logger="honeybee"):
        first, second = Services.from_settings(settings), Services.from_settings(settings)
    try:
        assert "no receipt signing key configured; using an ephemeral key" in caplog.text
        assert first.receipts.key_id != second.receipts.key_id
    finally:
        await first.aclose()
        await second.aclose()
