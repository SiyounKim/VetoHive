"""HTTP hardening: body limits, security headers, health and metrics endpoints."""

from __future__ import annotations

import httpx
import pytest

from tests.integration.conftest import (
    Session,
)

pytestmark = pytest.mark.db


async def test_streamed_bodies_are_size_limited(admin: Session) -> None:
    """Chunked uploads without Content-Length are capped too (no unbounded buffering)."""

    async def chunks():  # type: ignore[no-untyped-def]
        for _ in range(40):
            yield b"x" * 10_000

    r = await admin.client.post(
        "/v1/admin/policies",
        content=chunks(),
        headers={"X-CSRF-Token": admin.csrf, "Content-Type": "application/json"},
    )
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "payload_too_large"


async def test_health_and_metrics(client: httpx.AsyncClient) -> None:
    assert (await client.get("/healthz")).json() == {"status": "ok"}
    ready = await client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json()["checks"]["database"] == "ok"
    metrics = await client.get("/metrics")
    assert metrics.status_code == 200
    assert "honeybee_tool_calls_total" in metrics.text
