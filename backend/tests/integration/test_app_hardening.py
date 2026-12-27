"""HTTP hardening: body limits, security headers, health and metrics endpoints."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy import text

from honeybee.db.schema import REVISION
from honeybee.db.session import Database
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


@pytest.mark.parametrize(
    ("revision", "state", "status"),
    [("0017", "behind", 503), ("0999", "ahead", 200), ("1001", "incompatible", 503)],
)
async def test_a_process_is_ready_only_with_a_schema_that_it_can_work_with(
    client: httpx.AsyncClient, owner_database: Database, caplog: pytest.LogCaptureFixture, revision: str,
    state: str, status: int,
) -> None:  # fmt: skip
    """So that no traffic goes to a new version whose migrations have not run, and an older version, to which
    somebody has gone back, is not kept from working."""

    async def set_to(value: str) -> None:
        async with owner_database.system_tx() as tx:
            await tx.execute(text("UPDATE alembic_version SET version_num = :value"), {"value": value})

    await set_to(revision)
    try:
        answers = [await client.get("/readyz") for _ in range(3)]
    finally:
        await set_to(REVISION)
    assert [r.status_code for r in answers] == [status] * 3
    assert answers[0].json()["checks"] == {"database": "ok", "schema": state}
    told = [record.getMessage() for record in caplog.records if "not ready" in record.getMessage()]
    why = f"not ready: the database has schema {revision}, and this version was written for {REVISION}"
    assert told == ([why] if status == 503 else [])  # once, and not every ten seconds
    assert (await client.get("/readyz")).json()["status"] == "ready"


async def test_health_and_metrics(client: httpx.AsyncClient) -> None:
    assert (await client.get("/healthz")).json() == {"status": "ok"}
    ready = await client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json()["checks"] == {"database": "ok", "schema": "ok"}
    metrics = await client.get("/metrics")
    assert metrics.status_code == 200
    assert "honeybee_tool_calls_total" in metrics.text
