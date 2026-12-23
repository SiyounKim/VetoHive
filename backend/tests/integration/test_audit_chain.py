"""Tamper-evident audit chain (SR-23, T05, T25)."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy import text

from honeybee.db.session import Database
from tests.integration.conftest import (
    Session,
    TenantInfo,
    call,
    create_agent,
    standard_setup,
)

pytestmark = pytest.mark.db


async def test_audit_chain_verifies_and_detects_tampering(
    client: httpx.AsyncClient, admin: Session, owner_database: Database, tenant: TenantInfo
) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    await call(client, agent, "email.send", {"to": "a@acme.example", "subject": "s", "body": "b"})
    result = await admin.ok("get", "/v1/admin/audit/verify")
    assert result["ok"] is True
    assert result["checked"] >= 5
    trail = await admin.ok("get", "/v1/admin/audit?action=tool_call")
    assert trail["entries"][0]["actor_type"] == "agent"

    # The runtime role cannot rewrite history at all ...
    async with admin_db_tx(owner_database, tenant) as tx:
        await tx.execute(
            text(
                "UPDATE audit_log SET details = '{\"forged\": true}'::jsonb WHERE tenant_id = :t AND seq = 2"
            ),
            {"t": str(tenant.id)},
        )
    # ... and if someone with owner access does, verification pinpoints it.
    result = await admin.ok("get", "/v1/admin/audit/verify")
    assert result["ok"] is False
    assert result["error"] == "mac_mismatch"
    assert result["failed_seq"] == 2


def admin_db_tx(owner_database: Database, tenant: TenantInfo):  # type: ignore[no-untyped-def]
    return owner_database.tenant_tx(tenant.id)


async def test_runtime_role_cannot_modify_audit_log(
    database: Database, admin: Session, tenant: TenantInfo
) -> None:
    from sqlalchemy.exc import DBAPIError

    with pytest.raises(DBAPIError):
        async with database.tenant_tx(tenant.id) as tx:
            await tx.execute(text("DELETE FROM audit_log WHERE tenant_id = :t"), {"t": str(tenant.id)})


async def test_concurrent_writers_keep_the_audit_chain_intact(
    client: httpx.AsyncClient, admin: Session
) -> None:
    import asyncio

    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])

    def mail(i: int) -> dict[str, str]:
        return {"to": "a@acme.example", "subject": f"s-{i}", "body": "b"}

    calls = [call(client, agent, "email.send", mail(i), session_id=f"s-{i}") for i in range(8)]
    admin_writes = [admin.post("/v1/admin/agents", {"slug": f"par-{i}-agent", "name": "p"}) for i in range(4)]
    results = await asyncio.gather(*calls, *admin_writes)
    assert all(r.status_code in (200, 201) for r in results), [
        r.text for r in results if r.status_code >= 300
    ]
    verdict = await admin.ok("get", "/v1/admin/audit/verify")
    assert verdict["ok"] is True, verdict
