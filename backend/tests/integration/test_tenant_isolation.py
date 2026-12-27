"""Tenant isolation is enforced by PostgreSQL RLS, not only by application filters (SR-02).

These tests deliberately issue queries *without* ``WHERE tenant_id = ...`` to prove that a
forgotten filter fails closed.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import delete, func, insert, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError

from honeybee.db.models import Agent, AgentExposure, Approval, ApprovalDecision, AuditLog, Tenant
from honeybee.db.session import Database
from tests.conftest import unique_slug

pytestmark = pytest.mark.db


async def _make_tenant(owner_db: Database) -> uuid.UUID:
    tid = uuid.uuid4()
    async with owner_db.tenant_tx(tid) as s:
        s.add(Tenant(id=tid, slug=unique_slug(), name="T"))
        await s.flush()
        s.add(Agent(tenant_id=tid, slug=unique_slug("bot"), name="bot"))
    return tid


async def test_unfiltered_query_only_sees_own_tenant(database: Database, owner_database: Database) -> None:
    a, b = await _make_tenant(owner_database), await _make_tenant(owner_database)
    async with database.tenant_tx(a) as s:
        rows = (await s.execute(select(Agent.tenant_id))).scalars().all()  # no WHERE clause on purpose
    assert rows
    assert set(rows) == {a}
    async with database.tenant_tx(b) as s:
        rows = (await s.execute(select(Agent.tenant_id))).scalars().all()
    assert set(rows) == {b}


async def test_no_tenant_context_sees_nothing(database: Database, owner_database: Database) -> None:
    await _make_tenant(owner_database)
    async with database.system_tx() as s:
        assert (await s.execute(select(func.count()).select_from(Agent))).scalar_one() == 0
        assert (await s.execute(select(func.count()).select_from(Tenant))).scalar_one() == 0


async def test_cross_tenant_write_rejected(database: Database, owner_database: Database) -> None:
    a, b = await _make_tenant(owner_database), await _make_tenant(owner_database)
    with pytest.raises(DBAPIError, match="row-level security"):  # noqa: PT012
        async with database.tenant_tx(a) as s:
            s.add(Agent(tenant_id=b, slug=unique_slug("evil"), name="planted"))
            await s.flush()


async def test_cross_tenant_update_is_noop(database: Database, owner_database: Database) -> None:
    a, b = await _make_tenant(owner_database), await _make_tenant(owner_database)
    async with database.tenant_tx(a) as s:
        result = await s.execute(update(Agent).where(Agent.tenant_id == b).values(status="suspended"))
        assert result.rowcount == 0  # type: ignore[attr-defined]
    async with owner_database.tenant_tx(b) as s:
        statuses = (await s.execute(select(Agent.status))).scalars().all()
    assert statuses == ["active"]


async def test_tenant_context_does_not_leak_across_pooled_connections(
    database: Database, owner_database: Database
) -> None:
    a = await _make_tenant(owner_database)
    for _ in range(3):
        async with database.tenant_tx(a) as s:
            await s.execute(select(Agent.id))
    async with database.system_tx() as s:
        setting = (await s.execute(text("SELECT current_setting('app.tenant_id', true)"))).scalar_one()
        count = (await s.execute(select(func.count()).select_from(Agent))).scalar_one()
    assert setting in (None, "")
    assert count == 0


async def test_audit_log_is_append_only_for_app_role(database: Database, owner_database: Database) -> None:
    a = await _make_tenant(owner_database)
    with pytest.raises(ProgrammingError, match="permission denied"):
        async with database.tenant_tx(a) as s:
            await s.execute(update(AuditLog).values(action="tampered"))
    with pytest.raises(ProgrammingError, match="permission denied"):
        async with database.tenant_tx(a) as s:
            await s.execute(text("DELETE FROM audit_log"))


async def test_what_an_approver_decided_cannot_be_changed_by_the_app_role(
    database: Database, owner_database: Database
) -> None:
    """Several people have to approve some operations: nobody may turn one decision into two."""
    a, b = await _make_tenant(owner_database), await _make_tenant(owner_database)
    now = datetime.now(UTC)
    async with database.tenant_tx(a) as s:
        agent = (await s.execute(select(Agent.id))).scalar_one()
        approval = Approval(
            tenant_id=a,
            agent_id=agent,
            operation_hash="0" * 64,
            tool_name="t",
            requested_at=now,
            expires_at=now,
        )
        s.add(approval)
        await s.flush()
        decided = {"approval_id": approval.id, "user_id": uuid.uuid4(), "user_email": "a@a.example",
                   "decision": "approved", "decided_at": now}  # fmt: skip
        s.add(ApprovalDecision(tenant_id=a, **decided))
    for change in (
        update(ApprovalDecision).values(user_id=uuid.uuid4()),
        delete(ApprovalDecision),
    ):
        with pytest.raises(ProgrammingError, match="permission denied"):
            async with database.tenant_tx(a) as s:
                await s.execute(change)
    with pytest.raises(IntegrityError, match="pk_approval_decisions"):  # the same person again
        async with database.tenant_tx(a) as s:
            await s.execute(insert(ApprovalDecision).values(tenant_id=a, **decided))
    with pytest.raises(DBAPIError, match="row-level security"):
        async with database.tenant_tx(b) as s:
            await s.execute(
                insert(ApprovalDecision).values(tenant_id=a, **decided | {"user_id": uuid.uuid4()})
            )
    async with database.tenant_tx(b) as s:
        assert (await s.execute(select(func.count()).select_from(ApprovalDecision))).scalar_one() == 0


async def test_what_an_agent_took_in_is_not_another_tenants_to_read_or_change(
    database: Database, owner_database: Database
) -> None:
    """Labels that outlive a session hold an agent's mails and notes (RR-5): another tenant must not be
    able to clear them, nor to put them on somebody else's agent."""
    a, b = await _make_tenant(owner_database), await _make_tenant(owner_database)
    now = datetime.now(UTC)
    async with database.tenant_tx(b) as s:
        exposed = (await s.execute(select(Agent.id))).scalar_one()
        clean = Agent(tenant_id=b, slug=unique_slug("bot"), name="another bot")
        s.add(clean)
        await s.flush()
        s.add(AgentExposure(agent_id=exposed, tenant_id=b, untrusted_content_at=now))
        other = clean.id

    async with database.tenant_tx(a) as s:
        assert (await s.execute(select(func.count()).select_from(AgentExposure))).scalar_one() == 0
        cleared = await s.execute(update(AgentExposure).values(untrusted_content_at=None))
        assert cleared.rowcount == 0  # type: ignore[attr-defined]
    with pytest.raises(DBAPIError, match="row-level security"):
        async with database.tenant_tx(a) as s:
            await s.execute(
                insert(AgentExposure).values(agent_id=other, tenant_id=b, untrusted_content_at=now)
            )
    for tenant in (a, b):  # not even the agent's own tenant forgets by deleting
        with pytest.raises(ProgrammingError, match="permission denied"):
            async with database.tenant_tx(tenant) as s:
                await s.execute(delete(AgentExposure))
    async with database.tenant_tx(b) as s:
        kept = (await s.execute(select(AgentExposure.agent_id, AgentExposure.untrusted_content_at))).all()
    assert [tuple(row) for row in kept] == [(exposed, now)]


async def test_app_role_cannot_create_tenants(database: Database) -> None:
    tid = uuid.uuid4()
    with pytest.raises(ProgrammingError, match="permission denied"):  # noqa: PT012
        async with database.tenant_tx(tid) as s:
            s.add(Tenant(id=tid, slug=unique_slug(), name="rogue"))
            await s.flush()


async def test_auth_lookup_functions_return_only_tenant_id(
    database: Database, owner_database: Database
) -> None:
    tid = uuid.uuid4()
    slug = unique_slug()
    async with owner_database.tenant_tx(tid) as s:
        s.add(Tenant(id=tid, slug=slug, name="T"))
    async with database.system_tx() as s:
        resolved = (await s.execute(text("SELECT hb_auth.resolve_tenant(:s)"), {"s": slug})).scalar_one()
        missing = (await s.execute(text("SELECT hb_auth.resolve_tenant('nope-nope')"))).scalar_one()
    assert resolved == tid
    assert missing is None


async def test_every_tenant_table_has_forced_rls(database: Database) -> None:
    """Regression guard: a new table with tenant_id must ship with RLS enabled and forced."""
    async with database.system_tx() as s:
        rows = (
            await s.execute(
                text(
                    """
                    SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
                           EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid
                                   AND p.polname = 'tenant_isolation') AS has_policy
                    FROM pg_class c
                    JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id'
                    WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace
                    """
                )
            )
        ).all()
    assert len(rows) >= 20
    offenders = [r.relname for r in rows if not (r.relrowsecurity and r.relforcerowsecurity and r.has_policy)]
    assert offenders == []


async def test_only_tables_about_the_deployment_have_no_tenant(database: Database) -> None:
    """A table without a tenant is readable for every tenant's requests, so a new one needs a reason. These
    two say which migrations were applied, and when a backup was made. The application role can read them and
    nothing more."""
    async with database.system_tx() as s:
        rows = await s.execute(
            text(
                """
                SELECT c.relname, has_table_privilege(c.oid, 'SELECT') AS reads,
                       has_table_privilege(c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE') AS writes
                FROM pg_class c
                WHERE c.relkind IN ('r', 'p', 'v', 'm') AND c.relnamespace = 'public'::regnamespace
                  AND NOT c.relrowsecurity
                """
            )
        )
        found = {r.relname: (r.reads, r.writes) for r in rows}
    assert found == {"alembic_version": (True, False), "maintenance_runs": (True, False)}
