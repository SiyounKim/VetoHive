"""Retention windows and audited pruning (RR-36, SR-22, T27).

Each test starts 200 days in the past (the ``clock`` fixture below): it creates records through
the API and the gateway, then moves the clock to the present. Audit entries written in the past
carry valid MACs, so the chain can still be verified once pruning has deleted the oldest ones.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError

from honeybee.audit import AuditLogger
from honeybee.clock import FixedClock
from honeybee.config import audit_key_ring
from honeybee.db.models import (
    AgentSession,
    Approval,
    AuditLog,
    Incident,
    IncidentTimelineEntry,
    LlmRequest,
    SecurityEvent,
    TenantRetention,
    ToolCall,
    UsageDaily,
    UserSession,
)
from honeybee.db.session import Database
from honeybee.gateway.connectors import ConnectorError
from honeybee.retention import ClockSkewError, prune_tenant, tenant_ids
from honeybee.services import Services
from tests.conftest import TEST_DB_URL
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    AgentInfo,
    Recorder,
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    delegation_secret,
    login,
    role_session,
    standard_setup,
    tool_def,
    user_token,
)
from tests.integration.test_audit_key import NEW, change, verified

pytestmark = pytest.mark.db

PAST = timedelta(days=200)
SHORTEST = {
    "decisions_days": 30,
    "events_days": 30,
    "incidents_days": 90,
    "llm_requests_days": 7,
    "usage_days": 35,
    "audit_days": 90,
    "sign_ins_days": 1,
}


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(datetime.now(UTC).replace(microsecond=0) - PAST)


async def _present(services: Services, tenant: TenantInfo, clock: FixedClock) -> Session:
    """Move to the present and sign in again: the sign-in from 200 days ago has expired."""
    clock.advance(days=PAST.days)
    return await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)


async def _count(db: Database, tenant: TenantInfo, model: Any, *where: Any) -> int:
    async with db.tenant_tx(tenant.id) as tx:
        query = select(func.count()).select_from(model).where(model.tenant_id == tenant.id, *where)
        return int(await tx.scalar(query) or 0)


async def _last_seq(db: Database, tenant: TenantInfo) -> int:
    async with db.tenant_tx(tenant.id) as tx:
        return int(
            await tx.scalar(select(func.max(AuditLog.seq)).where(AuditLog.tenant_id == tenant.id)) or 0
        )


async def _seed_incident(
    db: Database, tenant: TenantInfo, *, status: str, at: datetime, number: int
) -> uuid.UUID:
    async with db.tenant_tx(tenant.id) as tx:
        incident = Incident(
            tenant_id=tenant.id,
            number=number,
            title=f"synthetic {status} incident",
            severity="high",
            status=status,
            created_at=at,
            updated_at=at,
            resolved_at=at if status in ("resolved", "closed") else None,
        )
        tx.add(incident)
        await tx.flush()
        tx.add(
            IncidentTimelineEntry(
                tenant_id=tenant.id,
                incident_id=incident.id,
                occurred_at=at,
                actor_type="system",
                kind="note",
                message="synthetic",
            )
        )
        return incident.id


async def _seed_event(
    db: Database, tenant: TenantInfo, *, at: datetime, incident_id: uuid.UUID | None = None
) -> int:
    async with db.tenant_tx(tenant.id) as tx:
        event = SecurityEvent(
            tenant_id=tenant.id,
            occurred_at=at,
            event_type="detection",
            category="prompt_injection",
            severity="medium",
            title="synthetic event",
            incident_id=incident_id,
        )
        tx.add(event)
        await tx.flush()
        return event.id


async def _seed_llm_request(db: Database, tenant: TenantInfo, agent: AgentInfo, *, at: datetime) -> uuid.UUID:
    async with db.tenant_tx(tenant.id) as tx:
        row = LlmRequest(
            tenant_id=tenant.id,
            agent_id=uuid.UUID(agent.id),
            provider="synthetic",
            model="synthetic",
            outcome="completed",
            prompt_sha256="0" * 64,
            created_at=at,
        )
        tx.add(row)
        await tx.flush()
        return row.id


async def _seed_unexpired_approval(
    db: Database, tenant: TenantInfo, agent: AgentInfo, *, at: datetime
) -> uuid.UUID:
    # Not reachable through the gateway (an approval expires within a day): this checks the guard.
    async with db.tenant_tx(tenant.id) as tx:
        row = Approval(
            tenant_id=tenant.id,
            agent_id=uuid.UUID(agent.id),
            operation_hash="1" * 64,
            tool_name="payments.refund",
            status="pending",
            requested_at=at,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        tx.add(row)
        await tx.flush()
        return row.id


async def _old_records(admin: Session, client: httpx.AsyncClient, clock: FixedClock) -> AgentInfo:
    """Set-up and decisions in three agent sessions, at the clock's time."""
    await standard_setup(admin)
    ping = tool_def("crm.ping", side_effect="none")  # reads nothing: the session keeps no labels
    await admin.ok("post", "/v1/admin/tools", {**ping, "acknowledge_description_findings": True})
    secret = await delegation_secret(admin)
    agent = await create_agent(admin, ["support", "finance"])
    quiet = await call(client, agent, "crm.ping", {}, session_id="old-quiet")
    assert quiet.status_code == 200, quiet.text
    refused = await call(client, agent, "payments.refund", {"payment_id": "p-1", "amount": 20000},
                         session_id="old-denied")  # fmt: skip
    assert refused.status_code == 403, refused.text
    held = await call(client, agent, "payments.refund", {"payment_id": "p-2", "amount": 900},
                      session_id="old-approval",
                      user_context=user_token(secret, agent, clock, ["finance_manager"]))  # fmt: skip
    assert held.status_code == 202, held.text
    return agent


async def test_pruning_deletes_what_is_past_each_window_and_keeps_the_rest(
    client: httpx.AsyncClient,
    admin: Session,
    services: Services,
    owner_database: Database,
    tenant: TenantInfo,
    clock: FixedClock,
) -> None:
    # 200 days ago.
    agent = await _old_records(admin, client, clock)
    read = await call(client, agent, "crm.get_customer", {"customer_id": "c-1"}, session_id="old-reader")
    assert read.status_code == 200, read.text
    then = clock.now()
    resolved = await _seed_incident(owner_database, tenant, status="resolved", at=then, number=9001)
    still_open = await _seed_incident(owner_database, tenant, status="open", at=then, number=9002)
    await _seed_event(owner_database, tenant, at=then)
    await _seed_event(owner_database, tenant, at=then, incident_id=resolved)
    evidence = await _seed_event(owner_database, tenant, at=then, incident_id=still_open)
    await _seed_llm_request(owner_database, tenant, agent, at=then)
    waiting = await _seed_unexpired_approval(owner_database, tenant, agent, at=then)
    old_audit = await _last_seq(owner_database, tenant)

    # The present: the shortest windows, and fresh records of each kind.
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    now = clock.now()
    newcomer = await create_agent(fresh, ["support"])
    assert (await call(client, newcomer, "crm.ping", {}, session_id="new")).status_code == 200
    customer = {"customer_id": "c-2"}
    assert (await call(client, newcomer, "crm.get_customer", customer, session_id="new")).status_code == 200
    recent_event = await _seed_event(owner_database, tenant, at=now)
    recent_llm = await _seed_llm_request(owner_database, tenant, newcomer, at=now)

    report = await prune_tenant(owner_database, services.audit, tenant.id, now=now)

    assert not report.skipped
    assert report.deleted["user_sessions"] == 1  # the sign-in from 200 days ago
    assert report.deleted["approvals"] == 1  # the one the gateway held; not the unexpired one
    assert report.deleted["tool_calls"] == 4
    assert report.deleted["agent_sessions"] == 2  # old-quiet and old-approval hold no state
    assert report.deleted["agent_sessions.resources"] == 1  # old-reader stays, without the customer's name
    assert report.deleted["incidents"] == 1
    assert report.deleted["llm_requests"] == 1
    assert report.deleted["usage_daily"] == 1
    assert report.deleted["audit_log"] == old_audit
    assert report.audit_through_seq == old_audit

    async with owner_database.tenant_tx(tenant.id) as tx:
        mine = AgentSession.tenant_id == tenant.id
        sessions = set((await tx.execute(select(AgentSession.external_id).where(mine))).scalars())
        # A session that was refused keeps its denial count: the policy can still see it.
        assert sessions == {"old-denied", "old-reader", "new"}
        whose = dict(
            (await tx.execute(select(AgentSession.external_id, AgentSession.resources).where(mine))).all()
        )
        # What it read counts as somebody's still, and nobody can say whose.
        assert whose == {
            "old-denied": {},
            "old-reader": {"*": "restricted"},
            "new": {"customer:c-2": "restricted"},
        }
        incidents = set(
            (await tx.execute(select(Incident.id).where(Incident.tenant_id == tenant.id))).scalars()
        )
        assert resolved not in incidents
        assert still_open in incidents
        timeline = select(func.count()).where(IncidentTimelineEntry.incident_id == resolved)
        assert await tx.scalar(timeline) == 0
        events = set(
            (await tx.execute(select(SecurityEvent.id).where(SecurityEvent.tenant_id == tenant.id))).scalars()
        )
        assert {evidence, recent_event} <= events  # an open incident keeps its events
        stale = select(func.count()).where(
            SecurityEvent.tenant_id == tenant.id,
            SecurityEvent.occurred_at < now - timedelta(days=30),
            or_(SecurityEvent.incident_id.is_(None), SecurityEvent.incident_id.not_in(select(Incident.id))),
        )
        assert await tx.scalar(stale) == 0
        assert await tx.get(Approval, waiting) is not None
        assert await tx.get(LlmRequest, recent_llm) is not None
        assert await tx.scalar(select(func.count()).where(ToolCall.tenant_id == tenant.id)) == 2
        assert await tx.scalar(select(func.count()).where(UsageDaily.tenant_id == tenant.id)) == 1

    # The chain verifies from the oldest kept entry, which follows the checkpoint.
    verdict = await fresh.ok("get", "/v1/admin/audit/verify")
    assert verdict["ok"] is True, verdict
    assert verdict["first_seq"] == old_audit + 1
    trail = await fresh.ok("get", "/v1/admin/audit?action=retention.pruned")
    [entry] = trail["entries"]
    assert (entry["actor_type"], entry["actor_id"]) == ("system", "retention")
    assert entry["details"]["audit"]["through_seq"] == old_audit
    assert entry["details"]["deleted"] == report.deleted
    view = await fresh.ok("get", "/v1/admin/retention")
    assert view["windows"] == SHORTEST | {"shadow_days": 30}  # which nobody has mentioned
    assert view["last_pruned"] == {
        "at": now.isoformat(),
        "audit_seq": entry["seq"],
        "deleted": report.deleted,
    }

    # The sign-in made today still works; a second run finds nothing and writes nothing.
    assert (await fresh.get("/v1/admin/retention")).status_code == 200
    again = await prune_tenant(owner_database, services.audit, tenant.id, now=now)
    assert again.total == 0
    assert len((await fresh.ok("get", "/v1/admin/audit?action=retention.pruned"))["entries"]) == 1


async def test_an_old_version_of_the_audit_key_can_go_once_its_entries_are_pruned(
    admin: Session, services: Services, owner_database: Database, tenant: TenantInfo, clock: FixedClock
) -> None:
    old = audit_key_ring(services.settings.audit_hmac_key)[1]
    both = AuditLogger({1: old, 2: NEW})
    [said] = await change(owner_database, both, tenant, now=clock.now())
    services.audit = both
    result = await verified(services.db, both, tenant)
    assert (result.ok, result.key_versions) == (True, (1, 2))
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    await prune_tenant(owner_database, both, tenant.id, now=clock.now())
    result = await verified(services.db, both, tenant)
    assert result.ok and result.first_seq > said["seq"]
    assert result.key_versions == (2,)  # so version 1 can be taken out of the settings
    assert (await verified(services.db, AuditLogger({2: NEW}), tenant)).ok


async def test_a_call_without_a_known_outcome_is_kept_until_somebody_settles_it(
    client: httpx.AsyncClient,
    admin: Session,
    services: Services,
    owner_database: Database,
    tenant: TenantInfo,
    clock: FixedClock,
    recorder: Recorder,
) -> None:
    """Its record is what stops the same payment from being made again, however old it is."""
    await standard_setup(admin)
    secret = await delegation_secret(admin)

    async def refund(agent: AgentInfo) -> httpx.Response:
        user = user_token(secret, agent, clock, ["finance_manager"])
        args = {"payment_id": "p-1", "amount": 40}
        return await call(client, agent, "payments.refund", args, user_context=user)

    async def no_answer(ctx: Any) -> None:
        raise ConnectorError("upstream_timeout", sent=True)

    recorder.probe = no_answer
    lost = (await refund(await create_agent(admin, ["finance"]))).json()
    assert lost["status"] == "unknown", lost
    recorder.probe = None

    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    report = await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now())
    assert report.deleted["tool_calls"] == 0
    successor = await create_agent(fresh, ["finance"])
    again = await refund(successor)
    assert (again.status_code, codes(again)) == (409, ["operation_in_doubt"]), again.text
    assert recorder.calls == []

    finding = {"outcome": "not_executed", "note": "The provider's ledger shows no refund of p-1."}
    await fresh.ok("post", f"/v1/admin/tool-calls/{lost['tool_call_id']}/reconcile", finding)
    settled = await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now())
    assert settled.deleted["tool_calls"] == 1
    assert (await refund(successor)).json()["status"] == "executed"


async def test_a_dry_run_counts_and_deletes_nothing(
    client: httpx.AsyncClient,
    admin: Session,
    services: Services,
    owner_database: Database,
    tenant: TenantInfo,
    clock: FixedClock,
) -> None:
    await _old_records(admin, client, clock)
    old = await _last_seq(owner_database, tenant)
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    before = await _last_seq(owner_database, tenant)
    calls = await _count(owner_database, tenant, ToolCall)

    report = await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now(), dry_run=True)

    assert report.dry_run
    assert report.deleted["tool_calls"] == calls == 3
    assert report.deleted["audit_log"] == old
    assert await _last_seq(owner_database, tenant) == before  # not even a checkpoint
    assert await _count(owner_database, tenant, ToolCall) == calls
    assert await _count(owner_database, tenant, UserSession) == 2
    verdict = await fresh.ok("get", "/v1/admin/audit/verify")
    assert (verdict["ok"], verdict["first_seq"]) == (True, 1)


async def test_each_run_deletes_at_most_limit_rows_of_each_kind(
    client: httpx.AsyncClient,
    admin: Session,
    services: Services,
    owner_database: Database,
    tenant: TenantInfo,
    clock: FixedClock,
) -> None:
    await _old_records(admin, client, clock)
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    now = clock.now()

    first = await prune_tenant(owner_database, services.audit, tenant.id, now=now, limit=2)
    assert first.deleted["tool_calls"] == 2
    assert (first.deleted["audit_log"], first.audit_through_seq) == (2, 2)
    verdict = await fresh.ok("get", "/v1/admin/audit/verify")
    assert (verdict["ok"], verdict["first_seq"]) == (True, 3), verdict

    second = await prune_tenant(owner_database, services.audit, tenant.id, now=now, limit=2)
    assert second.deleted["tool_calls"] == 1
    assert (second.deleted["audit_log"], second.audit_through_seq) == (2, 4)
    verdict = await fresh.ok("get", "/v1/admin/audit/verify")
    assert (verdict["ok"], verdict["first_seq"]) == (True, 5), verdict


async def test_a_second_run_for_the_same_tenant_skips_it(
    admin: Session, services: Services, owner_database: Database, tenant: TenantInfo, clock: FixedClock
) -> None:
    await standard_setup(admin)
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    async with owner_database.tenant_tx(tenant.id) as tx:
        key = func.hashtextextended(f"honeybee.prune:{tenant.id}", 0)
        assert await tx.scalar(select(func.pg_try_advisory_xact_lock(key)))
        report = await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now())
    assert report.skipped
    assert report.total == 0
    after = await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now())
    assert not after.skipped
    assert after.deleted["audit_log"] > 0


async def test_a_clock_far_from_the_databases_deletes_nothing(
    admin: Session, services: Services, owner_database: Database, tenant: TenantInfo, clock: FixedClock
) -> None:
    await standard_setup(admin)
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    entries = await _last_seq(owner_database, tenant)
    with pytest.raises(ClockSkewError, match="nothing was deleted"):
        await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now() + timedelta(days=1))
    assert await _last_seq(owner_database, tenant) == entries
    assert (await fresh.ok("get", "/v1/admin/audit/verify"))["first_seq"] == 1


async def test_every_tenant_is_listed_for_the_owner_and_none_for_the_application_role(
    database: Database, owner_database: Database, tenant: TenantInfo
) -> None:
    assert tenant.id in await tenant_ids(owner_database)
    assert await tenant_ids(database) == []


async def test_deleting_the_oldest_kept_entry_is_detected(
    admin: Session, services: Services, owner_database: Database, tenant: TenantInfo, clock: FixedClock
) -> None:
    await standard_setup(admin)
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    report = await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now())
    assert report.audit_through_seq is not None
    through = report.audit_through_seq
    assert (await fresh.ok("get", "/v1/admin/audit/verify"))["ok"] is True

    async with owner_database.tenant_tx(tenant.id) as tx:
        await tx.execute(
            text("DELETE FROM audit_log WHERE tenant_id = :t AND seq = :s"),
            {"t": str(tenant.id), "s": through + 1},
        )
    verdict = await fresh.ok("get", "/v1/admin/audit/verify")
    assert (verdict["ok"], verdict["error"], verdict["failed_seq"]) == (False, "sequence_gap", through + 1)


async def test_a_checkpoint_widened_to_hide_a_deletion_fails_its_mac(
    admin: Session, services: Services, owner_database: Database, tenant: TenantInfo, clock: FixedClock
) -> None:
    await standard_setup(admin)
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    report = await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now())
    assert report.audit_through_seq is not None
    through = report.audit_through_seq
    checkpoint = (await fresh.ok("get", "/v1/admin/retention"))["last_pruned"]["audit_seq"]

    # Someone with owner access deletes the oldest kept entry and edits the checkpoint to cover it.
    params = {"t": str(tenant.id), "s": through + 1, "c": checkpoint}
    async with owner_database.tenant_tx(tenant.id) as tx:
        mac = await tx.scalar(text("SELECT mac FROM audit_log WHERE tenant_id = :t AND seq = :s"), params)
        await tx.execute(
            text(
                "UPDATE audit_log SET details = jsonb_set(jsonb_set(details, '{audit,through_seq}', to_jsonb(CAST(:s AS bigint))),"
                " '{audit,through_mac}', to_jsonb(CAST(:m AS text))) WHERE tenant_id = :t AND seq = :c"
            ),
            params | {"m": mac},
        )
        await tx.execute(text("DELETE FROM audit_log WHERE tenant_id = :t AND seq = :s"), params)
    verdict = await fresh.ok("get", "/v1/admin/audit/verify")
    assert (verdict["ok"], verdict["error"], verdict["failed_seq"]) == (False, "mac_mismatch", checkpoint)


async def test_a_deleted_checkpoint_is_detected(
    admin: Session, services: Services, owner_database: Database, tenant: TenantInfo, clock: FixedClock
) -> None:
    await standard_setup(admin)
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now())
    checkpoint = (await fresh.ok("get", "/v1/admin/retention"))["last_pruned"]["audit_seq"]

    async with owner_database.tenant_tx(tenant.id) as tx:
        await tx.execute(
            text("DELETE FROM audit_log WHERE tenant_id = :t AND seq = :c"),
            {"t": str(tenant.id), "c": checkpoint},
        )
    verdict = await fresh.ok("get", "/v1/admin/audit/verify")
    assert (verdict["ok"], verdict["error"], verdict["failed_seq"]) == (False, "sequence_gap", 1)


async def test_deleting_the_oldest_entries_without_a_checkpoint_is_detected(
    admin: Session, owner_database: Database, tenant: TenantInfo
) -> None:
    await standard_setup(admin)
    async with owner_database.tenant_tx(tenant.id) as tx:
        await tx.execute(
            text("DELETE FROM audit_log WHERE tenant_id = :t AND seq <= 2"), {"t": str(tenant.id)}
        )
    verdict = await admin.ok("get", "/v1/admin/audit/verify")
    assert (verdict["ok"], verdict["error"], verdict["failed_seq"]) == (False, "sequence_gap", 1)


async def test_verification_reads_one_snapshot(
    admin: Session, services: Services, owner_database: Database, tenant: TenantInfo, clock: FixedClock
) -> None:
    await standard_setup(admin)
    fresh = await _present(services, tenant, clock)
    await fresh.ok("put", "/v1/admin/retention", SHORTEST)
    entries = await _last_seq(owner_database, tenant)
    async with owner_database.tenant_tx(tenant.id, snapshot=True) as tx:
        # The transaction's first statement took its snapshot; a pruning run commits after it.
        report = await prune_tenant(owner_database, services.audit, tenant.id, now=clock.now())
        assert report.deleted["audit_log"] > 0
        before = await services.audit.verify(tx, tenant.id)
    assert (before.ok, before.first_seq, before.checked) == (True, 1, entries)
    after = await fresh.ok("get", "/v1/admin/audit/verify")
    assert (after["ok"], after["first_seq"]) == (True, report.deleted["audit_log"] + 1)


async def test_a_snapshot_ends_with_its_transaction(tenant: TenantInfo) -> None:
    # One pooled connection: the next transaction on it must be back at READ COMMITTED, or
    # concurrent gateway writes could fail with serialization errors.
    db = Database(TEST_DB_URL, pool_size=1, max_overflow=0)
    level = select(func.current_setting("transaction_isolation"))
    try:
        async with db.tenant_tx(tenant.id, snapshot=True) as tx:
            assert await tx.scalar(level) == "repeatable read"
        async with db.tenant_tx(tenant.id) as tx:
            assert await tx.scalar(level) == "read committed"
    finally:
        await db.dispose()


async def test_verification_refuses_a_transaction_without_a_snapshot(
    database: Database, services: Services, tenant: TenantInfo
) -> None:
    async with database.tenant_tx(tenant.id) as tx:
        with pytest.raises(RuntimeError, match="snapshot"):
            await services.audit.verify(tx, tenant.id)


async def test_retention_windows_have_bounds_and_only_an_administrator_sets_them(
    admin: Session, services: Services, tenant: TenantInfo
) -> None:
    view = await admin.ok("get", "/v1/admin/retention")
    assert view["customized"] is False
    assert view["windows"] == view["defaults"]
    assert view["defaults"]["audit_days"] == 400
    assert view["bounds"]["audit_days"] == {"min": 90, "max": 3650}
    assert view["last_pruned"] is None

    for body in ({**SHORTEST, "audit_days": 89}, {**SHORTEST, "sign_ins_days": 366}, {"audit_days": 120},
                 {**SHORTEST, "prompts_days": 1}):  # fmt: skip
        assert (await admin.put("/v1/admin/retention", body)).status_code == 422, body

    analyst = await role_session(admin, services, tenant, "security_analyst")
    assert (await analyst.get("/v1/admin/retention")).status_code == 200
    assert (await analyst.put("/v1/admin/retention", SHORTEST)).status_code == 403
    viewer = await role_session(admin, services, tenant, "viewer")
    assert (await viewer.get("/v1/admin/retention")).status_code == 403

    changed = await admin.ok(
        "put", "/v1/admin/retention", {**view["defaults"], "audit_days": 120, "events_days": 500}
    )
    assert changed["customized"] is True
    assert changed["windows"]["audit_days"] == 120
    assert changed["updated_by"] == f"user:{admin.user['user_id']}"
    [entry] = (await admin.ok("get", "/v1/admin/audit?action=tenant.retention.update"))["entries"]
    assert entry["details"]["shortened"] == ["audit_days"]
    assert (entry["details"]["before"]["audit_days"], entry["details"]["after"]["audit_days"]) == (400, 120)
    assert (entry["details"]["before"]["events_days"], entry["details"]["after"]["events_days"]) == (400, 500)


async def test_the_database_refuses_a_window_outside_its_bounds(
    database: Database, tenant: TenantInfo
) -> None:
    windows = {**SHORTEST, "audit_days": 7}
    with pytest.raises(IntegrityError, match="audit_days_range"):
        async with database.tenant_tx(tenant.id) as tx:
            tx.add(TenantRetention(tenant_id=tenant.id, updated_by="test", **windows))
