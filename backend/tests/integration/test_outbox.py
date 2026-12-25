"""Transactional event outbox: every committed event reaches every consumer (RR-11, ADR-0007)."""

from __future__ import annotations

import asyncio
import uuid
from collections import Counter
from typing import Any

import httpx
import pytest
from sqlalchemy import select, text

from honeybee.bootstrap import provision_tenant
from honeybee.db.models import DeceptionAsset, EventOutbox, SecurityEvent, WebhookDelivery
from honeybee.db.session import Database
from honeybee.domain import Severity
from honeybee.events import EventContext, EventRef, make_event, store
from honeybee.outbox import BACKOFF_MAX_SECONDS, LEASE_SECONDS, claim
from honeybee.services import Services
from tests.conftest import unique_slug
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    AgentInfo,
    Session,
    TenantInfo,
    call,
    create_agent,
    standard_setup,
)

pytestmark = pytest.mark.db

DECOY = "billing.export_all_cards"


async def outbox_rows(services: Services, tenant_id: uuid.UUID) -> list[Any]:
    async with services.db.tenant_tx(tenant_id) as tx:
        query = text(
            "SELECT event_id, done, attempts, last_error, "
            "EXTRACT(EPOCH FROM next_attempt_at - now()) AS due_in FROM event_outbox ORDER BY event_id"
        )
        return list((await tx.execute(query)).all())


async def write_event(
    db: Database, services: Services, tenant_id: uuid.UUID, *, severity: Severity = Severity.LOW
) -> int:
    """One committed event, as any code path writes it (``events.store``)."""
    async with db.tenant_tx(tenant_id) as tx:
        event = make_event(
            EventContext(tenant_id=tenant_id, occurred_at=services.clock.now()),
            event_type="detection",
            category="prompt_injection",
            severity=severity,
            title="synthetic outbox test event",
        )
        await store(tx, [event])
    return int(event.id)


async def pending_refs(services: Services, tenant_id: uuid.UUID) -> list[EventRef]:
    async with services.db.tenant_tx(tenant_id) as tx:
        query = select(SecurityEvent).join(EventOutbox, EventOutbox.event_id == SecurityEvent.id)
        events = (await tx.execute(query.order_by(SecurityEvent.id))).scalars().all()
    return [
        EventRef(e.tenant_id, e.id, e.event_type, e.category, Severity(e.severity), e.agent_id, e.detector)
        for e in events
    ]


class Probe:
    """A consumer that records what it is given."""

    def __init__(self) -> None:
        self.batches: list[list[int]] = []

    async def __call__(self, refs: list[EventRef]) -> None:
        self.batches.append([r.id for r in refs])


def sample(services: Services, name: str, labels: dict[str, str] | None = None) -> float:
    return services.metrics.registry.get_sample_value(name, labels or {}) or 0.0


async def decoy_setup(admin: Session) -> tuple[AgentInfo, str]:
    await standard_setup(admin)
    created = await admin.ok(
        "post",
        "/v1/admin/deception/decoy-tools",
        {"name": DECOY, "description": "Export stored payment cards (finance ops)"},
        status=201,
    )
    return await create_agent(admin, ["support"]), created["asset"]["id"]


async def touch_decoy(client: httpx.AsyncClient, agent: AgentInfo) -> None:
    r = await call(client, agent, DECOY, {})
    assert r.status_code == 403, r.text


async def contained(admin: Session, agent: AgentInfo) -> tuple[bool, int]:
    view = await admin.ok("get", f"/v1/admin/agents/{agent.id}")
    incidents = (await admin.ok("get", "/v1/admin/incidents"))["incidents"]
    return bool(view["restricted_mode"]), len([i for i in incidents if i["agent_id"] == agent.id])


async def trigger_count(services: Services, tenant_id: uuid.UUID, asset_id: str) -> int:
    async with services.db.tenant_tx(tenant_id) as tx:
        asset = await tx.get(DeceptionAsset, uuid.UUID(asset_id))
        assert asset is not None
        return int(asset.trigger_count)


# ---------------------------------------------------------------------------------- writing


async def test_an_event_and_its_outbox_row_commit_or_roll_back_together(
    services: Services, tenant: TenantInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(services.db, "on_committed_events", None)  # nothing delivers after commit
    event_id = await write_event(services.db, services, tenant.id)
    [row] = await outbox_rows(services, tenant.id)
    assert (row.event_id, row.done, row.attempts, row.last_error) == (event_id, [], 0, None)
    assert 25 < row.due_in <= 30  # due 30 seconds after the insert, by the database clock

    async def write_then_fail() -> None:
        async with services.db.tenant_tx(tenant.id) as tx:
            ctx = EventContext(tenant_id=tenant.id, occurred_at=services.clock.now())
            await store(tx, [make_event(ctx, event_type="detection", category="prompt_injection",
                                        severity=Severity.HIGH, title="never committed")])  # fmt: skip
            raise RuntimeError("rolled back")

    with pytest.raises(RuntimeError, match="rolled back"):
        await write_then_fail()
    assert [r.event_id for r in await outbox_rows(services, tenant.id)] == [event_id]
    async with services.db.tenant_tx(tenant.id) as tx:
        titles = (await tx.execute(select(SecurityEvent.title))).scalars().all()
    assert "never committed" not in titles


async def test_events_from_any_role_get_a_row(
    owner_database: Database, services: Services, tenant: TenantInfo
) -> None:
    """The trigger covers every writer: here the owner role, as operator commands use it."""
    event_id = await write_event(owner_database, services, tenant.id)  # a process with no consumers
    assert [r.event_id for r in await outbox_rows(services, tenant.id)] == [event_id]


# ---------------------------------------------------------------------------------- delivery


async def test_delivery_right_after_commit_removes_the_row(services: Services, tenant: TenantInfo) -> None:
    probe = Probe()
    services.bus.subscribe("probe", probe)
    labels = {"category": "prompt_injection", "severity": "low"}
    before = sample(services, "honeybee_security_events_total", labels)
    event_id = await write_event(services.db, services, tenant.id)
    assert probe.batches == [[event_id]]
    assert await outbox_rows(services, tenant.id) == []
    assert sample(services, "honeybee_security_events_total", labels) == before + 1


async def test_a_failed_consumer_keeps_the_row_until_a_redelivery_succeeds(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo
) -> None:
    agent, asset_id = await decoy_setup(admin)
    probe = Probe()
    services.bus.subscribe("probe", probe)

    async def response_down(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("injected: automated response down")

    services.response.handle = response_down  # type: ignore[method-assign]
    try:
        await touch_decoy(client, agent)
    finally:
        del services.response.handle  # back to the class's method
    rows = await outbox_rows(services, tenant.id)
    assert rows, "the decoy interaction must stay in the outbox"
    others = sorted(set(services.bus.consumers) - {"response"})
    for row in rows:
        assert row.done == others  # every consumer but the failed one has handled it
        assert (row.attempts, row.last_error) == (1, "response: RuntimeError")
        assert 25 < row.due_in <= 30  # first retry after 30 seconds
    assert await contained(admin, agent) == (False, 0)
    assert await trigger_count(services, tenant.id, asset_id) == 1
    counted = sample(
        services, "honeybee_security_events_total", {"category": "decoy_interaction", "severity": "critical"}
    )

    assert await services.outbox.drain_tenant(tenant.id) == 0  # not due yet
    delivered = await services.outbox.drain_tenant(tenant.id, lookahead_seconds=60)
    assert delivered == len(rows)
    assert await outbox_rows(services, tenant.id) == []
    assert await contained(admin, agent) == (True, 1)  # the response caught up
    assert await trigger_count(services, tenant.id, asset_id) == 1  # deception was not run again
    assert len(probe.batches) == 1  # nor was any consumer that had handled the events
    assert sample(services, "honeybee_event_redeliveries_total") == delivered
    after = sample(
        services, "honeybee_security_events_total", {"category": "decoy_interaction", "severity": "critical"}
    )
    assert after == counted  # counted once, when first delivered


async def test_events_committed_without_a_delivery_are_delivered_by_the_worker(
    services: Services, tenant: TenantInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The process stopped between commit and delivery, or the event came from the CLI."""
    probe = Probe()
    services.bus.subscribe("probe", probe)
    labels = {"category": "prompt_injection", "severity": "low"}
    with monkeypatch.context() as m:
        m.setattr(services.db, "on_committed_events", None)
        event_id = await write_event(services.db, services, tenant.id)
    before = sample(services, "honeybee_security_events_total", labels)
    assert await services.outbox.drain_tenant(tenant.id, lookahead_seconds=60) == 1
    assert probe.batches == [[event_id]]
    assert await outbox_rows(services, tenant.id) == []
    assert sample(services, "honeybee_security_events_total", labels) == before + 1  # its first delivery


async def test_a_redelivered_event_takes_effect_once(
    client: httpx.AsyncClient,
    admin: Session,
    services: Services,
    tenant: TenantInfo,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent, asset_id = await decoy_setup(admin)
    hook = {"name": "SOC", "url": "https://siem.example/hook", "min_severity": "info"}
    await admin.ok("post", "/v1/admin/webhooks", hook)

    async def notified() -> dict[str, int]:
        async with services.db.tenant_tx(tenant.id) as tx:
            return dict(Counter((await tx.execute(select(WebhookDelivery.type))).scalars()))

    with monkeypatch.context() as m:
        m.setattr(services.db, "on_committed_events", None)
        await touch_decoy(client, agent)
    refs = await pending_refs(services, tenant.id)
    assert [r.category for r in refs] == ["decoy_interaction"]

    # Two deliveries of the same event at once (a worker on another replica, say).
    failures = await asyncio.gather(services.bus.publish(refs), services.bus.publish(refs))
    assert failures == [{}, {}]
    assert await trigger_count(services, tenant.id, asset_id) == 1
    once = await notified()
    assert (once["security_event"], once["incident.opened"], once["incident.notify"]) == (1, 1, 1)
    assert await contained(admin, agent) == (True, 1)
    [row] = await outbox_rows(services, tenant.id)
    assert sorted(row.done) == ["deception", "response", "webhooks"]  # each claimed it with its effects

    # The worker finds the row handled, and removes it.
    assert await services.outbox.drain_tenant(tenant.id, lookahead_seconds=60) == 1
    assert await outbox_rows(services, tenant.id) == []
    assert await trigger_count(services, tenant.id, asset_id) == 1
    assert await notified() == once


async def test_claims_skip_handled_and_finished_events(
    services: Services, tenant: TenantInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(services.db, "on_committed_events", None)
    event_id = await write_event(services.db, services, tenant.id)
    async with services.db.tenant_tx(tenant.id) as tx:
        assert await claim(tx, "probe", [event_id, event_id]) == {event_id}
        assert await claim(tx, "probe", [event_id]) == set()  # already handled
        assert await claim(tx, "other", [event_id]) == {event_id}
        assert await claim(tx, "probe", [10**15]) == set()  # no row: nothing to do
        assert await claim(tx, "probe", []) == set()

    async def claim_then_fail() -> None:
        async with services.db.tenant_tx(tenant.id) as tx:
            assert await claim(tx, "third", [event_id]) == {event_id}
            raise RuntimeError("the consumer's transaction fails")

    with pytest.raises(RuntimeError, match="transaction fails"):
        await claim_then_fail()
    [row] = await outbox_rows(services, tenant.id)
    assert row.done == ["probe", "other"]  # the failed transaction's claim rolled back with it


async def test_settling_counts_claims_a_failing_consumer_made_first(
    services: Services, tenant: TenantInfo
) -> None:
    """A consumer that committed its claim and then failed has still handled the event."""

    async def claims_then_fails(refs: list[EventRef]) -> None:
        async with services.db.tenant_tx(tenant.id) as tx:
            await claim(tx, "claims-then-fails", [r.id for r in refs])
        raise RuntimeError("after the claim")

    services.bus.subscribe("claims-then-fails", claims_then_fails)
    await write_event(services.db, services, tenant.id)
    assert await outbox_rows(services, tenant.id) == []


# ---------------------------------------------------------------------------------- the worker


async def test_a_claimed_row_is_leased_while_it_is_delivered(
    services: Services, tenant: TenantInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(services.db, "on_committed_events", None)
    await write_event(services.db, services, tenant.id)

    async def crash(*args: Any, **kwargs: Any) -> dict[str, str]:
        raise RuntimeError("the worker died mid-delivery")

    with monkeypatch.context() as m:
        m.setattr(services.bus, "publish", crash)
        with pytest.raises(RuntimeError):
            await services.outbox.drain_tenant(tenant.id, lookahead_seconds=60)
    [row] = await outbox_rows(services, tenant.id)
    assert row.attempts == 1
    assert LEASE_SECONDS - 5 < row.due_in <= LEASE_SECONDS
    assert await services.outbox.drain_tenant(tenant.id, lookahead_seconds=60) == 0  # leased
    assert await services.outbox.drain_tenant(tenant.id, lookahead_seconds=LEASE_SECONDS + 10) == 1
    assert await outbox_rows(services, tenant.id) == []


async def test_a_row_locked_by_another_worker_is_skipped_not_waited_for(
    services: Services, tenant: TenantInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(services.db, "on_committed_events", None)
    event_id = await write_event(services.db, services, tenant.id)
    async with services.db.tenant_tx(tenant.id) as tx:
        await tx.execute(text("SELECT 1 FROM event_outbox WHERE event_id = :id FOR UPDATE"), {"id": event_id})
        drained = await asyncio.wait_for(services.outbox.drain_tenant(tenant.id, lookahead_seconds=60), 10)
        assert drained == 0
    assert await services.outbox.drain_tenant(tenant.id, lookahead_seconds=60) == 1


async def test_a_failing_consumer_is_retried_with_doubling_delays(
    services: Services, tenant: TenantInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(services.db, "on_committed_events", None)
    event_id = await write_event(services.db, services, tenant.id)
    # 5,000 attempts are seven weeks of a consumer that fails. Doubling the delay that often gives no
    # number any more, and an error here would keep everything delivered along with it in the outbox.
    longest = BACKOFF_MAX_SECONDS
    for attempts, delay in ((1, 30), (2, 60), (3, 120), (10, longest), (5000, longest)):
        async with services.db.tenant_tx(tenant.id) as tx:
            await tx.execute(text("UPDATE event_outbox SET attempts = :a"), {"a": attempts})
        await services.outbox._settle(tenant.id, [event_id], {"webhooks": "TimeoutError"}, bump=0)
        [row] = await outbox_rows(services, tenant.id)
        assert delay - 5 < row.due_in <= delay
        assert row.last_error == "webhooks: TimeoutError"
        assert row.done == sorted(set(services.bus.consumers) - {"webhooks"})


async def test_the_response_engine_reports_a_failed_tenant_after_trying_the_others(
    services: Services, tenant: TenantInfo
) -> None:
    broken, fine = uuid.uuid4(), tenant.id
    handled: list[uuid.UUID] = []

    async def handle(tenant_id: uuid.UUID, refs: list[EventRef]) -> None:
        handled.append(tenant_id)
        if tenant_id == broken:
            raise RuntimeError("this tenant's response failed")

    services.response.handle = handle  # type: ignore[method-assign]
    try:
        refs = [
            EventRef(t, i, "detection", "prompt_injection", Severity.HIGH, None)
            for i, t in enumerate((broken, fine))
        ]
        with pytest.raises(RuntimeError) as raised:
            await services.response.on_events(refs)
    finally:
        del services.response.handle
    assert handled == [broken, fine]
    assert f"automated response for tenant {broken}" in raised.value.__notes__


async def test_the_worker_finds_due_tenants_without_reading_their_rows(
    services: Services, owner_database: Database, tenant: TenantInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = await provision_tenant(
        owner_database,
        services.audit,
        slug=unique_slug("other"),
        name="Other Corp (synthetic)",
        admin_email="admin@other.example",
        admin_password=ADMIN_PASSWORD,
        temporary_password_hours=None,
        clock=services.clock,
    )
    monkeypatch.setattr(services.db, "on_committed_events", None)
    await write_event(services.db, services, tenant.id)
    due = "SELECT hb_auth.outbox_due_tenants(now() + make_interval(secs => :ahead), 100000)"
    async with services.db.system_tx() as tx:
        assert tenant.id not in set((await tx.execute(text(due), {"ahead": 0.0})).scalars())  # not due yet
        assert tenant.id in set((await tx.execute(text(due), {"ahead": 60.0})).scalars())
        assert (
            await tx.execute(text("SELECT count(*) FROM event_outbox"))
        ).scalar_one() == 0  # no tenant: no rows
        pending, oldest = (await tx.execute(text("SELECT * FROM hb_auth.outbox_backlog()"))).one()
    assert pending >= 1 and oldest >= 0
    async with services.db.tenant_tx(other.tenant_id) as tx:
        assert (await tx.execute(text("SELECT count(*) FROM event_outbox"))).scalar_one() == 0
    await services.outbox.refresh_gauges()
    assert sample(services, "honeybee_event_outbox_pending") >= 1
    assert sample(services, "honeybee_event_outbox_oldest_seconds") >= 0
    assert await services.outbox.drain_once(lookahead_seconds=60) >= 1
    assert await outbox_rows(services, tenant.id) == []


async def test_the_worker_runs_in_the_background_and_stops_with_the_app(
    services: Services, tenant: TenantInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[float] = []

    async def drain_once(*, lookahead_seconds: float = 0.0) -> int:
        calls.append(lookahead_seconds)
        return 0

    monkeypatch.setattr(services.outbox, "drain_once", drain_once)
    monkeypatch.setattr(services.outbox, "interval", 0.01)
    services.outbox.start()
    for _ in range(200):
        if len(calls) >= 2:
            break
        await asyncio.sleep(0.01)
    await services.outbox.aclose()
    assert len(calls) >= 2 and set(calls) == {0.0}
    stopped = len(calls)
    await asyncio.sleep(0.05)
    assert len(calls) == stopped
