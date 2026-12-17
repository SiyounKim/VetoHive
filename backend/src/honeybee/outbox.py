"""Transactional outbox for security events (RR-11, ADR-0007).

The database writes an ``event_outbox`` row for every security event, in the transaction that
writes the event (a trigger, migration 0008). So no code path can commit an event that the
consumers never hear about. After the commit, this module hands the events to the consumers at
once and deletes the rows of the events that every consumer handled.

A row stays when the process stopped before the delivery finished, when a consumer failed, or
when the event came from the operator CLI, which has no consumers. The worker that the API
starts delivers such rows again: 30 seconds after the event, then with a delay that doubles
per attempt up to 15 minutes, until every consumer has handled the event. It never gives up;
``honeybee_event_outbox_oldest_seconds`` and its alert report events that wait too long.

Delivery is at least once. A consumer whose effects are database writes claims each event in
the same transaction as its effects (:func:`claim`). A second delivery finds the event claimed
and changes nothing, so automated response and the deception bookkeeping take effect exactly
once. The webhook consumer only queues notifications in memory: a redelivered event can be
notified twice, and a notification still queued when the process stops is lost (the cursor-based
export API is the reliable integration).

Scheduling uses the database clock (``now()``), not the clocks of the replicas. Every replica
may run the worker: a claim takes rows with ``FOR UPDATE SKIP LOCKED`` and leases them for two
minutes, so two replicas do not deliver the same rows at the same time.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from collections.abc import Collection, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import SecurityEvent
from honeybee.domain import Severity
from honeybee.eventbus import count_events
from honeybee.events import EventRef

if TYPE_CHECKING:
    from honeybee.services import Services

log = logging.getLogger("honeybee.outbox")

INTERVAL_SECONDS = 10.0  # between the worker's passes
BATCH = 200  # events claimed at once, per tenant
MAX_TENANTS = 50  # tenants per pass, the longest-waiting first
MAX_ROUNDS = 20  # passes back to back while batches come back full, before the worker sleeps
LEASE_SECONDS = 120.0  # a claimed row is not claimed again for this long (a crashed worker)
BACKOFF_SECONDS = 30.0  # delay after the first failed attempt; doubles per attempt
BACKOFF_MAX_SECONDS = 900.0

# Every statement below runs in a tenant transaction, so row-level security limits it to that
# tenant's rows. Rows are always locked in event_id order: concurrent deliveries of the same
# events (a worker on another replica, a claim inside a consumer) then wait for each other
# instead of deadlocking.
_LOCK = "SELECT event_id FROM event_outbox WHERE event_id = ANY(:ids) ORDER BY event_id FOR UPDATE"
_CLAIM = text(
    "UPDATE event_outbox o SET done = array_append(o.done, CAST(:consumer AS text)) "
    "WHERE o.event_id IN (SELECT event_id FROM event_outbox WHERE event_id = ANY(:ids) "
    "AND NOT (CAST(:consumer AS text) = ANY(done)) ORDER BY event_id FOR UPDATE) "
    "RETURNING o.event_id"
)
_DELETE_ALL = text(
    "DELETE FROM event_outbox WHERE event_id IN (SELECT event_id FROM event_outbox "
    "WHERE event_id = ANY(:ids) ORDER BY event_id FOR UPDATE) RETURNING event_id"
)
_LOCK_ALL = text(_LOCK)
_DELETE_COMPLETE = text(
    "DELETE FROM event_outbox WHERE event_id = ANY(:ids) "
    "AND CAST(:required AS text[]) <@ (done || CAST(:ok AS text[])) RETURNING event_id"
)
_RETRY_LATER = text(
    "UPDATE event_outbox o SET "
    "done = ARRAY(SELECT DISTINCT c FROM unnest(o.done || CAST(:ok AS text[])) AS c ORDER BY c), "
    "attempts = o.attempts + :bump, last_error = :error, "
    "next_attempt_at = now() + make_interval(secs => LEAST("
    "CAST(:base AS double precision) * power(2, GREATEST(o.attempts + :bump - 1, 0)), "
    "CAST(:cap AS double precision))) "
    "WHERE o.event_id = ANY(:ids)"
)
_CLAIM_DUE = text(
    "UPDATE event_outbox o SET attempts = o.attempts + 1, "
    "next_attempt_at = now() + make_interval(secs => CAST(:lease AS double precision)) "
    "WHERE o.event_id IN (SELECT event_id FROM event_outbox "
    "WHERE next_attempt_at <= now() + make_interval(secs => CAST(:lookahead AS double precision)) "
    "ORDER BY event_id LIMIT :batch FOR UPDATE SKIP LOCKED) "
    "RETURNING o.event_id, o.done, o.attempts"
)
# Cross-tenant, through the SECURITY DEFINER lookups: tenant ids and counts, no tenant rows.
_DUE_TENANTS = text(
    "SELECT hb_auth.outbox_due_tenants("
    "now() + make_interval(secs => CAST(:lookahead AS double precision)), :limit)"
)
_BACKLOG = text("SELECT pending, oldest_seconds FROM hb_auth.outbox_backlog()")


async def claim(tx: AsyncSession, consumer: str, event_ids: Collection[int]) -> set[int]:
    """Mark events as handled by ``consumer`` inside the consumer's own transaction.

    Returns the ids the consumer should act on now. An event it already handled is left out,
    and so is an event whose outbox row is gone: every consumer has handled it, or it was
    written before the outbox existed. When the transaction rolls back, the claim does too, and
    the event is delivered again later.
    """
    if not event_ids:
        return set()
    rows = await tx.execute(_CLAIM, {"consumer": consumer, "ids": sorted(set(event_ids))})
    return {row.event_id for row in rows}


def _ref(row: Any) -> EventRef:
    return EventRef(
        row.tenant_id,
        row.id,
        row.event_type,
        row.category,
        Severity(row.severity),
        row.agent_id,
        row.detector,
    )


class EventOutbox:
    """Delivers committed security events to the event bus until every consumer handled them."""

    def __init__(
        self,
        services: Services,
        *,
        interval_seconds: float = INTERVAL_SECONDS,
        batch: int = BATCH,
        max_tenants: int = MAX_TENANTS,
    ) -> None:
        self.s = services
        self.interval = interval_seconds
        self.batch = max(1, batch)
        self.max_tenants = max(1, max_tenants)
        self._worker: asyncio.Task[None] | None = None

    # ------------------------------------------------------------------ right after commit
    async def deliver(self, refs: Sequence[Any]) -> None:
        """``Database.on_committed_events``: deliver what a transaction just committed."""
        by_tenant: dict[uuid.UUID, list[EventRef]] = {}
        for r in refs:
            if isinstance(r, EventRef):
                by_tenant.setdefault(r.tenant_id, []).append(r)
        for tenant_id, events in by_tenant.items():
            failures = await self.s.bus.publish(events)
            try:
                await self._settle(tenant_id, [e.id for e in events], failures, bump=1)
            except Exception:  # the rows stay; the worker delivers these events again
                log.exception("could not record the delivery of events for tenant %s", tenant_id)

    # ------------------------------------------------------------------ redelivery
    async def drain_once(self, *, lookahead_seconds: float = 0.0) -> int:
        """One pass of the worker: deliver due rows, tenant by tenant. Returns the events delivered.

        ``lookahead_seconds`` treats rows that become due within that time as due already
        (tests, and the evaluation's recovery phase).
        """
        async with self.s.db.system_tx() as tx:
            params = {"lookahead": lookahead_seconds, "limit": self.max_tenants}
            tenants = list((await tx.execute(_DUE_TENANTS, params)).scalars())
        delivered = 0
        for tenant_id in tenants:
            try:
                delivered += await self.drain_tenant(tenant_id, lookahead_seconds=lookahead_seconds)
            except Exception:  # one tenant's failure must not block another's delivery
                log.exception("event redelivery failed for tenant %s", tenant_id)
        return delivered

    async def drain_tenant(self, tenant_id: uuid.UUID, *, lookahead_seconds: float = 0.0) -> int:
        """Claim up to one batch of the tenant's due rows and deliver them."""
        async with self.s.db.tenant_tx(tenant_id) as tx:
            params = {"lease": LEASE_SECONDS, "lookahead": lookahead_seconds, "batch": self.batch}
            claimed = (await tx.execute(_CLAIM_DUE, params)).all()
            if not claimed:
                return 0
            ids = [row.event_id for row in claimed]
            columns = (
                SecurityEvent.id,
                SecurityEvent.tenant_id,
                SecurityEvent.event_type,
                SecurityEvent.category,
                SecurityEvent.severity,
                SecurityEvent.agent_id,
                SecurityEvent.detector,
            )
            rows = (await tx.execute(select(*columns).where(SecurityEvent.id.in_(ids)))).all()
        refs = sorted((_ref(row) for row in rows), key=lambda r: r.id)
        done: dict[int, Collection[str]] = {row.event_id: tuple(row.done or ()) for row in claimed}
        metrics = self.s.metrics
        # An event whose row was never attempted is delivered for the first time: count it once,
        # as the delivery right after commit would have.
        fresh = {row.event_id for row in claimed if row.attempts == 1}
        count_events(metrics, [r for r in refs if r.id in fresh])
        metrics.event_redeliveries.inc(len(refs))
        failures = await self.s.bus.publish(refs, done=done, count=False)
        await self._settle(tenant_id, ids, failures, bump=0)
        return len(refs)

    async def _settle(
        self, tenant_id: uuid.UUID, ids: list[int], failures: Mapping[str, str], *, bump: int
    ) -> None:
        """Delete the rows every consumer has handled; schedule the others for a later attempt."""
        if not ids:
            return
        consumers = self.s.bus.consumers
        async with self.s.db.tenant_tx(tenant_id) as tx:
            if not failures:  # each consumer handled every event now or had already
                await tx.execute(_DELETE_ALL, {"ids": ids})
                return
            ok = [c for c in consumers if c not in failures]
            await tx.execute(_LOCK_ALL, {"ids": ids})
            # A consumer that failed may still have claimed some events before failing (in a
            # transaction that committed), so completeness is decided on the rows themselves.
            await tx.execute(_DELETE_COMPLETE, {"ids": ids, "required": consumers, "ok": ok})
            error = "; ".join(f"{name}: {kind}" for name, kind in sorted(failures.items()))[:200]
            params = {
                "ids": ids,
                "ok": ok,
                "bump": bump,
                "error": error,
                "base": BACKOFF_SECONDS,
                "cap": BACKOFF_MAX_SECONDS,
            }
            await tx.execute(_RETRY_LATER, params)

    async def refresh_gauges(self) -> None:
        """Export the backlog across all tenants (counts only)."""
        async with self.s.db.system_tx() as tx:
            row = (await tx.execute(_BACKLOG)).one()
        self.s.metrics.event_outbox_pending.set(row.pending)
        self.s.metrics.event_outbox_oldest.set(row.oldest_seconds)

    # ------------------------------------------------------------------ worker
    def start(self) -> None:
        if self._worker is None or self._worker.done():
            self._worker = asyncio.create_task(self._run(), name="honeybee-event-outbox")

    async def aclose(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._worker
            self._worker = None

    async def _run(self) -> None:
        while True:
            try:
                for _ in range(MAX_ROUNDS):
                    if await self.drain_once() < self.batch:
                        break
                await self.refresh_gauges()
            except Exception:  # keep the worker alive whatever one pass does
                log.exception("event outbox pass failed")
            await asyncio.sleep(self.interval)
