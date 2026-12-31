"""What became of a call the policy let through, and how an open question is settled (RR-25).

A call is ``executing`` from its decision until the gateway has recorded what the resource
answered (phase D2). Then it is one of:

* ``executed``: the resource answered with success, or its own records show that it ran;
* ``rejected``: the resource answered that it did not perform it;
* ``failed``: it certainly had no effect: it never left the gateway, it could not have changed
  anything, or the resource's own records show that it did not run. Such a call gives back what it
  had taken (:func:`give_back`): the agent may repeat it with the same idempotency key and, while
  its time lasts, with the same approval;
* ``unknown``: it may or may not have had its effect. It was sent, and the answer was a 5xx, a
  timeout or a broken connection; or another company has put it before somebody of its own, and
  performs it when they approve; or the gateway could not record the outcome, because its
  process stopped or the database was gone.

**The gateway never sends a call again.** It cannot promise that a resource performs an operation
exactly once; it can refuse to repeat one (:mod:`honeybee.gateway.duplicates`,
:mod:`honeybee.gateway.idempotency`) and find out what happened. :class:`OpenCalls` does the
parts that need no person:

1. *What this process knows.* It got the resource's answer, or never sent the call because the
   database did not confirm the decision, and could not record that. It keeps such an outcome in
   memory (:meth:`OpenCalls.record_later`) and records it as soon as the database takes it.
2. *Overdue calls.* A call is sent within ``SEND_WITHIN`` of its decision or not at all, and takes
   at most ``MAX_TIMEOUT_SECONDS``; ``OVERDUE_AFTER`` is more than twice the two together. An older
   ``executing`` call has lost its process: it becomes ``unknown`` (or ``failed``, when it could
   not change anything). Should an answer be recorded after that, it wins: it says what happened.
3. *Lookups.* When the tool's connector says how (``outcome_lookup``), the gateway asks the resource
   for the operation's status, at growing intervals (``LOOKUP_DELAYS``). "It ran" settles the call at
   once. "It did not run" counts only after ``SETTLED_AFTER``: until then the request itself may
   still arrive, held up in a proxy, say, and its receipt would still be valid.

Every other open question is an operator's: the resource's records have the call's id and its
idempotency key, and the operator notes what they show (:func:`settle_open_call`).
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import Approval, SecurityEvent, Tenant, Tool, ToolCall
from honeybee.db.session import DatabaseUnavailableError
from honeybee.domain import Severity, SideEffect, TenantStatus
from honeybee.events import EventContext, make_event, store
from honeybee.gateway import idempotency
from honeybee.gateway.connectors import ConnectorError, ExecutionContext
from honeybee.gateway.credentials import secret_resolver
from honeybee.gateway.duplicates import can_change_something
from honeybee.records import HELD_BACK, UNDER_WAY
from honeybee.security.receipts import (
    CLOCK_TOLERANCE_SECONDS,
    RECEIPT_TTL_SECONDS,
    Authorization,
    RequestBinding,
)
from honeybee.worker import Worker

if TYPE_CHECKING:
    from honeybee.services import Services

log = logging.getLogger("honeybee.outcomes")

CATEGORY = "outcome_unknown"  # of the event about such a call
NOT_RECORDED = "outcome_not_recorded"  # error code: the gateway has no record of an answer
NOT_EXECUTED = "not_executed"  # error code: according to the resource's own records, it did not run
NOT_CONFIRMED = "decision_not_confirmed"  # error code: not sent, as the database did not confirm the decision
RECONCILABLE = "unknown"
SYSTEM_LOOKUP = "system:lookup"

SEND_WITHIN = timedelta(seconds=60)
OVERDUE_AFTER = timedelta(minutes=5)
# The last moment at which a resource could still accept the request: sent at the latest possible
# moment, with the longest-lived receipt, by a resource whose clock runs behind.
SETTLED_AFTER = SEND_WITHIN + timedelta(seconds=RECEIPT_TTL_SECONDS + CLOCK_TOLERANCE_SECONDS)
# Before each lookup; after the last one, the question is left to an operator.
LOOKUP_DELAYS = tuple(timedelta(seconds=s) for s in (5, 30, 240, 900, 3600, 6 * 3600, 24 * 3600))
CLOCKS_DIFFER = timedelta(minutes=5)
INTERVAL_SECONDS = 15.0
BATCH = 100  # calls marked in one transaction, which holds the tenant's audit chain
LOOKUPS_PER_PASS = 20  # per tenant
MAX_TENANTS = 50  # per pass, the longest-waiting first
# A resource that does not answer takes the whole time limit of every lookup. So the overdue calls of
# all tenants come first, and several tenants are asked for at once: one of them cannot hold up the rest.
TENANTS_AT_ONCE = 4
LOOKUPS_AT_ONCE = 4  # per tenant
KEPT_AT_MOST = 1_000  # outcomes that one process keeps for later; the calls beyond that become ``unknown``
LAST_ATTEMPT_SECONDS = 5.0  # to record them, for a process that is stopping

# Across tenants, through a SECURITY DEFINER function: tenant ids and counts, no tenant rows.
_OPEN = text("SELECT tenant_id, overdue, lookups FROM hb_auth.open_calls(:overdue, :now, :limit)")


@dataclass(frozen=True, slots=True)
class _Question:
    """One due lookup: which call, and what its receipt says."""

    call_id: uuid.UUID
    decided_at: datetime
    connector: dict[str, Any]
    context: ExecutionContext


class OpenCalls(Worker):
    """Settles calls without a known outcome, as far as that needs no person."""

    def __init__(
        self,
        services: Services,
        *,
        interval_seconds: float = INTERVAL_SECONDS,
        batch: int = BATCH,
        max_tenants: int = MAX_TENANTS,
    ) -> None:
        super().__init__("open-calls", services.metrics, interval_seconds=interval_seconds)
        self.s = services
        self.batch = max(1, batch)
        self.max_tenants = max(1, max_tenants)
        self._kept: deque[tuple[uuid.UUID, Callable[[], Awaitable[None]]]] = deque()
        services.metrics.tool_call_outcomes_kept.set_function(lambda: len(self._kept))

    async def run_pass(self) -> None:
        await self.record_kept()  # first, or the next step would mark calls whose outcome is known
        now = self.s.clock.now()
        before = now - OVERDUE_AFTER
        params = {"overdue": before, "now": now, "limit": self.max_tenants}
        async with self.s.db.system_tx() as tx:
            tenants = (await tx.execute(_OPEN, params)).all()
        # As this pass found it: a value that stays above 0 means that marking them fails.
        self.s.metrics.tool_calls_overdue.set(sum(row.overdue for row in tenants))
        for row in tenants:
            try:
                for _ in range(0, row.overdue, self.batch):
                    await self.mark_overdue(row.tenant_id, before)
            except Exception:  # one tenant's failure must not hide another's calls
                log.exception("could not mark the overdue calls of tenant %s", row.tenant_id)
        slots = asyncio.Semaphore(TENANTS_AT_ONCE)

        async def ask_for(tenant_id: uuid.UUID) -> None:
            async with slots:
                try:
                    await self.look_up(tenant_id)
                except Exception:
                    log.exception("could not settle the open calls of tenant %s", tenant_id)

        await asyncio.gather(*(ask_for(row.tenant_id) for row in tenants if row.lookups))

    # ------------------------------------------------------------------ 1. what this process knows
    def record_later(self, call_id: uuid.UUID, record: Callable[[], Awaitable[None]]) -> None:
        """Keep an outcome that could not be recorded: ``record`` does it, once the database is back.
        It must be safe to run late, or twice. What is kept is lost with the process, and the calls
        then become ``unknown`` like any other."""
        if len(self._kept) < KEPT_AT_MOST:
            self._kept.append((call_id, record))
            self.wake()  # often only one connection broke

    async def record_kept(self) -> None:
        while self._kept:
            call_id, record = self._kept[0]
            try:
                await record()
            except DatabaseUnavailableError:
                raise  # it stays: the next pass tries again
            except Exception:  # trying again would not help
                log.exception("the outcome of tool call %s cannot be recorded", call_id)
            self._kept.popleft()

    async def aclose(self) -> None:
        """Stop. What is still kept would be lost, so it gets one more attempt."""
        await super().aclose()
        if not self._kept:
            return
        try:
            await asyncio.wait_for(self.record_kept(), LAST_ATTEMPT_SECONDS)
        except (DatabaseUnavailableError, TimeoutError):
            calls = ", ".join(str(call_id) for call_id, _ in self._kept)
            log.error("the process stops without having recorded the outcome of these tool calls: %s", calls)

    async def settle_unsent(self, tenant_id: uuid.UUID, call_id: uuid.UUID) -> None:
        """The database did not confirm the decision about this call. If it is on record all the same,
        the call certainly had no effect: neither a request nor a receipt has left the gateway."""
        s, now = self.s, self.s.clock.now()
        async with s.db.tenant_tx(tenant_id) as tx:
            call = await tx.get(ToolCall, call_id, with_for_update=True)
            if call is None or call.status not in ("executing", "authorized", RECONCILABLE):
                return
            if call.status == RECONCILABLE:  # the job was faster
                await resolve_events(tx, call)
            call.status, call.error_code, call.completed_at = "failed", NOT_CONFIRMED, now
            call.next_lookup_at = None
            restored = await give_back(tx, call, now)
            await s.audit.append(
                tx,
                tenant_id=tenant_id,
                actor_type="system",
                actor_id="system:gateway",
                action="tool_call.execution",
                target_type="tool",
                target_id=call.tool_name,
                outcome="failed",
                occurred_at=now,
                details={
                    "tool_call_id": str(call.id),
                    "agent_id": str(call.agent_id),
                    "error": NOT_CONFIRMED,
                    "decided_at": call.created_at.isoformat(),
                }
                | ({"approval_restored": str(restored)} if restored else {}),
            )

    # ------------------------------------------------------------------ 2. overdue calls
    async def mark_overdue(self, tenant_id: uuid.UUID, before: datetime) -> int:
        """Mark up to one batch of the tenant's calls let through before ``before``."""
        s, now = self.s, self.s.clock.now()
        async with s.db.tenant_tx(tenant_id) as tx:
            rows = (
                await tx.execute(
                    select(ToolCall, Tool)
                    .outerjoin(Tool, Tool.id == ToolCall.tool_id)
                    .where(ToolCall.status == "executing", ToolCall.created_at < before)
                    .order_by(ToolCall.created_at)
                    .limit(self.batch)
                    # Another replica's pass, or the call's own late answer, may hold a row.
                    .with_for_update(of=ToolCall, skip_locked=True)
                )
            ).all()
            events = []
            for call, tool in rows:
                changes = tool is None or can_change_something(tool.side_effect)
                call.status, call.error_code = ("unknown" if changes else "failed"), NOT_RECORDED
                if changes:
                    schedule_lookup(call, tool.connector if tool else {}, now)
                    side_effect = tool.side_effect if tool else None
                    events.append(unknown_outcome(call_context(call, now), NOT_RECORDED, side_effect))
                else:
                    await give_back(tx, call, now)
            await store(tx, events)
            for call, tool in rows:
                await s.audit.append(
                    tx,
                    tenant_id=tenant_id,
                    actor_type="system",
                    actor_id="system:gateway",
                    action="tool_call.outcome_unknown",
                    target_type="tool",
                    target_id=call.tool_name,
                    outcome=call.status,
                    occurred_at=now,
                    details={
                        "tool_call_id": str(call.id),
                        "agent_id": str(call.agent_id),
                        "decided_at": call.created_at.isoformat(),
                        "side_effect": tool.side_effect if tool else None,
                    },
                )
        if rows:
            log.warning("no outcome was recorded for %d calls of tenant %s", len(rows), tenant_id)
        return len(rows)

    # ------------------------------------------------------------------ 3. lookups
    async def look_up(self, tenant_id: uuid.UUID) -> int:
        """Ask the resources about the tenant's due calls. Returns how many of them that settled."""
        slots = asyncio.Semaphore(LOOKUPS_AT_ONCE)

        async def ask(question: _Question) -> str:
            async with slots:
                try:
                    result = await self._ask(tenant_id, question)
                except Exception:  # its next lookup is planned already
                    log.exception("could not settle tool call %s", question.call_id)
                    result = "error"
            self.s.metrics.outcome_lookups.labels(result).inc()
            return result

        results = await asyncio.gather(*(ask(q) for q in await self._due(tenant_id)))
        return sum(result in ("executed", NOT_EXECUTED) for result in results)

    async def _due(self, tenant_id: uuid.UUID) -> list[_Question]:
        """Take the due calls: their next lookup is planned before this one is sent, so that a
        process that stops in between, or another replica, does not ask in a tight loop."""
        now = self.s.clock.now()
        async with self.s.db.tenant_tx(tenant_id) as tx:
            status = (await tx.execute(select(Tenant.status).where(Tenant.id == tenant_id))).scalar_one()
            if status != TenantStatus.ACTIVE.value:  # nothing is sent on behalf of a stopped tenant
                return []
            rows = (
                await tx.execute(
                    select(ToolCall, Tool)
                    .outerjoin(Tool, Tool.id == ToolCall.tool_id)
                    .where(ToolCall.status == "unknown", ToolCall.next_lookup_at <= now)
                    .order_by(ToolCall.next_lookup_at)
                    .limit(LOOKUPS_PER_PASS)
                    .with_for_update(of=ToolCall, skip_locked=True)
                )
            ).all()
            due = []
            for call, tool in rows:
                call.lookup_attempts += 1
                schedule_lookup(call, tool.connector if tool else {}, now)
                if tool is not None and (tool.connector or {}).get("outcome_lookup"):
                    due.append(self._question(call, dict(tool.connector)))
            return due

    def _question(self, call: ToolCall, connector: dict[str, Any]) -> _Question:
        authorization = Authorization(
            tenant_id=str(call.tenant_id),
            agent_id=str(call.agent_id),
            user_subject=None,
            tool=call.tool_name,
            operation_hash=call.operation_hash,
            tool_call_id=str(call.id),
            resource=call.resource,
            arguments_sha256=call.args_sha256,
            policy_version=call.policy_version,
            policy_hash=None,  # of the policy that let the call through: only its version is kept
        )

        def sign(request: RequestBinding, ttl_seconds: float) -> str:
            return self.s.receipts.sign(authorization, request, question="lookup", ttl_seconds=ttl_seconds)

        context = ExecutionContext(
            tenant_id=call.tenant_id,
            agent_id=call.agent_id,
            tool_call_id=call.id,
            tool_name=call.tool_name,
            user_subject=None,
            idempotency_key=idempotency.key_for_resource(call),
            sign_receipt=sign,
            # A resource that lists its operations by time may have a clock that runs behind.
            decided_at=int((call.created_at - CLOCKS_DIFFER).timestamp()),
        )
        return _Question(call.id, call.created_at, connector, context)

    async def _ask(self, tenant_id: uuid.UUID, question: _Question) -> str:
        """``executed`` or ``not_executed`` when that settled the call, else ``inconclusive`` or
        ``error``."""
        s = self.s
        try:
            executed = await s.connectors.look_up(
                question.connector, question.context, secret_resolver(s, tenant_id)
            )
        except ConnectorError as exc:
            log.warning("could not look up the outcome of tool call %s: %s", question.call_id, exc.code)
            return "error"
        now = s.clock.now()
        if executed is None or (not executed and now < question.decided_at + SETTLED_AFTER):
            return "inconclusive"
        async with s.db.tenant_tx(tenant_id) as tx:
            call = await tx.get(ToolCall, question.call_id, with_for_update=True)
            if call is None or call.status != RECONCILABLE:
                return "inconclusive"  # an operator, or the call's own late answer, was faster
            finding = await settle_open_call(
                tx, call, executed=executed, note="The resource's answer to the gateway's own question.",
                by=SYSTEM_LOOKUP, now=now,
            )  # fmt: skip
            await s.audit.append(
                tx,
                tenant_id=tenant_id,
                actor_type="system",
                actor_id=SYSTEM_LOOKUP,
                action="tool_call.reconcile",
                target_type="tool_call",
                target_id=str(call.id),
                outcome="success",
                occurred_at=now,
                details={
                    "outcome": "executed" if executed else NOT_EXECUTED,
                    "tool": call.tool_name,
                    "attempt": call.lookup_attempts,
                }
                | finding,
            )
        return "executed" if executed else NOT_EXECUTED


def schedule_lookup(call: ToolCall, connector: dict[str, Any] | None, now: datetime) -> None:
    """When the resource is asked next, if the tool says how and there are attempts left."""
    left = LOOKUP_DELAYS[call.lookup_attempts :] if (connector or {}).get("outcome_lookup") else ()
    call.next_lookup_at = now + left[0] if left else None


async def give_back(tx: AsyncSession, call: ToolCall, now: datetime) -> uuid.UUID | None:
    """``call`` certainly had no effect, so it has used nothing up: its idempotency key is free
    again, and so is the approval it consumed, until the approval's time ends. Returns the id of
    an approval that can be used again."""
    call.idempotency_key_sha256 = None
    if call.approval_id is None:
        return None
    approval = (
        await tx.execute(
            select(Approval)
            .where(Approval.id == call.approval_id, Approval.consumed_by_tool_call_id == call.id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if approval is None or approval.status != "consumed":
        return None
    if approval.execute_before is None or now >= approval.execute_before:
        return None
    approval.status, approval.consumed_at, approval.consumed_by_tool_call_id = "approved", None, None
    return approval.id


async def settle_open_call(
    tx: AsyncSession, call: ToolCall, *, executed: bool, note: str, by: str, now: datetime
) -> dict[str, Any]:
    """Record what the resource's own records say about ``call``, a locked row of unknown outcome.
    Resolves the open events about it. Returns what the audit entry says about the consequences."""
    restored = None
    if executed:  # keeps its error code: why the gateway itself did not know
        call.status = "executed"
    else:
        call.status, call.error_code = "failed", NOT_EXECUTED
        restored = await give_back(tx, call, now)
    call.next_lookup_at = None
    call.reconciled_at, call.reconciled_by, call.reconciliation_note = now, by, note
    resolved = await resolve_events(tx, call)
    return {"events_resolved": resolved} | ({"approval_restored": str(restored)} if restored else {})


async def resolve_events(tx: AsyncSession, call: ToolCall) -> list[int]:
    """The question that the open events about ``call`` ask has been answered."""
    events = (
        await tx.execute(
            select(SecurityEvent)
            .where(
                SecurityEvent.tool_call_id == call.id,
                SecurityEvent.category == CATEGORY,
                SecurityEvent.status.in_(("new", "acknowledged")),
            )
            .order_by(SecurityEvent.id)
            .with_for_update()
        )
    ).scalars()
    resolved = []
    for event in events:
        event.status = "resolved"
        resolved.append(event.id)
    return resolved


def call_context(call: ToolCall, now: datetime) -> EventContext:
    return EventContext(
        tenant_id=call.tenant_id,
        occurred_at=now,
        agent_id=call.agent_id,
        session_id=call.session_id,
        tool_call_id=call.id,
        user_subject=call.user_subject,
        extra={"tool": call.tool_name},
    )


def unknown_outcome(
    ctx: EventContext, code: str, side_effect: str | None, upstream_status: int | None = None
) -> SecurityEvent:
    """The event about a call that may or may not have had its effect. A tool that is gone counts
    as the worst case."""
    severity = Severity.MEDIUM if side_effect == SideEffect.WRITE.value else Severity.HIGH
    evidence = {"error": code, "side_effect": side_effect or "unknown", "upstream_status": upstream_status}
    if code == HELD_BACK:
        return make_event(
            ctx,
            event_type="connector",
            category=CATEGORY,
            severity=severity,
            title="A provider holds an operation back until somebody approves it there",
            description="The gateway let this call through and sent it. A rule of the provider's own then "
            f"put it before a person (HTTP {upstream_status}). When they approve it, the provider performs "
            "it and does not ask the gateway again, whatever the records say by then. So approve it there "
            "only if it is still right, or reject it there. The gateway does not send it again, and refuses "
            "the same operation until this is settled. When the tool says how (outcome_lookup), it asks the "
            "provider for about a day. After that, or when it was rejected, note on the tool call what "
            "became of it. To have one place where people approve, take the gateway's key out of the rule.",
            evidence=evidence,
            action_taken="observed",
        )
    if code == NOT_RECORDED:
        why = (
            "its process stopped, or the database was unavailable, before the gateway could record the answer"
        )
    elif code == UNDER_WAY:
        why = "the resource had already received it, so something in between delivered it twice"
    elif upstream_status is not None:
        why = f"the resource answered HTTP {upstream_status}, which does not say whether it had performed it"
    else:
        why = "the resource did not answer in time, or the connection broke"
    return make_event(
        ctx,
        event_type="connector",
        category=CATEGORY,
        severity=severity,
        title="It is not known whether a call to a protected resource had its effect",
        description=f"The gateway let this call through and sent it, but {why}. The operation may or may not "
        "have happened. The gateway does not send it again, and refuses the same operation until this is "
        "settled: it asks the resource itself when the tool says how (outcome_lookup). Otherwise look the "
        "call up in the resource's own records, by its id (X-Honeybee-Tool-Call) or its idempotency key, and "
        "note on the tool call what they show.",
        evidence=evidence,
        action_taken="observed",
    )
