"""Automated incident response (SR-25, W9).

After events commit, the active policy's response rules decide what happens:

``create_incident``     open an incident per agent (or per category without an agent) or add
                        the event to the open one; severity only escalates
``notify``              send an ``incident.notify`` webhook whatever the webhook's severity filter
``restrict_agent``      restricted mode: every side-effecting call needs human approval
``revoke_grants``       revoke the agent's active temporary grants
``propose_suspension``  ask a human (``response:decide``) to suspend the agent
``suspend_agent``       suspend automatically, guarded by a circuit breaker: beyond
                        ``auto_suspension_limit`` automatic suspensions per window, further ones
                        become proposals and an alert is raised (an attacker who can plant
                        content must not be able to switch off every agent)

Responses are graduated and internal only. Nothing here reaches outside the platform except
notifications to the tenant's own webhooks; there is no retaliation against external systems.
Events produced by responses (``event_type == "response_action"``) never trigger rules, so
responses cannot feed back into themselves.

Events arrive through the transactional outbox, at least once (RR-11). The engine claims each
event in the transaction that applies its response and queues the notifications about it, so a
redelivered event changes nothing, and it raises when a response fails, so the outbox delivers
those events again later. A redelivered event is judged by the policy active when it is delivered.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.agent_control import (
    SYSTEM_RESPONSE,
    revoke_active_grants,
    set_agent_status,
    set_restricted_mode,
)
from honeybee.db.models import Agent, Incident, IncidentTimelineEntry, ResponseAction, SecurityEvent
from honeybee.detection.taxonomy import info
from honeybee.domain import AgentStatus, Severity
from honeybee.events import EventContext, EventRef, export_event, make_event, store
from honeybee.outbox import claim
from honeybee.policy.document import ResponseRule
from honeybee.services import Services
from honeybee.webhooks import Notification, Recipient, WebhookDispatcher

log = logging.getLogger("honeybee.response")

CONSUMER = "response"  # its name on the event bus and in the outbox's claims
OPEN_INCIDENT_STATES = ("open", "investigating", "contained")
NON_TRIGGERING_EVENT_TYPES = frozenset({"response_action"})
AGENT_ACTIONS = frozenset({"restrict_agent", "revoke_grants", "propose_suspension", "suspend_agent"})


def matched_actions(rules: tuple[ResponseRule, ...], ref: EventRef) -> dict[str, list[str]]:
    """Action -> ids of the rules that asked for it."""
    out: dict[str, list[str]] = {}
    if ref.event_type in NON_TRIGGERING_EVENT_TYPES:
        return out
    for rule in rules:
        w = rule.when
        if ref.severity < w.min_severity:
            continue
        if w.categories and ref.category not in w.categories:
            continue
        if w.event_types and ref.event_type not in w.event_types:
            continue
        if w.detectors and ref.detector not in w.detectors:
            continue
        for action in rule.actions:
            out.setdefault(action, []).append(rule.id)
    return out


def _lock_key(tenant_id: uuid.UUID) -> int:
    digest = hashlib.sha256(b"honeybee:response:" + tenant_id.bytes).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


@dataclass
class _Run:
    tenant_id: uuid.UUID
    now: datetime
    recipients: list[Recipient] = field(default_factory=list)
    notifications: list[Notification] = field(default_factory=list)


class ResponseEngine:
    def __init__(self, services: Services, webhooks: WebhookDispatcher):
        self.s = services
        self._webhooks = webhooks

    async def on_events(self, refs: list[EventRef]) -> None:
        """Event-bus consumer. Raises after trying every tenant if any tenant's response failed."""
        by_tenant: dict[uuid.UUID, list[EventRef]] = {}
        for r in refs:
            if r.event_type not in NON_TRIGGERING_EVENT_TYPES:
                by_tenant.setdefault(r.tenant_id, []).append(r)
        failed: list[Exception] = []
        for tenant_id, items in by_tenant.items():
            try:
                await self.handle(tenant_id, items)
            except Exception as exc:  # noqa: BLE001 - re-raised below, after the other tenants
                exc.add_note(f"automated response for tenant {tenant_id}")
                failed.append(exc)
        if len(failed) == 1:
            raise failed[0]
        if failed:
            raise ExceptionGroup("automated response failed for several tenants", failed)

    async def handle(self, tenant_id: uuid.UUID, refs: list[EventRef]) -> None:
        s = self.s
        async with s.db.tenant_tx(tenant_id) as tx:
            policy = await s.policies.active(tx, tenant_id)
        rules = policy.document.effective_response_rules()
        settings = policy.document.settings
        plans = [(r, acts) for r in refs if (acts := matched_actions(rules, r))]
        if not plans:
            return
        run = _Run(tenant_id, s.clock.now())
        async with s.db.tenant_tx(tenant_id) as tx:
            # Lock order (agents, then incidents/breaker, webhooks, and last the audit head inside the
            # helpers) matches the admin API's (agent or webhook, then audit head), so the two cannot
            # deadlock.
            agent_ids = sorted(
                {r.agent_id for r, acts in plans if r.agent_id and AGENT_ACTIONS & acts.keys()}, key=str
            )
            agents: dict[uuid.UUID, Agent] = {}
            if agent_ids:
                rows = await tx.execute(
                    select(Agent).where(Agent.id.in_(agent_ids)).order_by(Agent.id).with_for_update()
                )
                agents = {a.id: a for a in rows.scalars()}
            await tx.execute(select(func.pg_advisory_xact_lock(_lock_key(tenant_id))))
            run.recipients = await self._webhooks.recipients(tx)
            # After the locks, so a concurrent delivery of the same events has committed or
            # rolled back: an event it handled is no longer returned, and is skipped here.
            claimed = await claim(tx, CONSUMER, [r.id for r, _ in plans])
            plans = [(r, acts) for r, acts in plans if r.id in claimed]
            events = {
                e.id: e
                for e in (
                    await tx.execute(
                        select(SecurityEvent).where(SecurityEvent.id.in_([r.id for r, _ in plans]))
                    )
                ).scalars()
            }
            for ref, acts in plans:
                event = events.get(ref.id)
                if event is None:
                    continue
                agent = agents.get(event.agent_id) if event.agent_id else None
                incident = None
                if "create_incident" in acts or "notify" in acts:
                    incident = await self._incident(tx, run, event, acts.get("create_incident"))
                for action in ("restrict_agent", "revoke_grants", "propose_suspension", "suspend_agent"):
                    if action in acts and agent is not None:
                        await self._agent_action(
                            tx, run, action, acts[action], event, agent, incident, settings
                        )
                if "notify" in acts:
                    run.notifications.append(
                        Notification(
                            "incident.notify",
                            Severity(event.severity),
                            {
                                "event": export_event(event),
                                "incident": _incident_ref(incident),
                                "rules": acts["notify"],
                            },
                            event.event_type,
                            event.category,
                            force=True,
                        )
                    )
            await self._webhooks.enqueue(tx, tenant_id, run.recipients, run.notifications)

    # ------------------------------------------------------------------ incidents
    async def _incident(
        self, tx: AsyncSession, run: _Run, event: SecurityEvent, rule_ids: list[str] | None
    ) -> Incident | None:
        key = f"agent:{event.agent_id}" if event.agent_id else f"category:{event.category}"
        incident = (
            await tx.execute(
                select(Incident)
                .where(Incident.dedupe_key == key, Incident.status.in_(OPEN_INCIDENT_STATES))
                .with_for_update()
            )
        ).scalar_one_or_none()
        if incident is None:
            if rule_ids is None:  # "notify" alone attaches to an open incident but opens none
                return None
            number = (await tx.execute(select(func.coalesce(func.max(Incident.number), 0)))).scalar_one() + 1
            title = info(event.category).title
            if event.agent_id is not None:
                slug = (
                    await tx.execute(select(Agent.slug).where(Agent.id == event.agent_id))
                ).scalar_one_or_none()
                title = f"{title}: agent {slug or event.agent_id}"
            incident = Incident(
                id=uuid.uuid4(),
                tenant_id=run.tenant_id,
                number=number,
                title=title[:300],
                severity=event.severity,
                status="open",
                agent_id=event.agent_id,
                dedupe_key=key,
                evidence={"first_event_id": event.id, "rules": rule_ids},
                event_count=0,
                created_at=run.now,
                updated_at=run.now,
            )
            tx.add(incident)
            await tx.flush()
            self._timeline(tx, run, incident, "opened", f"Incident opened by response rules {rule_ids}")
            await self._audit(
                tx, run, "incident.open", "incident", incident.id, {"number": number, "rules": rule_ids}
            )
            run.notifications.append(
                Notification(
                    "incident.opened",
                    Severity(incident.severity),
                    {"incident": _incident_ref(incident), "event": export_event(event)},
                    event.event_type,
                    event.category,
                )
            )
        if event.incident_id is None:
            event.incident_id = incident.id
            incident.event_count += 1
            incident.updated_at = run.now
            data = {"event_id": event.id, "severity": event.severity, "category": event.category}
            self._timeline(tx, run, incident, "event", event.title, data)
            if Severity(event.severity) > Severity(incident.severity):
                incident.severity = event.severity
                self._timeline(tx, run, incident, "escalated", f"Severity raised to {event.severity}")
        return incident

    def _timeline(
        self, tx: AsyncSession, run: _Run, incident: Incident, kind: str, message: str,
        data: dict[str, object] | None = None,
    ) -> None:  # fmt: skip
        tx.add(
            IncidentTimelineEntry(
                tenant_id=run.tenant_id,
                incident_id=incident.id,
                occurred_at=run.now,
                actor_type="system",
                actor_id=SYSTEM_RESPONSE.actor_id,
                kind=kind,
                message=message[:2000],
                data=data or {},
            )
        )

    async def _audit(
        self, tx: AsyncSession, run: _Run, action: str, target_type: str, target_id: object,
        details: dict[str, object],
    ) -> None:  # fmt: skip
        await self.s.audit.append(
            tx,
            tenant_id=run.tenant_id,
            actor_type="system",
            actor_id=SYSTEM_RESPONSE.actor_id,
            action=action,
            target_type=target_type,
            target_id=str(target_id),
            outcome="success",
            details=details,
            occurred_at=run.now,
        )

    # ------------------------------------------------------------------ agent actions
    async def _agent_action(
        self,
        tx: AsyncSession,
        run: _Run,
        action: str,
        rule_ids: list[str],
        event: SecurityEvent,
        agent: Agent,
        incident: Incident | None,
        settings: object,
    ) -> None:
        reason = f"response rules {rule_ids} on event {event.id} ({event.category}, {event.severity})"
        if action == "restrict_agent":
            if await set_restricted_mode(self.s, tx, run.tenant_id, agent, True, reason, SYSTEM_RESPONSE):
                await self._record_action(
                    tx, run, "restrict_agent", "executed", agent, event, incident, reason
                )
            return
        if action == "revoke_grants":
            count = await revoke_active_grants(self.s, tx, run.tenant_id, agent, reason, SYSTEM_RESPONSE)
            if count:
                await self._record_action(
                    tx, run, "revoke_grants", "executed", agent, event, incident, reason, {"revoked": count}
                )
            return
        if agent.status != AgentStatus.ACTIVE.value:
            return  # already suspended or disabled: nothing to escalate
        if action == "propose_suspension":
            await self._propose_suspension(tx, run, agent, event, incident, reason)
            return
        # suspend_agent: automatic, behind the circuit breaker
        limit = int(getattr(settings, "auto_suspension_limit", 0))
        window = timedelta(minutes=int(getattr(settings, "auto_suspension_window_minutes", 60)))
        recent = (
            await tx.execute(
                select(func.count())
                .select_from(ResponseAction)
                .where(
                    ResponseAction.action_type == "suspend_agent",
                    ResponseAction.automatic.is_(True),
                    ResponseAction.status == "executed",
                    ResponseAction.executed_at >= run.now - window,
                )
            )
        ).scalar_one()
        if recent < limit:
            await set_agent_status(
                self.s, tx, run.tenant_id, agent, AgentStatus.SUSPENDED, reason, SYSTEM_RESPONSE
            )
            await self._record_action(tx, run, "suspend_agent", "executed", agent, event, incident, reason)
            return
        await self._propose_suspension(tx, run, agent, event, incident, reason + "; circuit breaker open")
        ctx = EventContext(tenant_id=run.tenant_id, occurred_at=run.now, agent_id=agent.id)
        await store(
            tx,
            [
                make_event(
                    ctx,
                    event_type="response_action",
                    category="policy_violation",
                    severity=Severity.HIGH,
                    title="Automatic suspension limit reached; suspension proposed for review instead",
                    description=f"{recent} automatic suspensions in the last {window}; limit {limit}.",
                    evidence={
                        "limit": limit,
                        "window_minutes": window.total_seconds() // 60,
                        "event_id": event.id,
                    },
                    action_taken="circuit_breaker_open",
                )
            ],
        )

    async def _propose_suspension(
        self, tx: AsyncSession, run: _Run, agent: Agent, event: SecurityEvent, incident: Incident | None,
        reason: str,
    ) -> None:  # fmt: skip
        inserted = (
            await tx.execute(
                pg_insert(ResponseAction)
                .values(
                    id=uuid.uuid4(),
                    tenant_id=run.tenant_id,
                    incident_id=incident.id if incident else None,
                    action_type="suspend_agent",
                    target_agent_id=agent.id,
                    status="proposed",
                    reason=reason,
                    automatic=False,
                    triggered_by_event_id=event.id,
                    proposed_at=run.now,
                    result={},
                )
                .on_conflict_do_nothing(
                    index_elements=["tenant_id", "target_agent_id", "action_type"],
                    # A literal predicate: Postgres only infers a partial index from a WHERE
                    # clause that matches the index predicate, and a bound parameter does not.
                    index_where=text("status = 'proposed'"),
                )
                .returning(ResponseAction.id)
            )
        ).scalar_one_or_none()
        if inserted is None:
            return  # an identical proposal is already waiting for a decision
        self.s.metrics.response_actions.labels("suspend_agent", "proposed").inc()
        if incident is not None:
            self._timeline(
                tx,
                run,
                incident,
                "action",
                f"Suspension of agent {agent.slug} proposed",
                {"action_id": str(inserted)},
            )
        await self._audit(
            tx, run, "response.propose", "agent", agent.id, {"action": "suspend_agent", "reason": reason}
        )
        run.notifications.append(
            Notification(
                "response_action.proposed",
                Severity(event.severity),
                {
                    "action_id": str(inserted),
                    "action": "suspend_agent",
                    "agent_id": str(agent.id),
                    "agent_slug": agent.slug,
                    "reason": reason,
                    "incident": _incident_ref(incident),
                },
            )
        )

    async def _record_action(
        self, tx: AsyncSession, run: _Run, action: str, status: str, agent: Agent, event: SecurityEvent,
        incident: Incident | None, reason: str, result: dict[str, object] | None = None,
    ) -> None:  # fmt: skip
        row = ResponseAction(
            id=uuid.uuid4(),
            tenant_id=run.tenant_id,
            incident_id=incident.id if incident else None,
            action_type=action,
            target_agent_id=agent.id,
            status=status,
            reason=reason,
            automatic=True,
            triggered_by_event_id=event.id,
            proposed_at=run.now,
            decided_by=SYSTEM_RESPONSE.actor_id,
            decided_at=run.now,
            executed_at=run.now,
            result=result or {},
        )
        tx.add(row)
        self.s.metrics.response_actions.labels(action, status).inc()
        if incident is not None:
            self._timeline(
                tx, run, incident, "action", f"{action} executed on agent {agent.slug}", {"action": action}
            )
        run.notifications.append(
            Notification(
                "response_action.executed",
                Severity(event.severity),
                {
                    "action_id": str(row.id),
                    "action": action,
                    "agent_id": str(agent.id),
                    "agent_slug": agent.slug,
                    "reason": reason,
                    "incident": _incident_ref(incident),
                },
            )
        )


def _incident_ref(incident: Incident | None) -> dict[str, object] | None:
    if incident is None:
        return None
    return {
        "id": str(incident.id),
        "number": incident.number,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
    }
