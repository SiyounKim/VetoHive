"""Containment actions on agents, shared by the admin API and automated response.

Each function runs inside the caller's tenant transaction, so the state change, its security
event and its audit entry commit together or not at all. None of these actions reaches
outside the platform: containment only ever narrows what the agent may do here.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import Agent, AgentGrant, Approval
from honeybee.domain import AgentStatus, Severity
from honeybee.events import EventContext, make_event, store
from honeybee.services import Services


@dataclass(frozen=True, slots=True)
class Actor:
    """Who performs a containment action (a dashboard user or the response engine)."""

    actor_type: str  # "user" | "system"
    actor_id: str
    user_subject: str | None = None
    user_id: uuid.UUID | None = None


SYSTEM_RESPONSE = Actor("system", "system:response")


async def _audit(
    services: Services, tx: AsyncSession, tenant_id: uuid.UUID, actor: Actor, action: str, agent: Agent,
    details: dict[str, object],
) -> None:  # fmt: skip
    await services.audit.append(
        tx,
        tenant_id=tenant_id,
        actor_type=actor.actor_type,
        actor_id=actor.actor_id,
        action=action,
        target_type="agent",
        target_id=str(agent.id),
        outcome="success",
        details=details,
        occurred_at=services.clock.now(),
    )


async def cancel_pending_approvals(
    services: Services, tx: AsyncSession, agent_id: uuid.UUID | None, reason: str
) -> int:
    """Cancel pending approvals of one agent (or of the whole tenant when ``agent_id`` is None)."""
    stmt = (
        update(Approval)
        .where(Approval.status == "pending")
        .values(status="cancelled", decided_at=services.clock.now(), decision_note=reason[:500])
    )
    if agent_id is not None:
        stmt = stmt.where(Approval.agent_id == agent_id)
    result = await tx.execute(stmt.execution_options(synchronize_session=False))
    return int(getattr(result, "rowcount", 0) or 0)


async def set_agent_status(
    services: Services,
    tx: AsyncSession,
    tenant_id: uuid.UUID,
    agent: Agent,
    status: AgentStatus,
    reason: str,
    actor: Actor,
) -> dict[str, object]:
    """Suspend or reactivate. Suspension also cancels the agent's pending approvals (AC-11)."""
    now = services.clock.now()
    previous = agent.status
    agent.status = status.value
    agent.status_reason = reason
    agent.status_changed_at = now
    agent.status_changed_by = actor.actor_id
    cancelled = 0
    if status == AgentStatus.SUSPENDED:
        cancelled = await cancel_pending_approvals(services, tx, agent.id, f"agent suspended: {reason}")
    ctx = EventContext(
        tenant_id=tenant_id, occurred_at=now, agent_id=agent.id, user_subject=actor.user_subject
    )
    await store(
        tx,
        [
            make_event(
                ctx,
                event_type="response_action",
                category="policy_violation",
                severity=Severity.MEDIUM if status == AgentStatus.SUSPENDED else Severity.INFO,
                title=f"Agent {agent.slug} {status.value}",
                description=reason,
                action_taken=f"agent_{status.value}",
                evidence={"actor": actor.actor_id, "approvals_cancelled": cancelled},
            )
        ],
    )
    details: dict[str, object] = {"from": previous, "reason": reason, "approvals_cancelled": cancelled}
    await _audit(services, tx, tenant_id, actor, _STATUS_ACTIONS[status], agent, details)
    return details


# Audit actions are verbs, like every other action in the log (agent.create, agent.restrict...).
_STATUS_ACTIONS = {
    AgentStatus.SUSPENDED: "agent.suspend",
    AgentStatus.ACTIVE: "agent.reactivate",
    AgentStatus.DECOMMISSIONED: "agent.decommission",
}


async def set_restricted_mode(
    services: Services,
    tx: AsyncSession,
    tenant_id: uuid.UUID,
    agent: Agent,
    restricted: bool,
    reason: str,
    actor: Actor,
) -> bool:
    """Restricted mode: every side-effecting call needs human approval. Returns True if changed."""
    if agent.restricted_mode == restricted:
        return False
    agent.restricted_mode = restricted
    action = "agent.restrict" if restricted else "agent.unrestrict"
    await _audit(services, tx, tenant_id, actor, action, agent, {"reason": reason})
    return True


async def revoke_active_grants(
    services: Services, tx: AsyncSession, tenant_id: uuid.UUID, agent: Agent, reason: str, actor: Actor
) -> int:
    now = services.clock.now()
    result = await tx.execute(
        update(AgentGrant)
        .where(AgentGrant.agent_id == agent.id, AgentGrant.revoked_at.is_(None), AgentGrant.expires_at > now)
        .values(revoked_at=now, revoked_by=actor.actor_id, revoke_reason=reason[:500])
        .execution_options(synchronize_session=False)
    )
    count = int(getattr(result, "rowcount", 0) or 0)
    if count:
        await _audit(
            services, tx, tenant_id, actor, "agent.grants_revoked", agent, {"count": count, "reason": reason}
        )
    return count
