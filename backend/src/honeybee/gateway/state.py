"""Gateway runtime state: sessions (information-flow labels), approvals, behaviour, usage."""

from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import and_, distinct, exists, func, literal, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import (
    Agent,
    AgentExposure,
    AgentGrant,
    AgentSession,
    Approval,
    ApprovalDecision,
    Tenant,
    ToolCall,
    UsageDaily,
)
from honeybee.detection.anomaly import BehaviorSnapshot
from honeybee.domain import ApprovalStatus, DataClassification, SessionLabel
from honeybee.policy.facts import UNLISTED, ApprovalFacts, CarriedFacts, GrantFacts, SessionFacts
from honeybee.policy.flow import Exposure

DEFAULT_SESSION = "__default__"
MAX_SESSION_RESOURCES = 64

# Transactions that need several of these locks take them in one order, so that concurrent requests
# never wait for each other in a circle: the idempotency key, the operation (both advisory), the
# call's own row, the session, the approval, the agent's exposure, the agent's daily usage, and last
# the tenant's audit chain.


async def load_agent(
    tx: AsyncSession, *, tenant_id: uuid.UUID, agent_id: uuid.UUID
) -> tuple[Tenant, Agent, Exposure] | None:
    """The tenant, the agent and what the agent took in lately, in one round trip."""
    row = (
        await tx.execute(
            select(Tenant, Agent, AgentExposure)
            .join(Agent, Agent.tenant_id == Tenant.id)
            .outerjoin(AgentExposure, AgentExposure.agent_id == Agent.id)
            .where(Tenant.id == tenant_id, Agent.id == agent_id)
        )
    ).one_or_none()
    return None if row is None else (row[0], row[1], exposure_facts(row[2]))


# ---------------------------------------------------------------------------------------
# Sessions (ADR-0006, ADR-0015): labels, max classification and the resources read only ever grow.
# ---------------------------------------------------------------------------------------


async def lock_session(
    tx: AsyncSession, *, tenant_id: uuid.UUID, agent_id: uuid.UUID, external_id: str, now: datetime
) -> AgentSession:
    """Create-or-lock the session row in one round trip.

    ``ON CONFLICT DO UPDATE`` holds the row lock until the transaction ends, so concurrent
    calls in one session are serialized and label updates cannot be lost.
    """
    stmt = (
        pg_insert(AgentSession)
        .values(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            agent_id=agent_id,
            external_id=external_id,
            labels=[],
            max_classification="public",
            resources={},
            tool_call_count=0,
            denied_count=0,
            created_at=now,
            last_seen_at=now,
        )
        .on_conflict_do_update(constraint="uq_agent_sessions_external", set_={"last_seen_at": now})
        .returning(AgentSession)
    )
    result = await tx.execute(stmt, execution_options={"populate_existing": True})
    row: AgentSession = result.scalar_one()
    return row


async def session_by_id(tx: AsyncSession, session_id: uuid.UUID) -> AgentSession | None:
    """The session, locked: its labels are about to be raised."""
    stmt = select(AgentSession).where(AgentSession.id == session_id).with_for_update()
    return (await tx.execute(stmt)).scalar_one_or_none()


def session_facts(row: AgentSession, carried: CarriedFacts) -> SessionFacts:
    return SessionFacts(
        labels=frozenset(row.labels or []),
        max_classification=DataClassification(row.max_classification),
        tool_call_count=row.tool_call_count,
        denied_count=row.denied_count,
        carried=carried,
        resources={name: DataClassification(level) for name, level in (row.resources or {}).items()},
    )


_LABEL_TIMES = {
    SessionLabel.UNTRUSTED_CONTENT.value: AgentExposure.untrusted_content_at,
    SessionLabel.INJECTION_OBSERVED.value: AgentExposure.injection_observed_at,
}
_READ_TIMES = {
    DataClassification.INTERNAL: AgentExposure.internal_read_at,
    DataClassification.CONFIDENTIAL: AgentExposure.confidential_read_at,
    DataClassification.RESTRICTED: AgentExposure.restricted_read_at,
}


def exposure_facts(row: AgentExposure | None) -> Exposure:
    if row is None:
        return Exposure()
    labels = {name: getattr(row, column.key) for name, column in _LABEL_TIMES.items()}
    reads = {level: getattr(row, column.key) for level, column in _READ_TIMES.items()}
    return Exposure(
        labels={name: at for name, at in labels.items() if at is not None},
        classifications={level: at for level, at in reads.items() if at is not None},
    )


async def take_in(
    tx: AsyncSession,
    session: AgentSession,
    known: Exposure,
    *,
    labels: set[str] | frozenset[str] = frozenset(),
    classification: DataClassification | None = None,
    resource: str | None = None,
    now: datetime,
) -> None:
    """The agent takes in untrusted content (``labels``) or data of a classification, of ``resource``
    if it is known whose: raise its session's labels, which only ever grow, and note the time for its
    other sessions.

    ``known`` is what the caller loaded in this request (:func:`load_agent`). Times are rounded up
    to the minute, so a busy agent writes its exposure at most once a minute for each kind, and
    what it took in counts for at least the policy's window.
    """
    current = set(session.labels or [])
    if not labels <= current:
        session.labels = sorted(current | labels)
    if classification is not None and classification > DataClassification.PUBLIC:
        if classification > DataClassification(session.max_classification):
            session.max_classification = classification.value
        session.resources = _with_resource(session.resources or {}, resource, classification)

    seen = [(_LABEL_TIMES[name], known.labels.get(name)) for name in sorted(labels)]
    if classification in _READ_TIMES:
        seen.append((_READ_TIMES[classification], known.classifications.get(classification)))
    due = [column for column, at in seen if at is None or at < now]
    if not due:
        return
    until = now.replace(second=0, microsecond=0) + timedelta(minutes=1)
    stmt = pg_insert(AgentExposure).values(
        agent_id=session.agent_id, tenant_id=session.tenant_id, **{column.key: until for column in due}
    )
    await tx.execute(
        stmt.on_conflict_do_update(
            index_elements=["agent_id"],
            set_={column.key: func.greatest(column, getattr(stmt.excluded, column.key)) for column in due},
        )
    )


def _with_resource(listed: dict[str, Any], resource: str | None, level: DataClassification) -> dict[str, Any]:
    name = resource or UNLISTED
    if name not in listed and len(listed) >= MAX_SESSION_RESOURCES:
        name = UNLISTED
    if name in listed and DataClassification(listed[name]) >= level:
        return listed
    return listed | {name: level.value}


async def active_grants(tx: AsyncSession, agent_id: uuid.UUID, now: datetime) -> tuple[GrantFacts, ...]:
    rows = await tx.execute(
        select(AgentGrant).where(
            AgentGrant.agent_id == agent_id, AgentGrant.revoked_at.is_(None), AgentGrant.expires_at > now
        )
    )
    return tuple(
        GrantFacts(id=str(g.id), tools=tuple(g.tools), resources=tuple(g.resources), expires_at=g.expires_at)
        for g in rows.scalars()
    )


# ---------------------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------------------


def effective_status(row: Approval, now: datetime) -> ApprovalStatus:
    status = ApprovalStatus(row.status)
    if status == ApprovalStatus.PENDING and now >= row.expires_at:
        return ApprovalStatus.EXPIRED
    return status


async def approval_facts(tx: AsyncSession, row: Approval, now: datetime) -> ApprovalFacts:
    """The approval as the policy engine sees it: how many people approved, and when the first did."""
    approvers, first = (
        await tx.execute(
            select(func.count(), func.min(ApprovalDecision.decided_at)).where(
                ApprovalDecision.approval_id == row.id, ApprovalDecision.decision == "approved"
            )
        )
    ).one()
    return ApprovalFacts(
        id=str(row.id),
        operation_hash=row.operation_hash,
        status=effective_status(row, now),
        expires_at=row.expires_at,
        execute_before=row.execute_before,
        decided_at=first,
        approvers=int(approvers),
        facts_sha256=row.facts_sha256,
    )


async def find_reusable_approval(
    tx: AsyncSession,
    *,
    agent_id: uuid.UUID,
    operation_hash: str,
    facts_sha256: str | None,
    approvers: int,
    now: datetime,
) -> tuple[Approval | None, uuid.UUID | None]:
    """A still-pending approval for the identical operation (idempotent re-submission). One that shows
    its approvers other records than there are now, or asks fewer people than the policy wants now,
    would be refused in the end: it is cancelled, so that nobody decides about it, and its id is the
    second value."""
    pending = (
        await tx.execute(
            select(Approval)
            .where(
                Approval.agent_id == agent_id,
                Approval.operation_hash == operation_hash,
                Approval.status == "pending",
                Approval.expires_at > now,
            )
            .order_by(Approval.requested_at.desc())
            .limit(1)
            .with_for_update()  # a decision made at this moment wins
        )
    ).scalar_one_or_none()
    if pending is None or (pending.facts_sha256 == facts_sha256 and pending.approvers_required >= approvers):
        return pending, None
    pending.status = ApprovalStatus.CANCELLED.value
    pending.decided_at = now
    pending.decision_note = "Replaced by a new request: its trusted records or the policy have changed."
    return None, pending.id


async def pending_count(tx: AsyncSession, *, agent_id: uuid.UUID, now: datetime) -> int:
    return int(
        (
            await tx.execute(
                select(func.count())
                .select_from(Approval)
                .where(Approval.agent_id == agent_id, Approval.status == "pending", Approval.expires_at > now)
            )
        ).scalar_one()
    )


# ---------------------------------------------------------------------------------------
# Behaviour baselines and usage metering
# ---------------------------------------------------------------------------------------

BUCKETS_PER_DAY = 288  # 5-minute buckets


async def behavior_snapshot(
    tx: AsyncSession, *, agent_id: uuid.UUID, tool_name: str, now: datetime
) -> BehaviorSnapshot:
    """All behaviour features in one round trip (three scalar subqueries)."""
    t5, t10, t15 = now - timedelta(minutes=5), now - timedelta(minutes=10), now - timedelta(minutes=15)
    today = now.date()
    recent = (
        select(
            func.count().filter(ToolCall.created_at > t5).label("calls_5m"),
            func.count()
            # An error code on a denial: the agent repeated itself (honeybee.gateway.duplicates).
            .filter(
                and_(ToolCall.decision == "deny", ToolCall.created_at > t10, ToolCall.error_code.is_(None))
            )
            .label("denials"),
            func.count(distinct(ToolCall.resource)).label("resources"),
        )
        .where(ToolCall.agent_id == agent_id, ToolCall.created_at > t15, ToolCall.created_at <= now)
        .subquery()
    )
    usage = (
        select(
            func.coalesce(func.sum(UsageDaily.tool_calls).filter(UsageDaily.day < today), 0).label(
                "prior_sum"
            ),
            func.count().filter(UsageDaily.day < today).label("prior_days"),
            func.coalesce(func.sum(UsageDaily.tool_calls).filter(UsageDaily.day == today), 0).label("today"),
        )
        .where(UsageDaily.agent_id == agent_id, UsageDaily.day >= today - timedelta(days=7))
        .subquery()
    )
    used = exists().where(ToolCall.agent_id == agent_id, ToolCall.tool_name == tool_name)
    calls_5m, denials_10m, resources_15m, prior_sum, prior_days, today_calls, used_before = (
        await tx.execute(
            select(
                recent.c.calls_5m,
                recent.c.denials,
                recent.c.resources,
                usage.c.prior_sum,
                usage.c.prior_days,
                usage.c.today,
                used,
            ).select_from(recent.join(usage, literal(True)))
        )
    ).one()
    buckets = int(prior_days) * BUCKETS_PER_DAY
    return BehaviorSnapshot(
        calls_last_5m=int(calls_5m),
        baseline_calls_mean=(int(prior_sum) / buckets) if buckets else None,
        baseline_calls_std=None,  # Poisson floor in robust_z stands in for the variance
        baseline_buckets=buckets,
        distinct_resources_15m=int(resources_15m),
        denials_last_10m=int(denials_10m),
        tool_first_use=not bool(used_before),
        total_history_calls=int(prior_sum) + int(today_calls),
    )


async def meter_usage(
    tx: AsyncSession, *, tenant_id: uuid.UUID, agent_id: uuid.UUID, day: date, **counters: int
) -> None:
    values: dict[str, Any] = {"tenant_id": tenant_id, "agent_id": agent_id, "day": day, **counters}
    stmt = pg_insert(UsageDaily).values(**values)
    stmt = stmt.on_conflict_do_update(
        index_elements=["tenant_id", "agent_id", "day"],
        set_={name: getattr(UsageDaily, name) + getattr(stmt.excluded, name) for name in counters},
    )
    await tx.execute(stmt)
