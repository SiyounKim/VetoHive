"""Gateway runtime state: sessions (information-flow labels), approvals, behaviour, usage."""

from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta
from typing import Any

from sqlalchemy import and_, distinct, exists, func, literal, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import AgentSession, Approval, ToolCall, UsageDaily
from honeybee.detection.anomaly import BehaviorSnapshot
from honeybee.domain import ApprovalStatus, DataClassification
from honeybee.policy.facts import ApprovalFacts, SessionFacts

DEFAULT_SESSION = "__default__"

# ---------------------------------------------------------------------------------------
# Sessions (ADR-0006): labels and max classification only ever grow.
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


def session_facts(row: AgentSession) -> SessionFacts:
    return SessionFacts(
        labels=frozenset(row.labels or []),
        max_classification=DataClassification(row.max_classification),
        tool_call_count=row.tool_call_count,
        denied_count=row.denied_count,
    )


def raise_session(
    row: AgentSession,
    *,
    labels: set[str] | frozenset[str] = frozenset(),
    classification: DataClassification | None,
) -> bool:
    """Monotonically add labels / raise classification. Returns True when something changed."""
    changed = False
    current = set(row.labels or [])
    if not set(labels) <= current:
        row.labels = sorted(current | set(labels))
        changed = True
    if classification is not None and classification > DataClassification(row.max_classification):
        row.max_classification = classification.value
        changed = True
    return changed


# ---------------------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------------------


def effective_status(row: Approval, now: datetime) -> ApprovalStatus:
    status = ApprovalStatus(row.status)
    if status == ApprovalStatus.PENDING and now >= row.expires_at:
        return ApprovalStatus.EXPIRED
    return status


def approval_facts(row: Approval, now: datetime) -> ApprovalFacts:
    return ApprovalFacts(
        id=str(row.id),
        operation_hash=row.operation_hash,
        status=effective_status(row, now),
        expires_at=row.expires_at,
        execute_before=row.execute_before,
    )


async def find_reusable_approval(
    tx: AsyncSession, *, agent_id: uuid.UUID, operation_hash: str, now: datetime
) -> Approval | None:
    """A still-pending approval for the identical operation (idempotent re-submission)."""
    return (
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
        )
    ).scalar_one_or_none()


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
            .filter(and_(ToolCall.decision == "deny", ToolCall.created_at > t10))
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
