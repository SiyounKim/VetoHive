"""Data retention (RR-36): per-tenant retention windows and the pruning job.

Each tenant sets how many days each kind of record is kept (``tenant_retention``; defaults and
bounds in ``RETENTION_BOUNDS``). ``honeybee prune`` deletes older records, tenant by tenant. It
runs as the schema owner, because the application role cannot delete audit entries (ADR-0005).

A run that deletes anything appends one ``retention.pruned`` audit entry saying what it deleted,
in the same transaction as the deletions. When the run deletes the oldest audit entries, that
entry is also the chain's checkpoint: it names the last deleted entry (``through_seq``) and its
MAC (``through_mac``). ``AuditLogger.verify`` then starts at the oldest kept entry and checks
that it links to the checkpoint, so entries deleted in any other way are still detected.

What a run deletes, oldest first and at most ``limit`` rows of each kind:

* ``sign_ins``: dashboard sign-in sessions that expired or were revoked that long ago;
* ``decisions``: approvals (never a pending one that has not expired), tool calls (never one whose
  outcome is still open: its record is what stops the operation from being repeated, so it stays
  until somebody settles it: ``honeybee.gateway.outcomes``), and agent
  sessions not seen since. A session is deleted only if it holds no security state: no
  information-flow labels, classification above public, or denials. Those stay as long as the
  agent does, so a conversation resumed after a long pause keeps its labels (ADR-0006). Only the
  names of whose data it read go: from then on that data counts as an unnamed owner's (ADR-0015);
* ``incidents``: resolved and closed incidents, with their timeline and response actions;
* ``events``: security events, except those of an incident that is still kept;
* ``llm_requests``: LLM proxy request records;
* ``usage``: daily usage counters;
* ``audit``: the oldest audit entries, up to the first one inside the window.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, Text, and_, delete, func, literal, literal_column, or_, select, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from honeybee.audit import CHECKPOINT_ACTION, CHECKPOINT_ACTOR, AuditLogger
from honeybee.db.models import (
    RETENTION_BOUNDS,
    AgentSession,
    Approval,
    AuditLog,
    Incident,
    LlmRequest,
    SecurityEvent,
    ShadowStudy,
    Tenant,
    TenantRetention,
    ToolCall,
    UsageDaily,
    UserSession,
)
from honeybee.db.session import Database
from honeybee.gateway.duplicates import OPEN
from honeybee.policy.facts import UNLISTED

CLOSED_INCIDENT_STATUSES = ("resolved", "closed")
DEFAULT_LIMIT = 50_000
# The cutoffs come from the caller's clock. One far ahead would delete records inside their
# windows, which cannot be undone, so a run refuses when it disagrees with the database's.
MAX_CLOCK_SKEW = timedelta(minutes=5)


class ClockSkewError(RuntimeError):
    """The pruning clock and the database clock disagree: nothing was deleted."""


@dataclass(frozen=True, slots=True)
class RetentionWindows:
    """Days each kind of record is kept."""

    decisions_days: int
    events_days: int
    incidents_days: int
    llm_requests_days: int
    usage_days: int
    audit_days: int
    sign_ins_days: int
    shadow_days: int

    @classmethod
    def defaults(cls) -> RetentionWindows:
        return cls(**{f"{name}_days": default for name, (default, _, _) in RETENTION_BOUNDS.items()})

    @classmethod
    def of(cls, row: TenantRetention | None) -> RetentionWindows:
        if row is None:
            return cls.defaults()
        return cls(**{f"{name}_days": int(getattr(row, f"{name}_days")) for name in RETENTION_BOUNDS})

    def days(self, name: str) -> int:
        return int(getattr(self, f"{name}_days"))

    def as_dict(self) -> dict[str, int]:
        return {f"{name}_days": self.days(name) for name in RETENTION_BOUNDS}


@dataclass(slots=True)
class PruneReport:
    tenant_id: uuid.UUID
    dry_run: bool
    skipped: bool = False  # another run holds this tenant
    windows: RetentionWindows | None = None
    cutoffs: dict[str, datetime] = field(default_factory=dict)
    deleted: dict[str, int] = field(default_factory=dict)  # by table; one column of a session, too
    audit_through_seq: int | None = None

    @property
    def total(self) -> int:
        return sum(self.deleted.values())

    def as_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": str(self.tenant_id),
            "dry_run": self.dry_run,
            "skipped": self.skipped,
            "windows": self.windows.as_dict() if self.windows else None,
            "cutoffs": {name: cutoff.isoformat() for name, cutoff in self.cutoffs.items()},
            "deleted": dict(self.deleted),
            "audit_through_seq": self.audit_through_seq,
        }


async def tenant_ids(db: Database) -> list[uuid.UUID]:
    """Every tenant, for a run over all of them.

    Only the schema owner sees them all: it is a member of the authentication role, whose
    ``auth_lookup`` policy lets it read tenant ids (migration 0002). The application role sees
    no tenant without ``app.tenant_id``.
    """
    async with db.system_tx() as tx:
        return sorted((await tx.execute(select(Tenant.id))).scalars())


class _Pruner:
    def __init__(self, tx: AsyncSession, tenant_id: uuid.UUID, limit: int, dry_run: bool):
        self.tx, self.tenant_id, self.limit, self.dry_run = tx, tenant_id, limit, dry_run

    async def rows(
        self, model: Any, condition: ColumnElement[bool], oldest_first: InstrumentedAttribute[Any]
    ) -> int:
        """Delete up to ``limit`` matching rows, oldest first (or count them in a dry run)."""
        ids = (
            select(model.id)
            .where(model.tenant_id == self.tenant_id, condition)
            .order_by(oldest_first)
            .limit(self.limit)
        )
        if self.dry_run:
            return int(await self.tx.scalar(select(func.count()).select_from(ids.subquery())) or 0)
        result = await self.tx.execute(delete(model).where(model.id.in_(ids)))
        return int(getattr(result, "rowcount", 0) or 0)

    async def data_owners(self, before: datetime) -> int:
        """Forget whose data the sessions read that stay for their labels. The data is not forgotten:
        an unnamed owner has it now, so no later read can pass for all that the session holds."""
        named = AgentSession.resources.op("-")(literal(UNLISTED, Text)) != literal({}, JSONB)
        ids = (
            select(AgentSession.id)
            .where(AgentSession.tenant_id == self.tenant_id, AgentSession.last_seen_at < before, named)
            .order_by(AgentSession.last_seen_at)
            .limit(self.limit)
        )
        if self.dry_run:
            return int(await self.tx.scalar(select(func.count()).select_from(ids.subquery())) or 0)
        unnamed = func.jsonb_build_object(UNLISTED, AgentSession.max_classification)
        result = await self.tx.execute(
            update(AgentSession).where(AgentSession.id.in_(ids)).values(resources=unnamed)
        )
        return int(getattr(result, "rowcount", 0) or 0)

    async def usage(self, before: datetime) -> int:
        # usage_daily has a composite key: select the rows by their physical address.
        ctid: ColumnElement[Any] = literal_column("ctid")
        rows = (
            select(ctid)
            .select_from(UsageDaily)
            .where(UsageDaily.tenant_id == self.tenant_id, UsageDaily.day < before.date())
            .order_by(UsageDaily.day)
            .limit(self.limit)
        )
        if self.dry_run:
            return int(await self.tx.scalar(select(func.count()).select_from(rows.subquery())) or 0)
        result = await self.tx.execute(delete(UsageDaily).where(ctid.in_(rows)))
        return int(getattr(result, "rowcount", 0) or 0)

    async def audit_prefix(self, before: datetime) -> tuple[int, str, int] | None:
        """The oldest audit entries to delete: ``(through_seq, through_mac, count)``.

        Entries are deleted only as a prefix of the chain, up to the first entry inside the
        window: an entry whose clock ran early never takes newer ones with it.
        """
        tenant = AuditLog.tenant_id == self.tenant_id
        oldest = await self.tx.scalar(select(func.min(AuditLog.seq)).where(tenant))
        if oldest is None:
            return None
        first_kept = await self.tx.scalar(
            select(func.min(AuditLog.seq)).where(tenant, AuditLog.occurred_at >= before)
        )
        if first_kept is not None:
            last = int(first_kept) - 1
        else:  # every entry is outside the window
            last = int(await self.tx.scalar(select(func.max(AuditLog.seq)).where(tenant)) or 0)
        through = min(last, int(oldest) + self.limit - 1)
        if through < oldest:
            return None
        mac = await self.tx.scalar(select(AuditLog.mac).where(tenant, AuditLog.seq == through))
        return through, str(mac), through - int(oldest) + 1


async def prune_tenant(
    db: Database,
    audit: AuditLogger,
    tenant_id: uuid.UUID,
    *,
    now: datetime,
    limit: int = DEFAULT_LIMIT,
    dry_run: bool = False,
) -> PruneReport:
    """Delete one tenant's records that are older than its windows, in one transaction."""
    if limit < 1:
        raise ValueError("limit must be at least 1")
    report = PruneReport(tenant_id=tenant_id, dry_run=dry_run)
    async with db.tenant_tx(tenant_id) as tx:
        # One run per tenant at a time; a second one skips the tenant instead of waiting.
        locked = await tx.scalar(
            select(func.pg_try_advisory_xact_lock(func.hashtextextended(f"honeybee.prune:{tenant_id}", 0)))
        )
        if not locked:
            report.skipped = True
            return report
        db_now = await tx.scalar(select(func.now()))
        if db_now is None or abs(now - db_now) > MAX_CLOCK_SKEW:
            raise ClockSkewError(
                f"this clock reads {now.isoformat()} and the database's {db_now}: "
                f"more than {MAX_CLOCK_SKEW} apart, so nothing was deleted"
            )
        windows = RetentionWindows.of(await tx.get(TenantRetention, tenant_id))
        cut = {name: now - timedelta(days=windows.days(name)) for name in RETENTION_BOUNDS}
        report.windows, report.cutoffs = windows, cut
        p = _Pruner(tx, tenant_id, limit, dry_run)

        ended = or_(UserSession.expires_at < cut["sign_ins"], UserSession.revoked_at < cut["sign_ins"])
        report.deleted["user_sessions"] = await p.rows(UserSession, ended, UserSession.created_at)
        decided = or_(Approval.status != "pending", Approval.expires_at < now)
        report.deleted["approvals"] = await p.rows(
            Approval, and_(Approval.requested_at < cut["decisions"], decided), Approval.requested_at
        )
        settled = ToolCall.status.not_in(OPEN)
        report.deleted["tool_calls"] = await p.rows(
            ToolCall, and_(ToolCall.created_at < cut["decisions"], settled), ToolCall.created_at
        )
        stateless = and_(
            func.cardinality(AgentSession.labels) == 0,
            AgentSession.max_classification == "public",
            AgentSession.denied_count == 0,
        )
        report.deleted["agent_sessions"] = await p.rows(
            AgentSession,
            and_(AgentSession.last_seen_at < cut["decisions"], stateless),
            AgentSession.last_seen_at,
        )
        report.deleted["agent_sessions.resources"] = await p.data_owners(cut["decisions"])
        closed = and_(
            Incident.status.in_(CLOSED_INCIDENT_STATUSES),
            func.coalesce(Incident.resolved_at, Incident.updated_at) < cut["incidents"],
        )
        report.deleted["incidents"] = await p.rows(Incident, closed, Incident.created_at)
        # An event stays while its incident does (the timeline refers to it). In a dry run the
        # incidents above are still there, so this count can be lower than a real run's.
        unattached = or_(
            SecurityEvent.incident_id.is_(None), SecurityEvent.incident_id.not_in(select(Incident.id))
        )
        report.deleted["security_events"] = await p.rows(
            SecurityEvent,
            and_(SecurityEvent.occurred_at < cut["events"], unattached),
            SecurityEvent.occurred_at,
        )
        report.deleted["llm_requests"] = await p.rows(
            LlmRequest, LlmRequest.created_at < cut["llm_requests"], LlmRequest.created_at
        )
        report.deleted["usage_daily"] = await p.usage(cut["usage"])
        report.deleted["shadow_studies"] = await p.rows(
            ShadowStudy, ShadowStudy.created_at < cut["shadow"], ShadowStudy.created_at
        )
        prefix = await p.audit_prefix(cut["audit"])
        report.deleted["audit_log"] = prefix[2] if prefix else 0
        report.audit_through_seq = prefix[0] if prefix else None
        if dry_run or report.total == 0:
            return report
        checkpoint = (
            {"through_seq": prefix[0], "through_mac": prefix[1], "deleted": prefix[2]} if prefix else None
        )
        if prefix is not None:
            await tx.execute(
                delete(AuditLog).where(AuditLog.tenant_id == tenant_id, AuditLog.seq <= prefix[0])
            )
        # Last, because appending locks the chain head until the commit; the entry always
        # follows the deleted ones, so it stays.
        await audit.append(
            tx,
            tenant_id=tenant_id,
            actor_type=CHECKPOINT_ACTOR[0],
            actor_id=CHECKPOINT_ACTOR[1],
            action=CHECKPOINT_ACTION,
            target_type="tenant",
            target_id=str(tenant_id),
            occurred_at=now,
            details={
                "windows": windows.as_dict(),
                "cutoffs": {name: c.isoformat() for name, c in cut.items()},
                "deleted": dict(report.deleted),
                "audit": checkpoint,
            },
        )
    return report
