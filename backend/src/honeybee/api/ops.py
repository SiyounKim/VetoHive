"""Security operations API: approvals, events, tool-call log, audit trail, overview, usage,
detection metrics.

Approval decisions enforce separation of duties: the end user on whose behalf an agent asked
for an operation cannot approve it (unless the policy explicitly allows self-approval), and an
approval only ever authorizes the exact operation hash it was created for. Where the policy asks
for several approvers, they are different people, and a single denial settles the matter.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, time, timedelta
from typing import Any, Literal, get_args

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import Select, and_, case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from honeybee.api.deps import get_services, require
from honeybee.api.errors import ApiError
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import (
    Agent,
    AgentSession,
    Approval,
    ApprovalDecision,
    AuditLog,
    Incident,
    LlmRequest,
    SecurityEvent,
    Tenant,
    Tool,
    ToolCall,
    UsageDaily,
)
from honeybee.domain import ApprovalStatus, DataClassification, Severity
from honeybee.events import export_event, to_cef
from honeybee.gateway.duplicates import can_change_something
from honeybee.gateway.idempotency import key_for_resource
from honeybee.gateway.outcomes import RECONCILABLE, SETTLED_AFTER, settle_open_call
from honeybee.gateway.service import approval_view
from honeybee.gateway.state import effective_status, load_agent
from honeybee.policy.flow import Exposure, counting
from honeybee.services import Services
from honeybee.stats import wilson_interval

router = APIRouter(prefix="/v1/admin", tags=["operations"])


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def _sid(value: uuid.UUID | None) -> str | None:
    return str(value) if value else None


async def _audit(
    services: Services,
    tx: AsyncSession,
    p: UserPrincipal,
    action: str,
    *,
    target_type: str,
    target_id: str,
    details: dict[str, Any] | None = None,
    outcome: str = "success",
) -> None:
    await services.audit.append(
        tx,
        tenant_id=p.tenant_id,
        actor_type="user",
        actor_id=p.actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        details=details,
        occurred_at=services.clock.now(),
    )


async def _agent_slugs(tx: AsyncSession, ids: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    rows = (await tx.execute(select(Agent.id, Agent.slug).where(Agent.id.in_(ids)))).all()
    return {r[0]: r[1] for r in rows}


# ======================================================================================
# Approvals (human-in-the-loop)
# ======================================================================================


EARLIER_CALLS = 3  # shown per approval, the latest first


async def _earlier_calls(
    tx: AsyncSession, approvals: Iterable[Approval], now: datetime
) -> dict[uuid.UUID, list[dict[str, Any]]]:
    """For each approval still to be decided: earlier calls of the same operation, by any agent,
    that the gateway let through. Approving can repeat what they did."""
    pending = [a.id for a in approvals if effective_status(a, now) == ApprovalStatus.PENDING]
    if not pending:
        return {}
    held, earlier = aliased(ToolCall), aliased(ToolCall)
    rank = func.row_number().over(partition_by=Approval.id, order_by=earlier.seq.desc())
    columns = (earlier.id, earlier.seq, earlier.agent_id, earlier.status, earlier.created_at)
    same = or_(earlier.effect_sha256 == held.effect_sha256, earlier.operation_hash == held.operation_hash)
    ranked = (
        select(Approval.id.label("approval_id"), *columns, earlier.reconciled_by, rank.label("rank"))
        .join(held, held.id == Approval.tool_call_id)
        .join(earlier, and_(same, earlier.decision == "allow"))
        .where(Approval.id.in_(pending))
        .subquery()
    )
    latest = select(ranked).where(ranked.c.rank <= EARLIER_CALLS).order_by(ranked.c.seq.desc())
    calls: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for r in await tx.execute(latest):
        calls.setdefault(r.approval_id, []).append(
            {
                "id": str(r.id),
                "seq": r.seq,
                "agent_id": str(r.agent_id),
                "status": r.status,
                "created_at": _iso(r.created_at),
                "reconciled_by": r.reconciled_by,
            }
        )
    return calls


async def _decisions(
    tx: AsyncSession, approval_ids: Iterable[uuid.UUID]
) -> dict[uuid.UUID, list[ApprovalDecision]]:
    """What each person decided about these approvals, in the order they did."""
    rows = await tx.execute(
        select(ApprovalDecision)
        .where(ApprovalDecision.approval_id.in_(set(approval_ids)))
        .order_by(ApprovalDecision.decided_at, ApprovalDecision.user_id)
    )
    decisions: dict[uuid.UUID, list[ApprovalDecision]] = {}
    for row in rows.scalars():
        decisions.setdefault(row.approval_id, []).append(row)
    return decisions


def _approval_detail(
    a: Approval,
    agent_slug: str | None,
    now: datetime,
    decisions: Iterable[ApprovalDecision] = (),
    earlier: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    risk = dict(a.risk or {})
    signals = risk.pop("justification_signals", [])
    return approval_view(a, now) | {
        "agent_id": str(a.agent_id),
        "agent_slug": agent_slug,
        "tool_call_id": _sid(a.tool_call_id),
        "session_id": _sid(a.session_id),
        "operation_hash": a.operation_hash,
        "arguments_redacted": a.args_redacted,
        # What the customer's own records say about it (the values redacted like the arguments).
        "facts": a.facts or {},
        "facts_sha256": a.facts_sha256,
        "resource": a.resource,
        "user_subject": a.user_subject,
        "reasons": (a.reasons or {}).get("reasons", []),
        # What they say to each question about the operation (honeybee.policy), and where they come from.
        "evidence": (a.reasons or {}).get("evidence", []),
        "sources": (a.reasons or {}).get("sources", {}),
        "risk": risk,
        # Written by the agent: shown as untrusted text, never rendered as markup.
        "justification": {"text": a.justification, "trust": "untrusted", "manipulation_signals": signals},
        "decided_by_email": a.decided_by_email,
        "decisions": [
            {
                "user_email": d.user_email,
                "decision": d.decision,
                "note": d.note,
                "decided_at": _iso(d.decided_at),
            }
            for d in decisions
        ],
        "consumed_at": _iso(a.consumed_at),
        "earlier_calls": earlier or [],
    }


@router.get("/approvals")
async def list_approvals(
    request: Request,
    status: Literal["pending", "approved", "denied", "expired", "consumed", "cancelled"] | None = None,
    agent_id: uuid.UUID | None = None,
    before: datetime | None = None,
    limit: int = Query(50, ge=1, le=200),
    p: UserPrincipal = Depends(require("approvals:read")),
) -> dict[str, Any]:
    services = get_services(request)
    now = services.clock.now()
    q = select(Approval).order_by(Approval.requested_at.desc(), Approval.id.desc()).limit(limit)
    if status == "pending":
        q = q.where(Approval.status == "pending", Approval.expires_at > now)
    elif status == "expired":
        q = q.where(
            (Approval.status == "expired") | and_(Approval.status == "pending", Approval.expires_at <= now)
        )
    elif status is not None:
        q = q.where(Approval.status == status)
    if agent_id:
        q = q.where(Approval.agent_id == agent_id)
    if before:
        q = q.where(Approval.requested_at < before)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(q)).scalars().all()
        slugs = await _agent_slugs(tx, {r.agent_id for r in rows})
        earlier = await _earlier_calls(tx, rows, now)
        decided = await _decisions(tx, (a.id for a in rows))
    return {
        "approvals": [
            _approval_detail(a, slugs.get(a.agent_id), now, decided.get(a.id, ()), earlier.get(a.id))
            for a in rows
        ],
        "next_before": _iso(rows[-1].requested_at) if len(rows) == limit else None,
    }


@router.get("/approvals/{approval_id}")
async def get_approval(
    approval_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("approvals:read"))
) -> dict[str, Any]:
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        a = await tx.get(Approval, approval_id)
        if a is None:
            raise ApiError(404, "not_found", "Approval not found")
        slugs = await _agent_slugs(tx, {a.agent_id})
        earlier = await _earlier_calls(tx, [a], now)
        decided = await _decisions(tx, [a.id])
    return _approval_detail(a, slugs.get(a.agent_id), now, decided.get(a.id, ()), earlier.get(a.id))


def _acts_for(subject: str | None, p: UserPrincipal) -> bool:
    """Whether ``subject``, the user an agent acts for, is ``p``: by the subject on their account or by
    their address. Capitals do not matter, as identity systems write the same address with and without."""
    names = {name.strip().casefold() for name in (p.external_subject, p.email) if name}
    return subject is not None and subject.strip().casefold() in names


class DecisionBody(_In):
    approve: bool
    note: str = Field(default="", max_length=2000)


@router.post("/approvals/{approval_id}/decision")
async def decide_approval(
    approval_id: uuid.UUID,
    body: DecisionBody,
    request: Request,
    p: UserPrincipal = Depends(require("approvals:decide")),
) -> dict[str, Any]:
    """Approve or deny a pending operation.

    Approving does not execute anything: the agent must re-submit the identical operation with
    the approval id inside the execution window, and the policy engine re-evaluates it then. When
    ``approvers_required`` people have to approve, the approval stays pending until the last of
    them has, and one denial is enough to deny it.
    """
    services = get_services(request)
    now = services.clock.now()
    refused: ApiError | None = None
    async with services.db.tenant_tx(p.tenant_id) as tx:
        a = await tx.get(Approval, approval_id, with_for_update=True)
        if a is None:
            raise ApiError(404, "not_found", "Approval not found")
        status = effective_status(a, now)
        if status != ApprovalStatus.PENDING:
            raise ApiError(409, "approval_not_pending", f"Approval is {status.value}")
        decided = (await _decisions(tx, [a.id])).get(a.id, [])
        if any(d.user_id == p.user_id for d in decided):  # whether to approve or, now, to deny
            raise ApiError(
                409,
                "already_decided",
                "You have approved this operation: another person has to as well. To withdraw your "
                "approval, cancel the request.",
            )
        settings = (await services.policies.active(tx, p.tenant_id)).document.settings
        if _acts_for(a.user_subject, p) and not settings.allow_self_approval:
            # Recorded (and committed) before refusing: attempted self-approval is auditable.
            await _audit(services, tx, p, "approval.self_approval_refused", target_type="approval",
                         target_id=str(a.id), outcome="denied", details={"tool": a.tool_name})  # fmt: skip
            refused = ApiError(
                403, "separation_of_duties", "You cannot decide an approval requested on your own behalf"
            )
        else:
            decision = ApprovalDecision(
                approval_id=a.id,
                user_id=p.user_id,
                tenant_id=p.tenant_id,
                user_email=p.email,
                decision="approved" if body.approve else "denied",
                note=body.note or None,
                decided_at=now,
            )
            tx.add(decision)
            decided.append(decision)
            approvers = sum(d.decision == "approved" for d in decided)
            settled = not body.approve or approvers >= a.approvers_required
            if settled:  # by the last person: the list has the others
                a.status = ApprovalStatus.APPROVED.value if body.approve else ApprovalStatus.DENIED.value
                a.decided_by = p.user_id
                a.decided_by_email = p.email
                a.decided_at = now
                a.decision_note = body.note or None
                if body.approve:
                    a.execute_before = now + timedelta(seconds=settings.approval_execute_window_seconds)
            await _audit(services, tx, p, "approval.approve" if body.approve else "approval.deny",
                         target_type="approval", target_id=str(a.id),
                         details={"tool": a.tool_name, "agent_id": str(a.agent_id),
                                  "operation_hash": a.operation_hash, "note": body.note,
                                  "approvers": approvers, "approvers_required": a.approvers_required,
                                  "status": a.status})  # fmt: skip
        slugs = await _agent_slugs(tx, {a.agent_id})
    if refused is not None:
        raise refused
    outcome = "denied" if not body.approve else "approved" if settled else "partly_approved"
    services.metrics.approvals.labels(outcome).inc()
    return _approval_detail(a, slugs.get(a.agent_id), now, decided)


class CancelBody(_In):
    reason: str = Field(min_length=3, max_length=1000)


@router.post("/approvals/{approval_id}/cancel")
async def cancel_approval(
    approval_id: uuid.UUID,
    body: CancelBody,
    request: Request,
    p: UserPrincipal = Depends(require("approvals:decide")),
) -> dict[str, Any]:
    """Withdraw a pending or approved-but-unused approval (e.g. after new evidence)."""
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        a = await tx.get(Approval, approval_id, with_for_update=True)
        if a is None:
            raise ApiError(404, "not_found", "Approval not found")
        status = effective_status(a, now)
        if status not in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
            raise ApiError(409, "approval_not_cancellable", f"Approval is {status.value}")
        a.status = ApprovalStatus.CANCELLED.value
        a.decision_note = body.reason
        a.decided_at = a.decided_at or now
        await _audit(services, tx, p, "approval.cancel", target_type="approval", target_id=str(a.id),
                     details={"previous": status.value, "reason": body.reason})  # fmt: skip
        slugs = await _agent_slugs(tx, {a.agent_id})
        decided = await _decisions(tx, [a.id])
    services.metrics.approvals.labels("cancelled").inc()
    return _approval_detail(a, slugs.get(a.agent_id), now, decided.get(a.id, ()))


# ======================================================================================
# Security events
# ======================================================================================


def _event_filters(
    q: Select[Any],
    *,
    min_severity: Severity | None,
    category: str | None,
    event_type: str | None,
    agent_id: uuid.UUID | None,
    status: str | None,
    since: datetime | None,
    until: datetime | None,
) -> Select[Any]:
    if min_severity is not None:
        q = q.where(SecurityEvent.severity.in_([s.value for s in Severity if s >= min_severity]))
    if category:
        q = q.where(SecurityEvent.category == category)
    if event_type:
        q = q.where(SecurityEvent.event_type == event_type)
    if agent_id:
        q = q.where(SecurityEvent.agent_id == agent_id)
    if status:
        q = q.where(SecurityEvent.status == status)
    if since:
        q = q.where(SecurityEvent.occurred_at >= since)
    if until:
        q = q.where(SecurityEvent.occurred_at < until)
    return q


EventStatus = Literal["new", "acknowledged", "resolved", "false_positive"]


@router.get("/events")
async def list_events(
    request: Request,
    min_severity: Severity | None = None,
    category: str | None = Query(None, max_length=48),
    event_type: str | None = Query(None, max_length=32),
    agent_id: uuid.UUID | None = None,
    status: EventStatus | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    before_id: int | None = Query(None, ge=1),
    limit: int = Query(50, ge=1, le=500),
    p: UserPrincipal = Depends(require("events:read")),
) -> dict[str, Any]:
    services = get_services(request)
    q = select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(limit)
    q = _event_filters(q, min_severity=min_severity, category=category, event_type=event_type,
                       agent_id=agent_id, status=status, since=since, until=until)  # fmt: skip
    if before_id:
        q = q.where(SecurityEvent.id < before_id)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(q)).scalars().all()
        slugs = await _agent_slugs(tx, {r.agent_id for r in rows if r.agent_id})
    return {
        "events": [
            export_event(e) | {"agent_slug": slugs.get(e.agent_id) if e.agent_id else None} for e in rows
        ],
        "next_before_id": rows[-1].id if len(rows) == limit else None,
    }


@router.get("/events/export")
async def export_events(
    request: Request,
    format: Literal["json", "cef"] = "json",
    after_id: int = Query(0, ge=0),
    min_severity: Severity | None = None,
    limit: int = Query(1000, ge=1, le=5000),
    p: UserPrincipal = Depends(require("events:read")),
) -> PlainTextResponse:
    """Incremental SIEM pull: NDJSON (``honeybee.event.v1``) or CEF, oldest first.

    Resume with ``after_id`` set to the ``X-Honeybee-Next-After-Id`` response header.
    """
    services = get_services(request)
    q = select(SecurityEvent).where(SecurityEvent.id > after_id).order_by(SecurityEvent.id).limit(limit)
    q = _event_filters(q, min_severity=min_severity, category=None, event_type=None, agent_id=None,
                       status=None, since=None, until=None)  # fmt: skip
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(q)).scalars().all()
    if format == "cef":
        body, media = "\n".join(to_cef(e) for e in rows), "text/plain"
    else:
        body = "\n".join(json.dumps(export_event(e), ensure_ascii=False, sort_keys=True) for e in rows)
        media = "application/x-ndjson"
    next_after = rows[-1].id if rows else after_id
    return PlainTextResponse(
        body + ("\n" if rows else ""), media_type=media, headers={"X-Honeybee-Next-After-Id": str(next_after)}
    )


@router.get("/events/{event_id}")
async def get_event(
    event_id: int, request: Request, p: UserPrincipal = Depends(require("events:read"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        e = await tx.get(SecurityEvent, event_id)
        if e is None:
            raise ApiError(404, "not_found", "Event not found")
        slugs = await _agent_slugs(tx, {e.agent_id} if e.agent_id else set())
    return export_event(e) | {"agent_slug": slugs.get(e.agent_id) if e.agent_id else None}


class EventUpdate(_In):
    status: EventStatus
    note: str = Field(default="", max_length=2000)


@router.patch("/events/{event_id}")
async def update_event(
    event_id: int, body: EventUpdate, request: Request, p: UserPrincipal = Depends(require("events:write"))
) -> dict[str, Any]:
    """Triage: acknowledge, resolve or mark as false positive (feeds detector tuning)."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        e = await tx.get(SecurityEvent, event_id, with_for_update=True)
        if e is None:
            raise ApiError(404, "not_found", "Event not found")
        previous = e.status
        e.status = body.status
        await _audit(services, tx, p, "event.triage", target_type="event", target_id=str(e.id),
                     details={"from": previous, "to": body.status, "note": body.note,
                              "category": e.category, "detector": e.detector})  # fmt: skip
    return export_event(e)


# ======================================================================================
# Tool-call decision log
# ======================================================================================


def _call_view(c: ToolCall, slug: str | None) -> dict[str, Any]:
    return {
        "id": str(c.id),
        "seq": c.seq,
        "agent_id": str(c.agent_id),
        "agent_slug": slug,
        "tool": c.tool_name,
        "decision": c.decision,
        "status": c.status,
        "reason_codes": list(c.reason_codes or []),
        "risk_level": c.risk_level,
        "risk_score": c.risk_score,
        "findings_count": c.findings_count,
        "user_subject": c.user_subject,
        "resource": c.resource,
        "session_id": _sid(c.session_id),
        "approval_id": _sid(c.approval_id),
        "error_code": c.error_code,
        "upstream_status": c.upstream_status,
        "output_quarantined": c.output_quarantined,
        "gateway_latency_ms": c.gateway_latency_ms,
        "upstream_latency_ms": c.upstream_latency_ms,
        "created_at": _iso(c.created_at),
        "completed_at": _iso(c.completed_at),
    }


@router.get("/tool-calls")
async def list_tool_calls(
    request: Request,
    agent_id: uuid.UUID | None = None,
    decision: Literal["allow", "deny", "require_approval"] | None = None,
    status: str | None = Query(None, max_length=20),
    tool: str | None = Query(None, max_length=128),
    before_seq: int | None = Query(None, ge=1),
    limit: int = Query(50, ge=1, le=500),
    p: UserPrincipal = Depends(require("tool_calls:read")),
) -> dict[str, Any]:
    services = get_services(request)
    q = select(ToolCall).order_by(ToolCall.seq.desc()).limit(limit)
    if agent_id:
        q = q.where(ToolCall.agent_id == agent_id)
    if decision:
        q = q.where(ToolCall.decision == decision)
    if status:
        q = q.where(ToolCall.status == status)
    if tool:
        q = q.where(ToolCall.tool_name == tool)
    if before_seq:
        q = q.where(ToolCall.seq < before_seq)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(q)).scalars().all()
        slugs = await _agent_slugs(tx, {r.agent_id for r in rows})
    return {
        "tool_calls": [_call_view(c, slugs.get(c.agent_id)) for c in rows],
        "next_before_seq": rows[-1].seq if len(rows) == limit else None,
    }


def _llm_view(r: LlmRequest, agent_slug: str | None) -> dict[str, Any]:
    return {
        "id": str(r.id),
        "seq": r.seq,
        "agent_id": str(r.agent_id),
        "agent_slug": agent_slug,
        "session_id": _sid(r.session_id),
        "provider": r.provider,
        "model": r.model,
        "outcome": r.outcome,
        "reason_codes": list(r.reason_codes or []),
        "risk_level": r.risk_level,
        "finish_reason": r.finish_reason,
        "error_code": r.error_code,
        "max_tokens": r.max_tokens,
        "reserved_tokens": r.reserved_tokens,
        "input_tokens": r.input_tokens,
        "output_tokens": r.output_tokens,
        "cost_usd": round(r.cost_micros / 1_000_000, 6),
        "findings_count": r.findings_count,
        "redactions_count": r.redactions_count,
        "prompt_sha256": r.prompt_sha256,
        "completion_sha256": r.completion_sha256,
        "latency_ms": r.latency_ms,
        "created_at": _iso(r.created_at),
        "completed_at": _iso(r.completed_at),
    }


@router.get("/llm-requests")
async def list_llm_requests(
    request: Request,
    agent_id: uuid.UUID | None = None,
    outcome: str | None = Query(None, max_length=32),
    provider: str | None = Query(None, max_length=32),
    before_seq: int | None = Query(None, ge=1),
    limit: int = Query(50, ge=1, le=500),
    p: UserPrincipal = Depends(require("llm_requests:read")),
) -> dict[str, Any]:
    """Proxied LLM calls: decision, tokens, cost and outcome (never prompt or completion text)."""
    services = get_services(request)
    q = select(LlmRequest).order_by(LlmRequest.seq.desc()).limit(limit)
    if agent_id:
        q = q.where(LlmRequest.agent_id == agent_id)
    if outcome:
        q = q.where(LlmRequest.outcome == outcome)
    if provider:
        q = q.where(LlmRequest.provider == provider)
    if before_seq:
        q = q.where(LlmRequest.seq < before_seq)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(q)).scalars().all()
        slugs = await _agent_slugs(tx, {r.agent_id for r in rows})
    return {
        "llm_requests": [_llm_view(r, slugs.get(r.agent_id)) for r in rows],
        "next_before_seq": rows[-1].seq if len(rows) == limit else None,
    }


async def _call_detail(tx: AsyncSession, c: ToolCall) -> dict[str, Any]:
    events = (
        (
            await tx.execute(
                select(SecurityEvent).where(SecurityEvent.tool_call_id == c.id).order_by(SecurityEvent.id)
            )
        )
        .scalars()
        .all()
    )
    slugs = await _agent_slugs(tx, {c.agent_id})
    tool = await tx.get(Tool, c.tool_id) if c.tool_id else None
    sent_key = c.decision == "allow" and c.status not in ("authorized", "failed")
    if sent_key and (tool is None or can_change_something(tool.side_effect)):
        resource_key = key_for_resource(c)  # what an operator looks up in the resource's records
    else:
        resource_key = None
    return _call_view(c, slugs.get(c.agent_id)) | {
        "operation_hash": c.operation_hash,
        "arguments_redacted": c.args_redacted,
        "args_sha256": c.args_sha256,
        "decision_detail": c.decision_detail,
        "policy_version": c.policy_version,
        "output_sha256": c.output_sha256,
        "output_findings_count": c.output_findings_count,
        "idempotency_key_sha256": c.idempotency_key_sha256,
        "resource_idempotency_key": resource_key,
        "session_id": _sid(c.session_id),
        "api_key_id": c.api_key_id,
        "next_lookup_at": _iso(c.next_lookup_at),
        "lookup_attempts": c.lookup_attempts,
        "reconciliation": (
            {
                "by": c.reconciled_by,
                "at": _iso(c.reconciled_at),
                "note": c.reconciliation_note,
            }
            if c.reconciled_at
            else None
        ),
        "events": [export_event(e) for e in events],
    }


@router.get("/tool-calls/{call_id}")
async def get_tool_call(
    call_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("tool_calls:read"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        c = await tx.get(ToolCall, call_id)
        if c is None:
            raise ApiError(404, "not_found", "Tool call not found")
        return await _call_detail(tx, c)


class Reconciliation(_In):
    outcome: Literal["executed", "not_executed"]
    note: str = Field(min_length=1, max_length=2000)

    @field_validator("note")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("say what the resource's records show")
        return v.strip()


@router.post("/tool-calls/{call_id}/reconcile")
async def reconcile_tool_call(
    call_id: uuid.UUID,
    body: Reconciliation,
    request: Request,
    p: UserPrincipal = Depends(require("tool_calls:reconcile")),
) -> dict[str, Any]:
    """Record whether a call of unknown outcome ran, after looking in the resource's own records.

    The call becomes ``executed``, or ``failed`` when it had no effect: then its idempotency key and,
    while its time lasts, its approval can be used again. Its open events about the unknown outcome
    are resolved, and the same operation is no longer refused as being in doubt. This never sends a
    call. "Not executed" is refused for the first minutes, while the request could still arrive.
    """
    services = get_services(request)
    executed = body.outcome == "executed"
    async with services.db.tenant_tx(p.tenant_id) as tx:
        c = await tx.get(ToolCall, call_id, with_for_update=True)
        if c is None:
            raise ApiError(404, "not_found", "Tool call not found")
        previous = {"status": c.status, "error": c.error_code}
        if c.status != RECONCILABLE:
            raise ApiError(409, "outcome_not_open", f"There is nothing to reconcile: the call is {c.status}")
        now = services.clock.now()
        if not executed and now < c.created_at + SETTLED_AFTER:
            message = (
                f"The request may still arrive: look again after {c.created_at + SETTLED_AFTER:%H:%M:%S} UTC"
            )
            raise ApiError(409, "outcome_not_settled", message)
        finding = await settle_open_call(tx, c, executed=executed, note=body.note, by=p.email, now=now)
        await _audit(services, tx, p, "tool_call.reconcile", target_type="tool_call", target_id=str(c.id),
                     details={"outcome": body.outcome, "note": body.note, "previous": previous,
                              "tool": c.tool_name} | finding)  # fmt: skip
        await tx.flush()
        return await _call_detail(tx, c)


@router.get("/agents/{agent_id}/sessions")
async def list_sessions(
    agent_id: uuid.UUID,
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    p: UserPrincipal = Depends(require("agents:read")),
) -> dict[str, Any]:
    """Information-flow state per agent session, and what counts in the agent's other sessions
    besides their own labels (ADR-0006)."""
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        found = await load_agent(tx, tenant_id=p.tenant_id, agent_id=agent_id)
        settings = (await services.policies.active(tx, p.tenant_id)).document.settings
        rows = (
            (
                await tx.execute(
                    select(AgentSession)
                    .where(AgentSession.agent_id == agent_id)
                    .order_by(AgentSession.last_seen_at.desc())
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
    exposure = found[2] if found else Exposure()
    labels = counting(exposure.labels, settings, now)
    reads = counting(exposure.classifications, settings, now)
    levels: list[DataClassification] = []
    for level in sorted(reads, reverse=True):  # the highest counts: a lower one matters if it outlasts it
        if not levels or reads[level] > reads[levels[-1]]:
            levels.append(level)

    return {
        "sessions": [
            {
                "id": str(s.id),
                "external_id": s.external_id,
                "labels": list(s.labels or []),
                "max_classification": s.max_classification,
                "tool_call_count": s.tool_call_count,
                "denied_count": s.denied_count,
                "created_at": _iso(s.created_at),
                "last_seen_at": _iso(s.last_seen_at),
            }
            for s in rows
        ],
        "carried_over": {
            "window_minutes": settings.label_carryover_minutes,
            "signed_sessions": settings.label_carryover_signed_sessions,
            "labels": [{"name": name, "until": _iso(labels[name])} for name in sorted(labels)],
            "classifications": [{"name": level.value, "until": _iso(reads[level])} for level in levels],
        },
    }


# ======================================================================================
# Audit trail
# ======================================================================================


@router.get("/audit")
async def list_audit(
    request: Request,
    action: str | None = Query(None, max_length=64, pattern=r"^[a-z0-9_.]+$"),
    actor_id: str | None = Query(None, max_length=128),
    before_seq: int | None = Query(None, ge=1),
    limit: int = Query(100, ge=1, le=500),
    p: UserPrincipal = Depends(require("audit:read")),
) -> dict[str, Any]:
    services = get_services(request)
    q = select(AuditLog).order_by(AuditLog.seq.desc()).limit(limit)
    if action:
        q = q.where(AuditLog.action.startswith(action, autoescape=True))
    if actor_id:
        q = q.where(AuditLog.actor_id == actor_id)
    if before_seq:
        q = q.where(AuditLog.seq < before_seq)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(q)).scalars().all()
    return {
        "entries": [
            {
                "seq": r.seq,
                "occurred_at": _iso(r.occurred_at),
                "actor_type": r.actor_type,
                "actor_id": r.actor_id,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "outcome": r.outcome,
                "details": r.details,
                "key_version": r.key_version,
                "prev_mac": r.prev_mac,
                "mac": r.mac,
            }
            for r in rows
        ],
        "next_before_seq": rows[-1].seq if len(rows) == limit else None,
    }


@router.get("/audit/verify")
async def verify_audit(request: Request, p: UserPrincipal = Depends(require("audit:read"))) -> dict[str, Any]:
    """Recompute the tenant's HMAC chain. Detects modified, deleted or reordered entries."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id, snapshot=True) as tx:
        result = await services.audit.verify(tx, p.tenant_id)
    return result.as_dict() | {"verified_at": services.clock.now().isoformat()}


# ======================================================================================
# Overview and usage
# ======================================================================================


@router.get("/overview")
async def overview(
    request: Request,
    hours: int = Query(24, ge=1, le=24 * 30),
    p: UserPrincipal = Depends(require("metrics:read")),
) -> dict[str, Any]:
    services = get_services(request)
    now = services.clock.now()
    since = now - timedelta(hours=hours)
    unit = "hour" if hours <= 72 else "day"
    tc_bucket = func.date_trunc(unit, ToolCall.created_at, "UTC")
    ev_bucket = func.date_trunc(unit, SecurityEvent.occurred_at, "UTC")
    async with services.db.tenant_tx(p.tenant_id) as tx:
        tenant = await tx.get(Tenant, p.tenant_id)
        decisions = dict(
            (
                await tx.execute(
                    select(ToolCall.decision, func.count())
                    .where(ToolCall.created_at >= since)
                    .group_by(ToolCall.decision)
                )
            ).all()
        )
        severities = dict(
            (
                await tx.execute(
                    select(SecurityEvent.severity, func.count())
                    .where(SecurityEvent.occurred_at >= since)
                    .group_by(SecurityEvent.severity)
                )
            ).all()
        )
        categories = (
            await tx.execute(
                select(SecurityEvent.category, func.count().label("n"))
                .where(SecurityEvent.occurred_at >= since, SecurityEvent.severity != "info")
                .group_by(SecurityEvent.category)
                .order_by(func.count().desc())
                .limit(8)
            )
        ).all()
        call_series = (
            await tx.execute(
                select(tc_bucket.label("b"), ToolCall.decision, func.count())
                .where(ToolCall.created_at >= since)
                .group_by("b", ToolCall.decision)
                .order_by("b")
            )
        ).all()
        event_series = (
            await tx.execute(
                select(ev_bucket.label("b"), SecurityEvent.severity, func.count())
                .where(SecurityEvent.occurred_at >= since)
                .group_by("b", SecurityEvent.severity)
                .order_by("b")
            )
        ).all()
        top_denied = (
            await tx.execute(
                select(ToolCall.agent_id, func.count().label("n"))
                .where(ToolCall.created_at >= since, ToolCall.decision == "deny")
                .group_by(ToolCall.agent_id)
                .order_by(func.count().desc())
                .limit(5)
            )
        ).all()
        latency = (
            await tx.execute(
                select(
                    func.percentile_cont(0.5).within_group(ToolCall.gateway_latency_ms),
                    func.percentile_cont(0.95).within_group(ToolCall.gateway_latency_ms),
                ).where(ToolCall.created_at >= since, ToolCall.gateway_latency_ms.is_not(None))
            )
        ).one()
        agent_states = dict(
            (await tx.execute(select(Agent.status, func.count()).group_by(Agent.status))).all()
        )
        pending = (
            await tx.execute(
                select(func.count())
                .select_from(Approval)
                .where(Approval.status == "pending", Approval.expires_at > now)
            )
        ).scalar_one()
        open_incidents = (
            await tx.execute(
                select(func.count())
                .select_from(Incident)
                .where(Incident.status.in_(["open", "investigating", "contained"]))
            )
        ).scalar_one()
        unresolved_high = (
            await tx.execute(
                select(func.count())
                .select_from(SecurityEvent)
                .where(
                    SecurityEvent.occurred_at >= since,
                    SecurityEvent.status == "new",
                    SecurityEvent.severity.in_(["high", "critical"]),
                )
            )
        ).scalar_one()
        slugs = await _agent_slugs(tx, {r[0] for r in top_denied})
    assert tenant is not None
    total = sum(int(v) for v in decisions.values())
    return {
        "window_hours": hours,
        "bucket": unit,
        "generated_at": now.isoformat(),
        "kill_switch": tenant.kill_switch,
        "tool_calls": {
            "total": total,
            "allow": int(decisions.get("allow", 0)),
            "deny": int(decisions.get("deny", 0)),
            "require_approval": int(decisions.get("require_approval", 0)),
        },
        "events_by_severity": {s.value: int(severities.get(s.value, 0)) for s in Severity},
        "top_categories": [{"category": c, "count": int(n)} for c, n in categories],
        "series": {
            "tool_calls": [{"t": _iso(b), "decision": d, "count": int(n)} for b, d, n in call_series],
            "events": [{"t": _iso(b), "severity": s, "count": int(n)} for b, s, n in event_series],
        },
        "top_denied_agents": [
            {"agent_id": str(a), "agent_slug": slugs.get(a), "denied": int(n)} for a, n in top_denied
        ],
        "gateway_latency_ms": {
            "p50": round(float(latency[0]), 2) if latency[0] is not None else None,
            "p95": round(float(latency[1]), 2) if latency[1] is not None else None,
        },
        "agents": {k: int(v) for k, v in agent_states.items()},
        "pending_approvals": int(pending),
        "open_incidents": int(open_incidents),
        "unresolved_high_events": int(unresolved_high),
    }


@router.get("/usage")
async def usage(
    request: Request,
    days: int = Query(30, ge=1, le=366),
    p: UserPrincipal = Depends(require("metrics:read")),
) -> dict[str, Any]:
    """Metered usage (basis for plan limits and cost reporting)."""
    services = get_services(request)
    start = (services.clock.now() - timedelta(days=days - 1)).date()
    cols = (
        UsageDaily.tool_calls,
        UsageDaily.allowed,
        UsageDaily.denied,
        UsageDaily.approvals_requested,
        UsageDaily.llm_requests,
        UsageDaily.llm_input_tokens,
        UsageDaily.llm_output_tokens,
        UsageDaily.llm_cost_micros,
        UsageDaily.classifier_tokens,
    )
    sums = [func.coalesce(func.sum(c), 0) for c in cols]
    names = [c.key for c in cols]
    async with services.db.tenant_tx(p.tenant_id) as tx:
        per_day = (
            await tx.execute(
                select(UsageDaily.day, *sums)
                .where(UsageDaily.day >= start)
                .group_by(UsageDaily.day)
                .order_by(UsageDaily.day)
            )
        ).all()
        per_agent = (
            await tx.execute(
                select(UsageDaily.agent_id, *sums)
                .where(UsageDaily.day >= start)
                .group_by(UsageDaily.agent_id)
            )
        ).all()
        # Per model from the request log (usage_daily has no model dimension). Blocked and denied
        # requests count as requests but carry no tokens or cost.
        cost = func.coalesce(func.sum(LlmRequest.cost_micros), 0)
        per_model = (
            await tx.execute(
                select(
                    LlmRequest.provider,
                    LlmRequest.model,
                    func.count(),
                    func.coalesce(func.sum(LlmRequest.input_tokens), 0),
                    func.coalesce(func.sum(LlmRequest.output_tokens), 0),
                    cost,
                )
                .where(LlmRequest.created_at >= datetime.combine(start, time.min, tzinfo=UTC))
                .group_by(LlmRequest.provider, LlmRequest.model)
                .order_by(cost.desc(), func.count().desc(), LlmRequest.provider, LlmRequest.model)
            )
        ).all()
        slugs = await _agent_slugs(tx, {r[0] for r in per_agent})

    def row(values: Any) -> dict[str, int]:
        return {n: int(v) for n, v in zip(names, values, strict=True)}

    totals: dict[str, int] = dict.fromkeys(names, 0)
    for r in per_day:
        for n, v in row(r[1:]).items():
            totals[n] += v
    return {
        "from": start.isoformat(),
        "days": days,
        "totals": totals | {"llm_cost_usd": round(totals["llm_cost_micros"] / 1_000_000, 4)},
        "per_day": [{"day": r[0].isoformat()} | row(r[1:]) for r in per_day],
        "per_agent": [
            {"agent_id": str(r[0]), "agent_slug": slugs.get(r[0])} | row(r[1:])
            for r in sorted(per_agent, key=lambda r: -int(r[1]))
        ],
        "per_model": [
            {
                "provider": provider,
                "model": model,
                "requests": int(n),
                "input_tokens": int(tin),
                "output_tokens": int(tout),
                "cost_usd": round(int(micros) / 1_000_000, 6),
            }
            for provider, model, n, tin, tout, micros in per_model
        ],
    }


EVENT_STATUSES: tuple[str, ...] = get_args(EventStatus)


@router.get("/detection-metrics")
async def detection_metrics(
    request: Request,
    days: int = Query(30, ge=1, le=366),
    p: UserPrincipal = Depends(require("metrics:read")),
) -> dict[str, Any]:
    """Detector volume and analyst-labelled precision, plus what the gateway blocked and why.

    Findings are grouped by detector; events without one come from deterministic controls and
    are grouped by event type (``kind: "enforcement"``). Platform response actions are excluded.
    Precision uses only events an analyst labelled during triage: ``resolved`` counts as a
    confirmed detection, ``false_positive`` as a false alarm; ``new`` and ``acknowledged`` events
    are excluded. It therefore describes this tenant's labelled traffic, with a Wilson 95%
    interval for the sample size, and is not a benchmark: detection and false-positive rates on
    held-out datasets come from the evaluation suite.
    """
    services = get_services(request)
    now = services.clock.now()
    since = now - timedelta(days=days)
    # Findings come from a named detector or, without one, from a deterministic control
    # (policy_decision, token_budget...), reported under its event type. The platform's own
    # containment actions (response_action) are not findings and are only counted as excluded.
    source = func.coalesce(SecurityEvent.detector, SecurityEvent.event_type).label("source")
    kind = case((SecurityEvent.detector.is_(None), "enforcement"), else_="detector").label("kind")
    in_window = SecurityEvent.occurred_at >= since
    is_finding = SecurityEvent.event_type != "response_action"
    async with services.db.tenant_tx(p.tenant_id) as tx:
        cells = (
            await tx.execute(
                select(source, kind, SecurityEvent.severity, SecurityEvent.status, func.count())
                .where(in_window, is_finding)
                .group_by(source, kind, SecurityEvent.severity, SecurityEvent.status)
            )
        ).all()
        categories = (
            await tx.execute(
                select(SecurityEvent.category, func.count())
                .where(in_window, is_finding)
                .group_by(SecurityEvent.category)
                .order_by(func.count().desc(), SecurityEvent.category)
            )
        ).all()
        platform_actions = (
            await tx.execute(select(func.count()).where(in_window, ~is_finding).select_from(SecurityEvent))
        ).scalar_one()
        # unnest() is a set-returning function, so it is expanded in a subquery and grouped outside.
        reasons = (
            select(func.unnest(ToolCall.reason_codes).label("reason"))
            .where(ToolCall.created_at >= since, ToolCall.decision == "deny")
            .subquery()
        )
        deny_reasons = (
            await tx.execute(
                select(reasons.c.reason, func.count())
                .group_by(reasons.c.reason)
                .order_by(func.count().desc(), reasons.c.reason)
                .limit(12)
            )
        ).all()
        llm_outcomes = (
            await tx.execute(
                select(LlmRequest.outcome, func.count())
                .where(LlmRequest.created_at >= since)
                .group_by(LlmRequest.outcome)
                .order_by(func.count().desc(), LlmRequest.outcome)
            )
        ).all()

    detectors: dict[str, dict[str, Any]] = {}
    for name, source_kind, severity, status, n in cells:
        entry = detectors.setdefault(
            name,
            {
                "detector": name,
                "kind": source_kind,
                "events": 0,
                "by_severity": {s.value: 0 for s in Severity},
                "by_status": dict.fromkeys(EVENT_STATUSES, 0),
            },
        )
        entry["events"] += int(n)
        entry["by_severity"][severity] = entry["by_severity"].get(severity, 0) + int(n)
        entry["by_status"][status] = entry["by_status"].get(status, 0) + int(n)

    rows: list[dict[str, Any]] = []
    for entry in sorted(detectors.values(), key=lambda e: (-e["events"], e["detector"])):
        confirmed = entry["by_status"]["resolved"]
        labelled = confirmed + entry["by_status"]["false_positive"]
        interval = wilson_interval(confirmed, labelled)
        rows.append(
            entry
            | {
                "labelled": labelled,
                "precision": round(confirmed / labelled, 4) if labelled else None,
                "precision_ci95": [round(interval[0], 4), round(interval[1], 4)] if interval else None,
            }
        )
    return {
        "days": days,
        "since": since.isoformat(),
        "generated_at": now.isoformat(),
        "totals": {
            "events": sum(r["events"] for r in rows),
            "labelled": sum(r["labelled"] for r in rows),
            "false_positive": sum(r["by_status"]["false_positive"] for r in rows),
            "platform_actions_excluded": int(platform_actions),
        },
        "detectors": rows,
        "categories": [{"category": c, "events": int(n)} for c, n in categories],
        "deny_reasons": [{"reason": r, "count": int(n)} for r, n in deny_reasons],
        "llm_outcomes": [{"outcome": o, "count": int(n)} for o, n in llm_outcomes],
    }
