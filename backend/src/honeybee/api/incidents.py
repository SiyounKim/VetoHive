"""Incidents and response actions (``/v1/admin``).

Analysts work incidents (status, assignee, notes); people with ``response:decide`` approve or
reject the high-impact actions the response engine only proposes.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.agent_control import Actor, set_agent_status
from honeybee.api.deps import get_services, require
from honeybee.api.errors import ApiError
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import Agent, Incident, IncidentTimelineEntry, ResponseAction, SecurityEvent, User
from honeybee.domain import AgentStatus, Severity
from honeybee.events import export_event
from honeybee.services import Services

router = APIRouter(prefix="/v1/admin", tags=["incidents"])

IncidentStatus = Literal["open", "investigating", "contained", "resolved", "closed"]
TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"investigating", "contained", "resolved", "closed"}),
    "investigating": frozenset({"contained", "resolved", "closed"}),
    "contained": frozenset({"investigating", "resolved", "closed"}),
    "resolved": frozenset({"investigating", "closed"}),  # reopen while not closed
    "closed": frozenset(),
}


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IncidentPatch(_In):
    status: IncidentStatus | None = None
    assignee_user_id: uuid.UUID | None = None
    summary: str | None = Field(default=None, max_length=10_000)
    note: str = Field(default="", max_length=2000)


class NoteBody(_In):
    message: str = Field(min_length=1, max_length=4000)


class ActionDecision(_In):
    approve: bool
    note: str = Field(default="", max_length=2000)


def _iso(v: datetime | None) -> str | None:
    return v.isoformat() if v else None


def _incident_view(i: Incident) -> dict[str, Any]:
    return {
        "id": str(i.id),
        "number": i.number,
        "title": i.title,
        "severity": i.severity,
        "status": i.status,
        "summary": i.summary,
        "agent_id": str(i.agent_id) if i.agent_id else None,
        "assignee_user_id": str(i.assignee_user_id) if i.assignee_user_id else None,
        "event_count": i.event_count,
        "evidence": i.evidence or {},
        "created_at": _iso(i.created_at),
        "updated_at": _iso(i.updated_at),
        "resolved_at": _iso(i.resolved_at),
    }


def _action_view(a: ResponseAction) -> dict[str, Any]:
    return {
        "id": str(a.id),
        "incident_id": str(a.incident_id) if a.incident_id else None,
        "action": a.action_type,
        "target_agent_id": str(a.target_agent_id) if a.target_agent_id else None,
        "status": a.status,
        "reason": a.reason,
        "automatic": a.automatic,
        "triggered_by_event_id": a.triggered_by_event_id,
        "proposed_at": _iso(a.proposed_at),
        "decided_by": a.decided_by,
        "decided_at": _iso(a.decided_at),
        "executed_at": _iso(a.executed_at),
        "result": a.result or {},
    }


async def _audit(
    services: Services, tx: AsyncSession, p: UserPrincipal, action: str, target_type: str, target_id: str,
    details: dict[str, Any],
) -> None:  # fmt: skip
    await services.audit.append(
        tx,
        tenant_id=p.tenant_id,
        actor_type="user",
        actor_id=p.actor_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome="success",
        details=details,
        occurred_at=services.clock.now(),
    )


def _timeline(p: UserPrincipal, incident: Incident, now: datetime, kind: str, message: str,
              data: dict[str, Any] | None = None) -> IncidentTimelineEntry:  # fmt: skip
    return IncidentTimelineEntry(
        tenant_id=p.tenant_id,
        incident_id=incident.id,
        occurred_at=now,
        actor_type="user",
        actor_id=p.actor_id,
        kind=kind,
        message=message,
        data=data or {},
    )


@router.get("/incidents")
async def list_incidents(
    request: Request,
    status: IncidentStatus | None = None,
    min_severity: Severity | None = None,
    before_number: int | None = Query(None, ge=1),
    limit: int = Query(50, ge=1, le=200),
    p: UserPrincipal = Depends(require("incidents:read")),
) -> dict[str, Any]:
    services = get_services(request)
    stmt = select(Incident).order_by(Incident.number.desc()).limit(limit)
    if status is not None:
        stmt = stmt.where(Incident.status == status)
    if min_severity is not None:
        stmt = stmt.where(Incident.severity.in_([s.value for s in Severity if s >= min_severity]))
    if before_number is not None:
        stmt = stmt.where(Incident.number < before_number)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(stmt)).scalars().all()
    return {"incidents": [_incident_view(i) for i in rows]}


@router.get("/incidents/{incident_id}")
async def get_incident(
    incident_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("incidents:read"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        incident = await tx.get(Incident, incident_id)
        if incident is None:
            raise ApiError(404, "not_found", "Incident not found")
        timeline = (
            (
                await tx.execute(
                    select(IncidentTimelineEntry)
                    .where(IncidentTimelineEntry.incident_id == incident_id)
                    .order_by(IncidentTimelineEntry.id)
                    .limit(500)
                )
            )
            .scalars()
            .all()
        )
        events = (
            (
                await tx.execute(
                    select(SecurityEvent)
                    .where(SecurityEvent.incident_id == incident_id)
                    .order_by(SecurityEvent.id)
                    .limit(200)
                )
            )
            .scalars()
            .all()
        )
        actions = (
            (
                await tx.execute(
                    select(ResponseAction)
                    .where(ResponseAction.incident_id == incident_id)
                    .order_by(ResponseAction.proposed_at)
                )
            )
            .scalars()
            .all()
        )
    return _incident_view(incident) | {
        "timeline": [
            {
                "at": _iso(t.occurred_at),
                "actor_type": t.actor_type,
                "actor_id": t.actor_id,
                "kind": t.kind,
                "message": t.message,
                "data": t.data or {},
            }
            for t in timeline
        ],
        "events": [export_event(e) for e in events],
        "response_actions": [_action_view(a) for a in actions],
    }


@router.patch("/incidents/{incident_id}")
async def update_incident(
    incident_id: uuid.UUID, body: IncidentPatch, request: Request,
    p: UserPrincipal = Depends(require("incidents:write")),
) -> dict[str, Any]:  # fmt: skip
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        incident = await tx.get(Incident, incident_id, with_for_update=True)
        if incident is None:
            raise ApiError(404, "not_found", "Incident not found")
        changes: dict[str, Any] = {}
        if body.status is not None and body.status != incident.status:
            if body.status not in TRANSITIONS[incident.status]:
                raise ApiError(
                    409,
                    "invalid_transition",
                    f"Cannot move an incident from {incident.status} to {body.status}",
                )
            changes["status"] = [incident.status, body.status]
            incident.status = body.status
            incident.resolved_at = now if body.status in ("resolved", "closed") else None
            try:  # the database allows one open incident per agent (or category without an agent)
                await tx.flush()
            except IntegrityError as exc:
                raise ApiError(
                    409,
                    "another_incident_open",
                    "Another incident about the same agent or category is open; continue with that one",
                ) from exc
        if body.assignee_user_id is not None and body.assignee_user_id != incident.assignee_user_id:
            if await tx.get(User, body.assignee_user_id) is None:
                raise ApiError(422, "unknown_user", "Assignee is not a user of this tenant")
            changes["assignee_user_id"] = str(body.assignee_user_id)
            incident.assignee_user_id = body.assignee_user_id
        if body.summary is not None and body.summary != incident.summary:
            changes["summary"] = True
            incident.summary = body.summary
        if not changes:
            return _incident_view(incident)
        incident.updated_at = now
        tx.add(_timeline(p, incident, now, "update", body.note or "Incident updated", changes))
        await _audit(services, tx, p, "incident.update", "incident", str(incident.id), changes)
    return _incident_view(incident)


@router.post("/incidents/{incident_id}/notes", status_code=201)
async def add_note(
    incident_id: uuid.UUID,
    body: NoteBody,
    request: Request,
    p: UserPrincipal = Depends(require("incidents:write")),
) -> dict[str, Any]:
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        incident = await tx.get(Incident, incident_id, with_for_update=True)
        if incident is None:
            raise ApiError(404, "not_found", "Incident not found")
        tx.add(_timeline(p, incident, now, "note", body.message))
        incident.updated_at = now
    return {"ok": True}


@router.get("/response-actions")
async def list_response_actions(
    request: Request,
    status: Literal["proposed", "executed", "rejected", "failed", "skipped"] | None = None,
    limit: int = Query(100, ge=1, le=500),
    p: UserPrincipal = Depends(require("incidents:read")),
) -> dict[str, Any]:
    services = get_services(request)
    stmt = select(ResponseAction).order_by(ResponseAction.proposed_at.desc()).limit(limit)
    if status is not None:
        stmt = stmt.where(ResponseAction.status == status)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(stmt)).scalars().all()
    return {"response_actions": [_action_view(a) for a in rows]}


@router.post("/response-actions/{action_id}/decision")
async def decide_response_action(
    action_id: uuid.UUID, body: ActionDecision, request: Request,
    p: UserPrincipal = Depends(require("response:decide")),
) -> dict[str, Any]:  # fmt: skip
    """Approve (execute now) or reject a proposed action. Only internal actions exist."""
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        action = await tx.get(ResponseAction, action_id, with_for_update=True)
        if action is None:
            raise ApiError(404, "not_found", "Response action not found")
        if action.status != "proposed":
            raise ApiError(409, "not_pending", f"Response action is {action.status}")
        action.decided_by = p.actor_id
        action.decided_at = now
        if not body.approve:
            action.status = "rejected"
            action.result = {"note": body.note}
        elif action.action_type == "suspend_agent" and action.target_agent_id is not None:
            agent = await tx.get(Agent, action.target_agent_id, with_for_update=True)
            if agent is None or agent.status != AgentStatus.ACTIVE.value:
                action.status = "skipped"
                action.result = {"note": body.note, "reason": "agent is not active"}
            else:
                actor = Actor("user", p.actor_id, user_subject=p.email, user_id=p.user_id)
                reason = f"approved response action {action.id}: {action.reason}"[:1000]
                details = await set_agent_status(
                    services, tx, p.tenant_id, agent, AgentStatus.SUSPENDED, reason, actor
                )
                action.status = "executed"
                action.executed_at = now
                action.result = {"note": body.note, **details}
        else:
            raise ApiError(
                422, "unsupported_action", f"{action.action_type} cannot be executed from a proposal"
            )
        if action.incident_id is not None:
            incident = await tx.get(Incident, action.incident_id)
            if incident is not None:
                tx.add(
                    _timeline(
                        p,
                        incident,
                        now,
                        "action",
                        f"{action.action_type} {action.status}",
                        {"action_id": str(action.id)},
                    )
                )
        decision = {"approve": body.approve, "status": action.status, "action": action.action_type}
        await _audit(services, tx, p, "response.decide", "response_action", str(action.id), decision)
    services.metrics.response_actions.labels(action.action_type, action.status).inc()
    return _action_view(action)
