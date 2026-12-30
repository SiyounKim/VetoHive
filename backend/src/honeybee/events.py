"""Security events: structured, framework-mapped, SIEM-ready records.

Events come from detector findings, security-relevant policy decisions, authentication
failures, deception triggers and response actions. Each event carries MITRE ATLAS and OWASP
LLM Top 10 references from the detection taxonomy, so downstream SIEM rules can key on them.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import SecurityEvent
from honeybee.db.session import COMMITTED_EVENTS_KEY
from honeybee.detection.base import Finding
from honeybee.detection.taxonomy import ATLAS_VERSION, info
from honeybee.domain import RecommendedAction, Severity
from honeybee.jsonutil import bounded, scrub

SCHEMA_VERSION = "honeybee.event.v1"

# Policy decisions that are security signals on their own (most denials are routine).
DENIAL_EVENTS: dict[str, tuple[str, Severity]] = {
    "decoy_tool": ("decoy_interaction", Severity.CRITICAL),  # no legitimate workflow calls a decoy
    "user_not_permitted": ("privilege_escalation", Severity.MEDIUM),
    "user_context_invalid": ("privilege_escalation", Severity.MEDIUM),
    "approval_operation_mismatch": ("unauthorized_tool_use", Severity.HIGH),
    "approval_already_used": ("unauthorized_tool_use", Severity.HIGH),
    "approval_denied": ("unauthorized_tool_use", Severity.MEDIUM),
    "untrusted_egress": ("data_exfiltration", Severity.MEDIUM),
    "untrusted_memory_write": ("memory_poisoning", Severity.MEDIUM),
    "untrusted_privileged_write": ("privilege_escalation", Severity.HIGH),
    "unvalidated_write": ("unauthorized_tool_use", Severity.MEDIUM),
    "facts_unavailable": ("policy_violation", Severity.LOW),
    "risk_threshold_deny": ("unauthorized_tool_use", Severity.HIGH),
    "no_capability": ("unauthorized_tool_use", Severity.LOW),
    "unknown_tool": ("unauthorized_tool_use", Severity.LOW),
    "invalid_arguments": ("injection_in_arguments", Severity.LOW),
    "policy_rule_deny": ("unauthorized_tool_use", Severity.LOW),
    # LLM proxy
    "model_not_allowed": ("policy_violation", Severity.LOW),
    "llm_role_missing": ("policy_violation", Severity.LOW),
    "classification_exceeds_provider_limit": ("data_exfiltration", Severity.MEDIUM),
}


@dataclass(slots=True)
class EventContext:
    tenant_id: uuid.UUID
    occurred_at: datetime
    agent_id: uuid.UUID | None = None
    session_id: uuid.UUID | None = None
    tool_call_id: uuid.UUID | None = None
    user_subject: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def _event(
    ctx: EventContext,
    *,
    event_type: str,
    category: str,
    severity: Severity,
    title: str,
    description: str = "",
    confidence: float | None = None,
    detector: str | None = None,
    evidence: dict[str, Any] | None = None,
    recommended_action: RecommendedAction | None = None,
    action_taken: str | None = None,
) -> SecurityEvent:
    meta = info(category)
    return SecurityEvent(
        event_uid=uuid.uuid4(),
        tenant_id=ctx.tenant_id,
        occurred_at=ctx.occurred_at,
        event_type=event_type,
        category=category[:48],
        severity=severity.value,
        confidence=None if confidence is None else round(float(confidence), 4),
        title=title[:300],
        description=description,
        agent_id=ctx.agent_id,
        session_id=ctx.session_id,
        tool_call_id=ctx.tool_call_id,
        user_subject=ctx.user_subject,
        detector=detector,
        evidence=bounded(scrub({**ctx.extra, **(evidence or {})})),
        recommended_action=recommended_action.value if recommended_action else None,
        action_taken=action_taken,
        atlas_techniques=list(meta.atlas),
        owasp_categories=list(meta.owasp_llm),
    )


def events_from_findings(
    ctx: EventContext, findings: Iterable[Finding], *, surface: str, action_taken: str | None = None
) -> list[SecurityEvent]:
    """One event per finding above INFO. INFO findings stay on the decision record only."""
    out = []
    for f in findings:
        if f.severity <= Severity.INFO:
            continue
        out.append(
            _event(
                ctx,
                event_type="detection",
                category=f.category,
                severity=f.effective_severity,
                title=f.title,
                confidence=f.confidence,
                detector=f.detector,
                evidence={"surface": surface, **dict(f.evidence)},
                recommended_action=f.action,
                action_taken=action_taken,
            )
        )
    return out


def event_from_denial(ctx: EventContext, reason_codes: Sequence[str], message: str) -> SecurityEvent | None:
    for code in reason_codes:
        if code in DENIAL_EVENTS:
            category, severity = DENIAL_EVENTS[code]
            return _event(
                ctx,
                event_type="policy_decision",
                category=category,
                severity=severity,
                title=f"Policy denied request: {code.replace('_', ' ')}",
                description=message[:1000],
                evidence={"reason_codes": list(reason_codes)},
                action_taken="blocked",
            )
    return None


def make_event(
    ctx: EventContext,
    *,
    event_type: str,
    category: str,
    severity: Severity,
    title: str,
    description: str = "",
    evidence: dict[str, Any] | None = None,
    action_taken: str | None = None,
    detector: str | None = None,
    confidence: float | None = None,
) -> SecurityEvent:
    return _event(
        ctx,
        event_type=event_type,
        category=category,
        severity=severity,
        title=title,
        description=description,
        evidence=evidence,
        action_taken=action_taken,
        detector=detector,
        confidence=confidence,
    )


def inspection_incomplete(
    ctx: EventContext,
    errors: Sequence[str],
    *,
    surface: str,
    consequence: str,
    action_taken: str,
    **more: Any,
) -> SecurityEvent:
    """A detector failed on something that was inspected, and what that means for the request."""
    return make_event(
        ctx,
        event_type="detector_error",
        category="policy_violation",
        severity=Severity.LOW,
        title=f"Detector failed during inspection: {consequence}",
        evidence={"errors": list(errors), "surface": surface, **more},
        action_taken=action_taken,
    )


def record_unverified(ctx: EventContext, kind: str, problem: str, action_taken: str) -> SecurityEvent:
    """An answer came in the name of a system whose word lets money go, and it did not prove itself:
    signed by nobody or by somebody else, made for another gateway, or for another question. Somebody has
    forged or replayed it, or a key was changed without telling the gateway."""
    return make_event(
        ctx,
        event_type="record_unverified",
        category="evidence_forged",
        severity=Severity.HIGH,
        title=f"The {kind} record did not prove who made it",
        description=problem[:1000],
        evidence={"record": kind, "problem": problem[:300]},
        action_taken=action_taken,
    )


@dataclass(frozen=True, slots=True)
class EventRef:
    """What consumers learn about a committed event without loading it (filtering, routing)."""

    tenant_id: uuid.UUID
    id: int
    event_type: str
    category: str
    severity: Severity
    agent_id: uuid.UUID | None
    detector: str | None = None


async def store(session: AsyncSession, events: Sequence[SecurityEvent]) -> None:
    """Add events to the transaction. They are published to consumers only after it commits."""
    if not events:
        return
    session.add_all(events)
    await session.flush()
    session.info.setdefault(COMMITTED_EVENTS_KEY, []).extend(
        EventRef(e.tenant_id, e.id, e.event_type, e.category, Severity(e.severity), e.agent_id, e.detector)
        for e in events
    )


def export_event(e: SecurityEvent) -> dict[str, Any]:
    """Stable, SIEM-friendly JSON representation (also the webhook payload)."""
    return {
        "schema": SCHEMA_VERSION,
        "id": e.id,
        "uid": str(e.event_uid),
        "tenant_id": str(e.tenant_id),
        "time": e.occurred_at.isoformat() if e.occurred_at else None,
        "type": e.event_type,
        "category": e.category,
        "severity": e.severity,
        "confidence": e.confidence,
        "title": e.title,
        "description": e.description,
        "agent_id": str(e.agent_id) if e.agent_id else None,
        "session_id": str(e.session_id) if e.session_id else None,
        "tool_call_id": str(e.tool_call_id) if e.tool_call_id else None,
        "user_subject": e.user_subject,
        "detector": e.detector,
        "evidence": e.evidence,
        "recommended_action": e.recommended_action,
        "action_taken": e.action_taken,
        "status": e.status,
        "incident_id": str(e.incident_id) if e.incident_id else None,
        "frameworks": {
            "mitre_atlas": {"version": ATLAS_VERSION, "techniques": list(e.atlas_techniques or [])},
            "owasp_llm_top10_2025": list(e.owasp_categories or []),
        },
    }


_CEF_SEVERITY = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}


def _cef_escape(value: str, *, header: bool) -> str:
    value = value.replace("\\", "\\\\").replace("\r", " ").replace("\n", " ")
    return value.replace("|", "\\|") if header else value.replace("=", "\\=")


def to_cef(e: SecurityEvent) -> str:
    """ArcSight Common Event Format line, for SIEMs that ingest CEF over syslog."""
    ext = {
        "rt": e.occurred_at.isoformat() if e.occurred_at else "",
        "externalId": str(e.event_uid),
        "cat": e.category,
        "act": e.action_taken or "",
        "suser": e.user_subject or "",
        "cs1Label": "agentId",
        "cs1": str(e.agent_id or ""),
        "cs2Label": "atlas",
        "cs2": ",".join(e.atlas_techniques or []),
        "cs3Label": "owaspLlm",
        "cs3": ",".join(e.owasp_categories or []),
        "cs4Label": "tenantId",
        "cs4": str(e.tenant_id),
    }
    fields = ("CEF:0", "Honeybee Security", "Gateway", "1.0", e.event_type, e.title)
    header = "|".join(_cef_escape(x, header=True) for x in fields)
    extension = " ".join(f"{k}={_cef_escape(v, header=False)}" for k, v in ext.items())
    return f"{header}|{_CEF_SEVERITY.get(e.severity, 5)}|{extension}"
