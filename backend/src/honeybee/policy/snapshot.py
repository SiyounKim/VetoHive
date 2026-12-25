"""What a decision rested on, kept in a few bytes, so that it can be made again (:mod:`honeybee.replay`).

The record of a call has its arguments, resource, user, time and risk, and what the trusted records said.
:func:`take` adds the rest of :class:`PolicyInput`: the agent's roles at that moment, what its session had
taken in, grants and so on. Only what is out of the ordinary is kept.

Some of it is not on record, because nobody needs to keep it: values that were masked (:func:`hidden`
finds them), telephone and account numbers, the address that the call came from, and what an approval
said that came with the call. A policy that looks at one of these can decide otherwise now than it would
have then, so whoever makes a decision again has to ask :func:`hidden` first.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from honeybee.domain import AgentStatus, DataClassification, Severity, TenantStatus
from honeybee.policy.facts import (
    AgentFacts,
    CarriedFacts,
    EarlierCallFacts,
    GrantFacts,
    PolicyInput,
    RiskFacts,
    SessionFacts,
    TenantFacts,
    ToolFacts,
    TrustedFacts,
    UserFacts,
)

MAX_BYTES = 8 * 1024
HASH_CHARS = 16  # enough of a tool's definition hash to see that the definition has changed
MAX_ERRORS = 5
A_NUMBER = "a number"  # stands for a telephone or account number among the contact points
MASK = "[REDACTED:"  # how every masked value begins (honeybee.detection.dlp)


def _kept(values: Mapping[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in values.items() if value not in (None, False, 0, "", [], {})}


def take(inp: PolicyInput, attributes: Mapping[str, Any]) -> dict[str, Any] | None:
    """``attributes``: those of the user, already masked. None: more than there is room for."""
    public = DataClassification.PUBLIC
    agent, session, carried = inp.agent, inp.session, inp.session.carried
    points = inp.contact_points
    kept = _kept(
        {
            "tenant": _kept(
                {
                    "status": inp.tenant.status.value if inp.tenant.status != TenantStatus.ACTIVE else None,
                    "kill_switch": inp.tenant.kill_switch,
                }
            ),
            "agent": _kept(
                {
                    "status": agent.status.value if agent.status != AgentStatus.ACTIVE else None,
                    "roles": sorted(agent.roles),
                    "environment": agent.environment,
                    "restricted": agent.restricted_mode,
                    "needs_user": agent.requires_user_context,
                    "labels": dict(agent.labels),
                }
            ),
            "tool": inp.tool
            and _kept(
                {
                    "hash": inp.tool.definition_hash[:HASH_CHARS],
                    "disabled": not inp.tool.enabled,
                    "decoy": inp.tool.is_decoy,
                }
            ),
            "attributes": dict(attributes),
            "user_error": inp.user_context_error,
            "grants": [
                _kept(
                    {
                        "id": g.id,
                        "tools": list(g.tools),
                        "resources": list(g.resources),
                        "until": g.expires_at.isoformat() if g.expires_at else None,
                        "revoked": g.revoked,
                    }
                )
                for g in inp.grants
            ],
            "session": _kept(
                {
                    "labels": sorted(session.labels),
                    "classification": session.max_classification.value
                    if session.max_classification != public
                    else None,
                    "resources": {name: c.value for name, c in sorted(session.resources.items())},
                    "calls": session.tool_call_count,
                    "denied": session.denied_count,
                    "carried_labels": sorted(carried.labels),
                    "carried_classification": carried.max_classification.value
                    if carried.max_classification != public
                    else None,
                }
            ),
            "failed_detectors": sorted(inp.risk.failed_detectors),
            "errors": [str(e)[:200] for e in inp.argument_errors[:MAX_ERRORS]],
            "key": inp.has_idempotency_key,
            "earlier": inp.earlier_call
            and {"open": inp.earlier_call.outcome_open, "at": inp.earlier_call.at.isoformat()},
            "approval": inp.approval is not None,
            "leads_to": sorted({A_NUMBER if p.isdigit() else p for p in points}) if points else None,
            "leads_nowhere": points is not None and not points,
        }
    )
    size = len(json.dumps(kept, ensure_ascii=False, default=str).encode(errors="replace"))
    return kept if size <= MAX_BYTES else None


@dataclass(frozen=True, slots=True)
class OnRecord:
    """What the record of a call says besides the snapshot."""

    tenant_id: str
    agent_id: str
    agent_slug: str
    tool: ToolFacts | None  # as it is registered now
    tool_name: str
    args: Mapping[str, Any]
    at: datetime
    resource: str | None = None
    operation_hash: str = ""
    user_subject: str | None = None
    user_roles: tuple[str, ...] = ()
    risk_level: str = Severity.INFO.value
    risk_score: float = 0.0
    risk_categories: tuple[str, ...] = ()
    facts: TrustedFacts | None = None


def restore(call: OnRecord, kept: Mapping[str, Any]) -> PolicyInput:
    """The input of that decision, but for what the module's description names."""
    tenant, agent, tool = kept.get("tenant", {}), kept.get("agent", {}), kept.get("tool", {})
    session, earlier = kept.get("session", {}), kept.get("earlier")
    points = kept.get("leads_to")
    return PolicyInput(
        tenant=TenantFacts(
            id=call.tenant_id,
            status=TenantStatus(tenant.get("status", TenantStatus.ACTIVE.value)),
            kill_switch=tenant.get("kill_switch", False),
        ),
        agent=AgentFacts(
            id=call.agent_id,
            slug=call.agent_slug,
            status=AgentStatus(agent.get("status", AgentStatus.ACTIVE.value)),
            roles=frozenset(agent.get("roles", ())),
            environment=agent.get("environment", ""),
            restricted_mode=agent.get("restricted", False),
            requires_user_context=agent.get("needs_user", False),
            labels=agent.get("labels", {}),
        ),
        # Whether it was switched on is of that moment, all else of its definition of now.
        tool=call.tool
        and replace(call.tool, enabled=not tool.get("disabled", False), is_decoy=tool.get("decoy", False)),
        tool_name=call.tool_name,
        args=call.args,
        operation_hash=call.operation_hash,
        now=call.at,
        resource=call.resource,
        argument_errors=tuple(kept.get("errors", ())),
        user=None
        if call.user_subject is None
        else UserFacts(call.user_subject, frozenset(call.user_roles), kept.get("attributes", {})),
        user_context_error=kept.get("user_error"),
        grants=tuple(
            GrantFacts(
                id=g.get("id", ""),
                tools=tuple(g.get("tools", ())),
                resources=tuple(g.get("resources", ())),
                expires_at=datetime.fromisoformat(g["until"]) if "until" in g else None,
                revoked=g.get("revoked", False),
            )
            for g in kept.get("grants", ())
        ),
        session=SessionFacts(
            labels=frozenset(session.get("labels", ())),
            max_classification=DataClassification(session.get("classification", "public")),
            tool_call_count=session.get("calls", 0),
            denied_count=session.get("denied", 0),
            carried=CarriedFacts(
                labels=frozenset(session.get("carried_labels", ())),
                max_classification=DataClassification(session.get("carried_classification", "public")),
            ),
            resources={n: DataClassification(c) for n, c in session.get("resources", {}).items()},
        ),
        risk=RiskFacts(
            score=call.risk_score,
            level=Severity(call.risk_level),
            categories=frozenset(call.risk_categories),
            failed_detectors=frozenset(kept.get("failed_detectors", ())),
        ),
        has_idempotency_key=kept.get("key", False),
        earlier_call=earlier
        and EarlierCallFacts(earlier.get("open", False), datetime.fromisoformat(earlier["at"])),
        facts=call.facts,
        contact_points=frozenset(points) if points else frozenset() if kept.get("leads_nowhere") else None,
    )


def hidden(inp: PolicyInput) -> frozenset[str]:
    """The attributes of a restored input whose value then is not on record, by the names that
    conditions use."""
    in_arguments = set(_masked("args", inp.args))
    found = {"request.source_ip", *in_arguments}
    if inp.user is not None:
        found.update(_masked("user.attributes", inp.user.attributes))
    if inp.facts is not None:
        found.update(_masked("facts", inp.facts.values))
    # Where a call leads its reader was not found out then, and cannot be now; or only in part.
    if in_arguments if inp.contact_points is None else A_NUMBER in inp.contact_points:
        found.add("request.contact_points")
    return frozenset(found)


def _masked(path: str, value: Any) -> Iterator[str]:
    """Every path at which something is masked, and those that contain it."""
    inside: list[str] = []
    if isinstance(value, Mapping):
        for name, item in value.items():
            if MASK in str(name):
                yield path
            inside += _masked(f"{path}.{name}", item)
    elif isinstance(value, list | tuple):
        inside = [path for item in value for _ in _masked(path, item)]
    elif isinstance(value, str) and MASK in value:
        yield path
    if inside:
        yield path
        yield from inside
