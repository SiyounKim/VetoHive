"""What a policy would have decided on past work, before anybody activates it (ADR-0019).

* **Calls on record** (:func:`replay_call`). The record of a call keeps what its decision rested on
  (:mod:`honeybee.policy.snapshot`), so another policy can decide on it. The policy of that time goes
  first: when it does not come to its own decision again, something that counted is not on record, or the
  tool has changed since, and the call is left out instead of being guessed at.
* **Cases from a company's own books** (:func:`replay_case`). A refund of last month, from before there
  was a gateway, with the records of it as the providers give them today. They are taken back to the
  moment of the case (:func:`honeybee.records.record_before`), and a :class:`Bench` decides.

Nothing here can have an effect. These are functions of a policy and of data that is already here: they
get no connector, no credential and no database session, so there is nothing that they could reach.

What a replay cannot show is in :data:`NOT_SHOWN`.
"""

from __future__ import annotations

import enum
import uuid
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any

from honeybee.canonical import CanonicalizationError, canonicalize
from honeybee.db.models import Agent, Approval, Tenant, Tool, ToolCall
from honeybee.domain import Decision
from honeybee.gateway.links import contact_points
from honeybee.gateway.service import argument_errors, policy_input, tool_facts
from honeybee.gateway.toolschema import definition_hash, render_resource
from honeybee.gateway.trusted import UNAVAILABLE, arguments_of, never_current
from honeybee.policy import snapshot
from honeybee.policy.document import PolicyDocument
from honeybee.policy.engine import CompiledPolicy, DecisionResult, evaluate, looked_at
from honeybee.policy.facts import EarlierCallFacts, PolicyInput, TrustedFacts, UserFacts
from honeybee.records import (
    PERSON_INSTEAD,
    ConfiguredSource,
    Kind,
    Record,
    UnusableRecordError,
    combine,
    record_before,
)

ROLE = "example"  # in a copy of the policy only, to see what it says once a role may use the tool
POINTS = "request.contact_points"

NOT_SHOWN = {
    "limits": "Rate limits, and the largest number of approvals that may wait",
    "detectors": "What the detectors would find today: the risk of a call is the one on record, and a case "
    "has none",
    "agent": "What an agent would have done next after another answer",
    "carried": "How long labels from other sessions count: that is as it was then",
    "confirmation": "Whether a record would have changed right after the decision: the gateway looks at them "
    "again before it sends anything",
    "repeats": "For cases: whether the same operation was carried out before",
    "roles": "For cases without an agent: rules that name certain agents, roles or users",
}


class Before(enum.StrEnum):
    """What became of a call or a case at the time."""

    RAN = "ran"  # the policy let it through, and nobody looked at it
    APPROVED = "approved"  # a person let it through
    REFUSED = "refused"  # a person refused it
    OPEN = "open"  # it was held, and nobody decided in time
    DENIED = "denied"  # the policy refused it
    UNKNOWN = "unknown"  # a case that does not say


LEFT_OUT = {
    "not_on_record": "Its record does not say what the decision rested on: it is from an older version, or "
    "it was too large to keep",
    "same_request": "It repeats a call that was held, or came back with its approval. It counts once, as "
    "the call that was held",
    "not_reproduced": "The policy of that time does not come to its own decision again. The tool has "
    "changed since, or something that counted is not on record",
    "hidden": "The policy looks at something that is masked on record, or not kept",
    "no_records": "The policy needs records that nobody looked up then. Import such calls as cases",
    "unusable_record": "One of its records cannot be read",
}


@dataclass(frozen=True, slots=True)
class Replayed:
    id: str
    at: datetime
    tool: str
    before: Before
    agent: str | None = None
    resource: str | None = None
    result: DecisionResult | None = None  # None: it was left out
    left_out: str | None = None  # a key of LEFT_OUT
    notes: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        seen = self.result.as_dict() if self.result is not None else {}
        return {
            "id": self.id,
            "at": self.at.isoformat(),
            "tool": self.tool,
            "agent": self.agent,
            "resource": self.resource,
            "before": self.before.value,
            "decision": seen.get("decision"),
            "reasons": seen.get("reasons", []),
            "evidence": seen.get("evidence", []),
            "left_out": self.left_out,
            "notes": list(self.notes),
        }


# ---------------------------------------------------------------------------------- calls on record
def before_of(call: ToolCall, approval: Approval | None) -> Before:
    if call.decision == Decision.ALLOW.value:
        return Before.RAN
    if call.decision == Decision.DENY.value:
        return Before.DENIED
    status = approval.status if approval is not None else None
    if status in ("approved", "consumed"):
        return Before.APPROVED
    return Before.REFUSED if status == "denied" else Before.OPEN


def replay_call(
    call: ToolCall,
    agent_slug: str,
    tool: Tool | None,
    approval: Approval | None,
    then: CompiledPolicy | None,
    policy: CompiledPolicy,
) -> Replayed:
    """What ``policy`` decides on a call on record. ``tool``: as it is registered now. ``approval``: the
    one that the call asked for. ``then``: the policy of that time, None if it cannot be read any more."""
    before = before_of(call, approval)
    entry = Replayed(str(call.id), call.created_at, call.tool_name, before, agent_slug, call.resource)
    detail = call.decision_detail or {}
    kept = detail.get("inputs")
    if kept is None or "risk" not in detail or (call.args_redacted or {}).get("truncated") is True:
        return replace(entry, left_out="not_on_record")
    held_first = approval.tool_call_id if approval is not None else None
    if kept.get("approval") or held_first not in (None, call.id):
        return replace(entry, left_out="same_request")

    recorded = snapshot.restore(_on_record(call, detail, agent_slug, tool), kept)
    outage = UNAVAILABLE in call.reason_codes
    looked_up = recorded.facts is not None or outage  # the tool's sources may be newer than the call
    at_the_time = recorded
    if recorded.tool is not None:
        at_the_time = replace(recorded, tool=replace(recorded.tool, needs_facts=looked_up))
    if then is None:
        return replace(entry, left_out="not_reproduced")
    again = evaluate(_as_seen_by(then, at_the_time, tool), then)
    if (again.decision.value, again.reason_codes) != (call.decision, list(call.reason_codes)):
        return replace(entry, left_out="not_reproduced")
    if snapshot.hidden(recorded) & policy.attributes_for(call.tool_name):
        return replace(entry, left_out="hidden")
    result = evaluate(_as_seen_by(policy, recorded, tool), policy)
    refused_again = outage and UNAVAILABLE in result.reason_codes  # the record was as unavailable then
    if recorded.facts is None and not refused_again and _rests_on_records(policy, call.tool_name, result):
        return replace(entry, left_out="no_records")
    return replace(entry, result=result)


def _rests_on_records(policy: CompiledPolicy, tool: str, result: DecisionResult) -> bool:
    """Whether the records, which are not there, could have led to another decision. They could not when
    something else refuses the call."""
    if UNAVAILABLE in result.reason_codes:
        return True
    if not _names_records(policy.attributes_for(tool)):
        return False
    about_records = {rule.id for rule in policy.document.rules if _names_records(looked_at([rule]))}
    return not any(
        r.effect is Decision.DENY and r.layer != "evidence" and r.rule_id not in about_records
        for r in result.reasons
    )


def _names_records(attributes: Iterable[str]) -> bool:
    return any(attribute.split(".")[0] == "facts" for attribute in attributes)


def _on_record(
    call: ToolCall, detail: Mapping[str, Any], agent_slug: str, tool: Tool | None
) -> snapshot.OnRecord:
    facts, risk = detail.get("facts"), detail["risk"]
    return snapshot.OnRecord(
        tenant_id=str(call.tenant_id),
        agent_id=str(call.agent_id),
        agent_slug=agent_slug,
        tool=tool_facts(tool) if tool is not None else None,
        tool_name=call.tool_name,
        args=call.args_redacted or {},
        at=call.created_at,
        resource=call.resource,
        operation_hash=call.operation_hash,
        user_subject=call.user_subject,
        user_roles=tuple(call.user_roles or ()),
        risk_level=call.risk_level,
        risk_score=call.risk_score,
        risk_categories=tuple(risk.get("categories") or ()),
        facts=TrustedFacts(
            facts["values"],
            facts.get("sha256") or "",
            missing=frozenset(facts.get("missing") or ()),
            unproven=frozenset(facts.get("unproven") or ()),
        )
        if facts is not None
        else None,
    )


def _as_seen_by(policy: CompiledPolicy, call: PolicyInput, tool: Tool | None) -> PolicyInput:
    """What the gateway finds out only because a policy asks for it, and only as far as it asks."""
    earlier = call.earlier_call
    if earlier is not None and not earlier.outcome_open:
        window = timedelta(minutes=policy.document.settings.duplicate_operation_window_minutes)
        if earlier.at < call.now - window:
            call = replace(call, earlier_call=None)
    if POINTS in policy.attributes and call.contact_points is None:
        call = replace(call, contact_points=_points(call.args, tool, call.facts))
    return call


def _points(args: Mapping[str, Any], tool: Tool | None, facts: TrustedFacts | None) -> frozenset[str]:
    vouched = arguments_of(tool.facts) if tool is not None and tool.facts else frozenset()
    return contact_points(args, vouched=vouched, record=None if facts is None else facts.values)


# ------------------------------------------------------------------------ cases from a company's books
@dataclass(frozen=True, slots=True)
class Case:
    """Work of the past that no gateway has seen."""

    id: str
    at: datetime
    arguments: Mapping[str, Any]
    before: Before = Before.UNKNOWN
    # The records of it, as the providers give them today. None for one: there is no such record.
    records: Mapping[Kind, Mapping[str, Any] | None] = field(default_factory=dict)
    facts: Mapping[str, Any] | None = None  # or what they said then, in the names that the rules use


class Bench:
    """A policy, with an agent and a user in a copy of it who may use the tool: what does it say about a
    call when nothing else is against it? With an ``agent`` of the company, it is that one that calls, with
    the roles it has. Nobody is asked, nothing runs, and nothing is stored."""

    def __init__(
        self,
        tool: Mapping[str, Any],
        document: PolicyDocument,
        *,
        agent: Agent | None = None,
        user_roles: Iterable[str] | None = None,
    ) -> None:
        name, needed = tool["name"], tool["required_user_permission"]
        copy = document.model_dump(mode="json")
        if agent is None:
            copy["agent_roles"][ROLE] = {"capabilities": [{"tools": [name]}]}
        if user_roles is None:
            copy["user_roles"][ROLE] = {"permissions": [needed] if needed else []}
        self.policy = CompiledPolicy.compile(PolicyDocument.model_validate(copy))
        self.tenant = Tenant(id=uuid.uuid4(), slug=ROLE, name="", status="active", kill_switch=False)
        self.agent = agent or Agent(
            id=uuid.uuid4(), tenant_id=self.tenant.id, slug=ROLE, name="", status="active", roles=[ROLE],
            environment="production", restricted_mode=False, requires_user_context=False, labels={},
        )  # fmt: skip
        self.user = UserFacts(ROLE, frozenset({ROLE} if user_roles is None else user_roles))
        self.tool = Tool(
            id=uuid.uuid4(), tenant_id=self.tenant.id, **tool, enabled=True, is_decoy=False,
            definition_hash=definition_hash(dict(tool)),
        )  # fmt: skip

    def seen(self, values: Mapping[str, Any], name: str, missing: Iterable[str] = ()) -> TrustedFacts:
        """What the records say, as the gateway would have it: with those among them whose systems cannot
        show that an answer is of now. ``name``: stands for the digest."""
        lacking = frozenset(missing)
        only_dated = never_current(self.tool.facts or {}, self.tool.connector)
        return TrustedFacts(values, name, lacking, unproven=only_dated - lacking)

    def problems_with(self, arguments: Mapping[str, Any]) -> list[str]:
        args = dict(arguments)
        errors = argument_errors(self.tool, args)
        _, problem = (None, None) if errors else render_resource(self.tool.resource_template, args)
        return [*errors, problem] if problem else errors

    def decide(
        self,
        arguments: Mapping[str, Any],
        facts: TrustedFacts | None,
        now: datetime,
        *,
        errors: Sequence[str] = (),
        earlier: EarlierCallFacts | None = None,
    ) -> DecisionResult:
        """``errors``: what is wrong with the arguments, if that is to count (:meth:`problems_with`).
        ``earlier``: the same operation, if it was carried out shortly before."""
        args = dict(arguments)
        resource, _ = render_resource(self.tool.resource_template, args)
        call = policy_input(
            self.tenant, self.agent, self.tool, self.tool.name, args, op_hash="replay", now=now,
            resource=resource, errors=errors, user=self.user, user_error=None, grants=(),
            has_idempotency_key=True, facts=facts, contact_points=_points(args, self.tool, facts),
            earlier_call=earlier,
        )  # fmt: skip
        return evaluate(call, self.policy)


def replay_case(case: Case, bench: Bench, sources: Mapping[Kind, ConfiguredSource]) -> Replayed:
    """What the bench's policy decides on a case. ``sources``: where the tool finds its records."""
    entry = Replayed(case.id, case.at, bench.tool.name, case.before)
    try:  # as the gateway takes them
        args = canonicalize(dict(case.arguments))
        errors = bench.problems_with(args)
    except CanonicalizationError as exc:
        args, errors = {}, [f"arguments rejected: {exc.code}"]
    given = bench.seen(case.facts, "case") if case.facts is not None else None
    if given is not None or errors or not sources:  # with wrong arguments, the records do not matter
        return replace(entry, result=bench.decide(args, given, case.at, errors=errors))
    found: dict[Kind, Record] = {}
    missing: set[Kind] = set()
    for kind, configured in sources.items():
        if kind not in case.records:
            if kind in PERSON_INSTEAD:  # as when the gateway gets no answer
                missing.add(kind)
                continue
            return replace(entry, left_out="unusable_record", notes=(f"{kind}: it is not in the case",))
        name = str(args[configured.source.id])
        try:
            found[kind] = record_before(configured, name, case.records[kind], int(case.at.timestamp()))
        except UnusableRecordError as exc:
            return replace(entry, left_out="unusable_record", notes=(f"{kind}: {exc}",))
    notes = tuple(f"{kind}: {note}" for kind, record in found.items() for note in record.notes)
    notes += tuple(f"{kind}: it is not in the case, so a person decides" for kind in sorted(missing))
    facts = bench.seen(combine(found), "case", missing)
    return replace(entry, result=bench.decide(args, facts, case.at), notes=notes)


# ------------------------------------------------------------------------------------- what it comes to
# What a person should look at: (what happened, what the policy would do) -> level, code, text.
REMARKS: dict[tuple[Before, Decision], tuple[str, str, str]] = {
    (Before.REFUSED, Decision.ALLOW): (
        "warning", "runs_refused", "would run by themselves although a person refused them"),
    (Before.DENIED, Decision.ALLOW): (
        "warning", "runs_denied", "would run by themselves although the policy of the time refused them"),
    (Before.RAN, Decision.DENY): ("warning", "refuses_ran", "would be refused. They ran at the time"),
    (Before.APPROVED, Decision.DENY): (
        "warning", "refuses_approved", "would be refused although a person approved them"),
    (Before.RAN, Decision.REQUIRE_APPROVAL): (
        "note", "holds_ran", "would wait for a person. They ran by themselves at the time"),
    (Before.APPROVED, Decision.ALLOW): (
        "note", "runs_approved", "would run by themselves. A person approved them at the time"),
    (Before.OPEN, Decision.ALLOW): (
        "note", "runs_open", "would run by themselves. Nobody decided on them at the time"),
}  # fmt: skip


def summary(replayed: Sequence[Replayed]) -> dict[str, Any]:
    """How many would run, wait and be refused, against what happened at the time."""
    decided = [(r.before, r.result.decision) for r in replayed if r.result is not None]
    cells, now = Counter(decided), Counter(decision for _, decision in decided)
    seen = [before for before in Before if any((before, d) in cells for d in Decision)]
    return {
        "replayed": len(decided),
        "decisions": {d.value: now[d] for d in Decision},
        "compared": {before.value: {d.value: cells[before, d] for d in Decision} for before in seen},
        "left_out": dict(Counter(r.left_out for r in replayed if r.left_out is not None)),
        "remarks": [
            {"level": level, "code": code, "count": cells[cell], "text": text}
            for cell, (level, code, text) in REMARKS.items()
            if cells[cell]
        ],
    }
