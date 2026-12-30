"""Past work against a policy that nobody has activated yet (``POST /v1/admin/policies/replay``, ADR-0019).

The route reads calls on record, or takes cases from the request, and hands them to
:mod:`honeybee.replay`, which can reach nothing. It writes one thing: an audit entry with counts, and
nothing from the cases themselves. They may hold a company's customer data, so they are neither stored
nor logged.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.api.admin import ToolBody
from honeybee.api.definitions import (
    audit,
    check_tool_definition,
    chosen_policy,
    definition_of,
    problems_of,
)
from honeybee.api.deps import get_services, require
from honeybee.api.errors import ApiError
from honeybee.api.gateway import read_body_limited
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import Agent, Approval, PolicyVersion, Tool, ToolCall
from honeybee.gateway.trusted import RECORDS
from honeybee.policy.document import PolicyDocument
from honeybee.policy.engine import CompiledPolicy
from honeybee.policy.store import DENY_ALL
from honeybee.records import FIELDS, ConfiguredSource, Kind, parse_sources
from honeybee.replay import (
    LEFT_OUT,
    NOT_SHOWN,
    Before,
    Bench,
    Case,
    Replayed,
    replay_call,
    replay_case,
    summary,
)
from honeybee.services import Services

router = APIRouter(prefix="/v1/admin", tags=["policies"])

PATH = "/v1/admin/policies/replay"
MAX_BODY_BYTES = 4 * 1024 * 1024  # a payment and a ticket with a long history are some 20 KB


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RecordedCalls(_In):
    """Which calls on record: the newest first, as in the list of tool calls."""

    since: AwareDatetime | None = None
    until: AwareDatetime | None = None
    tools: list[str] = Field(default_factory=list, max_length=50)
    before_seq: int | None = Field(default=None, ge=1)
    limit: int = Field(default=200, ge=1, le=1000)


class PastCase(_In):
    """A piece of work from a company's own books."""

    id: str = Field(min_length=1, max_length=128)
    at: AwareDatetime  # when it was decided on: the records are taken back to right before that
    arguments: dict[str, Any] = Field(max_length=64)
    # As the provider's API gives them, by the kind of record. null: there is no such record.
    records: dict[Kind, dict[str, Any] | None] = Field(default_factory=dict)
    facts: dict[str, Any] | None = Field(default=None, max_length=64)  # or in the names that the rules use
    outcome: Literal["approved", "refused"] | None = None  # what the company decided


class PastCases(_In):
    tool: str | None = Field(default=None, max_length=128)  # one that is registered,
    definition: dict[str, Any] | None = None  # or one that is not yet: as a preview gives it
    agent_id: uuid.UUID | None = None  # who would call it; None: somebody who may
    user_roles: list[str] | None = Field(default=None, max_length=20)  # for whom; None: somebody who may
    items: list[PastCase] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def _one_tool(self) -> PastCases:
        if (self.tool is None) == (self.definition is None):
            raise ValueError("name a tool, or give the definition of one")
        return self


class ReplayBody(_In):
    document: dict[str, Any] | None = None
    version: int | None = Field(default=None, ge=1)  # without either, the active policy
    calls: RecordedCalls | None = None
    cases: PastCases | None = None

    @model_validator(mode="after")
    def _one_source(self) -> ReplayBody:
        if (self.calls is None) == (self.cases is None):
            raise ValueError("replay calls on record, or cases")
        return self


@router.post("/policies/replay")
async def replay(
    request: Request, p: UserPrincipal = Depends(require("policies:simulate", "tool_calls:read"))
) -> dict[str, Any]:
    """What a policy would have allowed, held and refused of past work. Nothing is sent or executed, and
    no other system is asked."""
    services = get_services(request)
    try:  # read here, so that nobody without a session can have this much read
        body = ReplayBody.model_validate_json(await read_body_limited(request, MAX_BODY_BYTES))
    except ValidationError as exc:
        raise ApiError(422, "validation_error", "Not a valid replay", details=problems_of(exc)) from exc
    more: int | None = None
    async with services.db.tenant_tx(p.tenant_id) as tx:
        policy = await chosen_policy(services, tx, p, document=body.document, version=body.version)
        if body.calls is not None:
            found = await _calls(tx, body.calls)
            if len(found) == body.calls.limit:
                more = found[-1][0].seq
        elif body.cases is not None:
            cases, bench, sources = await _cases(services, tx, body.cases, policy.document)
    if body.calls is not None:  # off the event loop, which has other calls to answer
        replayed = await asyncio.to_thread(lambda: [replay_call(*call, policy) for call in found])
    else:
        replayed = await asyncio.to_thread(lambda: [replay_case(case, bench, sources) for case in cases])
    source = "calls" if body.calls is not None else "cases"
    result = summary(replayed)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        await audit(services, tx, p, "policy.replay", target_type="policy",
                    target_id=str(policy.version) if policy.version is not None else "draft",
                    details={"document_hash": policy.content_hash, "source": source,
                             "entries": len(replayed), "decisions": result["decisions"]})  # fmt: skip
    return {
        "simulated": True,
        "source": source,
        "policy": {"version": policy.version, "document_hash": policy.content_hash},
        **result,
        "entries": [entry.as_dict() for entry in replayed],
        "explained": {code: LEFT_OUT[code] for code in result["left_out"]},
        "not_shown": _not_shown(body, replayed),
        "next_before_seq": more,
    }


def _not_shown(body: ReplayBody, replayed: Sequence[Replayed]) -> list[str]:
    about = {"limits", "detectors", "agent", "confirmation"}
    if body.calls is not None:
        about.add("carried")
    else:
        about.add("repeats")
        if body.cases is not None and (body.cases.agent_id is None or body.cases.user_roles is None):
            about.add("roles")
    return [text for name, text in NOT_SHOWN.items() if name in about]


# ---------------------------------------------------------------------------------- calls on record
_Found = tuple[ToolCall, str, Tool | None, Approval | None, CompiledPolicy | None]


async def _calls(tx: AsyncSession, wanted: RecordedCalls) -> list[_Found]:
    """The calls, each with the tool as it is now, the approval it asked for and the policy of then."""
    q = select(ToolCall).order_by(ToolCall.seq.desc()).limit(wanted.limit)
    if wanted.since is not None:
        q = q.where(ToolCall.created_at >= wanted.since)
    if wanted.until is not None:
        q = q.where(ToolCall.created_at < wanted.until)
    if wanted.tools:
        q = q.where(ToolCall.tool_name.in_(wanted.tools))
    if wanted.before_seq is not None:
        q = q.where(ToolCall.seq < wanted.before_seq)
    calls = (await tx.execute(q)).scalars().all()
    held = {c.approval_id for c in calls if c.approval_id is not None}
    versions = {c.policy_version for c in calls if c.policy_version is not None}
    agents = {c.agent_id for c in calls}
    rows = await tx.execute(select(Agent.id, Agent.slug).where(Agent.id.in_(agents)))
    slugs = {row.id: row.slug for row in rows}
    names = {c.tool_name for c in calls}
    tools = {t.name: t for t in (await tx.execute(select(Tool).where(Tool.name.in_(names)))).scalars()}
    approvals = {a.id: a for a in (await tx.execute(select(Approval).where(Approval.id.in_(held)))).scalars()}
    stored = await tx.execute(select(PolicyVersion).where(PolicyVersion.version.in_(versions)))
    policies = {row.version: _readable(row) for row in stored.scalars()}
    return [
        (
            call,
            slugs.get(call.agent_id, ""),
            tools.get(call.tool_name),
            approvals.get(call.approval_id) if call.approval_id is not None else None,
            DENY_ALL if call.policy_version is None else policies.get(call.policy_version),
        )
        for call in calls
    ]


def _readable(row: PolicyVersion) -> CompiledPolicy | None:
    try:
        return CompiledPolicy.compile(PolicyDocument.model_validate(row.document), version=row.version)
    except ValidationError:  # written by a version that knew other rules
        return None


# --------------------------------------------------------------------------------------------- cases
async def _cases(
    services: Services, tx: AsyncSession, given: PastCases, document: PolicyDocument
) -> tuple[list[Case], Bench, Mapping[Kind, ConfiguredSource]]:
    if given.definition is not None:
        definition = _definition(services, given.definition)
    else:
        tool = (await tx.execute(select(Tool).where(Tool.name == given.tool))).scalar_one_or_none()
        if tool is None:
            raise ApiError(404, "not_found", "Tool not found")
        definition = definition_of(tool)
    agent = None
    if given.agent_id is not None:
        agent = await tx.get(Agent, given.agent_id)
        if agent is None:
            raise ApiError(404, "not_found", "Agent not found")
    records = (definition["facts"] or {}).get(RECORDS)
    own_hosts = frozenset(services.settings.connector_private_hosts)
    sources = parse_sources(records, own_hosts) if records else {}
    for case in given.items:
        _check(case, sources)
    cases = [
        Case(
            id=case.id,
            at=case.at,
            arguments=case.arguments,
            before=Before(case.outcome) if case.outcome is not None else Before.UNKNOWN,
            records=case.records,
            facts=case.facts,
        )
        for case in given.items
    ]
    return cases, Bench(definition, document, agent=agent, user_roles=given.user_roles), sources


def _definition(services: Services, given: Mapping[str, Any]) -> dict[str, Any]:
    try:
        tool = ToolBody.model_validate(given)
    except ValidationError as exc:
        raise ApiError(
            422, "invalid_tool_definition", "The tool's definition is not valid", details=problems_of(exc)
        ) from exc
    settings = {"enabled", "is_decoy", "acknowledge_description_findings"}
    definition = tool.model_dump(mode="json", exclude=settings)
    check_tool_definition(services, definition)
    return definition


def _check(case: PastCase, sources: Mapping[Kind, ConfiguredSource]) -> None:
    """Mistakes that would make a case look undecided. A misspelled field would be an unknown one."""
    where = f"Case {case.id!r}"
    if case.records and case.facts is not None:
        raise ApiError(422, "invalid_case", f"{where}: give its records or its facts, not both")
    surplus = sorted(set(case.records) - set(sources))
    if surplus:
        raise ApiError(422, "invalid_case", f"{where}: the tool has no source for {', '.join(surplus)}")
    if not sources or case.facts is None:
        return
    for name, values in case.facts.items():
        known = FIELDS[Kind(name)] if name in list(Kind) else None
        if known is None or not isinstance(values, dict) or not set(values) <= set(known):
            fields = ", ".join(known) if known is not None else f"facts of {', '.join(Kind)}"
            raise ApiError(422, "invalid_case", f"{where}: facts.{name[:32]} has {fields}")
