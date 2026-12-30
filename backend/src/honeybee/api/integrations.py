"""Ready-made workflows on a company's own records (``/v1/admin/integrations``, ADR-0019).

* The **preview** says what a person's choices come to: the tool, the policy, what is wrong or risky, and
  what the policy decides on examples. It sends nothing and changes nothing.
* The **check** reads one real record of each system, the way the gateway does before a decision. It
  sends a credential only to a host that it is stored for: otherwise whoever may register tools could
  have one sent to a server of their own.
* **Apply** saves the tool, switched off, and the policy as a draft. It never activates either: another
  person can look at both first, and replay past cases with the draft.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import column, func, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.api.definitions import (
    add_tool,
    audit,
    change_tool,
    check_tool_definition,
    chosen_policy,
    definition_of,
    iso,
    parse_policy,
    policy_view,
    problems_of,
    save_draft,
    scan_description,
    tool_view,
)
from honeybee.api.deps import get_services, require
from honeybee.api.errors import ApiError
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import Agent, ConnectorSecret, Tool, ToolCall
from honeybee.detection.dlp import redact_value
from honeybee.gateway.credentials import secret_context, secret_resolver
from honeybee.gateway.lookups import Lookup, ask_all, trusted_facts
from honeybee.gateway.toolschema import definition_hash
from honeybee.gateway.trusted import RECORDS
from honeybee.integrations import onboarding
from honeybee.integrations.base import Template
from honeybee.integrations.onboarding import (
    LEVELS,
    NOTE,
    PROBLEM,
    TEMPLATES,
    Credential,
    Finding,
    Plan,
    Use,
)
from honeybee.jsonutil import bounded, scrub
from honeybee.policy.document import PolicyDocument
from honeybee.policy.glob import any_match
from honeybee.records import SourceConfigError, combine, parse_sources
from honeybee.records.authority import FinancialAuthority, thumbprint
from honeybee.replay import Bench
from honeybee.security.crypto import DecryptionError
from honeybee.services import Services

router = APIRouter(prefix="/v1/admin/integrations", tags=["integrations"])


class Choices(BaseModel):
    """What a person has chosen: where the records are, and the template's settings."""

    model_config = ConfigDict(extra="forbid")

    sources: dict[str, Any] = Field(max_length=8)
    settings: dict[str, Any] = Field(max_length=32)
    base_version: int | None = Field(default=None, ge=1)  # the policy to build on; None: the active one


class CheckBody(Choices):
    arguments: dict[str, Any] = Field(max_length=16)  # of a call: the names of real records, an amount


class ApplyBody(Choices):
    comment: str = Field(default="", max_length=2000)


def _template(name: str) -> Template[Any]:
    template = TEMPLATES.get(name)
    if template is None:
        raise ApiError(404, "not_found", "There is no such template")
    return template


def _invalid(message: str, details: Any = None) -> ApiError:
    return ApiError(422, "invalid_integration", message, **({"details": details} if details else {}))


async def _base(services: Services, tx: AsyncSession, p: UserPrincipal, version: int | None) -> tuple[
    PolicyDocument, int | None
]:  # fmt: skip
    policy = await chosen_policy(services, tx, p, version=version)
    return policy.document, policy.version


def _plan(services: Services, template: Template[Any], body: Choices, base: PolicyDocument) -> Plan:
    try:
        settings = template.settings.model_validate(body.settings)
    except ValidationError as exc:
        raise _invalid("The settings are not complete", problems_of(exc)) from exc
    try:
        sources = parse_sources(body.sources, frozenset(services.settings.connector_private_hosts))
        found = onboarding.plan(template, settings, sources, body.sources, base.model_dump(mode="json"))
    except SourceConfigError as exc:
        raise _invalid(str(exc)) from exc
    except ValueError as exc:
        raise _invalid(str(exc)[:500]) from exc
    check_tool_definition(services, found.tool)
    return found


async def _credentials(
    services: Services, tx: AsyncSession, p: UserPrincipal, uses: Sequence[Use]
) -> dict[str, Credential]:
    names = {use.name for use in uses}
    rows = (await tx.execute(select(ConnectorSecret).where(ConnectorSecret.name.in_(names)))).scalars().all()
    found = {}
    for row in rows:
        try:
            value = services.keyring.decrypt(row.secret_enc, context=secret_context(p.tenant_id, row.name))
        except DecryptionError:
            value = None
        found[row.name] = Credential(row.hint, tuple(row.hosts or ()), value)
    return found


async def _review(
    services: Services,
    tx: AsyncSession,
    p: UserPrincipal,
    found: Plan,
    document: PolicyDocument,
    stored: Mapping[str, Credential],
) -> tuple[list[Finding], list[dict[str, Any]], Sequence[Tool]]:
    """(what a person should know, what the policy decides on the examples, the tenant's tools)"""
    tools = (await tx.execute(select(Tool).order_by(Tool.name))).scalars().all()
    agents = (await tx.execute(select(Agent).where(Agent.status == "active"))).scalars().all()
    tried = onboarding.rehearse(found, Bench(found.tool, document), services.clock.now())
    findings = [
        *onboarding.review(found, stored, tools, agents),
        *onboarding.about_examples(tried, found.template.questions),
        *(
            Finding(NOTE, "policy_outdated", f"In the policy that this builds on, {t}")
            for t in document.outdated()
        ),
    ]
    return sorted(findings, key=lambda f: LEVELS.index(f.level)), tried, tools


# ------------------------------------------------------------------------------------- what is set up
@router.get("")
async def list_integrations(
    request: Request, p: UserPrincipal = Depends(require("tools:read"))
) -> dict[str, Any]:
    """The tools that are decided on with records of other systems, and what those systems answered."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        tools = [
            t
            for t in (await tx.execute(select(Tool).order_by(Tool.name))).scalars()
            if RECORDS in (t.facts or {})
        ]
        since = services.clock.now() - timedelta(hours=24)
        answers = await _answers(tx, [t.name for t in tools], since) if tools else {}
        secrets = {
            name: list(hosts or [])
            for name, hosts in (await tx.execute(select(ConnectorSecret.name, ConnectorSecret.hosts))).all()
        }
        active = await services.policies.active(tx, p.tenant_id)
    own_hosts = frozenset(services.settings.connector_private_hosts)
    return {"integrations": [_integration(t, active.document, secrets, answers, own_hosts) for t in tools]}


async def _answers(tx: AsyncSession, tools: list[str], since: datetime) -> dict[tuple[str, str], Any]:
    """How often each system had an answer for each tool, from the decision log."""
    source = func.jsonb_each(ToolCall.decision_detail["sources"]).table_valued(
        column("key"), column("value", JSONB), name="source"
    )
    result = source.c.value["result"].astext
    rows = await tx.execute(
        select(ToolCall.tool_name, source.c.key, result, func.count(), func.max(ToolCall.created_at))
        .select_from(ToolCall)
        .join(source, onclause=ToolCall.id.is_not(None))
        .where(ToolCall.created_at >= since, ToolCall.tool_name.in_(tools))
        .group_by(ToolCall.tool_name, source.c.key, result)
    )
    found: dict[tuple[str, str], Any] = {}
    for tool, kind, answer, count, last in rows:
        entry = found.setdefault((tool, kind), {"answers": {}, "last_at": last})
        entry["answers"][answer] = count
        entry["last_at"] = max(entry["last_at"], last)
    return found


def _integration(
    tool: Tool,
    policy: PolicyDocument,
    secrets: Mapping[str, list[str]],
    answers: Mapping[tuple[str, str], Any],
    own_hosts: frozenset[str],
) -> dict[str, Any]:
    connector = tool.connector or {}
    acting = (connector.get("auth") or {}).get("secret")
    out: dict[str, Any] = {
        "tool": tool.name,
        "enabled": tool.enabled,
        "execution_mode": tool.execution_mode,
        # Without a workflow in the active policy, nothing says what the records have to say.
        "workflows": [w.id for w in policy.workflows if any_match(w.tools, tool.name)],
        # Those that still let a ticket say who authorized it, which it cannot: a person decides on each.
        "outdated": [w.id for w in policy.workflows if any_match(w.tools, tool.name) and not w.independent],
        "acts_through": {
            "host": urlsplit(str(connector.get("url", ""))).hostname,
            "credential": _credential(acting, secrets),
        }
        if connector.get("type") == "http"
        else None,
        "sources": [],
        "problem": None,
    }
    try:
        sources = parse_sources((tool.facts or {})[RECORDS], own_hosts)
    except SourceConfigError as exc:  # the operator has withdrawn the consent to a host, say
        return out | {"problem": str(exc)}
    for kind, configured in sources.items():
        shown_by = configured.adapter.shown_by(configured.source)
        seen = answers.get((tool.name, kind.value), {"answers": {}, "last_at": None})
        view = {
            "kind": kind.value,
            "provider": configured.adapter.provider,
            "title": configured.adapter.about.title,
            "host": configured.host,
            "argument": configured.source.id,
            "credentials": [_credential(n, secrets) for n in sorted(configured.source.secrets())],
            # By what its answers show that they are of now. None: by a date only, so a person decides.
            "shown_by": shown_by.value if shown_by is not None else None,
            "last_24h": seen["answers"],
            "last_at": iso(seen["last_at"]),
        }
        if isinstance(configured.source, FinancialAuthority):
            view["keys"] = [
                {"kid": key["kid"], "thumbprint": thumbprint(key)} for key in configured.source.keys
            ]
        out["sources"].append(view)
    return out


def _credential(name: Any, secrets: Mapping[str, list[str]]) -> dict[str, Any] | None:
    if not isinstance(name, str):
        return None
    return {"name": name, "stored": name in secrets, "hosts": secrets.get(name, [])}


@router.get("/templates")
async def list_templates(p: UserPrincipal = Depends(require("tools:read"))) -> dict[str, Any]:
    """The ready-made workflows and the providers of their records, with what each has to be told."""
    return {"templates": onboarding.catalogue()}


# ------------------------------------------------------------------------------------ setting one up
@router.post("/{template}/preview")
async def preview(
    template: str, body: Choices, request: Request, p: UserPrincipal = Depends(require("policies:simulate"))
) -> dict[str, Any]:
    """What the choices come to. Nothing is sent, saved or activated."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        base, version = await _base(services, tx, p, body.base_version)
        found = _plan(services, _template(template), body, base)
        document = parse_policy(found.policy)
        stored = await _credentials(services, tx, p, onboarding.credentials(found))
        findings, tried, tools = await _review(services, tx, p, found, document, stored)
    existing = next((t for t in tools if t.name == found.tool["name"]), None)
    ours = {r["id"] for r in found.policy["rules"]} - {r.id for r in base.rules}
    return {
        "template": template,
        "ready": not any(f.level == PROBLEM for f in findings),
        "findings": [asdict(f) for f in findings],
        "credentials": onboarding.credentials_view(found, stored),
        "coverage": onboarding.coverage(found),
        "examples": tried,
        "tool": {
            "definition": found.tool,
            "exists": existing is not None,
            "unchanged": existing is not None and existing.definition_hash == definition_hash(found.tool),
        },
        "policy": {
            "base_version": version,
            "document": document.model_dump(mode="json"),
            "unchanged": document.content_hash() == base.content_hash(),
            "replaces_workflow": any(w.id == found.workflow["id"] for w in base.workflows),
            "new_rules": sorted(ours),
        },
    }


@router.post("/{template}/check")
async def check(
    template: str, body: CheckBody, request: Request, p: UserPrincipal = Depends(require("tools:write"))
) -> dict[str, Any]:
    """Reads one real record of each system and says what the policy would make of them. It asks as the
    gateway does before a decision: read requests, with the stored credentials. No operation runs."""
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        base, _ = await _base(services, tx, p, body.base_version)
        found = _plan(services, _template(template), body, base)
        reads = [use for use in onboarding.credentials(found) if use.kind is not None]
        stored = await _credentials(services, tx, p, reads)
    bench = Bench(found.tool, parse_policy(found.policy))
    problems = bench.problems_with(body.arguments)
    if problems:
        raise ApiError(422, "invalid_arguments", "These arguments name no call of the tool", details=problems)
    for use in onboarding.not_bound(reads, stored):
        raise ApiError(
            409,
            "credential_unbound",
            f"A check sends '{use.name}' only to hosts that it is stored for. Store it for {use.host}",
        )
    asked = await ask_all(
        found.sources, body.arguments, services.connectors, secret_resolver(services, p.tenant_id), now
    )
    facts = trusted_facts(asked)
    result = bench.decide(body.arguments, facts, now)
    looked_at = {
        a.configured.kind.value: {
            "provider": a.configured.adapter.provider,
            "host": a.configured.host,
            "record": body.arguments.get(a.configured.source.id),
            "result": a.result,
        }
        for a in asked
    }
    async with services.db.tenant_tx(p.tenant_id) as tx:
        await audit(services, tx, p, "integration.check", target_type="integration", target_id=template,
                    details={"sources": redact_value(looked_at, {"*"})[0]})  # fmt: skip
    known = combine({a.configured.kind: a.record for a in asked if a.record is not None})
    return {
        "template": template,
        "records": {a.configured.kind.value: _record_view(a, known) for a in asked},
        **onboarding.verdict_view(result),
    }


def _record_view(asked: Lookup, known: Mapping[str, Any]) -> dict[str, Any]:
    told = asked.provenance() | {
        "milliseconds": round(asked.seconds * 1000),
        "fields": known.get(asked.configured.kind.value),
    }
    view: dict[str, Any] = bounded(scrub(redact_value(told, {"*"})[0]))
    return view


@router.post("/{template}/apply", status_code=201)
async def apply(
    template: str,
    body: ApplyBody,
    request: Request,
    p: UserPrincipal = Depends(require("tools:write", "policies:write")),
) -> dict[str, Any]:
    """Saves the tool, switched off, and the policy as a draft, or neither. Nothing is activated."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        base, version = await _base(services, tx, p, body.base_version)
    found = _plan(services, _template(template), body, base)
    document = parse_policy(found.policy)
    risk = await scan_description(services, found.tool)
    name = found.tool["name"]
    try:
        async with services.db.tenant_tx(p.tenant_id) as tx:
            tool = (
                await tx.execute(select(Tool).where(Tool.name == name).with_for_update(key_share=True))
            ).scalar_one_or_none()
            stored = await _credentials(services, tx, p, onboarding.credentials(found))
            findings, _, _ = await _review(services, tx, p, found, document, stored)
            problems = [asdict(f) for f in findings if f.level == PROBLEM]
            if problems:
                raise ApiError(409, "integration_not_ready", "Solve these problems first", details=problems)
            if tool is None:
                # Off until the policy is active: under another one, nothing says what the records must say.
                tool = await add_tool(services, tx, p, found.tool, risk, enabled=False)
            elif tool.definition_hash != definition_hash(found.tool):
                before = definition_of(tool)
                updates = {k: v for k, v in found.tool.items() if before[k] != v}
                await change_tool(services, tx, p, tool, updates, risk)
            draft = None
            if document.content_hash() != base.content_hash():
                comment = body.comment or _comment(found)
                draft = await save_draft(services, tx, p, document, comment)
            used = {
                k.value: {"provider": s.adapter.provider, "host": s.host} for k, s in found.sources.items()
            }
            await audit(services, tx, p, "integration.apply", target_type="integration", target_id=template,
                        details={"tool": name, "policy_version": draft.version if draft else version,
                                 "sources": used})  # fmt: skip
    except IntegrityError as exc:
        raise ApiError(409, "conflict", "A tool with this name has just been created") from exc
    return {
        "tool": tool_view(tool),
        "policy": policy_view(draft) if draft is not None else {"version": version, "unchanged": True},
        "findings": [asdict(f) for f in findings],
    }


def _comment(found: Plan) -> str:
    records = ", ".join(f"{k} ({s.adapter.provider})" for k, s in found.sources.items())
    return f"{found.template.title}: {records}"
