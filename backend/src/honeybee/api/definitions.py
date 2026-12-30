"""Tools and policy drafts, as the API checks, stores and shows them.

The tool registry and the policy editor (:mod:`honeybee.api.admin`) and the ready-made integrations
(:mod:`honeybee.api.integrations`) all go through here, so none of them is a way around another's checks.
Every function that changes something writes the audit entry in the same transaction.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.api.errors import ApiError
from honeybee.auth.rbac import has_permission
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import PolicyVersion, Tenant, Tool
from honeybee.detection.base import DetectionContext, RiskAssessment, Surface
from honeybee.domain import Severity
from honeybee.events import EventContext, events_from_findings, store
from honeybee.gateway.connectors import ConnectorConfigError, public_connector_view, validate_connector
from honeybee.gateway.provenance import validate_memory
from honeybee.gateway.toolschema import (
    ToolDefinitionError,
    check_identity_arguments,
    check_input_schema,
    check_resource_template,
    definition_hash,
)
from honeybee.gateway.trusted import authority_of, changes_at, validate_facts
from honeybee.policy.document import PolicyDocument
from honeybee.policy.engine import CompiledPolicy
from honeybee.services import Services

# What makes up a tool's definition. Not in it: whether it is enabled, and whether it is a decoy.
DEFINITION_FIELDS = (
    "name", "description", "input_schema", "side_effect", "data_classification", "egress",
    "ingests_untrusted", "category", "required_user_permission", "resource_template", "execution_mode",
    "connector", "egress_allowed_domains", "requires_idempotency_key", "duplicate_protection",
    "identity_arguments", "facts", "privileged", "memory",
)  # fmt: skip


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


async def audit(
    services: Services,
    tx: AsyncSession,
    p: UserPrincipal,
    action: str,
    *,
    target_type: str | None = None,
    target_id: str | None = None,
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


# ------------------------------------------------------------------------------------- tools
def tool_view(t: Tool) -> dict[str, Any]:
    return {
        "id": str(t.id),
        "name": t.name,
        "description": t.description,
        "input_schema": t.input_schema,
        "side_effect": t.side_effect,
        "data_classification": t.data_classification,
        "egress": t.egress,
        "ingests_untrusted": t.ingests_untrusted,
        "category": t.category,
        "required_user_permission": t.required_user_permission,
        "resource_template": t.resource_template,
        "execution_mode": t.execution_mode,
        "connector": public_connector_view(t.connector or {}),
        "egress_allowed_domains": list(t.egress_allowed_domains or []),
        "requires_idempotency_key": t.requires_idempotency_key,
        "duplicate_protection": t.duplicate_protection,
        "identity_arguments": list(t.identity_arguments or []),
        "facts": t.facts or {},
        "privileged": t.privileged,
        "memory": t.memory or {},
        "enabled": t.enabled,
        "is_decoy": t.is_decoy,
        "definition_hash": t.definition_hash,
        "version": t.version,
        "description_findings": t.description_findings or {},
        "updated_at": iso(t.updated_at),
    }


def definition_of(tool: Tool) -> dict[str, Any]:
    return {name: getattr(tool, name) for name in DEFINITION_FIELDS}


def check_tool_definition(services: Services, defn: Mapping[str, Any]) -> None:
    connector = defn.get("connector") or {}
    own_hosts = frozenset(services.settings.connector_private_hosts)
    try:
        check_input_schema(defn["input_schema"])
        check_resource_template(defn.get("resource_template"), defn["input_schema"])
        check_identity_arguments(defn["identity_arguments"], defn["input_schema"])
        validate_connector(connector, set(defn["input_schema"].get("properties", {})))
        validate_facts(defn["facts"], defn["input_schema"], own_hosts, connector)
        validate_memory(
            defn["memory"],
            category=defn["category"],
            execution_mode=defn["execution_mode"],
            schema=defn["input_schema"],
        )
    except (ToolDefinitionError, ConnectorConfigError) as exc:
        raise ApiError(422, "invalid_tool_definition", str(exc)) from exc
    for d in defn.get("egress_allowed_domains") or []:
        if not isinstance(d, str) or not d or len(d) > 253 or " " in d:
            raise ApiError(422, "invalid_tool_definition", "egress_allowed_domains contains an invalid entry")


async def scan_description(services: Services, defn: Mapping[str, Any]) -> RiskAssessment:
    """Tool poisoning check (design review W14): descriptions are shown to models via tools/list."""
    text = {"description": defn.get("description", ""), "schema": defn.get("input_schema", {})}
    ctx = DetectionContext(surface=Surface.TOOL_DESCRIPTION)
    risk = await services.detection.scan_full_async(text, ctx)
    services.metrics.count_detector_failures(risk.failed_detectors)
    return risk


def needs_review(risk: RiskAssessment) -> bool:
    """Possible tool poisoning, or a description that a detector could not look at: the tool stays
    disabled until a person has read it."""
    return risk.level >= Severity.MEDIUM or bool(risk.detector_errors)


async def _store_events(
    services: Services, tx: AsyncSession, p: UserPrincipal, tool_name: str, risk: RiskAssessment
) -> None:
    ctx = EventContext(tenant_id=p.tenant_id, occurred_at=services.clock.now(), user_subject=p.email,
                       extra={"tool": tool_name})  # fmt: skip
    await store(tx, events_from_findings(ctx, risk.findings, surface="tool_description"))


async def _keep_authorities_apart(
    tx: AsyncSession, p: UserPrincipal, defn: Mapping[str, Any], before: Mapping[str, Any] | None = None
) -> None:
    """The word of a company's financial authority lets money go (ADR-0026). So who may name one, or change
    a tool that acts on its word, is a permission of its own, which registering tools does not include. And no
    tool leads to where that word is kept: an agent that could write there would authorize itself."""
    authority = authority_of(defn["facts"])
    if (authority or authority_of((before or {}).get("facts"))) and not has_permission(
        p.roles, "authorities:write"
    ):
        raise ApiError(
            403,
            "forbidden",
            "Missing permission authorities:write: this tool acts on the word of your financial authority",
        )
    writes_at = changes_at(defn["connector"], defn["side_effect"])
    if authority is None and writes_at is None:
        return
    # Two tools saved at the same time must see each other.
    await tx.get(Tenant, p.tenant_id, with_for_update={"key_share": True})
    others = [t for t in (await tx.execute(select(Tool))).scalars() if t.name != defn["name"]]
    others_there = [
        t.name for t in others if authority and changes_at(t.connector, t.side_effect) == authority
    ]
    if authority is not None and (writes_at == authority or others_there):
        who = "This tool" if writes_at == authority else f"'{others_there[0]}'"
        raise ApiError(
            409,
            "authority_writable",
            f"{who} can change something at {authority}. A financial authority is where no tool of an agent "
            "leads",
        )
    relying = [t.name for t in others if writes_at is not None and authority_of(t.facts) == writes_at]
    if relying:
        raise ApiError(
            409,
            "authority_writable",
            f"{writes_at} is the financial authority that '{relying[0]}' relies on. No tool of an agent may "
            "change something there",
        )


async def add_tool(
    services: Services,
    tx: AsyncSession,
    p: UserPrincipal,
    defn: dict[str, Any],
    risk: RiskAssessment,
    *,
    enabled: bool,
    is_decoy: bool = False,
) -> Tool:
    """Stores a checked definition. Raises ``IntegrityError`` when the name is taken."""
    await _keep_authorities_apart(tx, p, defn)
    tool = Tool(
        id=uuid.uuid4(),
        tenant_id=p.tenant_id,
        **defn,
        enabled=enabled,
        is_decoy=is_decoy,
        definition_hash=definition_hash(defn),
        description_findings=risk.summary(),
    )
    tx.add(tool)
    await tx.flush()
    await _store_events(services, tx, p, tool.name, risk)
    await audit(services, tx, p, "tool.create", target_type="tool", target_id=tool.name,
                details={"definition_hash": tool.definition_hash, "enabled": enabled,
                         "description_risk": risk.level.value})  # fmt: skip
    return tool


async def change_tool(
    services: Services,
    tx: AsyncSession,
    p: UserPrincipal,
    tool: Tool,
    updates: Mapping[str, Any],
    risk: RiskAssessment,
    *,
    enabled: bool | None = None,
    acknowledged: bool = False,
) -> None:
    """Stores a checked change of a locked tool. ``enabled``: None leaves it as it is."""
    before = definition_of(tool)
    new_hash = definition_hash(before | dict(updates))
    if new_hash != tool.definition_hash:
        await _keep_authorities_apart(tx, p, before | dict(updates), before)
    for k, v in updates.items():
        setattr(tool, k, v)
    if new_hash != tool.definition_hash:
        tool.version += 1
        tool.definition_hash = new_hash  # pending approvals for the old definition no longer match
    tool.description_findings = risk.summary()
    tool.updated_at = services.clock.now()
    if enabled is not None:
        tool.enabled = enabled
    if needs_review(risk) and not acknowledged:
        tool.enabled = False
    await _store_events(services, tx, p, tool.name, risk)
    await audit(services, tx, p, "tool.update", target_type="tool", target_id=tool.name,
                details={"changed": sorted(updates), "definition_hash": tool.definition_hash,
                         "enabled": tool.enabled})  # fmt: skip


# ---------------------------------------------------------------------------------- policies
def policy_view(v: PolicyVersion, *, document: bool = False) -> dict[str, Any]:
    out = {
        "version": v.version,
        "status": v.status,
        "document_hash": v.document_hash,
        "comment": v.comment,
        "created_by": v.created_by,
        "created_at": iso(v.created_at),
        "activated_by": v.activated_by,
        "activated_at": iso(v.activated_at),
    }
    if document:
        out["document"] = v.document
        out["outdated"] = outdated_parts(v.document)
    return out


def outdated_parts(document: Mapping[str, Any]) -> list[str]:
    """What in a stored policy does not do what it seems to (:meth:`PolicyDocument.outdated`)."""
    try:
        return PolicyDocument.model_validate(document).outdated()
    except ValidationError:
        return []  # it cannot be activated, which says why


def problems_of(exc: ValidationError) -> list[dict[str, Any]]:
    """What is wrong with a document, and where, without the values in it."""
    return [
        {"loc": [str(x) for x in e["loc"]][:8], "type": e["type"], "message": str(e.get("msg", ""))[:300]}
        for e in exc.errors()[:30]
    ]


def parse_policy(document: Mapping[str, Any]) -> PolicyDocument:
    try:
        return PolicyDocument.model_validate(document)
    except ValidationError as exc:
        raise ApiError(422, "invalid_policy", "Policy document is invalid", details=problems_of(exc)) from exc


def refuse_outdated(doc: PolicyDocument) -> None:
    """A new policy says nothing that has no effect: whoever wrote it would rely on that."""
    if found := doc.outdated():
        raise ApiError(
            422,
            "outdated_policy",
            "Parts of this policy would not do what they seem to",
            details=[{"loc": [], "type": "outdated", "message": text} for text in found],
        )


async def chosen_policy(
    services: Services,
    tx: AsyncSession,
    p: UserPrincipal,
    *,
    document: Mapping[str, Any] | None = None,
    version: int | None = None,
) -> CompiledPolicy:
    """The policy that a person wants to try: a document, a stored version, or else the active one."""
    if document is not None:
        return CompiledPolicy.compile(parse_policy(document))
    if version is None:
        return await services.policies.active(tx, p.tenant_id)
    row = (
        await tx.execute(select(PolicyVersion).where(PolicyVersion.version == version))
    ).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "not_found", "Policy version not found")
    return CompiledPolicy.compile(parse_policy(row.document), version=row.version)


async def save_draft(
    services: Services, tx: AsyncSession, p: UserPrincipal, doc: PolicyDocument, comment: str
) -> PolicyVersion:
    # Two versions saved at the same time get two numbers. Calls of the tenant go on meanwhile.
    await tx.get(Tenant, p.tenant_id, with_for_update={"key_share": True})
    latest = (await tx.execute(select(func.coalesce(func.max(PolicyVersion.version), 0)))).scalar_one()
    row = PolicyVersion(
        id=uuid.uuid4(),
        tenant_id=p.tenant_id,
        version=int(latest) + 1,
        document=doc.model_dump(mode="json"),
        document_hash=doc.content_hash(),
        status="draft",
        comment=comment,
        created_by=p.actor_id,
    )
    tx.add(row)
    await tx.flush()
    await audit(services, tx, p, "policy.create", target_type="policy", target_id=str(row.version),
                details={"document_hash": row.document_hash})  # fmt: skip
    return row
