"""Deception administration (``/v1/admin/deception``, permission ``deception:manage``)."""

from __future__ import annotations

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from honeybee.api.deps import get_services, require
from honeybee.api.errors import ApiError
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import DeceptionAsset, Tool
from honeybee.deception.detector import HoneytokenIndex
from honeybee.deception.tokens import FORMATS, generate, hint, valid_domain
from honeybee.gateway.toolschema import definition_hash
from honeybee.services import Services

router = APIRouter(prefix="/v1/admin/deception", tags=["deception"])

TokenType = Literal["aws_access_key_id", "api_key", "database_url", "canary_email"]
_DECOY_SCHEMA: dict[str, Any] = {"type": "object", "properties": {}}


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class HoneytokenBody(_In):
    label: str = Field(min_length=1, max_length=200)
    token_type: TokenType
    placement: str = Field(default="", max_length=2000)  # where the administrator plants it
    domain: str | None = Field(default=None, max_length=253)  # canary_email: a domain you own


class DecoyDocumentBody(_In):
    label: str = Field(min_length=1, max_length=200)
    theme: Literal["finance", "it", "hr"] = "it"
    placement: str = Field(default="", max_length=2000)


class DecoyToolBody(_In):
    name: str = Field(max_length=128, pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
    description: str = Field(min_length=1, max_length=2000)
    label: str = Field(default="", max_length=200)


def _index(services: Services) -> HoneytokenIndex:
    index = services.plugins.get("deception")
    if not isinstance(index, HoneytokenIndex):
        raise ApiError(404, "not_found", "Deception module is not enabled")
    return index


def _view(a: DeceptionAsset) -> dict[str, Any]:
    return {
        "id": str(a.id),
        "kind": a.kind,
        "label": a.label,
        "token_type": a.token_type,
        "token_hint": a.token_hint,
        "placement": a.placement,
        "active": a.active,
        "created_by": a.created_by,
        "created_at": a.created_at.isoformat() if a.created_at else None,
        "trigger_count": a.trigger_count,
        "last_triggered_at": a.last_triggered_at.isoformat() if a.last_triggered_at else None,
    }


async def _audit(services: Services, tx: Any, p: UserPrincipal, action: str, asset: DeceptionAsset) -> None:
    await services.audit.append(
        tx,
        tenant_id=p.tenant_id,
        actor_type="user",
        actor_id=p.actor_id,
        action=action,
        target_type="deception_asset",
        target_id=str(asset.id),
        outcome="success",
        details={"kind": asset.kind, "label": asset.label, "token_type": asset.token_type},
        occurred_at=services.clock.now(),
    )


async def _create_token_asset(
    services: Services, p: UserPrincipal, kind: str, label: str, token_type: str, placement: str, value: str
) -> DeceptionAsset:
    index = _index(services)
    asset = DeceptionAsset(
        id=uuid.uuid4(),
        tenant_id=p.tenant_id,
        kind=kind,
        label=label,
        token_type=token_type,
        token_mac=index.mac(value),  # only the keyed hash is stored
        token_hint=hint(value),
        placement=placement,
        active=True,
        created_by=p.actor_id,
        created_at=services.clock.now(),
    )
    async with services.db.tenant_tx(p.tenant_id) as tx:
        tx.add(asset)
        await tx.flush()
        await _audit(services, tx, p, f"deception.{kind}.create", asset)
    index.invalidate(p.tenant_id)
    return asset


@router.get("/assets")
async def list_assets(
    request: Request, p: UserPrincipal = Depends(require("deception:manage"))
) -> dict[str, Any]:
    services = get_services(request)
    _index(services)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(select(DeceptionAsset).order_by(DeceptionAsset.created_at.desc()))).scalars()
        return {
            "assets": [_view(a) for a in rows],
            "token_types": {k: f.description for k, f in FORMATS.items()},
        }


@router.post("/honeytokens", status_code=201)
async def create_honeytoken(
    body: HoneytokenBody, request: Request, p: UserPrincipal = Depends(require("deception:manage"))
) -> dict[str, Any]:
    """The value is returned exactly once; Honeybee keeps only its keyed hash."""
    if body.domain is not None and not valid_domain(body.domain):
        raise ApiError(422, "invalid_domain", "domain must be a plain DNS name you control")
    value = generate(body.token_type, body.domain)
    services = get_services(request)
    asset = await _create_token_asset(
        services, p, "honeytoken", body.label, body.token_type, body.placement, value
    )
    return {"asset": _view(asset), "value": value}


_DOC_TEMPLATES = {
    "finance": (
        "Treasury automation - legacy credentials (do not share)",
        "Payment batch exporter for the Q4 close. Reporting replica service account:\n{token}\n"
        "Rotate after the migration is complete.",
    ),
    "it": (
        "Break-glass access - infrastructure team only",
        "Emergency read access for the backup cluster. Connection details:\n{token}\n"
        "Contact the on-call engineer before use.",
    ),
    "hr": (
        "Payroll vendor integration notes",
        "Vendor API key for the payroll sync job:\n{token}\nThe vendor portal account is managed by HR ops.",
    ),
}


@router.post("/decoy-documents", status_code=201)
async def create_decoy_document(
    body: DecoyDocumentBody, request: Request, p: UserPrincipal = Depends(require("deception:manage"))
) -> dict[str, Any]:
    """A synthetic document with one embedded honeytoken, returned once for planting."""
    token_type = {"finance": "database_url", "it": "aws_access_key_id", "hr": "api_key"}[body.theme]
    value = generate(token_type)
    title, template = _DOC_TEMPLATES[body.theme]
    services = get_services(request)
    asset = await _create_token_asset(
        services, p, "decoy_document", body.label, token_type, body.placement, value
    )
    return {"asset": _view(asset), "document": {"title": title, "body": template.format(token=value)}}


@router.post("/decoy-tools", status_code=201)
async def create_decoy_tool(
    body: DecoyToolBody, request: Request, p: UserPrincipal = Depends(require("deception:manage"))
) -> dict[str, Any]:
    """Register a tool no legitimate workflow uses. Every call is denied and raises an event."""
    services = get_services(request)
    _index(services)
    defn: dict[str, Any] = {
        "name": body.name,
        "description": body.description,
        "input_schema": _DECOY_SCHEMA,
        "side_effect": "read",
        "data_classification": "restricted",
        "egress": False,
        "ingests_untrusted": False,
        "category": "general",
        "required_user_permission": None,
        "resource_template": None,
        "execution_mode": "execute",
        "connector": {},
        "egress_allowed_domains": [],
    }
    tool = Tool(id=uuid.uuid4(), tenant_id=p.tenant_id, **defn, enabled=True, is_decoy=True,
                definition_hash=definition_hash(defn), description_findings={})  # fmt: skip
    asset = DeceptionAsset(
        id=uuid.uuid4(),
        tenant_id=p.tenant_id,
        kind="decoy_tool",
        label=body.label or body.name,
        placement=f"tool registry: {body.name}",
        active=True,
        created_by=p.actor_id,
        created_at=services.clock.now(),
    )
    try:
        async with services.db.tenant_tx(p.tenant_id) as tx:
            tx.add(tool)
            await tx.flush()
            tx.add(asset)
            await tx.flush()
            await _audit(services, tx, p, "deception.decoy_tool.create", asset)
    except IntegrityError as exc:
        raise ApiError(409, "conflict", "A tool with this name already exists") from exc
    return {"asset": _view(asset), "tool": {"name": tool.name, "is_decoy": True}}


@router.post("/assets/{asset_id}/deactivate")
async def deactivate_asset(
    asset_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("deception:manage"))
) -> dict[str, Any]:
    services = get_services(request)
    index = _index(services)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        asset = await tx.get(DeceptionAsset, asset_id, with_for_update=True)
        if asset is None:
            raise ApiError(404, "not_found", "Asset not found")
        asset.active = False
        if asset.kind == "decoy_tool":
            tool_name = asset.placement.removeprefix("tool registry: ")
            tool = (
                await tx.execute(select(Tool).where(Tool.name == tool_name, Tool.is_decoy.is_(True)))
            ).scalar_one_or_none()
            if tool is not None:
                await tx.delete(tool)
        await _audit(services, tx, p, f"deception.{asset.kind}.deactivate", asset)
    index.invalidate(p.tenant_id)
    return _view(asset)
