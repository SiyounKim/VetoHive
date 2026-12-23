"""Agent-facing gateway API.

* ``POST /v1/gateway/tool-calls``: request a tool call (authorize, then execute or hold); an
  ``Idempotency-Key`` header makes a retry safe (honeybee.gateway.idempotency)
* ``GET  /v1/gateway/tools``: tools this agent may call (plus decoys when deception is on)
* ``GET  /v1/gateway/approvals/{id}``: poll an approval created for this agent
* ``GET  /v1/gateway/receipt-keys``: public key for verifying receipts
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from starlette.requests import ClientDisconnect

from honeybee.api.deps import agent_scope, client_ip, get_services
from honeybee.api.errors import ApiError
from honeybee.auth.agents import AgentPrincipal
from honeybee.canonical import CanonicalizationError, parse_json_strict
from honeybee.db.models import Agent, AgentGrant, Approval, Tenant, Tool
from honeybee.domain import AgentStatus, TenantStatus
from honeybee.gateway.idempotency import HEADER as IDEMPOTENCY_HEADER
from honeybee.gateway.idempotency import IdempotencyKeyError, parse_key
from honeybee.gateway.service import GatewayService, PrincipalGoneError, ToolCallInput, approval_view
from honeybee.policy.glob import any_match
from honeybee.services import Services

router = APIRouter(prefix="/v1/gateway", tags=["gateway"])

TOOL_NAME = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"
USER_CONTEXT_HEADER = "x-honeybee-user-context"


class ToolCallBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: str = Field(max_length=128, pattern=TOOL_NAME)
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._:-]{1,128}$")
    approval_id: uuid.UUID | None = None
    justification: str | None = Field(default=None, max_length=2000)
    user_context: str | None = Field(default=None, max_length=4096)


async def read_body_limited(request: Request, max_bytes: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > max_bytes:
        raise ApiError(413, "payload_too_large", f"Request body exceeds {max_bytes} bytes")
    body = bytearray()
    try:
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > max_bytes:
                raise ApiError(413, "payload_too_large", f"Request body exceeds {max_bytes} bytes")
    except ClientDisconnect as exc:
        raise ApiError(400, "client_disconnected", "Request body was not received completely") from exc
    return bytes(body)


def user_context_token(request: Request, in_body: str | None) -> str | None:
    """The signed user token of a request: the header, or the ``user_context`` body field."""
    token = request.headers.get(USER_CONTEXT_HEADER) or in_body
    if token is not None and len(token) > 4096:
        raise ApiError(400, "invalid_user_context", "User context token too large")
    return token


def _gateway(request: Request) -> GatewayService:
    gw: GatewayService = request.app.state.gateway
    return gw


@router.post("/tool-calls", summary="Request a tool call through the security gateway")
async def tool_call(
    request: Request, principal: AgentPrincipal = Depends(agent_scope("gateway:call"))
) -> JSONResponse:
    settings = get_services(request).settings
    if "application/json" not in request.headers.get("content-type", ""):
        raise ApiError(415, "unsupported_media_type", "Content-Type must be application/json")
    raw = await read_body_limited(request, settings.max_request_bytes)
    try:
        parsed = parse_json_strict(
            raw, max_bytes=settings.max_request_bytes, max_depth=settings.max_json_depth
        )
    except CanonicalizationError as exc:
        raise ApiError(400, "invalid_json", f"Request body rejected: {exc.code}") from exc
    try:
        body = ToolCallBody.model_validate(parsed)
    except ValidationError as exc:
        details = [{"loc": [str(p) for p in e["loc"]], "type": e["type"]} for e in exc.errors()[:20]]
        raise ApiError(422, "validation_error", "Invalid tool-call request", details=details) from exc
    token = user_context_token(request, body.user_context)
    try:
        key = parse_key(request.headers.get(IDEMPOTENCY_HEADER))
    except IdempotencyKeyError as exc:
        raise ApiError(400, "invalid_idempotency_key", str(exc)) from exc
    call = ToolCallInput(
        tool=body.tool,
        arguments=body.arguments,
        session_id=body.session_id,
        user_context=token,
        approval_id=body.approval_id,
        justification=body.justification,
        idempotency_key=key,
    )
    try:
        result = await _gateway(request).call_tool(
            principal, call, source_ip=client_ip(request), request_id=str(request.state.request_id)
        )
    except PrincipalGoneError as exc:
        raise ApiError(401, "unauthorized", "Invalid agent credentials") from exc
    result.body["request_id"] = str(request.state.request_id)
    return JSONResponse(result.body, status_code=result.http_status, headers=result.headers)


def listing_blocked(agent: Agent, tenant: Tenant) -> ApiError | None:
    """Why an agent may not even see its tools: the same stops the policy engine applies to calls.

    A suspended (quarantined) agent, an agent of a suspended tenant, or any agent while the
    tenant kill switch is engaged learns nothing about the tools behind the gateway.
    """
    if tenant.kill_switch:
        return ApiError(403, "tenant_kill_switch", "Tenant-wide emergency stop is active")
    if tenant.status != TenantStatus.ACTIVE:
        return ApiError(403, f"tenant_{tenant.status}", f"Tenant is {tenant.status}")
    if agent.status != AgentStatus.ACTIVE:
        return ApiError(403, f"agent_{agent.status}", f"Agent is {agent.status}")
    return None


async def visible_tools(services: Services, principal: AgentPrincipal) -> list[Tool]:
    """Enabled tools the agent's roles or live grants cover, plus decoys when deception is on.

    Decoys are listed to every agent: a compromised agent cannot tell bait from real tools.
    Raises 403 while the agent is suspended or its tenant is stopped (see ``listing_blocked``).
    """
    now = services.clock.now()
    async with services.db.tenant_tx(principal.tenant_id) as tx:
        agent = await tx.get(Agent, principal.agent_id)
        if agent is None:  # removed while the request was in flight
            raise ApiError(401, "unauthorized", "Invalid agent credentials")
        tenant = await tx.get(Tenant, principal.tenant_id)
        assert tenant is not None
        blocked = listing_blocked(agent, tenant)
        if blocked is not None:
            raise blocked
        policy = await services.policies.active(tx, principal.tenant_id)
        tools = (
            (await tx.execute(select(Tool).where(Tool.enabled.is_(True)).order_by(Tool.name))).scalars().all()
        )
        grants = (
            (
                await tx.execute(
                    select(AgentGrant.tools).where(
                        AgentGrant.agent_id == agent.id,
                        AgentGrant.revoked_at.is_(None),
                        AgentGrant.expires_at > now,
                    )
                )
            )
            .scalars()
            .all()
        )
    patterns: list[str] = []
    for role_name in agent.roles or []:
        role = policy.document.agent_roles.get(role_name)
        if role is not None:
            for cap in role.capabilities:
                patterns.extend(cap.tools)
    for granted in grants:
        patterns.extend(granted)
    return [
        t
        for t in tools
        if any_match(patterns, t.name) or (t.is_decoy and services.settings.deception_enabled)
    ]


@router.get("/tools", summary="List tools this agent may call")
async def list_tools(
    request: Request, principal: AgentPrincipal = Depends(agent_scope("gateway:read"))
) -> dict[str, Any]:
    visible = await visible_tools(get_services(request), principal)
    return {
        "tools": [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
                "side_effect": t.side_effect,
                "requires_user_context": bool(t.required_user_permission),
                "requires_idempotency_key": t.requires_idempotency_key,
            }
            for t in visible
        ]
    }


@router.get("/approvals/{approval_id}", summary="Poll an approval request")
async def get_approval(
    approval_id: uuid.UUID, request: Request, principal: AgentPrincipal = Depends(agent_scope("gateway:call"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(principal.tenant_id) as tx:
        row = (
            await tx.execute(
                select(Approval).where(Approval.id == approval_id, Approval.agent_id == principal.agent_id)
            )
        ).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "not_found", "Approval not found")
    return approval_view(row, services.clock.now())


@router.get("/receipt-keys", summary="Public keys for verifying decision receipts")
async def receipt_keys(request: Request) -> dict[str, Any]:
    return {"keys": [get_services(request).receipts.public_jwk()]}
