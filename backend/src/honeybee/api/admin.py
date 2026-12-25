"""Administrative API (configuration): tenant, users, agents, keys, grants, tools, policies.

Every state change is authorized by RBAC permission, CSRF-protected (via ``user_principal``)
and recorded in the tamper-evident audit log in the same transaction as the change.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.agent_control import Actor, cancel_pending_approvals, set_agent_status
from honeybee.api.deps import get_services, require
from honeybee.api.errors import ApiError
from honeybee.audit import last_prune_entry
from honeybee.auth.agents import AGENT_SCOPES, DEFAULT_KEY_SCOPES, new_key_material
from honeybee.auth.credentials import CredentialError, revoke_sessions, weakened_event
from honeybee.auth.mfa import clear_factor
from honeybee.auth.passwords import hash_new_password, set_temporary_password
from honeybee.auth.rbac import ALL_ROLES
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import (
    RETENTION_BOUNDS,
    Agent,
    AgentApiKey,
    AgentGrant,
    ConnectorSecret,
    PolicyVersion,
    Tenant,
    TenantRetention,
    Tool,
    ToolCall,
    User,
)
from honeybee.detection.base import DetectionContext, RiskAssessment, Surface
from honeybee.domain import (
    AgentStatus,
    DataClassification,
    Decision,
    Severity,
    SideEffect,
)
from honeybee.events import EventContext, events_from_findings, make_event, store
from honeybee.gateway.connectors import ConnectorConfigError, public_connector_view, validate_connector
from honeybee.gateway.links import contact_points
from honeybee.gateway.provenance import validate_memory
from honeybee.gateway.service import argument_errors, policy_input
from honeybee.gateway.state import active_grants
from honeybee.gateway.toolschema import (
    ToolDefinitionError,
    check_identity_arguments,
    check_input_schema,
    check_resource_template,
    definition_hash,
    render_resource,
)
from honeybee.gateway.trusted import arguments_of, validate_facts
from honeybee.policy.document import Capability, PolicyDocument
from honeybee.policy.engine import CompiledPolicy, evaluate
from honeybee.policy.facts import (
    RiskFacts,
    SessionFacts,
    TrustedFacts,
    UserFacts,
)
from honeybee.retention import RetentionWindows
from honeybee.security.tokens import sha256_hex
from honeybee.services import Services, random_secret

router = APIRouter(prefix="/v1/admin", tags=["admin"])

SLUG = r"^[a-z0-9][a-z0-9._-]{1,62}$"
TOOL_NAME = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$"
PERMISSION = r"^[A-Za-z0-9_.:/*-]{1,128}$"
SECRET_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


async def _audit(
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


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


# ======================================================================================
# Tenant
# ======================================================================================


@router.get("/tenant")
async def get_tenant(request: Request, p: UserPrincipal = Depends(require("metrics:read"))) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        t = await tx.get(Tenant, p.tenant_id)
    assert t is not None
    return {
        "id": str(t.id),
        "slug": t.slug,
        "name": t.name,
        "status": t.status,
        "plan": t.plan,
        "kill_switch": t.kill_switch,
        "kill_switch_reason": t.kill_switch_reason,
        "kill_switch_changed_at": _iso(t.kill_switch_changed_at),
        "delegation_configured": bool(t.delegation_secret_enc),
        "mfa_required": t.mfa_required,
    }


class MfaRequirementBody(_In):
    required: bool


@router.put("/tenant/mfa")
async def set_mfa_requirement(
    body: MfaRequirementBody, request: Request, p: UserPrincipal = Depends(require("tenant:manage"))
) -> dict[str, Any]:
    """Require a second factor for every dashboard session in the tenant. Users without one can
    then only set one up. The administrator who turns this on must have one already."""
    services = get_services(request)
    if body.required and not p.mfa_verified:
        raise ApiError(409, "mfa_not_enabled", "Turn on two-factor authentication for your own account first")
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        t = await tx.get(Tenant, p.tenant_id, with_for_update=True)
        assert t is not None
        before = t.mfa_required
        t.mfa_required = body.required
        if before and not body.required:
            await weakened_event(
                tx, tenant_id=p.tenant_id, now=now, subject=p.email,
                title="Two-factor authentication no longer required",
                description="An administrator turned off the tenant's second-factor requirement.",
            )  # fmt: skip
        without = (
            await tx.execute(
                select(func.count())
                .select_from(User)
                .where(User.status == "active", User.totp_enabled_at.is_(None))
            )
        ).scalar_one()
        await _audit(services, tx, p, "tenant.mfa.update", target_type="tenant", target_id=str(p.tenant_id),
                     details={"before": before, "after": body.required})  # fmt: skip
    return {"mfa_required": body.required, "users_without_mfa": without}


class KillSwitchBody(_In):
    enabled: bool
    reason: str = Field(min_length=3, max_length=1000)


@router.post("/tenant/kill-switch")
async def kill_switch(
    body: KillSwitchBody, request: Request, p: UserPrincipal = Depends(require("tenant:kill_switch"))
) -> dict[str, Any]:
    """Emergency stop: every tool call of every agent in the tenant is denied while enabled."""
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        t = await tx.get(Tenant, p.tenant_id, with_for_update=True)
        assert t is not None
        t.kill_switch = body.enabled
        t.kill_switch_reason = body.reason
        t.kill_switch_changed_at = now
        ctx = EventContext(tenant_id=p.tenant_id, occurred_at=now, user_subject=p.email)
        await store(
            tx,
            [
                make_event(
                    ctx,
                    event_type="response_action",
                    category="policy_violation",
                    severity=Severity.HIGH if body.enabled else Severity.INFO,
                    title="Tenant kill switch " + ("ENABLED" if body.enabled else "disabled"),
                    description=body.reason,
                    action_taken="kill_switch_on" if body.enabled else "kill_switch_off",
                )
            ],
        )
        cancelled = 0
        if body.enabled:  # an emergency stop also empties the approval queue (AC-11)
            cancelled = await cancel_pending_approvals(services, tx, None, f"kill switch: {body.reason}")
        await _audit(services, tx, p, "tenant.kill_switch", target_type="tenant", target_id=str(p.tenant_id),
                     details={"enabled": body.enabled, "reason": body.reason,
                              "approvals_cancelled": cancelled})  # fmt: skip
    return {"kill_switch": body.enabled, "approvals_cancelled": cancelled}


@router.post("/tenant/delegation-secret")
async def rotate_delegation_secret(
    request: Request, p: UserPrincipal = Depends(require("tenant:manage"))
) -> dict[str, Any]:
    """Create or rotate the HS256 secret the customer backend uses to sign user-context tokens.

    The secret is returned exactly once. Tokens signed with the previous secret stop working.
    """
    services = get_services(request)
    secret = random_secret(32)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        t = await tx.get(Tenant, p.tenant_id, with_for_update=True)
        assert t is not None
        t.delegation_secret_enc = services.keyring.encrypt(
            secret, context=services.delegation_secret_context(p.tenant_id)
        )
        fingerprint = sha256_hex(secret)[:12]
        await _audit(services, tx, p, "tenant.delegation_secret.rotate", target_type="tenant",
                     target_id=str(p.tenant_id), details={"fingerprint": fingerprint})  # fmt: skip
    return {"secret": secret, "algorithm": "HS256", "audience": "honeybee", "max_lifetime_seconds": 900}


# ======================================================================================
# Data retention (RR-36)
# ======================================================================================


def _days(name: str) -> Any:
    _, low, high = RETENTION_BOUNDS[name]
    return Field(ge=low, le=high)


class RetentionBody(_In):
    decisions_days: int = _days("decisions")
    events_days: int = _days("events")
    incidents_days: int = _days("incidents")
    llm_requests_days: int = _days("llm_requests")
    usage_days: int = _days("usage")
    audit_days: int = _days("audit")
    sign_ins_days: int = _days("sign_ins")


async def _retention_view(tx: AsyncSession, tenant_id: uuid.UUID) -> dict[str, Any]:
    row = await tx.get(TenantRetention, tenant_id)
    last = await last_prune_entry(tx, tenant_id)
    return {
        "windows": RetentionWindows.of(row).as_dict(),
        "defaults": RetentionWindows.defaults().as_dict(),
        "bounds": {f"{n}_days": {"min": low, "max": high} for n, (_, low, high) in RETENTION_BOUNDS.items()},
        "customized": row is not None,
        "updated_by": row.updated_by if row else None,
        "updated_at": _iso(row.updated_at) if row else None,
        "last_pruned": None
        if last is None
        else {
            "at": _iso(last.occurred_at),
            "audit_seq": last.seq,
            "deleted": last.details.get("deleted", {}),
        },
    }


@router.get("/retention")
async def get_retention(
    request: Request, p: UserPrincipal = Depends(require("audit:read"))
) -> dict[str, Any]:
    """How long this tenant's records are kept, and what the last pruning run deleted."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        return await _retention_view(tx, p.tenant_id)


@router.put("/retention")
async def set_retention(
    body: RetentionBody, request: Request, p: UserPrincipal = Depends(require("tenant:manage"))
) -> dict[str, Any]:
    """Set how many days each kind of record is kept. ``honeybee prune`` deletes older ones.

    Every window has a minimum (``bounds``), so recent evidence cannot be cut short. The change
    is audited with the old and new windows.
    """
    services = get_services(request)
    now = services.clock.now()
    after = body.model_dump()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        await tx.get(Tenant, p.tenant_id, with_for_update=True)  # serializes concurrent changes
        row = await tx.get(TenantRetention, p.tenant_id)
        before = RetentionWindows.of(row).as_dict()
        if row is None:
            tx.add(TenantRetention(tenant_id=p.tenant_id, updated_by=p.actor_id, updated_at=now, **after))
        else:
            for name, days in after.items():
                setattr(row, name, days)
            row.updated_by, row.updated_at = p.actor_id, now
        await tx.flush()
        shortened = sorted(name for name, days in after.items() if days < before[name])
        await _audit(services, tx, p, "tenant.retention.update", target_type="tenant",
                     target_id=str(p.tenant_id),
                     details={"before": before, "after": after, "shortened": shortened})  # fmt: skip
        return await _retention_view(tx, p.tenant_id)


# ======================================================================================
# Users
# ======================================================================================


def _user_view(u: User, now: datetime) -> dict[str, Any]:
    return {
        "id": str(u.id),
        "email": u.email,
        "display_name": u.display_name,
        "roles": list(u.roles),
        "status": u.status,
        "external_subject": u.external_subject,
        "last_login_at": _iso(u.last_login_at),
        # A lockout ends by itself; locked_until is only cleared at the next successful sign-in.
        "locked": u.locked_until is not None and u.locked_until > now,
        # Someone else chose the password, and it stops working at password_expires_at.
        "password_change_required": u.password_change_required,
        "password_expires_at": _iso(u.password_expires_at),
        "mfa_enabled": u.totp_enabled_at is not None,
        "created_at": _iso(u.created_at),
    }


class UserCreate(_In):
    email: str = Field(min_length=3, max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    display_name: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=12, max_length=1024)
    roles: list[str] = Field(min_length=1, max_length=10)
    external_subject: str | None = Field(default=None, max_length=256)


class UserUpdate(_In):
    display_name: str | None = Field(default=None, min_length=1, max_length=200)
    roles: list[str] | None = Field(default=None, min_length=1, max_length=10)
    status: Literal["active", "disabled"] | None = None
    external_subject: str | None = Field(default=None, max_length=256)


class PasswordResetBody(_In):
    password: str = Field(min_length=12, max_length=1024)


async def _temporary_hash(password: str, email: str, display_name: str) -> str:
    try:
        return await hash_new_password(password, context=(email, display_name))
    except CredentialError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from exc


def _check_roles(roles: list[str]) -> list[str]:
    unknown = sorted(set(roles) - ALL_ROLES)
    if unknown:
        raise ApiError(422, "unknown_role", f"Unknown roles: {', '.join(unknown)}")
    return sorted(set(roles))


@router.get("/users")
async def list_users(request: Request, p: UserPrincipal = Depends(require("users:manage"))) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        users = (await tx.execute(select(User).order_by(User.email))).scalars().all()
    now = services.clock.now()
    return {"users": [_user_view(u, now) for u in users]}


@router.post("/users", status_code=201)
async def create_user(
    body: UserCreate, request: Request, p: UserPrincipal = Depends(require("users:manage"))
) -> dict[str, Any]:
    """The password is temporary: the user has to choose their own at the first sign-in, within
    ``HONEYBEE_TEMPORARY_PASSWORD_HOURS``."""
    services = get_services(request)
    roles = _check_roles(body.roles)
    password_hash = await _temporary_hash(body.password, body.email, body.display_name)
    valid_for = timedelta(hours=services.settings.temporary_password_hours)
    user = User(
        id=uuid.uuid4(),
        tenant_id=p.tenant_id,
        email=body.email.strip().lower(),
        display_name=body.display_name,
        password_hash=password_hash,
        password_change_required=True,
        password_expires_at=services.clock.now() + valid_for,
        roles=roles,
        external_subject=body.external_subject,
    )
    try:
        async with services.db.tenant_tx(p.tenant_id) as tx:
            tx.add(user)
            await tx.flush()
            await _audit(services, tx, p, "user.create", target_type="user", target_id=str(user.id),
                         details={"email": user.email, "roles": roles,
                                  "external_subject": user.external_subject})  # fmt: skip
    except IntegrityError as exc:
        raise ApiError(409, "conflict", "A user with this email already exists") from exc
    return _user_view(user, services.clock.now())


@router.patch("/users/{user_id}")
async def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    request: Request,
    p: UserPrincipal = Depends(require("users:manage")),
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        user = await tx.get(User, user_id, with_for_update=True)
        if user is None:
            raise ApiError(404, "not_found", "User not found")
        changes: dict[str, Any] = {}
        if body.roles is not None:
            roles = _check_roles(body.roles)
            if user.id == p.user_id and "admin" not in roles:
                raise ApiError(409, "self_lockout", "You cannot remove your own admin role")
            changes["roles"] = (list(user.roles), roles)
            user.roles = roles
        if body.status is not None:
            if user.id == p.user_id and body.status != "active":
                raise ApiError(409, "self_lockout", "You cannot disable your own account")
            changes["status"] = (user.status, body.status)
            user.status = body.status
        if body.display_name is not None:
            user.display_name = body.display_name
        if body.external_subject is not None:  # it decides which approvals are this person's own requests
            changes["external_subject"] = (user.external_subject, body.external_subject)
            user.external_subject = body.external_subject
        await _audit(
            services, tx, p, "user.update", target_type="user", target_id=str(user.id), details=changes
        )
    return _user_view(user, services.clock.now())


@router.post("/users/{user_id}/password/reset")
async def reset_user_password(
    user_id: uuid.UUID,
    body: PasswordResetBody,
    request: Request,
    p: UserPrincipal = Depends(require("users:manage")),
) -> dict[str, Any]:
    """Give another user a temporary password (a forgotten one), end their sessions and lift a
    lockout. They have to choose their own at the next sign-in. A second factor stays on."""
    services = get_services(request)
    if user_id == p.user_id:
        raise ApiError(409, "self_reset", "Change your own password from your account")
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        user = await tx.get(User, user_id, with_for_update=True)
        if user is None:
            raise ApiError(404, "not_found", "User not found")
        password_hash = await _temporary_hash(body.password, user.email, user.display_name)
        revoked = await set_temporary_password(
            tx, user, password_hash, now=now, hours=services.settings.temporary_password_hours,
            title="Password reset by an administrator",
            description=f"{p.email} set a temporary password for this user.",
        )  # fmt: skip
        expires_at = _iso(user.password_expires_at)
        await _audit(services, tx, p, "user.password.reset", target_type="user", target_id=str(user.id),
                     details={"expires_at": expires_at, "sessions_revoked": revoked})  # fmt: skip
    return _user_view(user, now)


@router.post("/users/{user_id}/mfa/reset")
async def reset_user_mfa(
    user_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("users:manage"))
) -> dict[str, Any]:
    """Remove another user's second factor (a lost device) and end their sessions. They sign in
    with their password next time and, if the tenant requires it, set up a new factor."""
    services = get_services(request)
    if user_id == p.user_id:
        raise ApiError(409, "self_reset", "Turn off your own two-factor authentication from your account")
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        user = await tx.get(User, user_id, with_for_update=True)
        if user is None:
            raise ApiError(404, "not_found", "User not found")
        if user.totp_secret_enc is None:
            raise ApiError(409, "mfa_not_enabled", "This user has no second factor")
        was_enabled = user.totp_enabled_at is not None
        clear_factor(user)
        revoked = await revoke_sessions(tx, user.id, now=now)
        if was_enabled:
            await weakened_event(
                tx, tenant_id=p.tenant_id, now=now, subject=user.email,
                title="Two-factor authentication reset by an administrator",
                description=f"{p.email} removed this user's second factor.",
            )  # fmt: skip
        await _audit(services, tx, p, "user.mfa.reset", target_type="user", target_id=str(user.id),
                     details={"was_enabled": was_enabled, "sessions_revoked": revoked})  # fmt: skip
    return _user_view(user, now)


# ======================================================================================
# Agents, keys, grants
# ======================================================================================


def _agent_view(a: Agent) -> dict[str, Any]:
    return {
        "id": str(a.id),
        "slug": a.slug,
        "name": a.name,
        "description": a.description,
        "environment": a.environment,
        "status": a.status,
        "status_reason": a.status_reason,
        "status_changed_at": _iso(a.status_changed_at),
        "roles": list(a.roles or []),
        "restricted_mode": a.restricted_mode,
        "requires_user_context": a.requires_user_context,
        "rate_limit_per_minute": a.rate_limit_per_minute,
        "daily_token_budget": a.daily_token_budget,
        "labels": a.labels or {},
        "created_at": _iso(a.created_at),
    }


class AgentCreate(_In):
    slug: str = Field(pattern=SLUG)
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    environment: Literal["production", "staging", "development"] = "production"
    roles: list[str] = Field(default_factory=list, max_length=20)
    restricted_mode: bool = False
    requires_user_context: bool = False
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=100_000)
    # LLM proxy tokens per UTC day; None = the policy's llm.agent_daily_token_budget.
    daily_token_budget: int | None = Field(default=None, ge=1, le=2_000_000_000)
    labels: dict[str, str] = Field(default_factory=dict, max_length=20)


class AgentUpdate(_In):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    environment: Literal["production", "staging", "development"] | None = None
    roles: list[str] | None = Field(default=None, max_length=20)
    restricted_mode: bool | None = None
    requires_user_context: bool | None = None
    rate_limit_per_minute: int | None = Field(default=None, ge=1, le=100_000)
    daily_token_budget: int | None = Field(default=None, ge=1, le=2_000_000_000)
    labels: dict[str, str] | None = Field(default=None, max_length=20)


# Fields where an explicit null means "use the default" rather than "leave unchanged".
_NULLABLE_AGENT_FIELDS = frozenset({"rate_limit_per_minute", "daily_token_budget"})


async def _agent_or_404(tx: AsyncSession, agent_id: uuid.UUID, *, lock: bool = False) -> Agent:
    agent = await tx.get(Agent, agent_id, with_for_update=lock)
    if agent is None:
        raise ApiError(404, "not_found", "Agent not found")
    return agent


@router.get("/agents")
async def list_agents(request: Request, p: UserPrincipal = Depends(require("agents:read"))) -> dict[str, Any]:
    services = get_services(request)
    since = services.clock.now() - timedelta(hours=24)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        agents = (await tx.execute(select(Agent).order_by(Agent.slug))).scalars().all()
        stats = (
            await tx.execute(
                select(
                    ToolCall.agent_id,
                    func.count(),
                    func.count().filter(ToolCall.decision == "deny"),
                    func.count().filter(ToolCall.decision == "require_approval"),
                    func.max(ToolCall.created_at),
                )
                .where(ToolCall.created_at > since)
                .group_by(ToolCall.agent_id)
            )
        ).all()
    by_agent = {row[0]: row for row in stats}
    out = []
    for a in agents:
        s = by_agent.get(a.id)
        out.append(
            _agent_view(a)
            | {
                "calls_24h": int(s[1]) if s else 0,
                "denied_24h": int(s[2]) if s else 0,
                "approvals_24h": int(s[3]) if s else 0,
                "last_activity_at": _iso(s[4]) if s else None,
            }
        )
    return {"agents": out}


@router.post("/agents", status_code=201)
async def create_agent(
    body: AgentCreate, request: Request, p: UserPrincipal = Depends(require("agents:write"))
) -> dict[str, Any]:
    services = get_services(request)
    agent = Agent(
        id=uuid.uuid4(),
        tenant_id=p.tenant_id,
        slug=body.slug,
        name=body.name,
        description=body.description,
        environment=body.environment,
        roles=sorted(set(body.roles)),
        restricted_mode=body.restricted_mode,
        requires_user_context=body.requires_user_context,
        rate_limit_per_minute=body.rate_limit_per_minute,
        daily_token_budget=body.daily_token_budget,
        labels=body.labels,
        owner_user_id=p.user_id,
        status="active",
    )
    try:
        async with services.db.tenant_tx(p.tenant_id) as tx:
            tx.add(agent)
            await tx.flush()
            await _audit(services, tx, p, "agent.create", target_type="agent", target_id=str(agent.id),
                         details={"slug": agent.slug, "roles": agent.roles})  # fmt: skip
    except IntegrityError as exc:
        raise ApiError(409, "conflict", "An agent with this slug already exists") from exc
    return _agent_view(agent)


@router.get("/agents/{agent_id}")
async def get_agent(
    agent_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("agents:read"))
) -> dict[str, Any]:
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        agent = await _agent_or_404(tx, agent_id)
        keys = (
            (
                await tx.execute(
                    select(AgentApiKey)
                    .where(AgentApiKey.agent_id == agent_id)
                    .order_by(AgentApiKey.created_at)
                )
            )
            .scalars()
            .all()
        )
        grants = (
            (
                await tx.execute(
                    select(AgentGrant)
                    .where(AgentGrant.agent_id == agent_id)
                    .order_by(AgentGrant.created_at.desc())
                )
            )
            .scalars()
            .all()
        )
    return _agent_view(agent) | {
        "keys": [_key_view(k, now) for k in keys],
        "grants": [_grant_view(g, now) for g in grants],
    }


@router.patch("/agents/{agent_id}")
async def update_agent(
    agent_id: uuid.UUID,
    body: AgentUpdate,
    request: Request,
    p: UserPrincipal = Depends(require("agents:write")),
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        agent = await _agent_or_404(tx, agent_id, lock=True)
        changes: dict[str, Any] = {}
        for field_name in body.model_fields_set:
            value = getattr(body, field_name)
            if field_name == "roles" and value is not None:
                value = sorted(set(value))
            if value is None and field_name not in _NULLABLE_AGENT_FIELDS:
                continue
            changes[field_name] = {"from": getattr(agent, field_name), "to": value}
            setattr(agent, field_name, value)
        await _audit(
            services, tx, p, "agent.update", target_type="agent", target_id=str(agent.id), details=changes
        )
    return _agent_view(agent)


class StatusChange(_In):
    reason: str = Field(min_length=3, max_length=1000)


def _actor(p: UserPrincipal) -> Actor:
    return Actor("user", p.actor_id, user_subject=p.email, user_id=p.user_id)


async def _set_status(
    services: Services, p: UserPrincipal, agent_id: uuid.UUID, status: AgentStatus, reason: str
) -> Agent:
    async with services.db.tenant_tx(p.tenant_id) as tx:
        agent = await _agent_or_404(tx, agent_id, lock=True)
        await set_agent_status(services, tx, p.tenant_id, agent, status, reason, _actor(p))
    return agent


@router.post("/agents/{agent_id}/suspend")
async def suspend_agent(
    agent_id: uuid.UUID,
    body: StatusChange,
    request: Request,
    p: UserPrincipal = Depends(require("agents:suspend")),
) -> dict[str, Any]:
    return _agent_view(
        await _set_status(get_services(request), p, agent_id, AgentStatus.SUSPENDED, body.reason)
    )


@router.post("/agents/{agent_id}/reactivate")
async def reactivate_agent(
    agent_id: uuid.UUID,
    body: StatusChange,
    request: Request,
    p: UserPrincipal = Depends(require("agents:reactivate")),
) -> dict[str, Any]:
    return _agent_view(await _set_status(get_services(request), p, agent_id, AgentStatus.ACTIVE, body.reason))


def _key_view(k: AgentApiKey, now: datetime) -> dict[str, Any]:
    state = "active"
    if k.revoked_at is not None:
        state = "revoked"
    elif k.expires_at is not None and k.expires_at <= now:
        state = "expired"
    return {
        "key_id": k.key_id,
        "name": k.name,
        "scopes": list(k.scopes or []),
        "state": state,
        "created_at": _iso(k.created_at),
        "expires_at": _iso(k.expires_at),
        "last_used_at": _iso(k.last_used_at),
        "revoked_at": _iso(k.revoked_at),
    }


class KeyCreate(_In):
    name: str = Field(default="", max_length=200)
    expires_in_days: int | None = Field(default=90, ge=1, le=730)
    scopes: list[str] | None = None


@router.post("/agents/{agent_id}/keys", status_code=201)
async def create_key(
    agent_id: uuid.UUID, body: KeyCreate, request: Request, p: UserPrincipal = Depends(require("keys:write"))
) -> dict[str, Any]:
    services = get_services(request)
    scopes = sorted(set(DEFAULT_KEY_SCOPES if body.scopes is None else body.scopes))
    if not scopes:
        raise ApiError(422, "scopes_required", "A key needs at least one scope")
    if not set(scopes) <= AGENT_SCOPES:
        raise ApiError(422, "unknown_scope", f"Scopes must be a subset of {sorted(AGENT_SCOPES)}")
    now = services.clock.now()
    full, key_id, secret_hash = new_key_material(services.api_key_pepper)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        await _agent_or_404(tx, agent_id)
        key = AgentApiKey(
            id=uuid.uuid4(),
            tenant_id=p.tenant_id,
            agent_id=agent_id,
            key_id=key_id,
            secret_hash=secret_hash,
            name=body.name,
            scopes=scopes,
            created_at=now,
            created_by=p.actor_id,
            expires_at=now + timedelta(days=body.expires_in_days) if body.expires_in_days else None,
        )
        tx.add(key)
        await tx.flush()
        await _audit(services, tx, p, "agent_key.create", target_type="agent", target_id=str(agent_id),
                     details={"key_id": key_id, "scopes": scopes})  # fmt: skip
    return _key_view(key, now) | {
        "api_key": full,
        "notice": "Store this key now; it will not be shown again.",
    }


@router.post("/agents/{agent_id}/keys/{key_id}/revoke")
async def revoke_key(
    agent_id: uuid.UUID, key_id: str, request: Request, p: UserPrincipal = Depends(require("keys:revoke"))
) -> dict[str, Any]:
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        key = (
            await tx.execute(
                select(AgentApiKey)
                .where(AgentApiKey.agent_id == agent_id, AgentApiKey.key_id == key_id)
                .with_for_update()
            )
        ).scalar_one_or_none()
        if key is None:
            raise ApiError(404, "not_found", "Key not found")
        if key.revoked_at is None:
            key.revoked_at = now
            key.revoked_by = p.actor_id
        await _audit(services, tx, p, "agent_key.revoke", target_type="agent", target_id=str(agent_id),
                     details={"key_id": key_id})  # fmt: skip
    return _key_view(key, now)


def _grant_view(g: AgentGrant, now: datetime) -> dict[str, Any]:
    state = "active"
    if g.revoked_at is not None:
        state = "revoked"
    elif g.expires_at <= now:
        state = "expired"
    return {
        "id": str(g.id),
        "agent_id": str(g.agent_id),
        "tools": list(g.tools),
        "resources": list(g.resources),
        "reason": g.reason,
        "granted_by": g.granted_by,
        "state": state,
        "created_at": _iso(g.created_at),
        "expires_at": _iso(g.expires_at),
        "revoked_at": _iso(g.revoked_at),
    }


class GrantCreate(_In):
    tools: list[str] = Field(min_length=1, max_length=64)
    resources: list[str] = Field(default_factory=lambda: ["*"], max_length=64)
    duration_minutes: int = Field(ge=1, le=60 * 24 * 90)
    reason: str = Field(min_length=3, max_length=1000)


@router.post("/agents/{agent_id}/grants", status_code=201)
async def create_grant(
    agent_id: uuid.UUID,
    body: GrantCreate,
    request: Request,
    p: UserPrincipal = Depends(require("grants:write")),
) -> dict[str, Any]:
    """Just-in-time, time-limited capability for one agent."""
    services = get_services(request)
    now = services.clock.now()
    try:
        Capability(tools=body.tools, resources=body.resources)  # same pattern rules as policies
    except ValidationError as exc:
        raise ApiError(422, "invalid_pattern", "Invalid tool or resource pattern") from exc
    async with services.db.tenant_tx(p.tenant_id) as tx:
        await _agent_or_404(tx, agent_id)
        policy = await services.policies.active(tx, p.tenant_id)
        max_minutes = policy.document.settings.max_grant_duration_hours * 60
        if body.duration_minutes > max_minutes:
            raise ApiError(422, "grant_too_long", f"Grants may last at most {max_minutes} minutes")
        grant = AgentGrant(
            id=uuid.uuid4(),
            tenant_id=p.tenant_id,
            agent_id=agent_id,
            tools=body.tools,
            resources=body.resources,
            reason=body.reason,
            granted_by=p.actor_id,
            created_at=now,
            expires_at=now + timedelta(minutes=body.duration_minutes),
        )
        tx.add(grant)
        await tx.flush()
        await _audit(services, tx, p, "grant.create", target_type="agent", target_id=str(agent_id),
                     details=_grant_view(grant, now))  # fmt: skip
    return _grant_view(grant, now)


@router.post("/grants/{grant_id}/revoke")
async def revoke_grant(
    grant_id: uuid.UUID,
    body: StatusChange,
    request: Request,
    p: UserPrincipal = Depends(require("grants:revoke")),
) -> dict[str, Any]:
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        grant = await tx.get(AgentGrant, grant_id, with_for_update=True)
        if grant is None:
            raise ApiError(404, "not_found", "Grant not found")
        if grant.revoked_at is None:
            grant.revoked_at = now
            grant.revoked_by = p.actor_id
            grant.revoke_reason = body.reason
        await _audit(services, tx, p, "grant.revoke", target_type="grant", target_id=str(grant_id),
                     details={"reason": body.reason})  # fmt: skip
    return _grant_view(grant, now)


# ======================================================================================
# Tools and connector secrets
# ======================================================================================


def _tool_view(t: Tool) -> dict[str, Any]:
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
        "updated_at": _iso(t.updated_at),
    }


class ToolBody(_In):
    name: str = Field(max_length=128, pattern=TOOL_NAME)
    description: str = Field(default="", max_length=4000)
    input_schema: dict[str, Any] = Field(default_factory=lambda: {"type": "object", "properties": {}})
    side_effect: SideEffect
    data_classification: DataClassification = DataClassification.CONFIDENTIAL
    egress: bool = False
    ingests_untrusted: bool = False
    category: str = Field(default="general", max_length=32, pattern=r"^[a-z_]{1,32}$")
    required_user_permission: str | None = Field(default=None, max_length=128, pattern=PERMISSION)
    resource_template: str | None = Field(default=None, max_length=256)
    execution_mode: Literal["execute", "authorize_only"] = "execute"
    connector: dict[str, Any] = Field(default_factory=dict)
    egress_allowed_domains: list[str] = Field(default_factory=list, max_length=100)
    requires_idempotency_key: bool = False
    duplicate_protection: bool = True
    identity_arguments: list[str] = Field(default_factory=list, max_length=20)
    facts: dict[str, Any] = Field(default_factory=dict)  # honeybee.gateway.trusted
    privileged: bool = False
    memory: dict[str, Any] = Field(default_factory=dict)  # honeybee.gateway.provenance
    enabled: bool = True
    is_decoy: bool = False
    acknowledge_description_findings: bool = False


class ToolPatch(_In):
    description: str | None = Field(default=None, max_length=4000)
    input_schema: dict[str, Any] | None = None
    side_effect: SideEffect | None = None
    data_classification: DataClassification | None = None
    egress: bool | None = None
    ingests_untrusted: bool | None = None
    category: str | None = Field(default=None, max_length=32, pattern=r"^[a-z_]{1,32}$")
    required_user_permission: str | None = Field(default=None, max_length=128, pattern=PERMISSION)
    resource_template: str | None = Field(default=None, max_length=256)
    execution_mode: Literal["execute", "authorize_only"] | None = None
    connector: dict[str, Any] | None = None
    egress_allowed_domains: list[str] | None = Field(default=None, max_length=100)
    requires_idempotency_key: bool | None = None
    duplicate_protection: bool | None = None
    identity_arguments: list[str] | None = Field(default=None, max_length=20)
    facts: dict[str, Any] | None = None
    privileged: bool | None = None
    memory: dict[str, Any] | None = None
    enabled: bool | None = None
    acknowledge_description_findings: bool = False


# In a change, an explicit null means "none" for these fields. For any other it is a mistake.
_NULLABLE_TOOL_FIELDS = frozenset({"required_user_permission", "resource_template"})
_OBJECT_TOOL_FIELDS = frozenset({"connector", "facts", "memory"})


def _check_tool_definition(services: Services, defn: dict[str, Any]) -> None:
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


async def _scan_description(services: Services, defn: dict[str, Any]) -> RiskAssessment:
    """Tool poisoning check (design review W14): descriptions are shown to models via tools/list."""
    text = {"description": defn.get("description", ""), "schema": defn.get("input_schema", {})}
    ctx = DetectionContext(surface=Surface.TOOL_DESCRIPTION)
    risk = await services.detection.scan_full_async(text, ctx)
    services.metrics.count_detector_failures(risk.failed_detectors)
    return risk


def _needs_review(risk: RiskAssessment) -> bool:
    """Possible tool poisoning, or a description that a detector could not look at: the tool stays
    disabled until a person has read it."""
    return risk.level >= Severity.MEDIUM or bool(risk.detector_errors)


@router.get("/tools")
async def list_tools(request: Request, p: UserPrincipal = Depends(require("tools:read"))) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        tools = (await tx.execute(select(Tool).order_by(Tool.name))).scalars().all()
    return {"tools": [_tool_view(t) for t in tools]}


@router.get("/tools/{name}")
async def get_tool(
    name: str, request: Request, p: UserPrincipal = Depends(require("tools:read"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        tool = (await tx.execute(select(Tool).where(Tool.name == name))).scalar_one_or_none()
    if tool is None:
        raise ApiError(404, "not_found", "Tool not found")
    return _tool_view(tool)


async def _store_tool_events(
    services: Services, tx: AsyncSession, p: UserPrincipal, tool_name: str, risk: RiskAssessment
) -> None:
    ctx = EventContext(tenant_id=p.tenant_id, occurred_at=services.clock.now(), user_subject=p.email,
                       extra={"tool": tool_name})  # fmt: skip
    await store(tx, events_from_findings(ctx, risk.findings, surface="tool_description"))


@router.post("/tools", status_code=201)
async def create_tool(
    body: ToolBody, request: Request, p: UserPrincipal = Depends(require("tools:write"))
) -> dict[str, Any]:
    services = get_services(request)
    defn = body.model_dump(mode="json", exclude={"acknowledge_description_findings", "enabled", "is_decoy"})
    _check_tool_definition(services, defn)
    risk = await _scan_description(services, defn)
    enabled = body.enabled and (not _needs_review(risk) or body.acknowledge_description_findings)
    tool = Tool(
        id=uuid.uuid4(),
        tenant_id=p.tenant_id,
        **defn,
        enabled=enabled,
        is_decoy=body.is_decoy,
        definition_hash=definition_hash(defn),
        description_findings=risk.summary(),
    )
    try:
        async with services.db.tenant_tx(p.tenant_id) as tx:
            tx.add(tool)
            await tx.flush()
            await _store_tool_events(services, tx, p, tool.name, risk)
            await _audit(services, tx, p, "tool.create", target_type="tool", target_id=tool.name,
                         details={"definition_hash": tool.definition_hash, "enabled": enabled,
                                  "description_risk": risk.level.value})  # fmt: skip
    except IntegrityError as exc:
        raise ApiError(409, "conflict", "A tool with this name already exists") from exc
    return _tool_view(tool)


@router.patch("/tools/{name}")
async def update_tool(
    name: str, body: ToolPatch, request: Request, p: UserPrincipal = Depends(require("tools:write"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        tool = (
            # Not a full lock: calls of this tool refer to it, and the scan below may take seconds.
            await tx.execute(select(Tool).where(Tool.name == name).with_for_update(key_share=True))
        ).scalar_one_or_none()
        if tool is None:
            raise ApiError(404, "not_found", "Tool not found")
        current = {
            k: getattr(tool, k)
            for k in (
                "name", "description", "input_schema", "side_effect", "data_classification", "egress",
                "ingests_untrusted", "category", "required_user_permission", "resource_template",
                "execution_mode", "connector", "egress_allowed_domains", "requires_idempotency_key",
                "duplicate_protection", "identity_arguments", "facts", "privileged", "memory",
            )
        }  # fmt: skip
        updates = body.model_dump(
            mode="json", exclude_unset=True, exclude={"acknowledge_description_findings"}
        )
        enabled = updates.pop("enabled", None)
        for field_name in [k for k, v in updates.items() if v is None and k not in _NULLABLE_TOOL_FIELDS]:
            if field_name not in _OBJECT_TOOL_FIELDS:
                raise ApiError(422, "invalid_tool_definition", f"{field_name} cannot be null")
            updates[field_name] = {}
        defn = current | updates
        if updates or enabled:  # not to switch it off: that has to work for every tool, whatever its age
            _check_tool_definition(services, defn)
        risk = await _scan_description(services, defn)
        new_hash = definition_hash(defn)
        for k, v in updates.items():
            setattr(tool, k, v)
        if new_hash != tool.definition_hash:
            tool.version += 1
            tool.definition_hash = new_hash  # pending approvals for the old definition no longer match
        tool.description_findings = risk.summary()
        tool.updated_at = services.clock.now()
        if enabled is not None:
            tool.enabled = enabled
        if _needs_review(risk) and not body.acknowledge_description_findings:
            tool.enabled = False
        await _store_tool_events(services, tx, p, tool.name, risk)
        await _audit(services, tx, p, "tool.update", target_type="tool", target_id=tool.name,
                     details={"changed": sorted(updates), "definition_hash": tool.definition_hash,
                              "enabled": tool.enabled})  # fmt: skip
    return _tool_view(tool)


class SecretBody(_In):
    value: str = Field(min_length=8, max_length=8192)


@router.get("/connector-secrets")
async def list_secrets(request: Request, p: UserPrincipal = Depends(require("tools:read"))) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(select(ConnectorSecret).order_by(ConnectorSecret.name))).scalars().all()
    return {
        "secrets": [
            {
                "name": r.name,
                "fingerprint": r.hint,
                "created_at": _iso(r.created_at),
                "rotated_at": _iso(r.rotated_at),
            }
            for r in rows
        ]
    }


@router.put("/connector-secrets/{name}")
async def put_secret(
    name: str, body: SecretBody, request: Request, p: UserPrincipal = Depends(require("tools:write"))
) -> dict[str, Any]:
    """Create or rotate a connector credential. It is never returned by any API."""
    if not SECRET_NAME.fullmatch(name):
        raise ApiError(422, "invalid_name", "Secret names use a-z, 0-9, '_', '.', '-'")
    services = get_services(request)
    now = services.clock.now()
    enc = services.keyring.encrypt(body.value, context=f"tenant:{p.tenant_id}:connector-secret:{name}")
    fingerprint = sha256_hex(body.value)[:12]
    async with services.db.tenant_tx(p.tenant_id) as tx:
        row = (
            await tx.execute(select(ConnectorSecret).where(ConnectorSecret.name == name).with_for_update())
        ).scalar_one_or_none()
        if row is None:
            tx.add(ConnectorSecret(id=uuid.uuid4(), tenant_id=p.tenant_id, name=name, secret_enc=enc,
                                   hint=fingerprint, created_by=p.actor_id, created_at=now))  # fmt: skip
            action = "connector_secret.create"
        else:
            row.secret_enc, row.hint, row.rotated_at = enc, fingerprint, now
            action = "connector_secret.rotate"
        await _audit(services, tx, p, action, target_type="connector_secret", target_id=name,
                     details={"fingerprint": fingerprint})  # fmt: skip
    return {"name": name, "fingerprint": fingerprint}


# ======================================================================================
# Policies
# ======================================================================================


def _policy_view(v: PolicyVersion, *, document: bool = False) -> dict[str, Any]:
    out = {
        "version": v.version,
        "status": v.status,
        "document_hash": v.document_hash,
        "comment": v.comment,
        "created_by": v.created_by,
        "created_at": _iso(v.created_at),
        "activated_by": v.activated_by,
        "activated_at": _iso(v.activated_at),
    }
    if document:
        out["document"] = v.document
    return out


class PolicyCreate(_In):
    document: dict[str, Any]
    comment: str = Field(default="", max_length=2000)


def _parse_policy(document: dict[str, Any]) -> PolicyDocument:
    try:
        return PolicyDocument.model_validate(document)
    except ValidationError as exc:
        details = [
            {"loc": [str(x) for x in e["loc"]][:8], "type": e["type"], "message": str(e.get("msg", ""))[:300]}
            for e in exc.errors()[:30]
        ]
        raise ApiError(422, "invalid_policy", "Policy document is invalid", details=details) from exc


@router.get("/policies")
async def list_policies(
    request: Request, p: UserPrincipal = Depends(require("policies:read"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (
            (await tx.execute(select(PolicyVersion).order_by(PolicyVersion.version.desc()))).scalars().all()
        )
    return {"versions": [_policy_view(v) for v in rows]}


@router.get("/policies/{version}")
async def get_policy(
    version: int, request: Request, p: UserPrincipal = Depends(require("policies:read"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        row = (
            await tx.execute(select(PolicyVersion).where(PolicyVersion.version == version))
        ).scalar_one_or_none()
    if row is None:
        raise ApiError(404, "not_found", "Policy version not found")
    return _policy_view(row, document=True)


@router.post("/policies", status_code=201)
async def create_policy(
    body: PolicyCreate, request: Request, p: UserPrincipal = Depends(require("policies:write"))
) -> dict[str, Any]:
    services = get_services(request)
    doc = _parse_policy(body.document)
    async with services.db.tenant_tx(p.tenant_id) as tx:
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
            comment=body.comment,
            created_by=p.actor_id,
        )
        tx.add(row)
        await tx.flush()
        await _audit(services, tx, p, "policy.create", target_type="policy", target_id=str(row.version),
                     details={"document_hash": row.document_hash})  # fmt: skip
    return _policy_view(row)


@router.post("/policies/{version}/activate")
async def activate_policy(
    version: int, request: Request, p: UserPrincipal = Depends(require("policies:activate"))
) -> dict[str, Any]:
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(select(PolicyVersion).with_for_update())).scalars().all()
        target = next((r for r in rows if r.version == version), None)
        if target is None:
            raise ApiError(404, "not_found", "Policy version not found")
        _parse_policy(target.document)  # re-validate before it can govern decisions
        previous = None
        for r in rows:
            if r.status == "active" and r.version != version:
                r.status = "archived"
                previous = r.version
        await tx.flush()
        target.status = "active"
        target.activated_by = p.actor_id
        target.activated_at = now
        await _audit(services, tx, p, "policy.activate", target_type="policy", target_id=str(version),
                     details={"previous": previous, "document_hash": target.document_hash})  # fmt: skip
    return _policy_view(target)


class SimulateBody(_In):
    document: dict[str, Any] | None = None
    version: int | None = None
    agent_id: uuid.UUID
    tool: str = Field(max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    resource: str | None = Field(default=None, max_length=512)
    user_subject: str | None = Field(default=None, max_length=256)
    user_roles: list[str] = Field(default_factory=list, max_length=20)
    session_labels: list[str] = Field(default_factory=list, max_length=10)
    session_max_classification: DataClassification = DataClassification.PUBLIC
    # Whose data the session has read, each with its classification: {"customer:c-1": "confidential"}
    session_resources: dict[str, DataClassification] = Field(default_factory=dict, max_length=64)
    # What the tool's trusted records would say, by the names of its facts. Nothing is looked up:
    # without them, the call is judged as if the records could not be read.
    facts: dict[str, Any] | None = Field(default=None, max_length=64)
    risk_level: Severity = Severity.INFO
    risk_categories: list[str] = Field(default_factory=list, max_length=20)
    failed_detectors: list[str] = Field(default_factory=list, max_length=20)


@router.post("/policies/simulate")
async def simulate(
    body: SimulateBody, request: Request, p: UserPrincipal = Depends(require("policies:simulate"))
) -> dict[str, Any]:
    """Evaluate a hypothetical request against a draft or stored policy. Nothing is executed."""
    services = get_services(request)
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        if body.document is not None:
            policy = CompiledPolicy.compile(_parse_policy(body.document))
        elif body.version is not None:
            row = (
                await tx.execute(select(PolicyVersion).where(PolicyVersion.version == body.version))
            ).scalar_one_or_none()
            if row is None:
                raise ApiError(404, "not_found", "Policy version not found")
            policy = CompiledPolicy.compile(_parse_policy(row.document), version=row.version)
        else:
            policy = await services.policies.active(tx, p.tenant_id)
        tenant = await tx.get(Tenant, p.tenant_id)
        agent = await _agent_or_404(tx, body.agent_id)
        tool = (await tx.execute(select(Tool).where(Tool.name == body.tool))).scalar_one_or_none()
        grants = await active_grants(tx, agent.id, now)
    assert tenant is not None
    errors: list[str] = []
    resource = body.resource
    if tool is not None:
        errors = argument_errors(tool, body.arguments)
        if resource is None and not errors:
            resource, problem = render_resource(tool.resource_template, body.arguments)
            if problem:
                errors.append(problem)
    inp = policy_input(
        tenant,
        agent,
        tool,
        body.tool,
        body.arguments,
        op_hash="simulation",
        now=now,
        resource=resource,
        errors=errors,
        user=UserFacts(subject=body.user_subject, roles=frozenset(body.user_roles))
        if body.user_subject
        else None,
        user_error=None,
        grants=grants,
        session=SessionFacts(
            labels=frozenset(body.session_labels),
            max_classification=max([body.session_max_classification, *body.session_resources.values()]),
            resources=body.session_resources,
        ),
        risk=RiskFacts(
            score=0.0,
            level=body.risk_level,
            categories=frozenset(body.risk_categories),
            failed_detectors=frozenset(body.failed_detectors),
        ),
        has_idempotency_key=True,  # what is simulated is the policy, for a well-formed first call
        facts=None if body.facts is None else TrustedFacts(body.facts, sha256="simulation"),
        contact_points=contact_points(
            body.arguments, vouched=arguments_of(tool.facts) if tool else frozenset(), record=body.facts
        ),
    )
    result = evaluate(inp, policy)
    return result.as_dict() | {"simulated": True, "would_execute": result.decision == Decision.ALLOW}
