"""How agents show who they are, besides API keys (``/v1/admin``, ADR-0022).

* **Issuers**: whose signed tokens this tenant accepts from its agents. Whoever controls an issuer can be
  every agent that is registered with it, so only administrators name one (``identity:write``). Its keys are
  read once before it is saved: a wrong address shows at once, and not when agents start to fail.
* **Workloads**: which subject of an issuer is which agent. Exactly that subject: there are no patterns.
* **Static keys**: whether an API key alone is enough.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from honeybee.api.definitions import audit, iso
from honeybee.api.deps import get_services, require
from honeybee.api.errors import ApiError
from honeybee.auth.agents import AGENT_SCOPES, DEFAULT_KEY_SCOPES, new_workload_id
from honeybee.auth.credentials import weakened_event
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import Agent, AgentApiKey, AgentWorkload, IdentityIssuer, Tenant
from honeybee.security.certificates import normal_binding
from honeybee.security.issuers import MAX_SUBJECT, IssuerError, check_url, key_set
from honeybee.services import Services

router = APIRouter(prefix="/v1/admin", tags=["admin"])


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CertificateBinding(_In):
    """Mixed into what creates a credential."""

    certificate: str | None = Field(default=None, max_length=600)

    @field_validator("certificate")
    @classmethod
    def _normal(cls, value: str | None) -> str | None:
        return normal_binding(value) if value is not None else None


def chosen_scopes(given: list[str] | None) -> list[str]:
    scopes = sorted(set(DEFAULT_KEY_SCOPES if given is None else given))
    if not scopes:
        raise ApiError(422, "scopes_required", "A credential needs at least one scope")
    if not set(scopes) <= AGENT_SCOPES:
        raise ApiError(422, "unknown_scope", f"Scopes must be a subset of {sorted(AGENT_SCOPES)}")
    return scopes


# --- Issuers --------------------------------------------------------------------------


def _issuer_view(i: IdentityIssuer, workloads: int) -> dict[str, Any]:
    return {
        "id": str(i.id),
        "name": i.name,
        "issuer": i.issuer,
        "jwks_url": i.jwks_url,
        "keys_given": i.jwks is not None,
        "max_lifetime_minutes": i.max_lifetime_minutes,
        "enabled": i.enabled,
        "workloads": workloads,
        "created_at": iso(i.created_at),
        "created_by": i.created_by,
    }


class IssuerCreate(_In):
    name: str = Field(min_length=1, max_length=200)
    issuer: str = Field(min_length=1, max_length=512, pattern=r"^\S+$")
    # Where its keys are. Left out: where the issuer itself says (<issuer>/.well-known/openid-configuration).
    jwks_url: str | None = Field(default=None, max_length=2048)
    # The keys themselves, for an issuer that the gateway cannot reach.
    jwks: dict[str, Any] | None = None
    max_lifetime_minutes: int = Field(default=60, ge=1, le=1440)

    @model_validator(mode="after")
    def _one_source(self) -> IssuerCreate:
        if self.jwks_url is not None and self.jwks is not None:
            raise ValueError("give the keys, or the address where they are, not both")
        return self


class IssuerUpdate(_In):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    enabled: bool | None = None
    max_lifetime_minutes: int | None = Field(default=None, ge=1, le=1440)
    jwks: dict[str, Any] | None = None  # for an issuer whose keys were given: its new ones


async def _usable_keys(services: Services, url: str | None, given: dict[str, Any] | None) -> None:
    try:
        key_set(given if given is not None else await services.issuers.document(check_url(url or "")))
    except IssuerError as exc:
        raise ApiError(422, exc.code, f"The issuer's keys cannot be used: {exc.detail or exc.code}") from exc


@router.get("/identity-issuers")
async def list_issuers(
    request: Request, p: UserPrincipal = Depends(require("agents:read"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        used = (
            select(AgentWorkload.issuer_id, func.count().label("n"))
            .where(AgentWorkload.revoked_at.is_(None))
            .group_by(AgentWorkload.issuer_id)
            .subquery()
        )
        rows = (
            await tx.execute(
                select(IdentityIssuer, func.coalesce(used.c.n, 0))
                .outerjoin(used, used.c.issuer_id == IdentityIssuer.id)
                .order_by(IdentityIssuer.name, IdentityIssuer.id)
            )
        ).all()
        slug = (await tx.execute(select(Tenant.slug).where(Tenant.id == p.tenant_id))).scalar_one()
    return {
        # What the tokens have to be issued for: the platform is told this when it issues them.
        "audience": f"{services.settings.agent_token_audience}/{slug}",
        "issuers": [_issuer_view(issuer, count) for issuer, count in rows],
    }


@router.post("/identity-issuers", status_code=201)
async def create_issuer(
    body: IssuerCreate, request: Request, p: UserPrincipal = Depends(require("identity:write"))
) -> dict[str, Any]:
    services = get_services(request)
    url = body.jwks_url
    if url is None and body.jwks is None:
        try:
            url = str((await services.issuers.describe(check_url(body.issuer)))["jwks_uri"])
        except IssuerError as exc:
            raise ApiError(
                422, exc.code, f"The issuer does not say where its keys are ({exc.detail or exc.code}). "
                "Give the address of its key set, or the keys"
            ) from exc  # fmt: skip
    await _usable_keys(services, url, body.jwks)
    issuer = IdentityIssuer(
        id=uuid.uuid4(),
        tenant_id=p.tenant_id,
        name=body.name,
        issuer=body.issuer,
        jwks_url=url,
        jwks=body.jwks,
        max_lifetime_minutes=body.max_lifetime_minutes,
        enabled=True,
        created_at=services.clock.now(),
        created_by=p.actor_id,
    )
    try:
        async with services.db.tenant_tx(p.tenant_id) as tx:
            tx.add(issuer)
            await tx.flush()
            details = {"issuer": issuer.issuer, "jwks_url": url}
            await audit(services, tx, p, "identity_issuer.create", target_type="identity_issuer",
                        target_id=str(issuer.id), details=details)  # fmt: skip
    except IntegrityError as exc:
        raise ApiError(409, "conflict", "This issuer is known already") from exc
    return _issuer_view(issuer, 0)


@router.patch("/identity-issuers/{issuer_id}")
async def update_issuer(
    issuer_id: uuid.UUID,
    body: IssuerUpdate,
    request: Request,
    p: UserPrincipal = Depends(require("identity:write")),
) -> dict[str, Any]:
    services = get_services(request)
    if body.jwks is not None:
        await _usable_keys(services, None, body.jwks)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        issuer = await tx.get(IdentityIssuer, issuer_id, with_for_update=True)
        if issuer is None:
            raise ApiError(404, "not_found", "Issuer not found")
        if body.jwks is not None and issuer.jwks is None:
            raise ApiError(409, "keys_are_read", "This issuer publishes its keys: they are read from there")
        changes: dict[str, Any] = {}
        for name in ("name", "enabled", "max_lifetime_minutes", "jwks"):
            value = getattr(body, name)
            if value is not None and value != getattr(issuer, name):
                changes[name] = "replaced" if name == "jwks" else {"from": getattr(issuer, name), "to": value}
                setattr(issuer, name, value)
        workloads = (
            await tx.execute(
                select(func.count())
                .select_from(AgentWorkload)
                .where(AgentWorkload.issuer_id == issuer.id, AgentWorkload.revoked_at.is_(None))
            )
        ).scalar_one()
        await audit(services, tx, p, "identity_issuer.update", target_type="identity_issuer",
                    target_id=str(issuer.id), details=changes)  # fmt: skip
    return _issuer_view(issuer, workloads)


# --- Workloads ------------------------------------------------------------------------


def workload_view(w: AgentWorkload, issuer: IdentityIssuer) -> dict[str, Any]:
    return {
        "workload_id": w.workload_id,
        "name": w.name,
        "issuer_id": str(issuer.id),
        "issuer_name": issuer.name,
        "issuer": issuer.issuer,
        "subject": w.subject,
        "scopes": list(w.scopes or []),
        "certificate": w.certificate,
        "state": "revoked" if w.revoked_at else "active" if issuer.enabled else "issuer_off",
        "created_at": iso(w.created_at),
        "last_used_at": iso(w.last_used_at),
        "revoked_at": iso(w.revoked_at),
    }


class WorkloadCreate(CertificateBinding):
    issuer_id: uuid.UUID
    subject: str = Field(min_length=1, max_length=MAX_SUBJECT, pattern=r"^\S(.*\S)?$")
    name: str = Field(default="", max_length=200)
    scopes: list[str] | None = None


@router.post("/agents/{agent_id}/workloads", status_code=201)
async def register_workload(
    agent_id: uuid.UUID,
    body: WorkloadCreate,
    request: Request,
    p: UserPrincipal = Depends(require("keys:write")),
) -> dict[str, Any]:
    """From now on, whoever has a token of this issuer for this subject is this agent."""
    services = get_services(request)
    scopes = chosen_scopes(body.scopes)
    try:
        async with services.db.tenant_tx(p.tenant_id) as tx:
            if await tx.get(Agent, agent_id) is None:
                raise ApiError(404, "not_found", "Agent not found")
            issuer = await tx.get(IdentityIssuer, body.issuer_id)
            if issuer is None:
                raise ApiError(404, "not_found", "Issuer not found")
            workload = AgentWorkload(
                id=uuid.uuid4(),
                tenant_id=p.tenant_id,
                agent_id=agent_id,
                issuer_id=issuer.id,
                workload_id=new_workload_id(),
                subject=body.subject,
                name=body.name,
                scopes=scopes,
                certificate=body.certificate,
                created_at=services.clock.now(),
                created_by=p.actor_id,
            )
            tx.add(workload)
            await tx.flush()
            details = {"workload_id": workload.workload_id, "issuer": issuer.issuer, "subject": body.subject,
                       "scopes": scopes, "certificate": body.certificate}  # fmt: skip
            await audit(services, tx, p, "agent_workload.create", target_type="agent",
                        target_id=str(agent_id), details=details)  # fmt: skip
    except IntegrityError as exc:
        raise ApiError(409, "conflict", "This workload already signs in as an agent") from exc
    return workload_view(workload, issuer)


@router.post("/agents/{agent_id}/workloads/{workload_id}/revoke")
async def revoke_workload(
    agent_id: uuid.UUID,
    workload_id: str,
    request: Request,
    p: UserPrincipal = Depends(require("keys:revoke")),
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        found = (
            await tx.execute(
                select(AgentWorkload, IdentityIssuer)
                .join(IdentityIssuer, IdentityIssuer.id == AgentWorkload.issuer_id)
                .where(AgentWorkload.agent_id == agent_id, AgentWorkload.workload_id == workload_id)
                .with_for_update(of=AgentWorkload)
            )
        ).one_or_none()
        if found is None:
            raise ApiError(404, "not_found", "Workload not found")
        workload, issuer = found
        if workload.revoked_at is None:
            workload.revoked_at = services.clock.now()
            workload.revoked_by = p.actor_id
        await audit(services, tx, p, "agent_workload.revoke", target_type="agent", target_id=str(agent_id),
                    details={"workload_id": workload_id})  # fmt: skip
    return workload_view(workload, issuer)


# --- Static keys ----------------------------------------------------------------------


class StaticKeys(_In):
    allowed: bool


@router.put("/tenant/static-keys")
async def set_static_keys(
    body: StaticKeys, request: Request, p: UserPrincipal = Depends(require("tenant:manage"))
) -> dict[str, Any]:
    """Whether agents may sign in with an API key and nothing else. If not, those keys stop working at once:
    ``keys_refused`` says how many there are."""
    services = get_services(request)
    if body.allowed and not services.settings.static_keys_allowed:
        raise ApiError(
            409, "static_keys_not_allowed", "Whoever runs this installation accepts no API key alone"
        )
    now: datetime = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        tenant = await tx.get(Tenant, p.tenant_id, with_for_update=True)
        assert tenant is not None
        before = tenant.static_keys_allowed
        tenant.static_keys_allowed = body.allowed
        if body.allowed and not before:
            await weakened_event(
                tx, tenant_id=p.tenant_id, now=now, subject=p.email,
                title="API keys alone are enough again",
                description="An administrator lets agents sign in with keys that need no certificate.",
            )  # fmt: skip
        alone = (
            await tx.execute(
                select(func.count())
                .select_from(AgentApiKey)
                .where(
                    AgentApiKey.certificate.is_(None),
                    AgentApiKey.revoked_at.is_(None),
                    or_(AgentApiKey.expires_at.is_(None), AgentApiKey.expires_at > now),
                )
            )
        ).scalar_one()
        details = {"before": before, "after": body.allowed}
        await audit(services, tx, p, "tenant.static_keys.update", target_type="tenant",
                    target_id=str(p.tenant_id), details=details)  # fmt: skip
    return {"static_keys_allowed": body.allowed, "keys_refused": 0 if body.allowed else alone}
