"""Single sign-on (ADR-0023): how people begin and finish it (``/v1/auth/sso``), and how an administrator
sets it up (``/v1/admin/sso``).

Beginning a sign-in answers with an address and sets a cookie; the console sends the browser there. The
provider sends it back to ``/v1/auth/sso/<tenant>/callback``, which always answers with a redirect to a page
of the console. What went wrong is in that address as one of a few words, never anything that the provider
said.
"""

from __future__ import annotations

import re
import uuid
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.api.auth import TENANT, limit, set_session_cookie
from honeybee.api.definitions import audit, iso
from honeybee.api.deps import client_ip, get_services, require, user_principal
from honeybee.api.errors import ApiError
from honeybee.auth import sso
from honeybee.auth.credentials import CredentialError, revoke_sessions, weakened_event
from honeybee.auth.rbac import ALL_ROLES
from honeybee.auth.users import BY_SSO, UserPrincipal, current_provider
from honeybee.db.models import SsoProvider, Tenant, User
from honeybee.security.issuers import IssuerError
from honeybee.services import Services

auth_router = APIRouter(prefix="/v1/auth/sso", tags=["auth"])
admin_router = APIRouter(prefix="/v1/admin", tags=["admin"])

DOMAIN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]{1,200}")  # RFC 6749, section 3.3


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- Signing in -----------------------------------------------------------------------


def _cookie_name(services: Services) -> str:
    """Browsers take ``__Host-`` cookies only from this very host, over HTTPS. So nobody who controls another
    name of the domain can plant a sign-in of theirs."""
    return "__Host-hb_sso" if services.settings.cookie_secure else "hb_sso"


def _begin(services: Services, response: Response, begun: sso.Begun) -> dict[str, Any]:
    response.set_cookie(
        _cookie_name(services),
        begun.cookie,
        httponly=True,
        secure=services.settings.cookie_secure,
        samesite="lax",  # the provider sends the browser back: a "strict" cookie would stay behind
        max_age=sso.TRANSACTION_SECONDS,
        path="/",
    )
    return {"url": begun.url}


class StartBody(_In):
    tenant: str = Field(pattern=TENANT)
    next: str = Field(default="/", max_length=512)


@auth_router.post("/start")
async def start(body: StartBody, request: Request, response: Response) -> dict[str, Any]:
    """The address at the organization's identity provider to send the browser to."""
    services = get_services(request)
    ip = client_ip(request) or "unknown"
    await limit(services, ((f"sso:ip:{ip}", 60),), "Too many sign-in attempts")
    try:
        begun = await sso.begin(services, tenant_slug=body.tenant, next_path=body.next)
    except sso.SsoError as exc:  # the same for an organization that does not exist
        raise ApiError(404, "sso_unavailable", "Single sign-on is not set up for this organization") from exc
    return _begin(services, response, begun)


class ConnectBody(_In):
    password: str = Field(min_length=1, max_length=1024)


@auth_router.post("/connect")
async def connect(
    body: ConnectBody, request: Request, response: Response, p: UserPrincipal = Depends(user_principal)
) -> dict[str, Any]:
    """The signed-in user connects their account with the one that they have at the provider."""
    services = get_services(request)
    await limit(services, ((f"password:user:{p.user_id}", 10),), "Too many attempts")
    try:
        begun = await sso.begin_connecting(services, p, password=body.password, ip=client_ip(request))
    except CredentialError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from exc
    except sso.SsoError as exc:
        raise ApiError(404, "sso_unavailable", "Single sign-on is not set up for your organization") from exc
    return _begin(services, response, begun)


@auth_router.get("/{tenant}/callback")
async def callback(tenant: str, request: Request) -> RedirectResponse:
    """Where the provider sends the browser back to. Always answers with a redirect into the console."""
    services = get_services(request)
    ip = client_ip(request) or "unknown"
    cookie = _cookie_name(services)
    try:
        await limit(services, ((f"sso:ip:{ip}", 60),), "Too many sign-in attempts")
        finished = await sso.finish(
            services,
            tenant_slug=tenant,
            cookie=request.cookies.get(cookie, ""),
            answer=request.query_params,
            ip=ip,
            user_agent=request.headers.get("user-agent"),
        )
    except ApiError:
        response = _to(sso.LOGIN_PAGE, sso="too_many")
    except sso.SsoError as exc:
        response = _to(exc.page, sso=exc.code)
    else:
        if finished.connected:
            response = _to(finished.next, sso="connected")
        elif finished.login is not None:
            response = _to(finished.next)
            set_session_cookie(services, response, finished.login)
        else:  # behind the "#": the browser keeps it to itself, and sends it to nobody
            rest = urlencode({"tenant": tenant, "challenge": finished.challenge, "next": finished.next})
            response = RedirectResponse(f"{sso.LOGIN_PAGE}#{rest}", status_code=303)
    response.delete_cookie(
        cookie, path="/", secure=services.settings.cookie_secure, httponly=True, samesite="lax"
    )
    return response


def _to(path: str, **said: str) -> RedirectResponse:
    query = ("&" if "?" in path else "?") + urlencode(said) if said else ""
    return RedirectResponse(path + query, status_code=303)


# --- Setting it up --------------------------------------------------------------------


class ProviderBody(_In):
    name: str = Field(min_length=1, max_length=100)
    issuer: str = Field(min_length=1, max_length=512, pattern=r"^\S+$")
    client_id: str = Field(min_length=1, max_length=512, pattern=r"^[\x20-\x7e]+$")
    # Left out: keep the one that is stored. Never for another issuer or client.
    client_secret: SecretStr | None = Field(default=None, min_length=1, max_length=1024)
    enabled: bool = True
    # Asked for besides openid, email and profile, for example "groups".
    scopes: list[str] = Field(default_factory=list, max_length=10)
    # An address that the provider has verified connects an account only in one of these domains.
    email_domains: list[str] = Field(default_factory=list, max_length=50)
    # Claims that everybody's token has to have, with exactly this value.
    required_claims: dict[str, str] = Field(default_factory=dict, max_length=10)
    # The claim that brings the roles, and what each of its values stands for. Without it, administrators give
    # them here.
    role_claim: str | None = Field(default=None, min_length=1, max_length=200)
    roles: dict[str, list[str]] = Field(default_factory=dict, max_length=100)
    # People whom the claim gives a role get an account at their first sign-in.
    create_users: bool = False
    # The provider asks everybody for a second factor, whether its tokens say so or not.
    asks_second_factor: bool = False

    @field_validator("scopes")
    @classmethod
    def _scopes(cls, value: list[str]) -> list[str]:
        if not all(SCOPE.fullmatch(scope) for scope in value):
            raise ValueError("a scope is one word")
        return sorted(set(value) - set(sso.SCOPES))

    @field_validator("email_domains")
    @classmethod
    def _domains(cls, value: list[str]) -> list[str]:
        domains = sorted({d.strip().lower() for d in value})
        if not all(DOMAIN.fullmatch(d) for d in domains):
            raise ValueError("a domain looks like example.com")
        return domains

    @field_validator("required_claims")
    @classmethod
    def _claims(cls, value: dict[str, str]) -> dict[str, str]:
        if not all(0 < len(k) <= 200 and 0 < len(v) <= 500 for k, v in value.items()):
            raise ValueError("a claim needs a name and a value")
        return value

    @field_validator("roles")
    @classmethod
    def _roles(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for said, roles in value.items():
            if not 0 < len(said) <= 200 or not roles:
                raise ValueError("every value of the claim needs a role")
            if unknown := sorted(set(roles) - ALL_ROLES):
                raise ValueError(f"unknown roles: {', '.join(unknown)}")
        return {said: sorted(set(roles)) for said, roles in sorted(value.items())}

    @model_validator(mode="after")
    def _together(self) -> ProviderBody:
        if (self.role_claim is None) != (not self.roles):
            raise ValueError("name the claim that brings the roles, and what its values stand for")
        if self.create_users and self.role_claim is None:
            raise ValueError("accounts can only be created for people whose roles a claim brings")
        needs = sso.SHARED_ISSUERS.get(self.issuer)
        if needs is not None and needs not in self.required_claims:
            raise ValueError(
                f"this issuer signs for everybody, not only your organization: require its claim {needs!r}"
            )
        return self


def _provider_view(provider: SsoProvider) -> dict[str, Any]:
    return {
        "name": provider.name,
        "issuer": provider.issuer,
        "client_id": provider.client_id,
        "enabled": provider.enabled,
        "scopes": list(provider.scopes),
        "email_domains": list(provider.email_domains),
        "required_claims": dict(provider.required_claims),
        "role_claim": provider.role_claim,
        "roles": dict(provider.roles),
        "create_users": provider.create_users,
        "asks_second_factor": provider.asks_second_factor,
        "passwords_allowed": provider.passwords_allowed,
    }


async def _view(services: Services, tx: AsyncSession, p: UserPrincipal) -> dict[str, Any]:
    provider = await current_provider(tx)
    slug = (await tx.execute(select(Tenant.slug).where(Tenant.id == p.tenant_id))).scalar_one()
    counted = select(func.count()).select_from(User).where(User.status == "active")
    everybody = (await tx.execute(counted)).scalar_one()
    connected = 0
    shown = None
    if provider is not None:
        connected = (await tx.execute(counted.where(User.sso_issuer == provider.issuer))).scalar_one()
        shown = {
            **_provider_view(provider),
            "updated_at": iso(provider.updated_at),
            "updated_by": provider.updated_by,
        }
    return {
        # To register at the provider. None: the operator has not said where the console is.
        "redirect_uri": sso.redirect_uri(services, slug),
        "provider": shown,
        "users_connected": connected,
        "users_not_connected": everybody - connected,
    }


@admin_router.get("/sso")
async def get_provider(
    request: Request, p: UserPrincipal = Depends(require("users:manage"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        return await _view(services, tx, p)


_SET = ("name", "issuer", "client_id", "enabled", "scopes", "email_domains", "required_claims", "role_claim",
        "roles", "create_users", "asks_second_factor")  # fmt: skip


@admin_router.put("/sso")
async def set_provider(
    body: ProviderBody, request: Request, p: UserPrincipal = Depends(require("identity:write"))
) -> dict[str, Any]:
    """Who signs people in for this organization. Whoever controls that can be every one of them. The provider
    is asked first: what is saved works up to the point where somebody has to sign in."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        slug = (await tx.execute(select(Tenant.slug).where(Tenant.id == p.tenant_id))).scalar_one()
        stored = await current_provider(tx)
    back = sso.redirect_uri(services, slug)
    if back is None:
        raise ApiError(409, "console_url_missing", "The operator has to set HONEYBEE_CONSOLE_URL first")
    same = stored is not None and (stored.issuer, stored.client_id) == (body.issuer, body.client_id)
    context = sso.secret_context(p.tenant_id)
    if body.client_secret is not None:
        sealed = services.keyring.encrypt(body.client_secret.get_secret_value(), context=context)
    elif stored is not None and same:
        sealed = stored.client_secret_enc
    else:
        raise ApiError(422, "client_secret_required", "A new issuer or client needs its client secret")
    try:
        found = await sso.look_up(services, body.issuer)
        secret = services.keyring.decrypt(sealed, context=context)
        await sso.try_client(services, found, body.client_id, secret, back)
    except IssuerError as exc:
        raise ApiError(
            422, exc.code, f"This identity provider cannot be used: {exc.detail or exc.code}"
        ) from exc
    now = services.clock.now()
    async with services.db.tenant_tx(p.tenant_id) as tx:
        await tx.get(Tenant, p.tenant_id, with_for_update=True)  # one change at a time
        provider = await current_provider(tx)
        if (provider.client_secret_enc if provider else None) != (
            stored.client_secret_enc if stored else None
        ):
            raise ApiError(409, "conflict", "Somebody else has changed this meanwhile: look at it again")
        if provider is not None and not provider.passwords_allowed and not (body.enabled and same):
            raise ApiError(
                409, "passwords_refused",
                "Nobody could sign in meanwhile: accept passwords first, and refuse them again afterwards",
            )  # fmt: skip
        before = _provider_view(provider) if provider else {}
        if provider is None:
            provider = SsoProvider(id=uuid.uuid4(), tenant_id=p.tenant_id, passwords_allowed=True)
        for name in _SET:
            setattr(provider, name, getattr(body, name))
        provider.client_secret_enc = sealed
        provider.authorization_endpoint = found.authorization
        provider.token_endpoint = found.token
        provider.jwks_url = found.jwks
        provider.client_authentication = found.client_authentication
        provider.updated_at, provider.updated_by = now, p.actor_id
        tx.add(provider)
        await tx.flush()
        after = _provider_view(provider)
        ended = 0
        if before and not (same and body.enabled):
            ended = await sso.end_sessions(tx, BY_SSO, now=now)
        if not same:
            await weakened_event(
                tx, tenant_id=p.tenant_id, now=now, subject=p.email,
                title="Another identity provider signs people in",
                description=f"{p.email} named {body.issuer}. Whoever controls it can sign in as every "
                "user who is connected with it.",
            )  # fmt: skip
        changes = {k: [before.get(k), v] for k, v in after.items() if before.get(k) != v}
        await audit(services, tx, p, "sso.update", target_type="tenant", target_id=str(p.tenant_id),
                    details={"changes": changes, "secret_replaced": body.client_secret is not None,
                             "sessions_revoked": ended})  # fmt: skip
        return await _view(services, tx, p)


class PasswordsBody(_In):
    allowed: bool


@admin_router.put("/sso/passwords")
async def set_passwords(
    body: PasswordsBody, request: Request, p: UserPrincipal = Depends(require("identity:write"))
) -> dict[str, Any]:
    """Whether people can still sign in with a password. If not, sessions that began with one end now."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        await tx.get(Tenant, p.tenant_id, with_for_update=True)
        provider = await current_provider(tx)
        if provider is None or not provider.enabled:
            raise ApiError(409, "sso_unavailable", "Set up single sign-on first")
        if not body.allowed and p.signed_in_with != BY_SSO:
            raise ApiError(
                409, "sign_in_through_it_first",
                "Sign in through your identity provider first: that shows that it works, for you at least",
            )  # fmt: skip
        ended = await sso.set_passwords_allowed(
            tx, provider, body.allowed, by=p.actor_id, subject=p.email, now=services.clock.now()
        )
        await audit(services, tx, p, "sso.passwords.update", target_type="tenant", target_id=str(p.tenant_id),
                    details={"allowed": body.allowed, "sessions_revoked": ended})  # fmt: skip
    return {"passwords_allowed": body.allowed, "sessions_revoked": ended}


@admin_router.post("/users/{user_id}/sso/disconnect")
async def disconnect(
    user_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("users:manage"))
) -> dict[str, Any]:
    """This account no longer belongs to that identity: for an address that somebody else has now, or an
    account that was connected by mistake. Ends the user's sessions."""
    services = get_services(request)
    if user_id == p.user_id:
        raise ApiError(409, "self_lockout", "Another administrator has to disconnect your account")
    async with services.db.tenant_tx(p.tenant_id) as tx:
        user = await tx.get(User, user_id, with_for_update=True)
        if user is None:
            raise ApiError(404, "not_found", "User not found")
        if user.sso_subject is None:
            raise ApiError(409, "not_connected", "This account is not connected")
        before = {"issuer": user.sso_issuer, "subject": user.sso_subject}
        user.sso_issuer = user.sso_subject = None
        ended = await revoke_sessions(tx, user.id, now=services.clock.now())
        await audit(services, tx, p, "user.sso.disconnect", target_type="user", target_id=str(user.id),
                    details={**before, "sessions_revoked": ended})  # fmt: skip
    return {"disconnected": True, "sessions_revoked": ended}
