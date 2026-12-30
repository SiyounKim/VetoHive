"""Request dependencies: services, client address, agent and user principals, permissions."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import Depends, Request

from honeybee.api.errors import ApiError
from honeybee.auth.agents import AgentPrincipal, IdentityUnavailableError, authenticate_agent
from honeybee.auth.rbac import EVALUATION, has_permission
from honeybee.auth.users import CSRF_HEADER, SESSION_COOKIE, UserPrincipal, resolve_session
from honeybee.security.certificates import client_certificate
from honeybee.services import Services

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def get_services(request: Request) -> Services:
    services: Services = request.app.state.services
    return services


def cookie_name(services: Services, name: str) -> str:
    """Browsers take a ``__Host-`` cookie from this very host only, over HTTPS. Without the prefix, whoever
    controls another name of the domain could put people into a session of theirs, or a sign-in."""
    return f"__Host-{name}" if services.settings.cookie_secure else name


def client_ip(request: Request) -> str | None:
    """Client address; X-Forwarded-For is honoured only behind the configured number of proxies."""
    services = get_services(request)
    hops = services.settings.trusted_proxy_count
    if hops > 0:
        forwarded = request.headers.get("x-forwarded-for", "")
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops][:64]
    return request.client.host if request.client else None


async def agent_principal(request: Request) -> AgentPrincipal:
    services = get_services(request)
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise ApiError(401, "unauthorized", "Agent API key required", headers={"WWW-Authenticate": "Bearer"})
    try:
        principal = await authenticate_agent(services, token.strip(), client_certificate(request.scope))
    except IdentityUnavailableError as exc:
        raise ApiError(
            503,
            "identity_unavailable",
            "The issuer of this token does not give us its keys now. Try again later",
            headers={"Retry-After": "30"},
        ) from exc
    if principal is None:
        raise ApiError(
            401, "unauthorized", "Invalid agent credentials", headers={"WWW-Authenticate": "Bearer"}
        )
    request.state.principal = principal
    return principal


def agent_scope(scope: str) -> Callable[..., Coroutine[Any, Any, AgentPrincipal]]:
    async def dep(principal: AgentPrincipal = Depends(agent_principal)) -> AgentPrincipal:
        if scope not in principal.scopes:
            raise ApiError(403, "insufficient_scope", f"API key lacks scope {scope}")
        return principal

    return dep


async def user_principal(request: Request) -> UserPrincipal:
    services = get_services(request)
    token = request.cookies.get(cookie_name(services, SESSION_COOKIE), "")
    principal = await resolve_session(services, token)
    if principal is None:
        raise ApiError(401, "unauthorized", "Login required")
    if request.method in UNSAFE_METHODS and not principal.csrf_ok(request.headers.get(CSRF_HEADER)):
        raise ApiError(403, "csrf_failed", "Missing or invalid CSRF token")
    request.state.principal = principal
    return principal


def require(*permissions: str) -> Callable[..., Coroutine[Any, Any, UserPrincipal]]:
    """The signed-in user, who needs every one of these permissions."""

    async def dep(principal: UserPrincipal = Depends(user_principal)) -> UserPrincipal:
        # Someone else knows the password, or the tenant requires a second factor that this session
        # has not passed: nothing but the auth routes (which take user_principal directly) until the
        # user has put that right.
        if principal.password_change_required:
            raise ApiError(
                403, "password_change_required", "Someone else chose your password: choose your own first"
            )
        if principal.mfa_setup_required:
            raise ApiError(
                403, "mfa_required", "Your organization requires two-factor authentication: set it up first"
            )
        if principal.evaluation_only and not EVALUATION.issuperset(permissions):
            raise ApiError(
                403,
                "evaluation_only",
                "This organization only runs shadow evaluations: nothing can be connected or executed",
            )
        for permission in permissions:
            if not has_permission(principal.roles, permission):
                raise ApiError(403, "forbidden", f"Missing permission {permission}")
        return principal

    return dep
