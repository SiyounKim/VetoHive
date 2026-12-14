"""Dashboard authentication endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from honeybee.api.deps import client_ip, get_services, user_principal
from honeybee.api.errors import ApiError
from honeybee.auth.rbac import permissions_for
from honeybee.auth.users import SESSION_COOKIE, LoginFailedError, UserPrincipal, csrf_token_for, login, logout

router = APIRouter(prefix="/v1/auth", tags=["auth"])


class LoginBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)


def _me(p: UserPrincipal) -> dict[str, Any]:
    return {
        "user_id": str(p.user_id),
        "tenant_id": str(p.tenant_id),
        "email": p.email,
        "display_name": p.display_name,
        "roles": sorted(p.roles),
        "permissions": sorted(permissions_for(p.roles)),
    }


@router.post("/login")
async def do_login(body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
    services = get_services(request)
    ip = client_ip(request) or "unknown"
    for key, limit in ((f"login:ip:{ip}", 30), (f"login:acct:{body.tenant}:{body.email.lower()}", 10)):
        if not (await services.limiter.hit(key, per_minute=limit)).allowed:
            raise ApiError(429, "rate_limited", "Too many login attempts", headers={"Retry-After": "60"})
    try:
        result = await login(
            services,
            tenant_slug=body.tenant,
            email=body.email,
            password=body.password,
            ip=ip,
            user_agent=request.headers.get("user-agent"),
        )
    except LoginFailedError as exc:
        raise ApiError(
            401, "invalid_credentials", "Invalid credentials or account temporarily locked"
        ) from exc
    settings = services.settings
    response.set_cookie(
        SESSION_COOKIE,
        result.session_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        max_age=settings.session_absolute_hours * 3600,
        path="/",
    )
    return {"csrf_token": result.csrf_token, "user": _me(result.principal)}


@router.post("/logout")
async def do_logout(
    request: Request, response: Response, principal: UserPrincipal = Depends(user_principal)
) -> dict[str, str]:
    await logout(get_services(request), principal)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"status": "logged_out"}


@router.get("/me")
async def me(request: Request, principal: UserPrincipal = Depends(user_principal)) -> dict[str, Any]:
    token = request.cookies.get(SESSION_COOKIE, "")
    return {"csrf_token": csrf_token_for(get_services(request), token), "user": _me(principal)}
