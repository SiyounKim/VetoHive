"""Dashboard authentication endpoints: sign-in (password, then a TOTP code where the user has
one), sign-out, the current user, and the user's own second factor.

These routes take ``user_principal``, not ``require``, so a session that the tenant's MFA
requirement holds back can still reach them to set up a second factor.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from honeybee.api.deps import client_ip, get_services, user_principal
from honeybee.api.errors import ApiError
from honeybee.auth import mfa
from honeybee.auth.rbac import permissions_for
from honeybee.auth.users import (
    SESSION_COOKIE,
    CodeChallenge,
    LoginFailedError,
    LoginResult,
    UserPrincipal,
    csrf_token_for,
    login,
    logout,
)
from honeybee.security.tokens import sha256_hex
from honeybee.services import Services

router = APIRouter(prefix="/v1/auth", tags=["auth"])

TENANT = r"^[a-z0-9][a-z0-9-]{1,62}$"


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginBody(_In):
    tenant: str = Field(pattern=TENANT)
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)


class CodeLoginBody(_In):
    tenant: str = Field(pattern=TENANT)
    challenge: str = Field(min_length=16, max_length=128)
    code: str = Field(min_length=6, max_length=16)


class MfaEnableBody(_In):
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(min_length=6, max_length=16)


class MfaDisableBody(_In):
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(min_length=6, max_length=16)


def _me(p: UserPrincipal) -> dict[str, Any]:
    return {
        "user_id": str(p.user_id),
        "tenant_id": str(p.tenant_id),
        "email": p.email,
        "display_name": p.display_name,
        "roles": sorted(p.roles),
        "permissions": sorted(permissions_for(p.roles)),
        "mfa": {
            "enabled": p.mfa_enabled,
            "verified": p.mfa_verified,
            "required": p.mfa_required,
            "setup_required": p.mfa_setup_required,
        },
    }


async def _limit(services: Services, keys: tuple[tuple[str, int], ...], message: str) -> None:
    for key, per_minute in keys:
        if not (await services.limiter.hit(key, per_minute=per_minute)).allowed:
            raise ApiError(429, "rate_limited", message, headers={"Retry-After": "60"})


def _signed_in(services: Services, response: Response, result: LoginResult) -> dict[str, Any]:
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


@router.post("/login")
async def do_login(body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
    """Password step. For a user with a second factor the answer is a challenge for
    ``/v1/auth/login/code``, not a session."""
    services = get_services(request)
    ip = client_ip(request) or "unknown"
    await _limit(
        services,
        ((f"login:ip:{ip}", 30), (f"login:acct:{body.tenant}:{body.email.lower()}", 10)),
        "Too many login attempts",
    )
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
    if isinstance(result, CodeChallenge):
        return {
            "code_required": True,
            "factor": mfa.FACTOR,
            "challenge": result.challenge,
            "expires_in": result.expires_in,
        }
    return _signed_in(services, response, result)


@router.post("/login/code")
async def do_login_code(body: CodeLoginBody, request: Request, response: Response) -> dict[str, Any]:
    """Second step: the challenge from the password step and a code from the user's
    authenticator app. Wrong codes count toward the account's lockout."""
    services = get_services(request)
    ip = client_ip(request) or "unknown"
    await _limit(
        services,
        ((f"login:ip:{ip}", 30), (f"login:code:{sha256_hex(body.challenge)[:24]}", 10)),
        "Too many login attempts",
    )
    try:
        result = await mfa.complete_login(
            services,
            tenant_slug=body.tenant,
            challenge=body.challenge,
            code=body.code,
            ip=ip,
            user_agent=request.headers.get("user-agent"),
        )
    except mfa.ChallengeInvalidError as exc:
        raise ApiError(401, "challenge_invalid", "This sign-in has expired: sign in again") from exc
    except LoginFailedError as exc:
        raise ApiError(401, "invalid_credentials", "Invalid code or account temporarily locked") from exc
    return _signed_in(services, response, result)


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


async def _mfa_limit(services: Services, principal: UserPrincipal) -> None:
    await _limit(services, ((f"mfa:user:{principal.user_id}", 10),), "Too many attempts")


@router.post("/mfa/setup")
async def mfa_setup(request: Request, principal: UserPrincipal = Depends(user_principal)) -> dict[str, Any]:
    """A new TOTP secret, shown once. It counts only after ``/v1/auth/mfa/enable``."""
    services = get_services(request)
    await _mfa_limit(services, principal)
    try:
        enrolment = await mfa.begin_setup(services, principal)
    except mfa.MfaError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from exc
    return {
        "factor": mfa.FACTOR,
        "secret": enrolment.secret,
        "otpauth_uri": enrolment.otpauth_uri,
        "qr_svg": enrolment.qr_svg,
    }


@router.post("/mfa/enable")
async def mfa_enable(
    body: MfaEnableBody, request: Request, principal: UserPrincipal = Depends(user_principal)
) -> dict[str, Any]:
    """Checks the password and a code from the new secret, turns the factor on, and ends the
    user's other sessions."""
    services = get_services(request)
    await _mfa_limit(services, principal)
    try:
        revoked = await mfa.enable(
            services, principal, password=body.password, code=body.code, ip=client_ip(request)
        )
    except mfa.MfaError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from exc
    return {"enabled": True, "sessions_revoked": revoked}


@router.post("/mfa/disable")
async def mfa_disable(
    body: MfaDisableBody, request: Request, principal: UserPrincipal = Depends(user_principal)
) -> dict[str, Any]:
    """Turns the user's own factor off. Refused while the tenant requires one."""
    services = get_services(request)
    await _mfa_limit(services, principal)
    try:
        await mfa.disable(services, principal, password=body.password, code=body.code, ip=client_ip(request))
    except mfa.MfaError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from exc
    return {"enabled": False}
