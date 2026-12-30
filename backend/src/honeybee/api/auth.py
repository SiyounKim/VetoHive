"""Dashboard authentication endpoints: sign-in (password, then a TOTP code where the user has
one), sign-out, the current user, and the user's own password and second factor.

These routes take ``user_principal``, not ``require``, so a session that is held back, by a
password that someone else chose or by the tenant's MFA requirement, can still reach them to
choose a password or set up a second factor.

Those for signing in at the company's identity provider are in ``honeybee.api.sso``.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from honeybee.api.deps import client_ip, cookie_name, get_services, user_principal
from honeybee.api.errors import ApiError
from honeybee.auth import mfa
from honeybee.auth.credentials import CredentialError
from honeybee.auth.passwords import change_password
from honeybee.auth.rbac import in_evaluation, permissions_for
from honeybee.auth.users import (
    SESSION_COOKIE,
    CodeChallenge,
    LoginFailedError,
    LoginResult,
    PasswordExpiredError,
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


class PasswordBody(_In):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=1, max_length=1024)


class MfaEnableBody(_In):
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(min_length=6, max_length=16)


class MfaDisableBody(_In):
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(min_length=6, max_length=16)


def _me(p: UserPrincipal) -> dict[str, Any]:
    permissions = permissions_for(p.roles)
    return {
        "user_id": str(p.user_id),
        "tenant_id": str(p.tenant_id),
        "email": p.email,
        "display_name": p.display_name,
        "roles": sorted(p.roles),
        "permissions": sorted(in_evaluation(permissions) if p.evaluation_only else permissions),
        "evaluation_only": p.evaluation_only,
        "signed_in_with": p.signed_in_with,
        "has_password": p.has_password,
        "sso": {"available": p.sso_available, "connected": p.sso_connected},
        "password_change_required": p.password_change_required,
        "mfa": {
            "enabled": p.mfa_enabled,
            "verified": p.mfa_verified,
            "required": p.mfa_required,
            "setup_required": p.mfa_setup_required,
        },
    }


async def limit(services: Services, keys: tuple[tuple[str, int], ...], message: str) -> None:
    for key, per_minute in keys:
        if not (await services.limiter.hit(key, per_minute=per_minute)).allowed:
            raise ApiError(429, "rate_limited", message, headers={"Retry-After": "60"})


def set_session_cookie(services: Services, response: Response, result: LoginResult) -> None:
    settings = services.settings
    response.set_cookie(
        cookie_name(services, SESSION_COOKIE),
        result.session_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        max_age=settings.session_absolute_hours * 3600,
        path="/",
    )


def _signed_in(services: Services, response: Response, result: LoginResult) -> dict[str, Any]:
    set_session_cookie(services, response, result)
    return {"csrf_token": result.csrf_token, "user": _me(result.principal)}


@router.post("/login")
async def do_login(body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
    """Password step. For a user with a second factor the answer is a challenge for
    ``/v1/auth/login/code``, not a session."""
    services = get_services(request)
    ip = client_ip(request) or "unknown"
    await limit(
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
    except PasswordExpiredError as exc:
        raise ApiError(
            401, "password_expired", "This temporary password has expired: ask an administrator for a new one"
        ) from exc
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
    """Second step: the challenge from the password step, or from the identity provider's answer, and a
    code from the user's authenticator app. Wrong codes count toward the account's lockout."""
    services = get_services(request)
    ip = client_ip(request) or "unknown"
    await limit(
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
    services = get_services(request)
    await logout(services, principal)
    response.delete_cookie(
        cookie_name(services, SESSION_COOKIE),
        path="/",
        secure=services.settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )
    return {"status": "logged_out"}


@router.get("/me")
async def me(request: Request, principal: UserPrincipal = Depends(user_principal)) -> dict[str, Any]:
    services = get_services(request)
    token = request.cookies.get(cookie_name(services, SESSION_COOKIE), "")
    return {"csrf_token": csrf_token_for(services, token), "user": _me(principal)}


@router.post("/password")
async def do_change_password(
    body: PasswordBody, request: Request, principal: UserPrincipal = Depends(user_principal)
) -> dict[str, Any]:
    """Replaces the user's own password, after checking the current one, and ends their other
    sessions."""
    services = get_services(request)
    await limit(services, ((f"password:user:{principal.user_id}", 10),), "Too many attempts")
    try:
        revoked = await change_password(
            services, principal, current=body.current_password, new=body.new_password, ip=client_ip(request)
        )
    except CredentialError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from exc
    return {"changed": True, "sessions_revoked": revoked}


async def _mfa_limit(services: Services, principal: UserPrincipal) -> None:
    await limit(services, ((f"mfa:user:{principal.user_id}", 10),), "Too many attempts")


@router.post("/mfa/setup")
async def mfa_setup(request: Request, principal: UserPrincipal = Depends(user_principal)) -> dict[str, Any]:
    """A new TOTP secret, shown once. It counts only after ``/v1/auth/mfa/enable``."""
    services = get_services(request)
    await _mfa_limit(services, principal)
    try:
        enrolment = await mfa.begin_setup(services, principal)
    except CredentialError as exc:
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
    except CredentialError as exc:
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
    except CredentialError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from exc
    return {"enabled": False}
