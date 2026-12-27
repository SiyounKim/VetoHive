"""Second factor for dashboard sign-in: TOTP (RFC 6238; ADR-0010, RR-7).

* Set-up: ``begin_setup`` makes a secret, stores it encrypted (AES-GCM, bound to the tenant and
  user) and returns it once, with an ``otpauth://`` URI and a QR code. It does not count until
  ``enable`` checks the user's password and a code from it. Enabling marks the current session
  as verified and ends the user's other sessions.
* Sign-in: a correct password yields a challenge (``honeybee.auth.users.login``), and so does an
  identity provider that did not ask for a second factor (``honeybee.auth.sso``);
  ``complete_login`` turns the challenge and a valid code into a session. Wrong codes count
  toward the same lockout as wrong passwords.
* Each time step is accepted once per user, so an observed code cannot be used again.
* Turning the factor off takes the password and a current code, and is refused while the tenant
  requires a second factor. An administrator can reset another user's factor (a lost device),
  and the CLI anyone's (break-glass). Each of these raises an ``authentication_weakened`` event.

Codes and secrets never reach the audit log or events.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime

import segno
from sqlalchemy import func, select, update

from honeybee.auth.credentials import (
    CredentialError,
    audit_own_change,
    own_user,
    require_password,
    revoke_sessions,
    weakened_event,
)
from honeybee.auth.users import (
    BY_PASSWORD,
    FACTOR_OF_PROVIDER,
    LoginFailedError,
    LoginResult,
    UserPrincipal,
    current_provider,
    record_failure,
    start_session,
    way_in_open,
)
from honeybee.db.models import Tenant, User, UserSession
from honeybee.security import totp
from honeybee.security.passwords import verify_password
from honeybee.security.tokens import sha256_hex
from honeybee.services import Services

ISSUER = "Honeybee"
FACTOR = "totp"


class ChallengeInvalidError(Exception):
    """No pending sign-in matches: unknown, expired, or ended by a lockout."""


@dataclass(frozen=True, slots=True)
class Enrolment:
    secret: str
    otpauth_uri: str
    qr_svg: str  # a data: URI


def secret_context(tenant_id: uuid.UUID, user_id: uuid.UUID) -> str:
    """Binds the encrypted secret to its user: a ciphertext copied to another row fails."""
    return f"totp:{tenant_id}:{user_id}"


def _accept_code(services: Services, user: User, code: str, *, now: datetime) -> bool:
    """Checks ``code`` against the user's secret and, if it matches, uses up its time step."""
    if user.totp_secret_enc is None:
        return False
    secret = services.keyring.decrypt(user.totp_secret_enc, context=secret_context(user.tenant_id, user.id))
    step = totp.matching_step(secret, code, now=now, last_step=user.totp_last_step)
    if step is None:
        return False
    user.totp_last_step = step
    return True


def clear_factor(user: User) -> None:
    user.totp_secret_enc = None
    user.totp_enabled_at = None
    user.totp_last_step = None
    user.mfa_challenge_hash = None
    user.mfa_challenge_expires_at = None


async def complete_login(
    services: Services, *, tenant_slug: str, challenge: str, code: str, ip: str | None, user_agent: str | None
) -> LoginResult:
    """The second step of sign-in. Raises ``ChallengeInvalidError`` when no pending sign-in
    matches (the dashboard starts again) and ``LoginFailedError`` for a wrong code or a
    locked account."""
    now = services.clock.now()
    async with services.db.system_tx() as tx:
        tenant_id = (
            await tx.execute(select(func.hb_auth.resolve_tenant(tenant_slug[:63])))
        ).scalar_one_or_none()
    if tenant_id is None:
        raise ChallengeInvalidError
    result: LoginResult | None = None
    async with services.db.tenant_tx(tenant_id) as tx:
        provider = await current_provider(tx, hold=True)
        user = (
            await tx.execute(
                select(User).where(User.mfa_challenge_hash == sha256_hex(challenge)).with_for_update()
            )
        ).scalar_one_or_none()
        method = (user.mfa_challenge_method if user else None) or BY_PASSWORD
        if (
            user is None
            or user.mfa_challenge_expires_at is None
            or user.mfa_challenge_expires_at <= now
            or user.status != "active"
            or user.totp_enabled_at is None
            or not way_in_open(method, user, provider)
        ):
            raise ChallengeInvalidError
        locked = user.locked_until is not None and user.locked_until > now
        if not locked and _accept_code(services, user, code, now=now):
            tenant = await tx.get(Tenant, tenant_id)
            assert tenant is not None
            result = await start_session(
                services, tx, user, provider=provider, mfa_required=tenant.mfa_required, method=method,
                factor=FACTOR, now=now, ip=ip, user_agent=user_agent,
            )  # fmt: skip
        else:
            await record_failure(services, tx, user, now=now, ip=ip, locked=locked, factor=FACTOR)
    if result is None:  # the failure was committed above
        services.metrics.auth_failures.labels("user_login").inc()
        raise LoginFailedError
    return result


async def begin_setup(services: Services, principal: UserPrincipal) -> Enrolment:
    """A new secret for the user to add to an authenticator app. Replaces any unfinished one."""
    now = services.clock.now()
    secret = totp.new_secret()
    async with services.db.tenant_tx(principal.tenant_id) as tx:
        user = await own_user(tx, principal)
        require_password(user)  # turning it on takes one
        if user.totp_enabled_at is not None:
            raise CredentialError(409, "mfa_already_enabled", "Two-factor authentication is already on")
        tenant = await tx.get(Tenant, principal.tenant_id)
        assert tenant is not None
        context = secret_context(user.tenant_id, user.id)
        user.totp_secret_enc = services.keyring.encrypt(secret, context=context)
        user.totp_last_step = None
        await audit_own_change(services, tx, principal, "auth.mfa.setup", now=now)
        account = f"{tenant.slug}/{user.email}"
    uri = totp.provisioning_uri(secret, account=account, issuer=ISSUER)
    return Enrolment(secret, uri, segno.make_qr(uri, error="m").svg_data_uri(scale=5, border=2))


async def enable(
    services: Services, principal: UserPrincipal, *, password: str, code: str, ip: str | None
) -> int:
    """Turns the factor on after checking the password and a code from the new secret. Returns
    how many of the user's other sessions were ended."""
    now = services.clock.now()
    reauth_failed = False
    revoked = 0
    async with services.db.tenant_tx(principal.tenant_id) as tx:
        user = await own_user(tx, principal)
        require_password(user)
        if user.totp_enabled_at is not None:
            raise CredentialError(409, "mfa_already_enabled", "Two-factor authentication is already on")
        if user.totp_secret_enc is None:
            raise CredentialError(409, "mfa_not_set_up", "Start the set-up first")
        locked = user.locked_until is not None and user.locked_until > now
        if locked or not verify_password(user.password_hash, password):
            await record_failure(services, tx, user, now=now, ip=ip, locked=locked, action="auth.mfa.enable")
            reauth_failed = True
        elif not _accept_code(services, user, code, now=now):
            # The user holds the secret, so a wrong code here is a typo or a clock that is off,
            # not a guess: it is rate limited but does not count toward the lockout.
            raise CredentialError(422, "invalid_code", "The code does not match: check the device clock")
        else:
            user.totp_enabled_at = now
            session = await tx.get(UserSession, principal.session_id, with_for_update=True)
            assert session is not None
            session.mfa_verified = True
            session.factor = FACTOR
            revoked = await revoke_sessions(tx, user.id, now=now, keep=principal.session_id)
            await audit_own_change(services, tx, principal, "auth.mfa.enable", now=now,
                         details={"factor": FACTOR, "sessions_revoked": revoked})  # fmt: skip
    if reauth_failed:
        raise CredentialError(
            403, "reauthentication_failed", "Wrong password, or the account is temporarily locked"
        )
    return revoked


async def disable(
    services: Services, principal: UserPrincipal, *, password: str, code: str, ip: str | None
) -> None:
    """Turns the user's own factor off: needs the password and a current code."""
    now = services.clock.now()
    failed = False
    async with services.db.tenant_tx(principal.tenant_id) as tx:
        user = await own_user(tx, principal)
        if user.totp_enabled_at is None:
            raise CredentialError(409, "mfa_not_enabled", "Two-factor authentication is off")
        tenant = await tx.get(Tenant, principal.tenant_id)
        assert tenant is not None
        if tenant.mfa_required:
            raise CredentialError(
                409, "mfa_required_by_tenant", "Your organization requires two-factor authentication"
            )
        locked = user.locked_until is not None and user.locked_until > now
        if locked or not verify_password(user.password_hash, password):
            await record_failure(services, tx, user, now=now, ip=ip, locked=locked, action="auth.mfa.disable")
            failed = True
        elif not _accept_code(services, user, code, now=now):
            await record_failure(
                services, tx, user, now=now, ip=ip, locked=False, factor=FACTOR, action="auth.mfa.disable"
            )
            failed = True
        else:
            clear_factor(user)
            await tx.execute(  # what the identity provider has asked for is still there
                update(UserSession)
                .where(
                    UserSession.user_id == user.id, UserSession.factor.is_distinct_from(FACTOR_OF_PROVIDER)
                )
                .values(mfa_verified=False)
            )
            await audit_own_change(
                services, tx, principal, "auth.mfa.disable", now=now, details={"factor": FACTOR}
            )
            await weakened_event(
                tx, tenant_id=principal.tenant_id, now=now, subject=user.email,
                title="Two-factor authentication turned off",
                description="The user turned off their own second factor.",
            )  # fmt: skip
    if failed:
        raise CredentialError(
            403, "reauthentication_failed", "Wrong password or code, or the account is locked"
        )
