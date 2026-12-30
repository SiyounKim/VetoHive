"""Dashboard user authentication: password login, server-side sessions, CSRF, lockout. People can also come
through their company's identity provider (``honeybee.auth.sso``); their sessions are made here as well.

* Passwords: Argon2id. Unknown tenants/users still run a dummy verification (timing). One that
  someone other than its owner chose signs in to a session that can only replace it, until it
  expires (``honeybee.auth.passwords``, ADR-0012).
* Lockout after ``login_max_failures`` consecutive failures for ``login_lockout_minutes``; the
  response does not reveal whether an account exists or is locked.
* Sessions: random 256-bit token in an HttpOnly, SameSite=Strict cookie; only its SHA-256 is
  stored. Idle and absolute timeouts. Logout revokes server-side.
* CSRF: per-session token, derived as HMAC(server key, session token), returned at login and
  by ``/v1/auth/me`` (so a reloaded dashboard can recover it) and required in ``X-CSRF-Token``
  for every state-changing request (double defence with SameSite cookies).
* Second factor (``honeybee.auth.mfa``, ADR-0010): for a user with TOTP, a correct password
  yields a five-minute challenge instead of a session. The password does not reset the failure
  count then: only a correct code does, so codes cannot be guessed past the lockout by
  re-entering the password.
* The way in (``way_in_open``): a session says whether it began with a password or at the provider, and
  is good for as long as the tenant lets this user in that way.
"""

from __future__ import annotations

import hmac
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from sqlalchemy import any_, func, literal, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import SsoProvider, Tenant, User, UserSession
from honeybee.domain import Severity, TenantStatus
from honeybee.events import EventContext, make_event, store
from honeybee.security.passwords import needs_rehash, rehash_password, verify_password
from honeybee.security.tokens import generate_session_token, keyed_hash, sha256_hex
from honeybee.services import Services

SESSION_COOKIE = "hb_session"
CSRF_HEADER = "X-CSRF-Token"
MFA_CHALLENGE_SECONDS = 300
# How a session began.
BY_PASSWORD = "password"  # noqa: S105 - the name of a way in
BY_SSO = "sso"
# The second factor that the identity provider has asked for. The user's own is ``honeybee.auth.mfa.FACTOR``.
FACTOR_OF_PROVIDER = "provider"


@dataclass(frozen=True, slots=True)
class UserPrincipal:
    tenant_id: uuid.UUID
    user_id: uuid.UUID
    email: str
    display_name: str
    roles: frozenset[str]
    external_subject: str | None
    session_id: uuid.UUID
    csrf_hash: str
    # Someone else chose the password: only the auth routes are open until the user replaces it.
    password_change_required: bool
    mfa_enabled: bool = False
    # The session passed the second factor, and the user still has it.
    mfa_verified: bool = False
    # The tenant requires a second factor for every session.
    mfa_required: bool = False
    signed_in_with: str = BY_PASSWORD
    has_password: bool = True
    sso_available: bool = False  # the tenant has an identity provider
    sso_connected: bool = False  # and this user is known there
    evaluation_only: bool = False  # the tenant does nothing but shadow evaluations (ADR-0028)

    @property
    def actor_id(self) -> str:
        return f"user:{self.user_id}"

    @property
    def mfa_setup_required(self) -> bool:
        """Only the auth routes are open to this session until it passes a second factor."""
        return self.mfa_required and not self.mfa_verified

    def csrf_ok(self, token: str | None) -> bool:
        return bool(token) and hmac.compare_digest(sha256_hex(token or ""), self.csrf_hash)


@dataclass(frozen=True, slots=True)
class LoginResult:
    session_token: str
    csrf_token: str
    principal: UserPrincipal


@dataclass(frozen=True, slots=True)
class CodeChallenge:
    """The password was right and the user has a second factor: a code is still needed."""

    challenge: str
    expires_in: int


class LoginFailedError(Exception):
    pass


class PasswordExpiredError(LoginFailedError):
    """The right password, but a temporary one that was not replaced in time. Nobody can use it any
    more, so saying so gives nothing away."""


async def current_provider(tx: AsyncSession, *, hold: bool = False) -> SsoProvider | None:
    """The tenant's identity provider. ``hold``: whoever wants to change it waits for this transaction."""
    query = select(SsoProvider)
    return (await tx.execute(query.with_for_update(read=True) if hold else query)).scalar_one_or_none()


def connected(user: User, provider: SsoProvider | None) -> bool:
    return provider is not None and provider.enabled and user.sso_issuer == provider.issuer


async def an_admin_is_left(tx: AsyncSession) -> bool:
    """Whether somebody can still administer the tenant. To be asked after the audit entry of a change: that
    entry waits for every other change in progress, so nothing can happen between this and the commit."""
    admins = select(User.id).where(User.status == "active", literal("admin") == any_(User.roles))
    return (await tx.execute(admins.limit(1))).first() is not None


def way_in_open(method: str, user: User, provider: SsoProvider | None) -> bool:
    """Whether the tenant still lets this user in the way that they came."""
    if method == BY_SSO:
        return connected(user, provider)
    return provider is None or provider.passwords_allowed


def csrf_token_for(services: Services, session_token: str) -> str:
    """Synchronizer token bound to the session; recomputable server-side, unguessable without
    the session cookie (which scripts cannot read: HttpOnly)."""
    return keyed_hash(services.api_key_pepper, "csrf:" + session_token)


async def login(
    services: Services, *, tenant_slug: str, email: str, password: str, ip: str | None, user_agent: str | None
) -> LoginResult | CodeChallenge:
    now = services.clock.now()
    async with services.db.system_tx() as tx:
        tenant_id = (
            await tx.execute(select(func.hb_auth.resolve_tenant(tenant_slug[:63])))
        ).scalar_one_or_none()
    if tenant_id is None:
        verify_password(None, password)
        raise LoginFailedError

    result: LoginResult | CodeChallenge | None = None
    expired = False
    async with services.db.tenant_tx(tenant_id) as tx:
        provider = await current_provider(tx, hold=True)
        user = (
            await tx.execute(select(User).where(User.email == email.strip().lower()).with_for_update())
        ).scalar_one_or_none()
        if user is None or user.status != "active" or not way_in_open(BY_PASSWORD, user, provider):
            verify_password(None, password)
            raise LoginFailedError
        locked = user.locked_until is not None and user.locked_until > now
        ok = verify_password(user.password_hash, password)
        if locked or not ok:
            await record_failure(services, tx, user, now=now, ip=ip, locked=locked)
        elif user.password_expires_at is not None and user.password_expires_at <= now:
            expired = True
            await services.audit.append(
                tx,
                tenant_id=tenant_id,
                actor_type="user",
                actor_id=f"user:{user.id}",
                action="auth.login",
                outcome="failure",
                occurred_at=now,
                details={"ip": ip, "reason": "password_expired"},
            )
        else:
            if user.password_hash is not None and needs_rehash(user.password_hash):
                user.password_hash = rehash_password(password)
            if user.totp_enabled_at is not None:
                result = await issue_challenge(services, tx, user, method=BY_PASSWORD, now=now, ip=ip)
            else:
                tenant = await tx.get(Tenant, tenant_id)
                assert tenant is not None
                result = await start_session(
                    services, tx, user, provider=provider, mfa_required=tenant.mfa_required,
                    method=BY_PASSWORD, factor=None, now=now, ip=ip, user_agent=user_agent,
                )  # fmt: skip
    if result is None:  # failure state was committed above; report a generic failure
        services.metrics.auth_failures.labels("user_login").inc()
        raise PasswordExpiredError if expired else LoginFailedError
    return result


async def issue_challenge(
    services: Services, tx: AsyncSession, user: User, *, method: str, now: datetime, ip: str | None
) -> CodeChallenge:
    """One challenge per user: a new one replaces the last. Only its SHA-256 is stored."""
    challenge = generate_session_token()
    user.mfa_challenge_hash = sha256_hex(challenge)
    user.mfa_challenge_expires_at = now + timedelta(seconds=MFA_CHALLENGE_SECONDS)
    user.mfa_challenge_method = method
    await services.audit.append(
        tx,
        tenant_id=user.tenant_id,
        actor_type="user",
        actor_id=f"user:{user.id}",
        action=f"auth.login.{method}",
        occurred_at=now,
        details={"ip": ip, "next": "totp"},
    )
    return CodeChallenge(challenge, MFA_CHALLENGE_SECONDS)


async def record_failure(
    services: Services,
    tx: AsyncSession,
    user: User,
    *,
    now: datetime,
    ip: str | None,
    locked: bool,
    factor: str | None = None,
    action: str = "auth.login",
) -> None:
    """Counts a failed password or code toward the lockout (unless already locked) and audits it.

    ``factor`` names the second factor when the code was what failed: the password was right,
    so a lockout from it is a sign that someone else knows the password.
    """
    settings = services.settings
    if not locked:
        user.failed_login_count += 1
        if user.failed_login_count >= settings.login_max_failures:
            user.failed_login_count = 0
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
            ctx = EventContext(tenant_id=user.tenant_id, occurred_at=now, user_subject=user.email)
            if factor is None:
                severity, title, description = (
                    Severity.MEDIUM, "Dashboard account locked after repeated failed logins", ""
                )  # fmt: skip
            else:
                severity = Severity.HIGH
                title = "Dashboard account locked after repeated wrong second-factor codes"
                description = (
                    "The last failure was a wrong code after a correct password: someone other "
                    "than the user may know the password."
                )
            await store(
                tx,
                [
                    make_event(
                        ctx,
                        event_type="authentication",
                        category="authentication_failure",
                        severity=severity,
                        title=title,
                        description=description,
                        evidence={"ip": ip} if factor is None else {"ip": ip, "factor": factor},
                        action_taken="locked",
                    )
                ],
            )
    if user.locked_until is not None and user.locked_until > now:
        # A locked account keeps no pending sign-in: the first step must be passed again.
        user.mfa_challenge_hash = None
        user.mfa_challenge_expires_at = None
    details: dict[str, object] = {"ip": ip, "locked": locked}
    if factor is not None:
        details["factor"] = factor
    await services.audit.append(
        tx,
        tenant_id=user.tenant_id,
        actor_type="user",
        actor_id=f"user:{user.id}",
        action=action,
        outcome="failure",
        occurred_at=now,
        details=details,
    )


async def start_session(
    services: Services,
    tx: AsyncSession,
    user: User,
    *,
    provider: SsoProvider | None,
    mfa_required: bool,
    method: str,
    factor: str | None,
    now: datetime,
    ip: str | None,
    user_agent: str | None,
) -> LoginResult:
    """Every check has passed: ``factor`` names the second factor if one was used."""
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    user.mfa_challenge_hash = None
    user.mfa_challenge_expires_at = None
    token = generate_session_token()
    csrf = csrf_token_for(services, token)
    session = UserSession(
        id=uuid.uuid4(),
        tenant_id=user.tenant_id,
        user_id=user.id,
        token_hash=sha256_hex(token),
        csrf_token_hash=sha256_hex(csrf),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=services.settings.session_absolute_hours),
        ip=(ip or "")[:64] or None,
        user_agent=(user_agent or "")[:256] or None,
        method=method,
        mfa_verified=factor is not None,
        factor=factor,
    )
    tx.add(session)
    details: dict[str, object] = {"ip": ip, "session": str(session.id), "method": method}
    if factor is not None:
        details["factor"] = factor
    await services.audit.append(
        tx,
        tenant_id=user.tenant_id,
        actor_type="user",
        actor_id=f"user:{user.id}",
        action="auth.login",
        occurred_at=now,
        details=details,
    )
    return LoginResult(token, csrf, _principal(session, user, provider, mfa_required=mfa_required))


def _principal(
    session: UserSession, user: User, provider: SsoProvider | None, *, mfa_required: bool
) -> UserPrincipal:
    return UserPrincipal(
        tenant_id=user.tenant_id,
        user_id=user.id,
        email=user.email,
        display_name=user.display_name,
        roles=frozenset(user.roles),
        external_subject=user.external_subject,
        session_id=session.id,
        csrf_hash=session.csrf_token_hash,
        # Whoever knows the password has not come with it if this session began at the provider.
        password_change_required=user.password_change_required and session.method == BY_PASSWORD,
        mfa_enabled=user.totp_enabled_at is not None,
        # A factor reset by an administrator stops counting even if a session was missed.
        mfa_verified=session.mfa_verified
        and (session.factor == FACTOR_OF_PROVIDER or user.totp_enabled_at is not None),
        mfa_required=mfa_required,
        signed_in_with=session.method,
        has_password=user.password_hash is not None,
        sso_available=provider is not None and provider.enabled,
        sso_connected=connected(user, provider),
    )


async def resolve_session(services: Services, token: str) -> UserPrincipal | None:
    if not token or len(token) > 128:
        return None
    token_hash = sha256_hex(token)
    async with services.db.system_tx() as tx:
        tenant_id = (await tx.execute(select(func.hb_auth.resolve_session(token_hash)))).scalar_one_or_none()
    if tenant_id is None:
        return None
    now = services.clock.now()
    idle = timedelta(minutes=services.settings.session_idle_minutes)
    async with services.db.tenant_tx(tenant_id) as tx:
        row = (
            await tx.execute(
                select(UserSession, User, Tenant, SsoProvider)
                .join(User, User.id == UserSession.user_id)
                .join(Tenant, Tenant.id == UserSession.tenant_id)
                .outerjoin(SsoProvider, SsoProvider.tenant_id == UserSession.tenant_id)
                .where(UserSession.token_hash == token_hash)
            )
        ).one_or_none()
        if row is None:
            return None
        session, user, tenant, provider = row
        if (
            session.revoked_at is not None
            or session.expires_at <= now
            or now - session.last_seen_at > idle
            or user.status != "active"
            or tenant.status not in (TenantStatus.ACTIVE, TenantStatus.EVALUATION)
            or not way_in_open(session.method, user, provider)
        ):
            return None
        if now - session.last_seen_at > timedelta(seconds=60):
            session.last_seen_at = now
        found = _principal(session, user, provider, mfa_required=tenant.mfa_required)
        return replace(found, evaluation_only=tenant.status == TenantStatus.EVALUATION)


async def logout(services: Services, principal: UserPrincipal) -> None:
    now = services.clock.now()
    async with services.db.tenant_tx(principal.tenant_id) as tx:
        session = await tx.get(UserSession, principal.session_id)
        if session is not None and session.revoked_at is None:
            session.revoked_at = now
        await services.audit.append(
            tx,
            tenant_id=principal.tenant_id,
            actor_type="user",
            actor_id=principal.actor_id,
            action="auth.logout",
            occurred_at=now,
        )
