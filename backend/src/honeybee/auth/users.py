"""Dashboard user authentication: password login, server-side sessions, CSRF, lockout.

* Passwords: Argon2id. Unknown tenants/users still run a dummy verification (timing).
* Lockout after ``login_max_failures`` consecutive failures for ``login_lockout_minutes``; the
  response does not reveal whether an account exists or is locked.
* Sessions: random 256-bit token in an HttpOnly, SameSite=Strict cookie; only its SHA-256 is
  stored. Idle and absolute timeouts. Logout revokes server-side.
* CSRF: per-session token, derived as HMAC(server key, session token), returned at login and
  by ``/v1/auth/me`` (so a reloaded dashboard can recover it) and required in ``X-CSRF-Token``
  for every state-changing request (double defence with SameSite cookies).
"""

from __future__ import annotations

import hmac
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import Tenant, User, UserSession
from honeybee.domain import Severity
from honeybee.events import EventContext, make_event, store
from honeybee.security.passwords import hash_password, needs_rehash, verify_password
from honeybee.security.tokens import generate_session_token, keyed_hash, sha256_hex
from honeybee.services import Services

SESSION_COOKIE = "hb_session"
CSRF_HEADER = "X-CSRF-Token"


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

    @property
    def actor_id(self) -> str:
        return f"user:{self.user_id}"

    def csrf_ok(self, token: str | None) -> bool:
        return bool(token) and hmac.compare_digest(sha256_hex(token or ""), self.csrf_hash)


@dataclass(frozen=True, slots=True)
class LoginResult:
    session_token: str
    csrf_token: str
    principal: UserPrincipal


class LoginFailedError(Exception):
    pass


def csrf_token_for(services: Services, session_token: str) -> str:
    """Synchronizer token bound to the session; recomputable server-side, unguessable without
    the session cookie (which scripts cannot read: HttpOnly)."""
    return keyed_hash(services.api_key_pepper, "csrf:" + session_token)


async def login(
    services: Services, *, tenant_slug: str, email: str, password: str, ip: str | None, user_agent: str | None
) -> LoginResult:
    now = services.clock.now()
    async with services.db.system_tx() as tx:
        tenant_id = (
            await tx.execute(select(func.hb_auth.resolve_tenant(tenant_slug[:63])))
        ).scalar_one_or_none()
    if tenant_id is None:
        verify_password(None, password)
        raise LoginFailedError

    result: LoginResult | None = None
    async with services.db.tenant_tx(tenant_id) as tx:
        user = (
            await tx.execute(select(User).where(User.email == email.strip().lower()).with_for_update())
        ).scalar_one_or_none()
        if user is None or user.status != "active":
            verify_password(None, password)
            raise LoginFailedError
        locked = user.locked_until is not None and user.locked_until > now
        ok = verify_password(user.password_hash, password)
        if locked or not ok:
            await _record_failure(services, tx, user, now=now, ip=ip, locked=locked)
        else:
            result = await _start_session(
                services, tx, user, password=password, now=now, ip=ip, user_agent=user_agent
            )
    if result is None:  # failure state was committed above; report a generic failure
        services.metrics.auth_failures.labels("user_login").inc()
        raise LoginFailedError
    return result


async def _record_failure(
    services: Services, tx: AsyncSession, user: User, *, now: datetime, ip: str | None, locked: bool
) -> None:
    settings = services.settings
    if not locked:
        user.failed_login_count += 1
        if user.failed_login_count >= settings.login_max_failures:
            user.failed_login_count = 0
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
            ctx = EventContext(tenant_id=user.tenant_id, occurred_at=now, user_subject=user.email)
            await store(
                tx,
                [
                    make_event(
                        ctx,
                        event_type="authentication",
                        category="authentication_failure",
                        severity=Severity.MEDIUM,
                        title="Dashboard account locked after repeated failed logins",
                        evidence={"ip": ip},
                        action_taken="locked",
                    )
                ],
            )
    await services.audit.append(
        tx,
        tenant_id=user.tenant_id,
        actor_type="user",
        actor_id=f"user:{user.id}",
        action="auth.login",
        outcome="failure",
        occurred_at=now,
        details={"ip": ip, "locked": locked},
    )


async def _start_session(
    services: Services,
    tx: AsyncSession,
    user: User,
    *,
    password: str,
    now: datetime,
    ip: str | None,
    user_agent: str | None,
) -> LoginResult:
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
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
    )
    tx.add(session)
    await services.audit.append(
        tx,
        tenant_id=user.tenant_id,
        actor_type="user",
        actor_id=f"user:{user.id}",
        action="auth.login",
        occurred_at=now,
        details={"ip": ip, "session": str(session.id)},
    )
    principal = UserPrincipal(
        tenant_id=user.tenant_id,
        user_id=user.id,
        email=user.email,
        display_name=user.display_name,
        roles=frozenset(user.roles),
        external_subject=user.external_subject,
        session_id=session.id,
        csrf_hash=session.csrf_token_hash,
    )
    return LoginResult(token, csrf, principal)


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
                select(UserSession, User, Tenant)
                .join(User, User.id == UserSession.user_id)
                .join(Tenant, Tenant.id == UserSession.tenant_id)
                .where(UserSession.token_hash == token_hash)
            )
        ).one_or_none()
        if row is None:
            return None
        session, user, tenant = row
        if (
            session.revoked_at is not None
            or session.expires_at <= now
            or now - session.last_seen_at > idle
            or user.status != "active"
            or tenant.status != "active"
        ):
            return None
        if now - session.last_seen_at > timedelta(seconds=60):
            session.last_seen_at = now
        return UserPrincipal(
            tenant_id=tenant_id,
            user_id=user.id,
            email=user.email,
            display_name=user.display_name,
            roles=frozenset(user.roles),
            external_subject=user.external_subject,
            session_id=session.id,
            csrf_hash=session.csrf_token_hash,
        )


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
