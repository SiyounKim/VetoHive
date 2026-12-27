"""What changes to a dashboard user's password and second factor have in common
(``honeybee.auth.passwords``, ``honeybee.auth.mfa``)."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.auth.users import UserPrincipal
from honeybee.db.models import User, UserSession
from honeybee.domain import Severity
from honeybee.events import EventContext, make_event, store
from honeybee.services import Services


class CredentialError(Exception):
    """A refused change, with the HTTP status and error code the API answers with."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


async def own_user(tx: AsyncSession, principal: UserPrincipal) -> User:
    """The signed-in user's row, locked: one of its credentials is about to change."""
    user = await tx.get(User, principal.user_id, with_for_update=True)
    assert user is not None  # the session resolved, so the user exists in this tenant
    return user


def require_password(user: User) -> None:
    """Changes to an account take its password. Somebody who signs in elsewhere has none."""
    if user.password_hash is None:
        raise CredentialError(
            409,
            "no_password",
            "You sign in at your organization's identity provider and have no password here",
        )


async def revoke_sessions(
    tx: AsyncSession, user_id: uuid.UUID, *, now: datetime, keep: uuid.UUID | None = None
) -> int:
    """Ends the user's live sessions, except ``keep``. Returns how many were ended."""
    stmt = (
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now)
        .returning(UserSession.id)
    )
    if keep is not None:
        stmt = stmt.where(UserSession.id != keep)
    return len((await tx.execute(stmt)).all())


async def weakened_event(
    tx: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    now: datetime,
    subject: str | None,
    title: str,
    description: str,
) -> None:
    ctx = EventContext(tenant_id=tenant_id, occurred_at=now, user_subject=subject)
    await store(
        tx,
        [
            make_event(
                ctx,
                event_type="authentication",
                category="authentication_weakened",
                severity=Severity.MEDIUM,
                title=title,
                description=description,
            )
        ],
    )


async def audit_own_change(
    services: Services,
    tx: AsyncSession,
    principal: UserPrincipal,
    action: str,
    *,
    now: datetime,
    details: dict[str, object] | None = None,
) -> None:
    await services.audit.append(
        tx,
        tenant_id=principal.tenant_id,
        actor_type="user",
        actor_id=principal.actor_id,
        action=action,
        target_type="user",
        target_id=str(principal.user_id),
        occurred_at=now,
        details=details,
    )
