"""Dashboard passwords: their owner changes them, and someone else can only set a temporary one
(ADR-0012, RR-7).

* Whoever creates an account or resets a password knows it. Such a password is temporary: it stops
  working after ``temporary_password_hours``, and until its owner has chosen another, the API
  refuses the session everything but the routes under ``/v1/auth`` (``honeybee.api.deps.require``).
* ``change_password`` takes the current password. Wrong ones count toward the lockout. It ends the
  user's other sessions and any sign-in that waits for a code.
* ``set_temporary_password`` is for a forgotten one: an administrator
  (``POST /v1/admin/users/{id}/password/reset``) or the operator (``honeybee reset-password``)
  passes the new password on. It ends the user's sessions and a lockout, leaves the second factor
  alone, and raises an ``authentication_weakened`` event.

Passwords never reach the audit log or events.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.auth.credentials import (
    CredentialError,
    audit_own_change,
    own_user,
    require_password,
    revoke_sessions,
    weakened_event,
)
from honeybee.auth.users import UserPrincipal, record_failure
from honeybee.db.models import User
from honeybee.security.passwords import WeakPasswordError, hash_password, verify_password
from honeybee.services import Services


async def hash_new_password(password: str, *, context: Iterable[str] = ()) -> str:
    """Checks the strength of a new password and hashes it, in a thread: the estimate alone can take
    a third of a second for a password written to be slow."""
    try:
        return await asyncio.to_thread(hash_password, password, context=tuple(context))
    except WeakPasswordError as exc:
        raise CredentialError(422, "weak_password", str(exc)) from exc


def _replace(user: User, password_hash: str) -> None:
    user.password_hash = password_hash
    # Whoever passed the password step with the old password does not get to finish it.
    user.mfa_challenge_hash = None
    user.mfa_challenge_expires_at = None


async def change_password(
    services: Services, principal: UserPrincipal, *, current: str, new: str, ip: str | None
) -> int:
    """The user chooses a new password. Returns how many of their other sessions were ended."""
    now = services.clock.now()
    password_hash = await hash_new_password(new, context=(principal.email, principal.display_name))
    async with services.db.tenant_tx(principal.tenant_id) as tx:
        user = await own_user(tx, principal)
        require_password(user)
        locked = user.locked_until is not None and user.locked_until > now
        verified = not locked and verify_password(user.password_hash, current)
        if not verified:
            await record_failure(
                services, tx, user, now=now, ip=ip, locked=locked, action="auth.password.change"
            )
        elif new == current:
            raise CredentialError(
                422, "password_unchanged", "The new password is the same as the current one"
            )
        else:
            was_temporary = user.password_change_required
            _replace(user, password_hash)
            user.password_change_required = False
            user.password_expires_at = None
            revoked = await revoke_sessions(tx, user.id, now=now, keep=principal.session_id)
            await audit_own_change(
                services, tx, principal, "auth.password.change", now=now,
                details={"was_temporary": was_temporary, "sessions_revoked": revoked},
            )  # fmt: skip
    if not verified:  # the failure was committed above
        raise CredentialError(
            403, "reauthentication_failed", "Wrong password, or the account is temporarily locked"
        )
    return revoked


async def set_temporary_password(
    tx: AsyncSession,
    user: User,
    password_hash: str,
    *,
    now: datetime,
    hours: int,
    title: str,
    description: str,
) -> int:
    """Someone other than the user (whose row is locked) sets a password for them. Returns how many
    sessions were ended. The caller writes the audit entry."""
    _replace(user, password_hash)
    user.password_change_required = True
    user.password_expires_at = now + timedelta(hours=hours)
    user.failed_login_count = 0
    user.locked_until = None
    await weakened_event(
        tx, tenant_id=user.tenant_id, now=now, subject=user.email, title=title, description=description
    )
    return await revoke_sessions(tx, user.id, now=now)
