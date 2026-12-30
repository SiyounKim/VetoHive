"""A database that was restored from a backup (RR-33, ADR-0024): is it whole, and is it safe to use?

``verify_database`` answers the first question before anybody uses it. A dump that was restored without an
error can still be of no use: from the wrong version, without the rules that keep tenants apart, cut off, or
sealed with keys that nobody has any more. So it is asked for what the gateway depends on.

``make_safe`` is about the second. A restored database is right about the time of the backup and wrong about
now. A key that was revoked since opens the door again, somebody who left can sign in, an approval that was
used can be used once more, and a refund that was paid is not on record, so an agent that asks again gets it
again. Nothing in the database can tell. So every agent of every tenant is stopped (the tenant's emergency
stop), every session ended and every open approval cancelled, until an administrator of the tenant has
compared the time since the backup with what the outside knows, and releases the stop. docs/recovery.md says
what to compare.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.audit import OLDER_KEY, AuditLogger
from honeybee.auth import mfa, sso
from honeybee.db.models import (
    TENANT_SCOPED_TABLES,
    Approval,
    AuditLog,
    Base,
    ConnectorSecret,
    SsoProvider,
    Tenant,
    User,
    UserSession,
    Webhook,
)
from honeybee.db.schema import REVISION, current_revision, schema_state
from honeybee.db.session import Database
from honeybee.domain import Severity
from honeybee.events import EventContext, make_event, store
from honeybee.gateway import credentials
from honeybee.retention import tenant_ids
from honeybee.security.crypto import DecryptionError, KeyRing
from honeybee.services import delegation_secret_context
from honeybee.webhooks import secret_context as webhook_secret_context

OPEN_APPROVALS = ("pending", "approved")


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    ok: bool
    detail: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"check": self.name, "ok": self.ok, **self.detail}


async def verify_database(
    owner: Database, app: Database, audit: AuditLogger, keyring: KeyRing, *, made_safe: bool = False
) -> list[Check]:
    """What the gateway depends on, looked at with the role that it uses. ``owner`` is only asked which
    tenants there are. With ``made_safe``, also whether ``make_safe`` has been here."""
    async with owner.system_tx() as tx:
        revision = await current_revision(tx)
    schema = Check("schema", schema_state(revision) == "ok", {"revision": revision, "expected": REVISION})
    if not schema.ok:
        return [schema]  # the other questions are about tables that may not be there
    checks = [schema, await _isolation(app)]
    tenants = await tenant_ids(owner)
    checks.append(await _audit_chains(app, audit, tenants))
    checks.append(await _secrets(app, keyring, tenants))
    if made_safe:
        checks.append(await _made_safe(app, tenants))
    return checks


# What the database itself has to refuse to the role that serves requests (ADR-0003, ADR-0005).
_TABLES = text(
    """
    SELECT c.relname AS name, c.relrowsecurity AND c.relforcerowsecurity AS forced,
           EXISTS (SELECT FROM pg_policy p
                   WHERE p.polrelid = c.oid AND p.polname = 'tenant_isolation') AS policy,
           has_table_privilege(c.oid, 'SELECT') AS readable, pg_get_userbyid(c.relowner) = current_user AS own
    FROM pg_class c WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace
    """
)
_ROLE = text(
    """
    SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb AS too_much,
           has_table_privilege(a.oid, 'UPDATE') OR has_table_privilege(a.oid, 'DELETE')
             OR has_table_privilege(a.oid, 'TRUNCATE') AS changes_the_audit_log
    FROM pg_roles r LEFT JOIN pg_class a ON a.oid = to_regclass('public.audit_log')
    WHERE r.rolname = current_user
    """
)
# Lookups across tenants that the role of the API may only make through these functions. Each runs with the
# rights of its owner, and answers one question.
LOOKUP_FUNCTIONS = frozenset(
    {
        "open_calls",
        "outbox_backlog",
        "outbox_due_tenants",
        "resolve_api_key",
        "resolve_session",
        "resolve_tenant",
        "webhook_backlog",
        "webhooks_due",
    }
)
_FUNCTIONS = text(
    """
    SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'hb_auth' AND p.prosecdef AND pg_get_userbyid(p.proowner) <> current_user
      AND has_schema_privilege(n.oid, 'USAGE') AND has_function_privilege(p.oid, 'EXECUTE')
    """
)


async def _isolation(app: Database) -> Check:
    async with app.system_tx() as tx:
        tables = {row.name: row for row in await tx.execute(_TABLES)}
        role = (await tx.execute(_ROLE)).one()
        functions = set((await tx.execute(_FUNCTIONS)).scalars())
        # Without a tenant, this role sees nothing, whatever is in the tables.
        unasked = await tx.scalar(select(func.count()).select_from(Tenant))
    problems = [f"the table {name} is missing" for name in Base.metadata.tables if name not in tables]
    for name in ("tenants", *TENANT_SCOPED_TABLES):
        if (table := tables.get(name)) is not None and not (table.forced and table.policy):
            problems.append(f"the table {name} does not keep tenants apart")
    problems += [f"the table {name} belongs to the role of the API" for name, t in tables.items() if t.own]
    problems += [
        f"the API cannot read the table {name}"
        for name in Base.metadata.tables
        if name in tables and not tables[name].readable
    ]
    if role.too_much:
        problems.append("the role of the API is a superuser, bypasses row-level security or creates roles")
    if role.changes_the_audit_log:
        problems.append("the role of the API can change the audit log")
    problems += [f"the API cannot use the function {name}" for name in sorted(LOOKUP_FUNCTIONS - functions)]
    if unasked:
        problems.append("the role of the API sees rows without having said for which tenant")
    return Check("isolation", not problems, {"tables": len(tables), "problems": problems})


async def _audit_chains(app: Database, audit: AuditLogger, tenants: list[uuid.UUID]) -> Check:
    entries, newest, broken, older_key = 0, None, [], []
    for tenant_id in tenants:
        async with app.tenant_tx(tenant_id, snapshot=True) as tx:
            result = await audit.verify(tx, tenant_id)
            last = await tx.scalar(select(func.max(AuditLog.occurred_at)))
        entries += result.checked
        if last is not None and (newest is None or last > newest):
            newest = last
        if result.error == OLDER_KEY:  # the backup is from before the key was changed
            older_key.append(str(tenant_id))
        elif not result.ok:
            broken.append({"tenant_id": str(tenant_id), "error": result.error, "seq": result.failed_seq})
    detail = {
        "tenants": len(tenants),
        "entries": entries,
        "newest_entry_at": newest.isoformat() if newest else None,
        "broken": broken,
        "under_an_older_key": older_key,  # then honeybee rotate-audit-key has to be run again
    }
    return Check("audit", not broken, detail)


async def stored_secrets(tx: AsyncSession, tenant_id: uuid.UUID) -> list[tuple[str, str, str]]:
    """The secrets of a tenant that are stored encrypted: column, ciphertext, and what it is bound to."""
    found: list[tuple[str, str, str]] = []
    if sealed := await tx.scalar(select(Tenant.delegation_secret_enc)):
        found.append(("tenants.delegation_secret_enc", sealed, delegation_secret_context(tenant_id)))
    for user_id, factor in await tx.execute(select(User.id, User.totp_secret_enc)):
        if factor is not None:
            found.append(("users.totp_secret_enc", factor, mfa.secret_context(tenant_id, user_id)))
    for client in (await tx.execute(select(SsoProvider.client_secret_enc))).scalars():
        found.append(("sso_providers.client_secret_enc", client, sso.secret_context(tenant_id)))
    for name, value in await tx.execute(select(ConnectorSecret.name, ConnectorSecret.secret_enc)):
        found.append(("connector_secrets.secret_enc", value, credentials.secret_context(tenant_id, name)))
    for hook_id, key in await tx.execute(select(Webhook.id, Webhook.secret_enc)):
        found.append(("webhooks.secret_enc", key, webhook_secret_context(tenant_id, hook_id)))
    return found


async def _secrets(app: Database, keyring: KeyRing, tenants: list[uuid.UUID]) -> Check:
    checked, unreadable = 0, []
    for tenant_id in tenants:
        async with app.tenant_tx(tenant_id) as tx:
            found = await stored_secrets(tx, tenant_id)
        for column, sealed, context in found:
            checked += 1
            try:
                keyring.decrypt(sealed, context=context)
            except DecryptionError:
                unreadable.append({"tenant_id": str(tenant_id), "column": column})
    return Check("secrets", not unreadable, {"checked": checked, "unreadable": unreadable})


async def _made_safe(app: Database, tenants: list[uuid.UUID]) -> Check:
    still_open = []
    for tenant_id in tenants:
        async with app.tenant_tx(tenant_id) as tx:
            stopped = await tx.scalar(select(Tenant.kill_switch))
            sessions = await tx.scalar(
                select(func.count()).select_from(UserSession).where(UserSession.revoked_at.is_(None))
            )
            approvals = await tx.scalar(
                select(func.count()).select_from(Approval).where(Approval.status.in_(OPEN_APPROVALS))
            )
        if not stopped or sessions or approvals:
            still_open.append(str(tenant_id))
    return Check("made_safe", not still_open, {"tenants": len(tenants), "not_made_safe": still_open})


async def make_safe(
    app: Database, audit: AuditLogger, tenant_id: uuid.UUID, *, now: datetime
) -> dict[str, Any]:
    """Stop a tenant's agents and end everything that was open when the backup was made. Safe to repeat."""
    async with app.tenant_tx(tenant_id) as tx:
        tenant = (await tx.execute(select(Tenant).with_for_update())).scalar_one()
        newest = await tx.scalar(select(func.max(AuditLog.occurred_at)))
        until = newest.isoformat(timespec="seconds") if newest else "it was made"
        reason = (
            f"Restored from a backup. Nothing after {until} is on record here: check what was revoked, "
            "changed or carried out since, and then release this stop."
        )
        stopped_before = tenant.kill_switch
        if not stopped_before:
            tenant.kill_switch, tenant.kill_switch_reason, tenant.kill_switch_changed_at = True, reason, now
        sessions = await _count(
            tx, update(UserSession).where(UserSession.revoked_at.is_(None)).values(revoked_at=now)
        )
        challenge = or_(User.mfa_challenge_hash.is_not(None), User.mfa_challenge_expires_at.is_not(None))
        cleared = {"mfa_challenge_hash": None, "mfa_challenge_expires_at": None, "mfa_challenge_method": None}
        await _count(tx, update(User).where(challenge).values(cleared))
        # Whoever approved one stays on record. What it was for may have been carried out since.
        approvals = await _count(
            tx, update(Approval).where(Approval.status == "approved").values(status="cancelled")
        )
        approvals += await _count(
            tx,
            update(Approval)
            .where(Approval.status == "pending")
            .values(status="cancelled", decided_at=now, decision_note=reason),
        )
        await store(
            tx,
            [
                make_event(
                    EventContext(tenant_id=tenant_id, occurred_at=now),
                    event_type="response_action",
                    category="policy_violation",
                    severity=Severity.HIGH,
                    title="Database restored from a backup: every agent is stopped",
                    description=reason,
                    action_taken="kill_switch_on",
                )
            ],
        )
        done = {
            "newest_entry_at": newest.isoformat() if newest else None,
            "stopped_before": stopped_before,
            "sessions_ended": sessions,
            "approvals_cancelled": approvals,
        }
        await audit.append(
            tx,
            tenant_id=tenant_id,
            actor_type="system",
            actor_id="system:cli",
            action="database.restored",
            target_type="tenant",
            target_id=str(tenant_id),
            occurred_at=now,
            details=done,
        )
    return {"tenant_id": str(tenant_id), **done}


async def _count(tx: AsyncSession, statement: Any) -> int:
    result = await tx.execute(statement.execution_options(synchronize_session=False))
    return int(getattr(result, "rowcount", 0) or 0)
