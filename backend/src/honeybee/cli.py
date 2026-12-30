"""Operator command line: ``honeybee <command>``.

* ``serve``          run the API (uvicorn)
* ``migrate``        apply database migrations as the schema owner
* ``check-policies`` say what this version takes for nothing in the active policies and the tools, before you
                     update to it
* ``check-rollback`` say what an older version would not keep to, before you go back to it
* ``create-tenant``  provision a tenant and its first administrator
* ``verify-audit``   recompute a tenant's audit HMAC chain
* ``prune``          delete records older than each tenant's retention windows (RR-36), once or every N hours
* ``verify-restore`` say whether a database restored from a backup is whole (RR-33)
* ``after-restore``  make it safe to use: stop every agent, end every session, cancel open approvals
* ``reset-password`` give a dashboard user a temporary password (break-glass)
* ``reset-mfa``      remove a dashboard user's second factor (break-glass)
* ``allow-passwords`` accept passwords again where only an identity provider signs people in (break-glass)
* ``gen-secrets``    print fresh random keys for a production environment file
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import os
import secrets
import ssl
import sys
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from honeybee.config import JobSettings, StoreSettings, audit_key_ring, get_settings, load_file_secrets

if TYPE_CHECKING:
    from honeybee.audit import AuditLogger
    from honeybee.db.session import Database


def _owner_url() -> str:
    settings = get_settings()
    if settings.database_owner_url is None:
        sys.exit("HONEYBEE_DATABASE_OWNER_URL is required for this command")
    return settings.database_owner_url.get_secret_value()


def _named(url: str, database: str | None) -> str:
    """The URL of another database, on the same server and with the same credentials."""
    from sqlalchemy import make_url

    return url if database is None else make_url(url).set(database=database).render_as_string(False)


def _database(url: str, settings: StoreSettings | None = None, **options: Any) -> Database:
    """One connection, made as the API makes its own (ADR-0021)."""
    from honeybee.db.session import Database
    from honeybee.tls import database_ssl

    context = database_ssl(settings or get_settings(), url)
    return Database(url, pool_size=1, max_overflow=0, ssl_context=context, **options)


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    from honeybee.logs import logging_config
    from honeybee.tls import TLS12_CIPHERS

    if args.surface:
        os.environ["HONEYBEE_API_SURFACE"] = args.surface
        get_settings.cache_clear()
    settings = get_settings()
    uvicorn.run(
        "honeybee.app:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        workers=args.workers,
        proxy_headers=False,  # client IPs come from trusted_proxy_count, not uvicorn
        server_header=False,
        # honeybee.access replaces uvicorn's access log (no raw paths, queries or client IPs).
        access_log=False,
        log_config=logging_config(settings.log_format, settings.log_level),
        # HTTPS when HONEYBEE_TLS_CERT_FILE and HONEYBEE_TLS_KEY_FILE are set (honeybee.tls).
        ssl_certfile=settings.tls_cert_file,
        ssl_keyfile=settings.tls_key_file,
        ssl_ciphers=TLS12_CIPHERS,
        **_client_certificates(settings.tls_client_ca_file),
    )


def _client_certificates(ca_file: Path | None) -> dict[str, Any]:
    """Options for uvicorn: ask clients for a certificate, and tell the application which one they have."""
    if ca_file is None:
        return {}
    return {
        "ssl_ca_certs": ca_file,
        "ssl_cert_reqs": ssl.CERT_OPTIONAL,  # one that does not verify ends the connection, none does not
        "http": "honeybee.serving:WithClientCertificate",
    }


async def _schema_of(url: str) -> str | None:
    from honeybee.db.schema import current_revision

    db = _database(url, StoreSettings())  # migrate is given no keys
    try:
        async with db.system_tx() as tx:
            return await current_revision(tx)
    finally:
        await db.dispose()


def cmd_migrate(args: argparse.Namespace) -> None:
    from alembic import command
    from alembic.config import Config

    from honeybee.db.schema import REVISION, schema_state
    from honeybee.db.session import DatabaseUnavailableError

    # Migrations need the schema owner's URL and nothing else, so this command neither loads nor
    # requires the application's keys (a migration container is given only that one secret).
    load_file_secrets()
    if not os.environ.get("HONEYBEE_DATABASE_OWNER_URL"):
        sys.exit("HONEYBEE_DATABASE_OWNER_URL (or HONEYBEE_DATABASE_OWNER_URL_FILE) is required")
    os.environ["HONEYBEE_DATABASE_OWNER_URL"] = _named(
        os.environ["HONEYBEE_DATABASE_OWNER_URL"], args.database
    )
    try:
        found = asyncio.run(_schema_of(os.environ["HONEYBEE_DATABASE_OWNER_URL"]))
    except DatabaseUnavailableError as exc:
        sys.exit(f"the database cannot be used: {exc}")
    if schema_state(found) == "ahead":
        # Somebody has gone back to this version (docs/recovery.md). It has no migration to the newer schema
        # and needs none.
        print(
            f"the database has schema {found}, from a later version than this one ({REVISION}): kept as it is"
        )
        return
    if schema_state(found) == "incompatible":
        sys.exit(
            f"this version cannot work with the database: it has schema {found}, and this version knows the "
            f"schemas up to {REVISION}. Run a later version, or restore a backup from before the update"
        )
    here = os.path.dirname(os.path.abspath(__file__))
    ini = os.environ.get("HONEYBEE_ALEMBIC_INI") or os.path.join(here, "..", "..", "alembic.ini")
    command.upgrade(Config(ini), "head")
    print("migrations applied")
    if not asyncio.run(_check_policies(os.environ["HONEYBEE_DATABASE_OWNER_URL"], StoreSettings())):
        print(
            "These policies are in force and have parts without effect, or the changes that these tools make "
            "wait for a person: docs/recovery.md, Updating"
        )


def _new_password(path: str | None, *, prompt: str, option: str) -> str:
    """From a file or the terminal, never from the command line, where other processes can see it."""
    if path:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    try:
        return getpass.getpass(f"{prompt} (min 12 chars): ")
    except EOFError:  # no terminal, e.g. `docker compose run -T`
        sys.exit(f"no terminal to read the password from; pass {option}")


async def _create_tenant(args: argparse.Namespace, password: str) -> None:
    from honeybee.audit import AuditLogger
    from honeybee.bootstrap import provision_tenant

    settings = get_settings()
    db = _database(_owner_url())
    try:
        result = await provision_tenant(
            db,
            AuditLogger(audit_key_ring(settings.audit_hmac_key)),
            slug=args.slug,
            name=args.name,
            admin_email=args.admin_email,
            admin_password=password,
            temporary_password_hours=None if args.no_password_change else settings.temporary_password_hours,
            plan=args.plan,
            evaluation=args.evaluation,
        )
    finally:
        await db.dispose()
    print(f"tenant {args.slug} created: id={result.tenant_id} admin_user={result.admin_user_id}")
    if args.evaluation:
        print("it can run shadow evaluations, and connect nothing until honeybee activate-tenant")
    if not args.no_password_change:
        print(
            "the administrator has to choose their own password at the first sign-in, "
            f"within {settings.temporary_password_hours} hours"
        )


def cmd_create_tenant(args: argparse.Namespace) -> None:
    from sqlalchemy.exc import IntegrityError

    from honeybee.security.passwords import WeakPasswordError

    password = _new_password(
        args.admin_password_file, prompt="Administrator password", option="--admin-password-file"
    )
    try:
        asyncio.run(_create_tenant(args, password))
    except WeakPasswordError as exc:
        sys.exit(f"create-tenant: {exc}")
    except IntegrityError:
        sys.exit(f"tenant {args.slug!r} already exists; nothing was changed")


async def _activate_tenant(tenant_id: uuid.UUID) -> str:
    from datetime import UTC, datetime

    from honeybee.audit import AuditLogger
    from honeybee.bootstrap import activate_tenant

    settings = get_settings()
    db = _database(_owner_url())
    try:
        audit = AuditLogger(audit_key_ring(settings.audit_hmac_key))
        return await activate_tenant(db, audit, tenant_id, datetime.now(UTC))
    finally:
        await db.dispose()


def cmd_activate_tenant(args: argparse.Namespace) -> None:
    before = asyncio.run(_activate_tenant(uuid.UUID(args.tenant_id)))
    if before != "evaluation":
        sys.exit(f"activate-tenant: nothing was changed, its status is {before}")
    print("it can connect its systems now")


async def _verify(tenant_id: uuid.UUID) -> bool:
    from honeybee.audit import AuditLogger

    settings = get_settings()
    db = _database(settings.database_url.get_secret_value(), statement_timeout=None)
    try:
        async with db.tenant_tx(tenant_id, snapshot=True) as tx:
            result = await AuditLogger(audit_key_ring(settings.audit_hmac_key)).verify(tx, tenant_id)
    finally:
        await db.dispose()
    print(result.as_dict())
    return result.ok


def cmd_verify_audit(args: argparse.Namespace) -> None:
    sys.exit(0 if asyncio.run(_verify(uuid.UUID(args.tenant_id))) else 2)


async def _rotate_audit_key(only: uuid.UUID | None) -> bool:
    """Moves every audit trail to the newest version of the key, then verifies each from end to end."""
    import json
    from datetime import UTC, datetime

    from honeybee.audit import AuditKeyError, AuditLogger
    from honeybee.retention import tenant_ids
    from honeybee.trails import TrailsBehindError, move_to_newest_key

    audit = AuditLogger(audit_key_ring(get_settings().audit_hmac_key))
    owner = _database(_owner_url(), statement_timeout=None)
    whole = True
    try:
        tenants = [only] if only else await tenant_ids(owner)
        now = datetime.now(UTC)
        async for said in move_to_newest_key(owner, audit, tenants, now=now, named=only is not None):
            print(json.dumps({"changed": said}, sort_keys=True), flush=True)
        for tenant_id in tenants:
            async with owner.tenant_tx(tenant_id, snapshot=True) as tx:
                result = await audit.verify(tx, tenant_id)
            whole = whole and result.ok
            found = {"tenant_id": str(tenant_id), **result.as_dict()}
            print(json.dumps({"verified": found}, sort_keys=True), flush=True)
    except AuditKeyError as exc:
        sys.exit(f"rotate-audit-key: {exc}. Name every version of the key that is still in use")
    except TrailsBehindError as exc:
        sys.exit(f"rotate-audit-key: {exc}")
    finally:
        await owner.dispose()
    return whole


def cmd_rotate_audit_key(args: argparse.Namespace) -> None:
    only = uuid.UUID(args.tenant_id) if args.tenant_id else None
    sys.exit(0 if asyncio.run(_rotate_audit_key(only)) else 2)


async def _check_trails(db: Database, audit: AuditLogger, tenants: list[uuid.UUID]) -> None:
    """Verifies every audit trail from end to end, and puts on record how many are not whole (an alert)."""
    import json
    from datetime import UTC, datetime

    from honeybee.maintenance import record_run
    from honeybee.trails import check

    started = datetime.now(UTC)
    found = await check(db, audit, tenants)
    async with db.system_tx() as tx:
        finished = datetime.now(UTC)
        await record_run(tx, "audit", started_at=started, finished_at=finished, details=found.as_dict())
    print(
        json.dumps({"audit": found.as_dict() | {"waiting": len(found.waiting)}}, sort_keys=True), flush=True
    )
    for trail in found.broken:
        print(f"prune: this audit trail is not whole: {json.dumps(trail)}", file=sys.stderr, flush=True)
    if found.waiting:
        print(
            f"prune: {len(found.waiting)} audit trails wait for honeybee rotate-audit-key: there is a newer "
            "version of the key",
            file=sys.stderr,
            flush=True,
        )


PRUNE_BUSY, PRUNE_CLOCK = 3, 4  # exit statuses: another run had a tenant, or the clocks disagree


async def _prune(args: argparse.Namespace, settings: JobSettings) -> tuple[int, bool]:
    """One run. Returns the exit status, and whether a limit was met, so that there may be more to delete."""
    import json
    from datetime import UTC, datetime

    from honeybee.audit import AuditLogger
    from honeybee.maintenance import forget_old_runs, record_run
    from honeybee.retention import ClockSkewError, prune_tenant, tenant_ids

    # As the schema owner: the application role cannot delete audit entries (ADR-0005). Without a limit
    # on a statement: the first run may have years to delete.
    db = _database(settings.database_owner_url.get_secret_value(), settings, statement_timeout=None)
    audit = AuditLogger(audit_key_ring(settings.audit_hmac_key))
    started = datetime.now(UTC)
    skipped, deleted, more = 0, 0, False
    try:
        targets = [uuid.UUID(args.tenant_id)] if args.tenant_id else await tenant_ids(db)
        for tenant_id in targets:
            try:
                report = await prune_tenant(
                    db, audit, tenant_id, now=datetime.now(UTC), limit=args.limit, dry_run=args.dry_run
                )
            except ClockSkewError as exc:
                print(f"prune: {exc}", file=sys.stderr)
                return PRUNE_CLOCK, False
            skipped += report.skipped
            deleted += report.total
            more = more or any(count >= args.limit for count in report.deleted.values())
            print(json.dumps(report.as_dict(), sort_keys=True), flush=True)
        if not (args.tenant_id or args.dry_run or skipped):  # a whole run: honeybee.maintenance
            finished = datetime.now(UTC)
            async with db.system_tx() as tx:
                await record_run(
                    tx, "prune", started_at=started, finished_at=finished,
                    details={"tenants": len(targets), "rows": deleted},
                )  # fmt: skip
                await forget_old_runs(tx, finished)
            if not more:
                await _check_trails(db, audit, targets)
    finally:
        await db.dispose()
    return PRUNE_BUSY if skipped else 0, more


async def _prune_again_and_again(args: argparse.Namespace, settings: JobSettings) -> None:
    """A run when the last one on record is that long ago, whoever made it, and so also after a restart.
    With it, every audit trail is verified: when that did not get done, both are done again."""
    from datetime import UTC, datetime

    from honeybee.maintenance import last_success

    while True:
        wait = float(args.retry_seconds)
        try:
            db = _database(settings.database_owner_url.get_secret_value(), settings)
            try:
                async with db.system_tx() as tx:
                    made = await last_success(tx)
            finally:
                await db.dispose()
            both = [made["prune"], made["audit"]]
            ages = [(datetime.now(UTC) - last).total_seconds() if last else float("inf") for last in both]
            age = max(ages)
            due_in = args.every_hours * 3600 - age
            if due_in > 0:
                wait = due_in
            else:
                status, more = await _prune(args, settings)
                if status == 0:
                    wait = 0 if more else args.every_hours * 3600
        except Exception as exc:  # noqa: BLE001 - the database is away, say: it goes on when that is back
            print(f"prune: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        await asyncio.sleep(wait)


def cmd_prune(args: argparse.Namespace) -> None:
    if args.limit < 1:
        sys.exit("--limit must be at least 1")
    load_file_secrets()
    if not os.environ.get("HONEYBEE_DATABASE_OWNER_URL"):
        sys.exit("HONEYBEE_DATABASE_OWNER_URL is required for this command")
    settings = JobSettings()
    if args.every_hours is None:
        sys.exit(asyncio.run(_prune(args, settings))[0])
    if args.every_hours < 1 or args.tenant_id or args.dry_run:
        sys.exit("--every-hours takes a number above 0, and goes with neither --tenant-id nor --dry-run")
    asyncio.run(_prune_again_and_again(args, settings))


async def _check_policies(url: str, settings: StoreSettings | None = None) -> bool:
    import json

    from honeybee.outdated import outdated

    owner = _database(url, settings)
    try:
        found = await outdated(owner)
    finally:
        await owner.dispose()
    for policy in found:
        print(json.dumps(policy, sort_keys=True))
    return not found


def cmd_check_policies(args: argparse.Namespace) -> None:
    sys.exit(0 if asyncio.run(_check_policies(_owner_url())) else 2)


async def _check_readiness(only: uuid.UUID | None) -> bool:
    import json
    from datetime import UTC, datetime

    from honeybee.readiness import readiness
    from honeybee.retention import tenant_ids

    owner = _database(_owner_url())
    try:
        tenants = [only] if only else await tenant_ids(owner)
        found = await readiness(owner, get_settings(), tenants=tenants, now=datetime.now(UTC))
    finally:
        await owner.dispose()
    for finding in found:
        print(json.dumps(finding.as_dict()))
    return all(finding.ok for finding in found)


def cmd_check_readiness(args: argparse.Namespace) -> None:
    only = uuid.UUID(args.tenant_id) if args.tenant_id else None
    sys.exit(0 if asyncio.run(_check_readiness(only)) else 2)


async def _check_rollback(to: str) -> int:
    import json

    from honeybee.rollback import losses, of_settings

    owner = _database(_owner_url())
    try:
        found = of_settings(get_settings(), to) + await losses(owner, to)
    finally:
        await owner.dispose()
    for loss in found:
        print(json.dumps(loss, sort_keys=True))
    effects = {loss["effect"] for loss in found}
    return 3 if "breaks" in effects else 2 if "opens" in effects else 0


def cmd_check_rollback(args: argparse.Namespace) -> None:
    from honeybee.db.schema import REVISION
    from honeybee.rollback import OLDEST

    if not (args.to.isdigit() and OLDEST <= args.to <= REVISION and len(args.to) == len(REVISION)):
        sys.exit(f"--to is the schema of the version to go back to, from {OLDEST} to {REVISION}")
    sys.exit(asyncio.run(_check_rollback(args.to)))


async def _verify_restore(database: str | None, made_safe: bool) -> bool:
    import json

    from honeybee.audit import AuditLogger
    from honeybee.config import parse_key_ring
    from honeybee.restore import verify_database
    from honeybee.security.crypto import KeyRing

    settings = get_settings()
    owner = _database(_named(_owner_url(), database), statement_timeout=None)
    app = _database(_named(settings.database_url.get_secret_value(), database), statement_timeout=None)
    try:
        checks = await verify_database(
            owner,
            app,
            AuditLogger(audit_key_ring(settings.audit_hmac_key)),
            KeyRing(parse_key_ring(settings.encryption_keys.get_secret_value())),
            made_safe=made_safe,
        )
    finally:
        await owner.dispose()
        await app.dispose()
    for check in checks:
        print(json.dumps(check.as_dict(), sort_keys=True))
    return all(check.ok for check in checks)


def cmd_verify_restore(args: argparse.Namespace) -> None:
    sys.exit(0 if asyncio.run(_verify_restore(args.database, args.made_safe)) else 2)


async def _after_restore(database: str) -> None:
    import json
    from datetime import UTC, datetime

    from honeybee.audit import AuditLogger
    from honeybee.restore import make_safe
    from honeybee.retention import tenant_ids

    settings = get_settings()
    audit = AuditLogger(audit_key_ring(settings.audit_hmac_key))
    owner = _database(_named(_owner_url(), database))  # which tenants there are: only it can see them all
    app = _database(_named(settings.database_url.get_secret_value(), database), statement_timeout=None)
    try:
        for tenant_id in await tenant_ids(owner):
            print(json.dumps(await make_safe(app, audit, tenant_id, now=datetime.now(UTC)), sort_keys=True))
    finally:
        await owner.dispose()
        await app.dispose()


def cmd_after_restore(args: argparse.Namespace) -> None:
    asyncio.run(_after_restore(args.database))


async def _reset_password(tenant_id: uuid.UUID, email: str, password: str) -> dict[str, object] | None:
    from datetime import UTC, datetime

    from sqlalchemy import select

    from honeybee.audit import AuditLogger
    from honeybee.auth.passwords import set_temporary_password
    from honeybee.db.models import User
    from honeybee.security.passwords import hash_password

    settings = get_settings()
    # The application role is enough: row-level security confines the change to this tenant.
    db = _database(settings.database_url.get_secret_value())
    audit = AuditLogger(audit_key_ring(settings.audit_hmac_key))
    now = datetime.now(UTC)
    try:
        async with db.tenant_tx(tenant_id) as tx:
            user = (
                await tx.execute(select(User).where(User.email == email.strip().lower()).with_for_update())
            ).scalar_one_or_none()
            if user is None:
                return None
            password_hash = hash_password(password, context=(user.email, user.display_name))
            revoked = await set_temporary_password(
                tx, user, password_hash, now=now, hours=settings.temporary_password_hours,
                title="Password reset from the CLI",
                description="An operator set a temporary password with honeybee reset-password.",
            )  # fmt: skip
            assert user.password_expires_at is not None
            expires_at = user.password_expires_at.isoformat()
            await audit.append(
                tx,
                tenant_id=tenant_id,
                actor_type="system",
                actor_id="system:cli",
                action="user.password.reset",
                target_type="user",
                target_id=str(user.id),
                occurred_at=now,
                details={"expires_at": expires_at, "sessions_revoked": revoked},
            )
            return {"user_id": str(user.id), "expires_at": expires_at, "sessions_revoked": revoked}
    finally:
        await db.dispose()


def cmd_reset_password(args: argparse.Namespace) -> None:
    import json

    from honeybee.security.passwords import WeakPasswordError

    password = _new_password(args.password_file, prompt="Temporary password", option="--password-file")
    try:
        result = asyncio.run(_reset_password(uuid.UUID(args.tenant_id), args.email, password))
    except WeakPasswordError as exc:
        sys.exit(f"reset-password: {exc}")
    if result is None:
        sys.exit(f"reset-password: no user {args.email!r} in tenant {args.tenant_id}; nothing was changed")
    print(json.dumps(result, sort_keys=True))


async def _reset_mfa(tenant_id: uuid.UUID, email: str) -> dict[str, object] | None:
    from datetime import UTC, datetime

    from sqlalchemy import select

    from honeybee.audit import AuditLogger
    from honeybee.auth.credentials import revoke_sessions, weakened_event
    from honeybee.auth.mfa import clear_factor
    from honeybee.db.models import User

    settings = get_settings()
    # The application role is enough: row-level security confines the change to this tenant.
    db = _database(settings.database_url.get_secret_value())
    audit = AuditLogger(audit_key_ring(settings.audit_hmac_key))
    now = datetime.now(UTC)
    try:
        async with db.tenant_tx(tenant_id) as tx:
            user = (
                await tx.execute(select(User).where(User.email == email.strip().lower()).with_for_update())
            ).scalar_one_or_none()
            if user is None:
                return None
            if user.totp_secret_enc is None:
                return {"user_id": str(user.id), "reset": False, "reason": "no second factor"}
            was_enabled = user.totp_enabled_at is not None
            clear_factor(user)
            revoked = await revoke_sessions(tx, user.id, now=now)
            if was_enabled:
                await weakened_event(
                    tx, tenant_id=tenant_id, now=now, subject=user.email,
                    title="Two-factor authentication reset from the CLI",
                    description="An operator removed this user's second factor with honeybee reset-mfa.",
                )  # fmt: skip
            await audit.append(
                tx,
                tenant_id=tenant_id,
                actor_type="system",
                actor_id="system:cli",
                action="user.mfa.reset",
                target_type="user",
                target_id=str(user.id),
                occurred_at=now,
                details={"was_enabled": was_enabled, "sessions_revoked": revoked},
            )
            return {"user_id": str(user.id), "reset": True, "sessions_revoked": revoked}
    finally:
        await db.dispose()


def cmd_reset_mfa(args: argparse.Namespace) -> None:
    import json

    result = asyncio.run(_reset_mfa(uuid.UUID(args.tenant_id), args.email))
    if result is None:
        sys.exit(f"reset-mfa: no user {args.email!r} in tenant {args.tenant_id}; nothing was changed")
    print(json.dumps(result, sort_keys=True))


async def _allow_passwords(tenant_id: uuid.UUID) -> dict[str, object]:
    from datetime import UTC, datetime

    from honeybee.audit import AuditLogger
    from honeybee.auth.sso import set_passwords_allowed
    from honeybee.auth.users import current_provider

    settings = get_settings()
    # The application role is enough: row-level security confines the change to this tenant.
    db = _database(settings.database_url.get_secret_value())
    audit = AuditLogger(audit_key_ring(settings.audit_hmac_key))
    now = datetime.now(UTC)
    try:
        async with db.tenant_tx(tenant_id) as tx:
            provider = await current_provider(tx)
            if provider is None or provider.passwords_allowed:
                return {
                    "changed": False,
                    "reason": "this tenant accepts passwords, or there is no such tenant",
                }
            await set_passwords_allowed(tx, provider, True, by="system:cli", subject=None, now=now)
            await audit.append(
                tx,
                tenant_id=tenant_id,
                actor_type="system",
                actor_id="system:cli",
                action="sso.passwords.update",
                target_type="tenant",
                target_id=str(tenant_id),
                occurred_at=now,
                details={"allowed": True},
            )
            return {"changed": True}
    finally:
        await db.dispose()


def cmd_allow_passwords(args: argparse.Namespace) -> None:
    import json

    print(json.dumps(asyncio.run(_allow_passwords(uuid.UUID(args.tenant_id))), sort_keys=True))


def cmd_shadow(args: argparse.Namespace) -> None:
    from honeybee.shadow import offline

    offline.nothing_leaves()  # before anything of a company's is read
    try:
        if args.fields:
            print(offline.fields())
        elif args.example:
            print("\n".join(map(str, offline.write_example(args.example))))
        elif args.export and args.map and args.out:
            print(offline.run(args.export, args.map, args.out, args.policy))
        else:
            sys.exit("shadow: name an export, and --map and --out. Or --example, or --fields")
    except (offline.ShadowError, OSError) as exc:
        sys.exit(f"shadow: {exc}")


def cmd_gen_secrets(_: argparse.Namespace) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    receipt = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    print(f"HONEYBEE_API_KEY_PEPPER={secrets.token_urlsafe(48)}")
    print(f"HONEYBEE_AUDIT_HMAC_KEY={secrets.token_urlsafe(48)}")
    print(f"HONEYBEE_HONEYTOKEN_HMAC_KEY={secrets.token_urlsafe(48)}")
    print(f"HONEYBEE_ENCRYPTION_KEYS=1:{base64.b64encode(secrets.token_bytes(32)).decode()}")
    print(f"HONEYBEE_RECEIPT_SIGNING_KEY={base64.b64encode(receipt).decode()}")
    print(f"HONEYBEE_METRICS_TOKEN={secrets.token_urlsafe(32)}")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="honeybee", description="Honeybee Security operator CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve", help="run the API server")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--surface", choices=["all", "gateway", "admin"])
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("migrate", help="apply database migrations")
    p.add_argument("--database", help="another database on the same server, e.g. one restored from a backup")
    p.set_defaults(func=cmd_migrate)

    p = sub.add_parser("create-tenant", help="provision a tenant and its first administrator")
    p.add_argument("--slug", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--admin-email", required=True)
    p.add_argument("--admin-password-file", help="read the password from a file instead of prompting")
    p.add_argument(
        "--no-password-change",
        action="store_true",
        help="the administrator chose this password: do not ask for a new one at the first sign-in",
    )
    p.add_argument("--plan", default="trial")
    p.add_argument(
        "--evaluation",
        action="store_true",
        help="only for shadow evaluations of past refunds: nothing can be connected or executed",
    )
    p.set_defaults(func=cmd_create_tenant)

    p = sub.add_parser("activate-tenant", help="let a tenant that only evaluated connect its systems")
    p.add_argument("--tenant-id", required=True)
    p.set_defaults(func=cmd_activate_tenant)

    p = sub.add_parser("verify-audit", help="verify a tenant's audit chain")
    p.add_argument("--tenant-id", required=True)
    p.set_defaults(func=cmd_verify_audit)

    p = sub.add_parser(
        "rotate-audit-key",
        help="move every audit trail to the newest version of the audit key, and verify it; exit status 2 if "
        "one does not verify",
    )
    p.add_argument("--tenant-id", help="only this tenant (default: every tenant)")
    p.set_defaults(func=cmd_rotate_audit_key)

    p = sub.add_parser(
        "prune",
        help="delete records older than each tenant's retention windows, then verify every audit trail",
    )
    p.add_argument("--tenant-id", help="only this tenant (default: every tenant)")
    p.add_argument("--limit", type=int, default=50_000, help="most rows of each kind per tenant and run")
    p.add_argument("--dry-run", action="store_true", help="count what would be deleted, delete nothing")
    p.add_argument("--every-hours", type=int, metavar="N", help="go on for ever, with a run every N hours")
    p.add_argument(
        "--retry-seconds", type=float, default=600, help="with --every-hours: the pause after a failed run"
    )
    p.set_defaults(func=cmd_prune)

    p = sub.add_parser(
        "check-policies",
        help="say what in the active policies has no effect in this version, and which tools now always wait "
        "for a person; exit status 2 if there is any",
    )
    p.set_defaults(func=cmd_check_policies)

    p = sub.add_parser(
        "check-readiness",
        help="say what is missing before a real company's systems are connected, as far as the settings and "
        "the database can tell; exit status 2 if anything is",
    )
    p.add_argument("--tenant-id", help="only this organization, and the deployment")
    p.set_defaults(func=cmd_check_readiness)

    p = sub.add_parser(
        "check-rollback",
        help="say which protections an older version would ignore; exit status 2 if it would open a door, 3 "
        "if that version cannot be used with this database at all",
    )
    p.add_argument("--to", required=True, metavar="SCHEMA", help="the schema of that version, e.g. 0015")
    p.set_defaults(func=cmd_check_rollback)

    p = sub.add_parser("verify-restore", help="say whether a database restored from a backup is whole")
    p.add_argument("--database", help="its name, on the server in use (default: the database in use)")
    p.add_argument("--made-safe", action="store_true", help="and whether after-restore has been run")
    p.set_defaults(func=cmd_verify_restore)

    p = sub.add_parser(
        "after-restore",
        help="make a restored database safe to use: stop EVERY agent of every tenant, end every session, "
        "cancel every open approval",
    )
    p.add_argument("--database", required=True, help="its name, on the server in use")
    p.set_defaults(func=cmd_after_restore)

    p = sub.add_parser("reset-password", help="give a dashboard user a temporary password (break-glass)")
    p.add_argument("--tenant-id", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password-file", help="read the password from a file instead of prompting")
    p.set_defaults(func=cmd_reset_password)

    p = sub.add_parser("reset-mfa", help="remove a dashboard user's second factor (break-glass)")
    p.add_argument("--tenant-id", required=True)
    p.add_argument("--email", required=True)
    p.set_defaults(func=cmd_reset_mfa)

    p = sub.add_parser(
        "allow-passwords",
        help="accept passwords again where only an identity provider signs people in (break-glass)",
    )
    p.add_argument("--tenant-id", required=True)
    p.set_defaults(func=cmd_allow_passwords)

    p = sub.add_parser(
        "shadow",
        help="say what the ready-made policy would have decided on past refunds, from a file and offline",
    )
    p.add_argument("export", nargs="?", type=Path, help="the refunds, a CSV file with one line for each")
    p.add_argument("--map", type=Path, help="how to read it, and your limits (JSON, see docs/shadow-mode.md)")
    p.add_argument("--out", type=Path, help="the directory to write the report to")
    p.add_argument("--policy", type=Path, help="your own policy (JSON) instead of the one that comes with it")
    p.add_argument("--example", type=Path, metavar="DIR", help="write made-up refunds to try it with")
    p.add_argument("--fields", action="store_true", help="list what an export can say")
    p.set_defaults(func=cmd_shadow)

    p = sub.add_parser("gen-secrets", help="print fresh production secrets")
    p.set_defaults(func=cmd_gen_secrets)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":  # pragma: no cover
    main()
