"""Operator command line: ``honeybee <command>``.

* ``serve``          run the API (uvicorn)
* ``migrate``        apply database migrations as the schema owner
* ``create-tenant``  provision a tenant and its first administrator
* ``verify-audit``   recompute a tenant's audit HMAC chain
* ``prune``          delete records older than each tenant's retention windows (RR-36)
* ``reset-password`` give a dashboard user a temporary password (break-glass)
* ``reset-mfa``      remove a dashboard user's second factor (break-glass)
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

from honeybee.config import get_settings

if TYPE_CHECKING:
    from honeybee.db.session import Database


def _owner_url() -> str:
    settings = get_settings()
    if settings.database_owner_url is None:
        sys.exit("HONEYBEE_DATABASE_OWNER_URL is required for this command")
    return settings.database_owner_url.get_secret_value()


def _database(url: str, **options: Any) -> Database:
    """One connection, made as the API makes its own (ADR-0021)."""
    from honeybee.db.session import Database
    from honeybee.tls import database_ssl

    context = database_ssl(get_settings(), url)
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


def cmd_migrate(_: argparse.Namespace) -> None:
    from alembic import command
    from alembic.config import Config

    from honeybee.config import load_file_secrets

    # Migrations need the schema owner's URL and nothing else, so this command neither loads nor
    # requires the application's keys (a migration container is given only that one secret).
    load_file_secrets()
    if not os.environ.get("HONEYBEE_DATABASE_OWNER_URL"):
        sys.exit("HONEYBEE_DATABASE_OWNER_URL (or HONEYBEE_DATABASE_OWNER_URL_FILE) is required")
    here = os.path.dirname(os.path.abspath(__file__))
    ini = os.environ.get("HONEYBEE_ALEMBIC_INI") or os.path.join(here, "..", "..", "alembic.ini")
    command.upgrade(Config(ini), "head")
    print("migrations applied")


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
            AuditLogger({1: settings.audit_hmac_key.get_secret_value().encode()}),
            slug=args.slug,
            name=args.name,
            admin_email=args.admin_email,
            admin_password=password,
            temporary_password_hours=None if args.no_password_change else settings.temporary_password_hours,
            plan=args.plan,
        )
    finally:
        await db.dispose()
    print(f"tenant {args.slug} created: id={result.tenant_id} admin_user={result.admin_user_id}")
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


async def _verify(tenant_id: uuid.UUID) -> bool:
    from honeybee.audit import AuditLogger

    settings = get_settings()
    db = _database(settings.database_url.get_secret_value(), statement_timeout=None)
    try:
        async with db.tenant_tx(tenant_id, snapshot=True) as tx:
            result = await AuditLogger({1: settings.audit_hmac_key.get_secret_value().encode()}).verify(
                tx, tenant_id
            )
    finally:
        await db.dispose()
    print(result.as_dict())
    return result.ok


def cmd_verify_audit(args: argparse.Namespace) -> None:
    sys.exit(0 if asyncio.run(_verify(uuid.UUID(args.tenant_id))) else 2)


async def _prune(args: argparse.Namespace) -> int:
    import json
    from datetime import UTC, datetime

    from honeybee.audit import AuditLogger
    from honeybee.retention import ClockSkewError, prune_tenant, tenant_ids

    settings = get_settings()
    # As the schema owner: the application role cannot delete audit entries (ADR-0005). Without a limit
    # on a statement: the first run may have years to delete.
    db = _database(_owner_url(), statement_timeout=None)
    audit = AuditLogger({1: settings.audit_hmac_key.get_secret_value().encode()})
    skipped = 0
    try:
        targets = [uuid.UUID(args.tenant_id)] if args.tenant_id else await tenant_ids(db)
        for tenant_id in targets:
            try:
                report = await prune_tenant(
                    db, audit, tenant_id, now=datetime.now(UTC), limit=args.limit, dry_run=args.dry_run
                )
            except ClockSkewError as exc:
                print(f"prune: {exc}", file=sys.stderr)
                return 4
            skipped += report.skipped
            print(json.dumps(report.as_dict(), sort_keys=True), flush=True)
    finally:
        await db.dispose()
    return 3 if skipped else 0


def cmd_prune(args: argparse.Namespace) -> None:
    if args.limit < 1:
        sys.exit("--limit must be at least 1")
    sys.exit(asyncio.run(_prune(args)))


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
    audit = AuditLogger({1: settings.audit_hmac_key.get_secret_value().encode()})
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
    audit = AuditLogger({1: settings.audit_hmac_key.get_secret_value().encode()})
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
    audit = AuditLogger({1: settings.audit_hmac_key.get_secret_value().encode()})
    now = datetime.now(UTC)
    try:
        async with db.tenant_tx(tenant_id) as tx:
            provider = await current_provider(tx)
            if provider is None or provider.passwords_allowed:
                return {"changed": False, "reason": "this tenant accepts passwords, or there is no such tenant"}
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
    p.set_defaults(func=cmd_create_tenant)

    p = sub.add_parser("verify-audit", help="verify a tenant's audit chain")
    p.add_argument("--tenant-id", required=True)
    p.set_defaults(func=cmd_verify_audit)

    p = sub.add_parser("prune", help="delete records older than each tenant's retention windows")
    p.add_argument("--tenant-id", help="only this tenant (default: every tenant)")
    p.add_argument("--limit", type=int, default=50_000, help="most rows of each kind per tenant and run")
    p.add_argument("--dry-run", action="store_true", help="count what would be deleted, delete nothing")
    p.set_defaults(func=cmd_prune)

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
        help="accept passwords again in a tenant that only lets its identity provider sign people in (break-glass)",
    )
    p.add_argument("--tenant-id", required=True)
    p.set_defaults(func=cmd_allow_passwords)

    p = sub.add_parser("gen-secrets", help="print fresh production secrets")
    p.set_defaults(func=cmd_gen_secrets)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":  # pragma: no cover
    main()
