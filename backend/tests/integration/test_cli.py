"""Operator CLI in a container (M10): the migration step is given the schema owner's URL only."""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from honeybee.db.schema import REVISION
from tests.conftest import TEST_DB_OWNER_URL, TEST_DB_URL, unique_slug

pytestmark = pytest.mark.db

BACKEND = Path(__file__).resolve().parents[2]


def _cli(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    # A clean environment, as in the Compose migrate service: no application keys at all.
    base = {"PATH": os.environ.get("PATH", ""), "HONEYBEE_ENV": "production"}
    return subprocess.run(  # noqa: S603 - fixed interpreter and module, test-controlled args
        [sys.executable, "-m", "honeybee.cli", *args],
        cwd=BACKEND,
        env=base | env,
        stdin=subprocess.DEVNULL,
        start_new_session=True,  # no controlling terminal, as in a container without -t
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_migrate_runs_in_production_with_only_the_owner_url(tmp_path: Path) -> None:
    secret = tmp_path / "database_owner_url"
    secret.write_text(TEST_DB_OWNER_URL + "\n", encoding="utf-8")
    # The test database shows no certificate that anybody vouches for (test_store_tls has one that does).
    env = {"HONEYBEE_DATABASE_OWNER_URL_FILE": str(secret), "HONEYBEE_DATABASE_TLS": "off"}
    result = _cli(["migrate"], env)
    assert result.returncode == 0, result.stderr
    assert "migrations applied" in result.stdout


def test_migrate_without_the_owner_url_says_what_is_missing() -> None:
    result = _cli(["migrate"], {})
    assert result.returncode != 0
    assert "HONEYBEE_DATABASE_OWNER_URL_FILE" in result.stderr


def test_serving_in_production_still_refuses_development_keys() -> None:
    # The relaxation is specific to migrate: the API process keeps its production guard.
    result = _cli(["serve", "--port", "0"], {})
    assert result.returncode != 0
    assert "Refusing to start with insecure production config" in result.stderr


def test_a_production_gateway_without_a_receipt_key_does_not_start() -> None:
    # Every other production check passes, so only the missing receipt key stops it (RR-37).
    env = {
        "HONEYBEE_API_KEY_PEPPER": secrets.token_urlsafe(48),
        "HONEYBEE_AUDIT_HMAC_KEY": secrets.token_urlsafe(48),
        "HONEYBEE_HONEYTOKEN_HMAC_KEY": secrets.token_urlsafe(48),
        "HONEYBEE_ENCRYPTION_KEYS": "1:" + base64.b64encode(secrets.token_bytes(32)).decode(),
        "HONEYBEE_COOKIE_SECURE": "true",
        # Never contacted: the process stops before it opens a connection.
        "HONEYBEE_DATABASE_URL": "postgresql+asyncpg://honeybee_app:test-only@127.0.0.1:9/honeybee",
    }
    result = _cli(["serve", "--surface", "gateway", "--port", "0"], env)
    assert result.returncode != 0
    assert "HONEYBEE_RECEIPT_SIGNING_KEY is not set" in result.stdout + result.stderr


def test_creating_a_tenant_twice_is_refused_with_a_message(tmp_path: Path) -> None:
    password = tmp_path / "admin.password"
    password.write_text("correct-horse-battery-2026\n", encoding="utf-8")
    slug = unique_slug("cli")
    args = ["create-tenant", "--slug", slug, "--name", "CLI test", "--admin-email", f"admin@{slug}.example",
            "--admin-password-file", str(password)]  # fmt: skip
    env = {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL}
    first = _cli(args, env)
    assert first.returncode == 0, first.stderr
    assert f"tenant {slug} created" in first.stdout
    second = _cli(args, env)
    assert second.returncode != 0
    assert second.stderr.strip() == f"tenant {slug!r} already exists; nothing was changed"


def test_verify_audit_checks_a_new_tenants_chain_with_the_runtime_role(tmp_path: Path) -> None:
    password = tmp_path / "admin.password"
    password.write_text("correct-horse-battery-2026\n", encoding="utf-8")
    slug = unique_slug("cli")
    args = ["create-tenant", "--slug", slug, "--name", "CLI test", "--admin-email", f"admin@{slug}.example",
            "--admin-password-file", str(password)]  # fmt: skip
    created = _cli(args, {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL})
    assert created.returncode == 0, created.stderr
    tenant_id = re.search(r"id=([0-9a-f-]{36})", created.stdout)
    assert tenant_id is not None, created.stdout

    verify = ["verify-audit", "--tenant-id", tenant_id.group(1)]
    env = {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_URL": TEST_DB_URL}
    intact = _cli(verify, env)
    assert intact.returncode == 0, intact.stderr
    assert "'ok': True" in intact.stdout
    # Under another key the entries no longer verify: exit status 2, not a traceback.
    other_key = _cli(verify, env | {"HONEYBEE_AUDIT_HMAC_KEY": "a-different-audit-key-" + "k" * 16})
    assert other_key.returncode == 2, other_key.stderr
    assert "'ok': False" in other_key.stdout


def test_creating_a_tenant_without_a_terminal_asks_for_a_password_file() -> None:
    slug = unique_slug("cli")
    args = ["create-tenant", "--slug", slug, "--name", "CLI test", "--admin-email", f"admin@{slug}.example"]
    env = {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL}
    result = _cli(args, env)
    assert result.returncode != 0
    assert "no terminal to read the password from; pass --admin-password-file" in result.stderr
    assert "Traceback" not in result.stderr


def test_prune_reports_each_tenant_as_json_and_refuses_a_zero_limit(tmp_path: Path) -> None:
    password = tmp_path / "admin.password"
    password.write_text("correct-horse-battery-2026\n", encoding="utf-8")
    slug = unique_slug("cli")
    args = ["create-tenant", "--slug", slug, "--name", "CLI test", "--admin-email", f"admin@{slug}.example",
            "--admin-password-file", str(password)]  # fmt: skip
    env = {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL}
    created = _cli(args, env)
    assert created.returncode == 0, created.stderr
    found = re.search(r"id=([0-9a-f-]{36})", created.stdout)
    assert found is not None, created.stdout
    tenant_id = found.group(1)

    one = _cli(["prune", "--tenant-id", tenant_id], env)
    assert one.returncode == 0, one.stderr
    [report] = [json.loads(line) for line in one.stdout.splitlines()]
    assert (report["tenant_id"], report["dry_run"], report["skipped"]) == (tenant_id, False, False)
    assert report["windows"]["audit_days"] == 400
    assert set(report["deleted"].values()) == {0}  # a new tenant has nothing that old
    # Without --tenant-id, every tenant: the schema owner sees them all.
    every = _cli(["prune", "--dry-run"], env)
    assert every.returncode == 0, every.stderr
    reports = [json.loads(line) for line in every.stdout.splitlines()]
    assert tenant_id in {r["tenant_id"] for r in reports}
    assert all(r["dry_run"] for r in reports)
    zero = _cli(["prune", "--limit", "0"], env)
    assert zero.returncode != 0
    assert "--limit must be at least 1" in zero.stderr


DEVELOPMENT = {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL}


def _runs_on_record(task: str = "prune") -> list[tuple[object, ...]]:
    return _sql("SELECT details FROM maintenance_runs WHERE task = :task ORDER BY id", task=task)


def test_only_a_whole_run_of_prune_is_put_on_record(migrated_db: str) -> None:
    before, looked = _runs_on_record(), _runs_on_record("audit")
    for part in (["--dry-run"], ["--tenant-id", str(uuid.uuid4())]):
        _cli(["prune", *part], DEVELOPMENT)
    assert (_runs_on_record(), _runs_on_record("audit")) == (before, looked)
    assert _cli(["prune"], DEVELOPMENT).returncode == 0
    [(details,)] = _runs_on_record()[len(before) :]
    assert isinstance(details, dict) and set(details) == {"tenants", "rows"}
    [(found,)] = _runs_on_record("audit")[len(looked) :]  # and with it, every audit trail was verified
    assert isinstance(found, dict) and set(found) == {"trails", "entries", "broken"}
    assert found["trails"] == details["tenants"]


def test_the_retention_service_needs_no_more_than_the_owner_url_and_the_audit_key(migrated_db: str) -> None:
    database = {"HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL, "HONEYBEE_DATABASE_TLS": "off"}
    done = _cli(["prune", "--dry-run"], database | {"HONEYBEE_AUDIT_HMAC_KEY": secrets.token_hex(32)})
    assert done.returncode == 0, done.stderr
    refused = _cli(["prune", "--dry-run"], database)
    assert refused.returncode != 0
    assert "audit_hmac_key must be a unique secret of at least 32 characters" in refused.stderr
    assert "HONEYBEE_DATABASE_OWNER_URL is required" in _cli(["prune"], {}).stderr


def test_prune_goes_on_by_itself_when_the_last_run_is_long_enough_ago(migrated_db: str) -> None:
    for wrong in (["--every-hours", "0"], ["--every-hours", "24", "--dry-run"]):
        refused = _cli(["prune", *wrong], DEVELOPMENT)
        assert refused.returncode != 0 and "--every-hours takes a number above 0" in refused.stderr

    def runs_within(seconds: float) -> int:
        """How many runs the service makes, that is started and stopped again."""
        before, looked = len(_runs_on_record()), len(_runs_on_record("audit"))
        service = subprocess.Popen(
            [sys.executable, "-m", "honeybee.cli", "prune", "--every-hours", "24"],
            cwd=BACKEND, env={"PATH": os.environ.get("PATH", "")} | DEVELOPMENT,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip
        try:
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline and len(_runs_on_record("audit")) == looked:
                time.sleep(0.2)
            time.sleep(0.5)  # it does not begin another one right after it
            assert service.poll() is None
            made = len(_runs_on_record()) - before
            assert len(_runs_on_record("audit")) - looked == made
            return made
        finally:
            service.kill()
            service.wait()

    for task in ("prune", "audit"):  # it goes on when either was made that long ago
        _sql(
            "UPDATE maintenance_runs SET finished_at = finished_at - interval '25 hours' WHERE task = :task",
            task=task,
        )
        assert runs_within(20) == 1
        assert runs_within(4) == 0  # started again, it knows when the last one was


@pytest.mark.parametrize(
    ("revision", "status", "says"),
    [
        ("0999", 0, "kept as it is"),  # somebody has gone back to this version
        ("1001", 1, "this version cannot work with the database: it has schema 1001"),
    ],
)
def test_migrate_leaves_a_later_schema_alone(migrated_db: str, revision: str, status: int, says: str) -> None:
    set_to = "UPDATE alembic_version SET version_num = :revision"
    _sql(set_to, revision=revision)
    try:
        done = _cli(["migrate"], DEVELOPMENT)
        assert _sql("SELECT version_num FROM alembic_version") == [(revision,)]
    finally:
        _sql(set_to, revision=REVISION)
    assert done.returncode == status and says in done.stdout + done.stderr


def _sql(statement: str, **params: object) -> list[tuple[object, ...]]:
    """As the schema owner, in the tenant that ``params`` names, if it names one."""
    import asyncio

    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    async def run() -> list[tuple[object, ...]]:
        engine = create_async_engine(TEST_DB_OWNER_URL)
        try:
            async with engine.begin() as conn:
                # Row-level security applies to the owner too (FORCE): name the tenant first.
                await conn.execute(
                    text("SELECT set_config('app.tenant_id', :tenant, true)"),
                    {"tenant": params.get("tenant", "")},
                )
                result = await conn.execute(text(statement), params)
                return [tuple(row) for row in result] if result.returns_rows else []
        finally:
            await engine.dispose()

    return asyncio.run(run())


def _create_tenant(password: Path, *options: str) -> tuple[str, str, str]:
    """The new tenant's id, its administrator's e-mail address, and what the command printed."""
    slug = unique_slug("cli")
    email = f"admin@{slug}.example"
    args = ["create-tenant", "--slug", slug, "--name", "CLI test", "--admin-email", email,
            "--admin-password-file", str(password), *options]  # fmt: skip
    created = _cli(args, {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL})
    assert created.returncode == 0, created.stderr
    found = re.search(r"id=([0-9a-f-]{36})", created.stdout)
    assert found is not None, created.stdout
    return found.group(1), email, created.stdout


PASSWORD_STATE = (
    "SELECT password_change_required, password_expires_at - now() BETWEEN interval '1 minute' AND "
    "interval '7 days', password_hash FROM users WHERE tenant_id = :tenant AND email = :email"
)


def test_the_first_administrators_password_is_temporary_unless_they_chose_it(tmp_path: Path) -> None:
    password = tmp_path / "admin.password"
    password.write_text("correct-horse-battery-2026\n", encoding="utf-8")
    tenant, email, printed = _create_tenant(password)
    assert "has to choose their own password at the first sign-in, within 168 hours" in printed
    [(required, expires, _)] = _sql(PASSWORD_STATE, tenant=tenant, email=email)
    assert (required, expires) == (True, True)

    tenant, email, printed = _create_tenant(password, "--no-password-change")
    assert "choose" not in printed
    [(required, expires, _)] = _sql(PASSWORD_STATE, tenant=tenant, email=email)
    assert (required, expires) == (False, None)

    password.write_text("password1234\n", encoding="utf-8")
    args = ["create-tenant", "--slug", unique_slug("cli"), "--name", "CLI test",
            "--admin-email", "a@b.example", "--admin-password-file", str(password)]  # fmt: skip
    weak = _cli(args, {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL})
    assert weak.returncode != 0
    assert "create-tenant: The password is too easy to guess. This is a very common password." in weak.stderr
    assert "Traceback" not in weak.stderr


def test_reset_password_gives_a_temporary_one_and_keeps_the_audit_chain_intact(tmp_path: Path) -> None:
    password = tmp_path / "admin.password"
    password.write_text("correct-horse-battery-2026\n", encoding="utf-8")
    tenant, email, _ = _create_tenant(password, "--no-password-change")
    names = {"tenant": tenant, "email": email}
    [(_, _, before)] = _sql(PASSWORD_STATE, **names)
    # A lockout and a live session, as if someone had been guessing and someone else were signed in.
    _sql("UPDATE users SET failed_login_count = 3, locked_until = now() + interval '10 minutes' "
         "WHERE tenant_id = :tenant AND email = :email", **names)  # fmt: skip
    _sql("INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, csrf_token_hash, expires_at) "
         "SELECT gen_random_uuid(), tenant_id, id, md5(random()::text), md5(random()::text), "
         "now() + interval '1 hour' FROM users WHERE tenant_id = :tenant AND email = :email", **names)  # fmt: skip

    env = {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_URL": TEST_DB_URL}
    slip = tmp_path / "temporary.password"
    slip.write_text("a-second-slip-of-paper-63\n", encoding="utf-8")
    args = ["reset-password", "--tenant-id", tenant, "--email", email.upper()]
    reset = _cli([*args, "--password-file", str(slip)], env)
    assert reset.returncode == 0, reset.stderr
    assert json.loads(reset.stdout)["sessions_revoked"] == 1
    assert "slip-of-paper" not in reset.stdout + reset.stderr
    [(required, expires, after)] = _sql(PASSWORD_STATE, **names)
    assert (required, expires, after != before) == (True, True, True)
    [row] = _sql("SELECT failed_login_count, locked_until FROM users "
                 "WHERE tenant_id = :tenant AND email = :email", **names)  # fmt: skip
    assert row == (0, None)
    [(events,)] = _sql("SELECT count(*) FROM security_events WHERE tenant_id = :tenant "
                       "AND category = 'authentication_weakened' AND user_subject = :email", **names)  # fmt: skip
    assert events == 1
    assert _cli(["verify-audit", "--tenant-id", tenant], env).returncode == 0

    unknown = _cli(["reset-password", "--tenant-id", tenant, "--email", "nobody@x.example",
                    "--password-file", str(slip)], env)  # fmt: skip
    assert unknown.returncode != 0
    assert "nothing was changed" in unknown.stderr
    no_terminal = _cli(args, env)
    assert no_terminal.returncode != 0
    assert "no terminal to read the password from; pass --password-file" in no_terminal.stderr
    slip.write_text("password1234\n", encoding="utf-8")
    weak = _cli([*args, "--password-file", str(slip)], env)
    assert weak.returncode != 0
    assert "reset-password: The password is too easy to guess." in weak.stderr
    assert "Traceback" not in weak.stderr + unknown.stderr + no_terminal.stderr


def test_reset_mfa_removes_a_users_factor_and_keeps_the_audit_chain_intact(tmp_path: Path) -> None:
    password = tmp_path / "admin.password"
    password.write_text("correct-horse-battery-2026\n", encoding="utf-8")
    tenant_id, email, _ = _create_tenant(password)
    names = {"tenant": tenant_id, "email": email}
    # The administrator has a factor and a live session (as if their device were lost).
    _sql("UPDATE users SET totp_secret_enc = 'v1:ciphertext', totp_enabled_at = now(), "
         "totp_last_step = 1 WHERE tenant_id = :tenant AND email = :email", **names)  # fmt: skip
    _sql("INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, csrf_token_hash, expires_at, "
         "mfa_verified) SELECT gen_random_uuid(), tenant_id, id, md5(random()::text), "
         "md5(random()::text), now() + interval '1 hour', true FROM users "
         "WHERE tenant_id = :tenant AND email = :email", **names)  # fmt: skip

    env = {"HONEYBEE_ENV": "development", "HONEYBEE_DATABASE_URL": TEST_DB_URL}
    reset = _cli(["reset-mfa", "--tenant-id", tenant_id, "--email", email.upper()], env)
    assert reset.returncode == 0, reset.stderr
    report = json.loads(reset.stdout)
    assert (report["reset"], report["sessions_revoked"]) == (True, 1)
    [row] = _sql("SELECT totp_secret_enc, totp_enabled_at, totp_last_step FROM users "
                 "WHERE tenant_id = :tenant AND email = :email", **names)  # fmt: skip
    assert row == (None, None, None)
    [(live,)] = _sql(
        "SELECT count(*) FROM user_sessions WHERE tenant_id = :tenant AND revoked_at IS NULL", **names
    )
    assert live == 0
    [(category, actor)] = _sql(
        "SELECT e.category, a.actor_id FROM security_events e, audit_log a WHERE e.tenant_id = :tenant "
        "AND a.tenant_id = :tenant AND a.action = 'user.mfa.reset'", **names)  # fmt: skip
    assert (category, actor) == ("authentication_weakened", "system:cli")
    intact = _cli(["verify-audit", "--tenant-id", tenant_id], env)
    assert intact.returncode == 0 and "'ok': True" in intact.stdout, intact.stdout + intact.stderr

    again = _cli(["reset-mfa", "--tenant-id", tenant_id, "--email", email], env)
    assert again.returncode == 0 and json.loads(again.stdout)["reset"] is False
    nobody = _cli(["reset-mfa", "--tenant-id", tenant_id, "--email", "nobody@example.com"], env)
    assert nobody.returncode != 0
    assert "no user 'nobody@example.com'" in nobody.stderr and "Traceback" not in nobody.stderr
