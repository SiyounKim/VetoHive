"""Operator CLI in a container (M10): the migration step is given the schema owner's URL only."""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

import pytest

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
    result = _cli(["migrate"], {"HONEYBEE_DATABASE_OWNER_URL_FILE": str(secret)})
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
