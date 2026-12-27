"""Migrations that rewrite rows, tried on rows as the version before wrote them."""

from __future__ import annotations

import asyncio
import os
import sys
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from honeybee.db.session import Database
from honeybee.security.passwords import verify_password
from honeybee.services import Services
from tests.conftest import BACKEND_DIR, TEST_DB_OWNER_URL
from tests.integration.conftest import Session, TenantInfo, call, create_agent, publish_policy, tool_def

pytestmark = pytest.mark.db


async def alembic(*args: str) -> None:
    """In a process of its own, as in a deployment."""
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "alembic", *args,
        cwd=BACKEND_DIR,
        env={**os.environ, "HONEYBEE_DATABASE_OWNER_URL": TEST_DB_OWNER_URL},
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )  # fmt: skip
    output, _ = await process.communicate()
    assert process.returncode == 0, output.decode()[-3000:]


@pytest.fixture
async def back_to_head(database: Database, owner_database: Database) -> AsyncIterator[None]:
    yield
    await alembic("upgrade", "head")
    for db in (database, owner_database):  # their prepared statements know the tables as they were
        await db.dispose()


async def test_0012_failed_calls_that_may_have_run_become_unknown(
    client: httpx.AsyncClient,
    admin: Session,
    tenant: TenantInfo,
    owner_database: Database,
    back_to_head: None,
) -> None:
    for name, side_effect in (
        ("notes.read", "read"),
        ("notes.write", "write"),
        ("notes.wipe", "irreversible"),
    ):
        await admin.ok("post", "/v1/admin/tools", tool_def(name, side_effect=side_effect))
    await publish_policy(
        admin,
        {
            "agent_roles": {"clerk": {"capabilities": [{"tools": ["notes.*"]}]}},
            "settings": {
                "duplicate_operation_window_minutes": 0,
                "irreversible_requires_approval": False,
            },
        },
    )
    agent = await create_agent(admin, ["clerk"])
    # (tool, status and error code before; status after, and whether the call keeps its key)
    cases: list[tuple[str, str, str | None, str, bool]] = [
        ("notes.write", "executed", None, "executed", True),
        ("notes.write", "rejected", "upstream_rejected", "rejected", True),
        ("notes.write", "failed", "upstream_timeout", "unknown", True),
        ("notes.write", "failed", "upstream_error", "unknown", True),
        ("notes.wipe", "failed", "upstream_unreachable", "unknown", True),
        ("notes.write", "failed", "destination_not_allowed", "failed", False),  # never sent
        ("notes.read", "failed", "upstream_timeout", "failed", False),  # nothing to know
        ("notes.write", "executing", None, "executing", True),
    ]
    calls = []
    for n, (tool, *_) in enumerate(cases):
        r = await call(client, agent, tool, {}, idempotency_key=f"k-{n}")
        assert r.json()["status"] == "executed", r.text
        calls.append(uuid.UUID(r.json()["tool_call_id"]))

    async def rows() -> dict[uuid.UUID, Any]:
        async with owner_database.tenant_tx(tenant.id) as tx:
            found = await tx.execute(text("SELECT id, status, idempotency_key_sha256 FROM tool_calls"))
            return {r.id: r for r in found}

    async def forced() -> bool:
        async with owner_database.system_tx() as tx:
            return bool(
                await tx.scalar(
                    text(
                        "SELECT bool_and(relrowsecurity AND relforcerowsecurity) FROM pg_class "
                        "WHERE relname IN ('tool_calls', 'tools')"
                    )
                )
            )

    await alembic("downgrade", "0011")
    await owner_database.dispose()
    async with owner_database.tenant_tx(tenant.id) as tx:
        for call_id, (_, status, code, *_) in zip(calls, cases, strict=True):
            await tx.execute(
                text("UPDATE tool_calls SET status = :status, error_code = :code WHERE id = :id"),
                {"status": status, "code": code, "id": call_id},
            )

    await alembic("upgrade", "0012")
    await owner_database.dispose()
    after = await rows()
    for call_id, case in zip(calls, cases, strict=True):
        assert (after[call_id].status, bool(after[call_id].idempotency_key_sha256)) == case[3:], case
    assert await forced()  # the update lifted it, and it is back

    await alembic("downgrade", "0011")  # the version before knows no "unknown"
    await owner_database.dispose()
    before = await rows()
    for call_id, case in zip(calls, cases, strict=True):
        expected = "failed" if case[3] == "unknown" else case[3]
        assert before[call_id].status == expected, case
    assert await forced()


async def test_0017_sessions_say_how_they_began_and_nobody_gets_in_without_a_password(
    services: Services, admin: Session, tenant: TenantInfo, owner_database: Database, back_to_head: None
) -> None:
    """The version before knows passwords only: there, somebody who has none must not get in with any."""

    async def sql(statement: str, **params: Any) -> list[Any]:
        await owner_database.dispose()  # its prepared statements know the tables as they were
        async with owner_database.tenant_tx(tenant.id) as tx:
            result = await tx.execute(text(statement), params)
            return list(result.all()) if result.returns_rows else []

    await sql("UPDATE user_sessions SET mfa_verified = true WHERE tenant_id = :tenant", tenant=tenant.id)
    await sql(
        "INSERT INTO users (id, tenant_id, email, display_name, password_hash, roles, status, "
        "failed_login_count, sso_issuer, sso_subject) VALUES (:id, :tenant, 'r@a.example', 'R', NULL, "
        "'{viewer}', 'active', 0, 'https://login.example', 'r-1')",
        id=uuid.uuid4(), tenant=tenant.id,
    )  # fmt: skip
    await sql(
        "INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, csrf_token_hash, expires_at, method) "
        "SELECT :id, tenant_id, id, :hash, :hash, now() + interval '1 hour', 'sso' FROM users "
        "WHERE sso_subject = 'r-1'",
        id=uuid.uuid4(), hash=uuid.uuid4().hex,
    )  # fmt: skip

    await alembic("downgrade", "0016")
    [(kept,)] = await sql("SELECT password_hash FROM users WHERE email = 'r@a.example'")
    assert not any(verify_password(kept, guess) for guess in ("", "!", kept))
    ended = await sql("SELECT s.revoked_at IS NOT NULL, u.email FROM user_sessions s JOIN users u "
                      "ON u.id = s.user_id ORDER BY 1")  # fmt: skip
    assert [tuple(row) for row in ended] == [(False, tenant.admin_email), (True, "r@a.example")]

    await alembic("upgrade", "0017")
    # The owner of the tables sees the sessions of every tenant.
    of_tenant = "SELECT method, factor FROM user_sessions WHERE revoked_at IS NULL AND tenant_id = :tenant"
    rows = await sql(of_tenant, tenant=tenant.id)
    assert [tuple(row) for row in rows] == [("password", "totp")]
    forced = await sql(
        "SELECT relname FROM pg_class WHERE relrowsecurity AND relforcerowsecurity "
        "AND relname IN ('users', 'user_sessions', 'sso_providers')"
    )
    assert len(forced) == 3  # the updates lifted it, and it is back
