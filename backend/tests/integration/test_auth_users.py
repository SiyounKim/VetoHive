"""Dashboard authentication: passwords, lockout, sessions, CSRF (SR-03, T29, T30)."""

from __future__ import annotations

import httpx
import pytest

from honeybee.clock import FixedClock
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    USER_PASSWORD,
    Session,
    TenantInfo,
)

pytestmark = pytest.mark.db


async def test_login_me_logout(client: httpx.AsyncClient, admin: Session) -> None:
    me = await admin.ok("get", "/v1/auth/me")
    assert me["user"]["roles"] == ["admin"]
    assert me["csrf_token"] == admin.csrf  # recoverable after a page reload
    await admin.ok("post", "/v1/auth/logout")
    assert (await admin.get("/v1/auth/me")).status_code == 401


async def test_login_failures_are_generic_and_lock_the_account(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, clock: FixedClock
) -> None:
    async def attempt(
        password: str, slug: str = tenant.slug, email: str = tenant.admin_email
    ) -> httpx.Response:
        return await client.post(
            "/v1/auth/login", json={"tenant": slug, "email": email, "password": password}
        )

    unknown_tenant = await attempt("whatever-password", slug="no-such-tenant")
    unknown_user = await attempt("whatever-password", email="nobody@example.com")
    wrong = await attempt("wrong-password-123")
    assert unknown_tenant.status_code == unknown_user.status_code == wrong.status_code == 401
    assert unknown_tenant.json()["error"]["message"] == wrong.json()["error"]["message"]
    for _ in range(4):
        await attempt("wrong-password-123")
    locked = await attempt(ADMIN_PASSWORD)  # correct password, but the account is locked
    assert locked.status_code == 401
    events = await admin.ok("get", "/v1/admin/events?category=authentication_failure")
    assert any("locked" in e["title"] for e in events["events"])

    async def admin_locked() -> bool:
        users = (await admin.ok("get", "/v1/admin/users"))["users"]
        return next(u["locked"] for u in users if u["email"] == tenant.admin_email)

    assert await admin_locked()
    clock.advance(minutes=16)  # the lockout (15 min) ends by itself
    assert not await admin_locked()
    assert (await attempt(ADMIN_PASSWORD)).status_code == 200


async def test_csrf_and_session_are_required(client: httpx.AsyncClient, admin: Session) -> None:
    body = {"slug": "csrf-test", "name": "x"}
    assert (await client.post("/v1/admin/agents", json=body)).status_code == 401  # no session
    r = await admin.client.post("/v1/admin/agents", json=body)  # session cookie but no CSRF header
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "csrf_failed"
    r = await admin.client.post("/v1/admin/agents", json=body, headers={"X-CSRF-Token": "forged"})
    assert r.status_code == 403


async def test_session_idle_timeout(admin: Session, clock: FixedClock) -> None:
    assert (await admin.get("/v1/auth/me")).status_code == 200
    clock.advance(minutes=31)
    assert (await admin.get("/v1/auth/me")).status_code == 401


async def test_weak_passwords_and_unknown_roles_rejected(admin: Session) -> None:
    r = await admin.post(
        "/v1/admin/users",
        {"email": "w@x.example", "display_name": "w", "password": "aaaaaaaaaaaa", "roles": ["viewer"]},
    )
    assert r.status_code == 422
    r = await admin.post(
        "/v1/admin/users",
        {"email": "w@x.example", "display_name": "w", "password": USER_PASSWORD, "roles": ["root"]},
    )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "unknown_role"
