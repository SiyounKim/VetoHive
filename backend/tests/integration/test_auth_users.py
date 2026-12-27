"""Dashboard authentication: passwords, lockout, sessions, CSRF (SR-03, T29, T30)."""

from __future__ import annotations

import httpx
import pytest

from honeybee.app import create_app
from honeybee.clock import FixedClock
from honeybee.services import Services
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


async def test_over_https_nobody_else_can_plant_a_session(services: Services, tenant: TenantInfo) -> None:
    """A browser takes a ``__Host-`` cookie from this very host only, if it is Secure, for "/" and without a
    domain, and forgets it if told so in the same way. Whoever controls another name of the domain could
    otherwise put an administrator into a session of theirs, who would then enter the company's secrets."""
    services.settings = services.settings.model_copy(update={"cookie_secure": True})
    transport = httpx.ASGITransport(app=create_app(services.settings, services))
    async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as browser:
        body = {"tenant": tenant.slug, "email": tenant.admin_email, "password": ADMIN_PASSWORD}
        answers = [await browser.post("/v1/auth/login", json=body)]
        csrf = {"X-CSRF-Token": answers[0].json()["csrf_token"]}
        assert (await browser.get("/v1/auth/me")).json()["csrf_token"] == csrf["X-CSRF-Token"]
        token = browser.cookies["__Host-hb_session"]
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as other:
            planted = await other.get("/v1/auth/me", headers={"Cookie": f"hb_session={token}"})
        assert planted.status_code == 401
        answers.append(await browser.post("/v1/auth/logout", headers=csrf))
        assert not browser.cookies
    for answer in answers:
        assert answer.status_code == 200
        cookie, *attributes = answer.headers["set-cookie"].lower().split("; ")
        assert cookie.startswith("__host-hb_session=")
        assert {"secure", "httponly", "samesite=strict", "path=/"} <= set(attributes)
        assert not any(a.startswith("domain") for a in attributes)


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
