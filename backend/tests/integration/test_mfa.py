"""Second factor for dashboard sign-in: TOTP set-up, sign-in, lockout, replay, the tenant
requirement, turning it off and resets (RR-7, ADR-0010, SR-03)."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from honeybee.bootstrap import provision_tenant
from honeybee.clock import FixedClock
from honeybee.db.session import Database
from honeybee.security import totp
from honeybee.services import Services
from tests.conftest import unique_slug
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    USER_PASSWORD,
    Session,
    TenantInfo,
    login,
    role_session,
)

pytestmark = pytest.mark.db


def code_now(secret: str, clock: FixedClock, offset: int = 0) -> str:
    return totp.code_at(secret, totp.step_of(clock.now()) + offset)


def wrong_code(secret: str, clock: FixedClock) -> str:
    valid = {code_now(secret, clock, d) for d in (-1, 0, 1)}
    return next(c for c in (f"{n:06d}" for n in range(1_000_000)) if c not in valid)


async def enable_mfa(s: Session, password: str, clock: FixedClock) -> str:
    secret: str = (await s.ok("post", "/v1/auth/mfa/setup"))["secret"]
    await s.ok("post", "/v1/auth/mfa/enable", {"password": password, "code": code_now(secret, clock)})
    clock.advance(seconds=30)  # that time step is used up
    return secret


async def password_step(client: httpx.AsyncClient, slug: str, email: str, password: str) -> httpx.Response:
    return await client.post("/v1/auth/login", json={"tenant": slug, "email": email, "password": password})


async def code_step(client: httpx.AsyncClient, slug: str, challenge: str, code: str) -> httpx.Response:
    return await client.post(
        "/v1/auth/login/code", json={"tenant": slug, "challenge": challenge, "code": code}
    )


async def sign_in_with_code(services: Services, slug: str, email: str, password: str, code: str) -> Session:
    from honeybee.app import create_app

    c = httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(services.settings, services)),
                          base_url="http://testserver")  # fmt: skip
    first = await password_step(c, slug, email, password)
    assert first.status_code == 200, first.text
    second = await code_step(c, slug, first.json()["challenge"], code)
    assert second.status_code == 200, second.text
    body = second.json()
    return Session(c, body["csrf_token"], body["user"])


async def audit_actions(admin: Session, prefix: str) -> list[dict[str, Any]]:
    return list((await admin.ok("get", f"/v1/admin/audit?action={prefix}"))["entries"])


async def events(admin: Session, category: str) -> list[dict[str, Any]]:
    return list((await admin.ok("get", f"/v1/admin/events?category={category}"))["events"])


async def test_set_up_enable_and_sign_in_with_a_code(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    me = await admin.ok("get", "/v1/auth/me")
    assert me["user"]["mfa"] == {
        "enabled": False,
        "verified": False,
        "required": False,
        "setup_required": False,
    }
    setup = await admin.ok("post", "/v1/auth/mfa/setup")
    secret = setup["secret"]
    uri = urlsplit(setup["otpauth_uri"])
    query = parse_qs(uri.query)
    assert (uri.scheme, uri.netloc) == ("otpauth", "totp")
    assert query["secret"] == [secret] and query["issuer"] == ["Honeybee"]
    assert uri.path.endswith(f"{tenant.slug}%2F{tenant.admin_email.replace('@', '%40')}")
    assert setup["qr_svg"].startswith("data:image/svg+xml")
    # Set up but not enabled: sign-in still takes only the password.
    other = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)

    bad_password = await admin.post("/v1/auth/mfa/enable", {"password": "wrong-password-1", "code": "000000"})
    assert (bad_password.status_code, bad_password.json()["error"]["code"]) == (
        403,
        "reauthentication_failed",
    )
    bad_code = await admin.post(
        "/v1/auth/mfa/enable", {"password": ADMIN_PASSWORD, "code": wrong_code(secret, clock)}
    )
    assert (bad_code.status_code, bad_code.json()["error"]["code"]) == (422, "invalid_code")
    enabled = await admin.ok(
        "post", "/v1/auth/mfa/enable", {"password": ADMIN_PASSWORD, "code": code_now(secret, clock)}
    )
    assert enabled == {"enabled": True, "sessions_revoked": 1}
    assert (await other.get("/v1/auth/me")).status_code == 401  # the other session ended
    await other.client.aclose()
    me = await admin.ok("get", "/v1/auth/me")
    assert me["user"]["mfa"] == {
        "enabled": True,
        "verified": True,
        "required": False,
        "setup_required": False,
    }
    again = await admin.post("/v1/auth/mfa/setup")
    assert (again.status_code, again.json()["error"]["code"]) == (409, "mfa_already_enabled")

    # The password alone no longer opens a session.
    first = await password_step(client, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
    assert first.status_code == 200
    body = first.json()
    assert (body["code_required"], body["factor"], body["expires_in"]) == (True, "totp", 300)
    assert "csrf_token" not in body and "set-cookie" not in first.headers
    # The code enable used is spent; so is a code two steps ahead.
    replay = await code_step(client, tenant.slug, body["challenge"], code_now(secret, clock))
    assert (replay.status_code, replay.json()["error"]["code"]) == (401, "invalid_credentials")
    ahead = await code_step(client, tenant.slug, body["challenge"], code_now(secret, clock, 2))
    assert ahead.status_code == 401
    clock.advance(seconds=30)
    ok = await code_step(client, tenant.slug, body["challenge"], code_now(secret, clock))
    assert ok.status_code == 200, ok.text
    assert "hb_session=" in ok.headers["set-cookie"]
    assert ok.json()["user"]["mfa"]["verified"] is True

    users = await admin.ok("get", "/v1/admin/users")
    assert next(u for u in users["users"] if u["email"] == tenant.admin_email)["mfa_enabled"] is True
    entries = await audit_actions(admin, "auth.")
    actions = [e["action"] for e in entries]
    for action in ("auth.mfa.setup", "auth.mfa.enable", "auth.login.password", "auth.login"):
        assert action in actions
    assert any(e["action"] == "auth.login" and e["details"].get("factor") == "totp" for e in entries)
    assert secret not in json.dumps(entries) and secret not in json.dumps(users)
    assert (await admin.ok("get", "/v1/admin/audit/verify"))["ok"] is True


async def test_wrong_codes_lock_the_account_and_the_password_does_not_reset_the_count(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, clock: FixedClock
) -> None:
    secret = await enable_mfa(admin, ADMIN_PASSWORD, clock)
    wrong = wrong_code(secret, clock)

    async def challenge() -> str:
        r = await password_step(client, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
        assert r.status_code == 200, r.text
        return str(r.json()["challenge"])

    first = await challenge()
    for _ in range(3):
        assert (await code_step(client, tenant.slug, first, wrong)).status_code == 401
    # Entering the password again must not clear those three failures.
    second = await challenge()
    assert (await code_step(client, tenant.slug, second, wrong)).status_code == 401
    fifth = await code_step(client, tenant.slug, second, wrong)
    assert (fifth.status_code, fifth.json()["error"]["code"]) == (401, "invalid_credentials")
    # Locked: the pending sign-in is gone, and even the right password is refused.
    gone = await code_step(client, tenant.slug, second, code_now(secret, clock))
    assert (gone.status_code, gone.json()["error"]["code"]) == (401, "challenge_invalid")
    locked = await password_step(client, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
    assert locked.status_code == 401

    [event] = [e for e in await events(admin, "authentication_failure") if "second-factor" in e["title"]]
    assert event["severity"] == "high" and event["evidence"]["factor"] == "totp"
    failures = [e for e in await audit_actions(admin, "auth.login") if e["outcome"] == "failure"]
    assert len(failures) == 6 and all(e["details"]["factor"] == "totp" for e in failures[1:])

    clock.advance(minutes=16)  # the lockout ends by itself
    ok = await code_step(client, tenant.slug, await challenge(), code_now(secret, clock))
    assert ok.status_code == 200, ok.text


async def test_a_challenge_expires_belongs_to_its_tenant_and_is_used_once(
    client: httpx.AsyncClient,
    admin: Session,
    tenant: TenantInfo,
    clock: FixedClock,
    owner_database: Database,
    services: Services,
) -> None:
    secret = await enable_mfa(admin, ADMIN_PASSWORD, clock)
    other_slug = unique_slug("other")
    await provision_tenant(owner_database, services.audit, slug=other_slug, name="Other (synthetic)",
                           admin_email=f"admin@{other_slug}.example", admin_password=ADMIN_PASSWORD, temporary_password_hours=None,
                           clock=services.clock)  # fmt: skip

    async def challenge() -> str:
        r = await password_step(client, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
        return str(r.json()["challenge"])

    stale = await challenge()
    clock.advance(seconds=301)
    expired = await code_step(client, tenant.slug, stale, code_now(secret, clock))
    assert (expired.status_code, expired.json()["error"]["code"]) == (401, "challenge_invalid")

    live = await challenge()
    for slug in (other_slug, "no-such-tenant"):
        r = await code_step(client, slug, live, code_now(secret, clock))
        assert (r.status_code, r.json()["error"]["code"]) == (401, "challenge_invalid")
    assert (await code_step(client, tenant.slug, live, code_now(secret, clock))).status_code == 200
    clock.advance(seconds=30)
    reused = await code_step(client, tenant.slug, live, code_now(secret, clock))
    assert (reused.status_code, reused.json()["error"]["code"]) == (401, "challenge_invalid")


async def test_the_tenant_requirement_holds_sessions_back_until_a_factor_is_set_up(
    admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    viewer = await role_session(admin, services, tenant, "viewer")
    refused = await admin.put("/v1/admin/tenant/mfa", {"required": True})
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "mfa_not_enabled")
    await enable_mfa(admin, ADMIN_PASSWORD, clock)
    turned_on = await admin.ok("put", "/v1/admin/tenant/mfa", {"required": True})
    assert turned_on == {"mfa_required": True, "users_without_mfa": 1}
    assert (await admin.ok("get", "/v1/admin/tenant"))["mfa_required"] is True

    # The viewer's session predates the requirement and has no second factor.
    held = await viewer.get("/v1/admin/tenant")
    assert (held.status_code, held.json()["error"]["code"]) == (403, "mfa_required")
    me = await viewer.ok("get", "/v1/auth/me")
    assert me["user"]["mfa"]["setup_required"] is True
    secret = (await viewer.ok("post", "/v1/auth/mfa/setup"))["secret"]
    await viewer.ok(
        "post", "/v1/auth/mfa/enable", {"password": USER_PASSWORD, "code": code_now(secret, clock)}
    )
    assert (await viewer.get("/v1/admin/tenant")).status_code == 200
    clock.advance(seconds=30)
    off = await viewer.post(
        "/v1/auth/mfa/disable", {"password": USER_PASSWORD, "code": code_now(secret, clock)}
    )
    assert (off.status_code, off.json()["error"]["code"]) == (409, "mfa_required_by_tenant")

    assert (await admin.ok("put", "/v1/admin/tenant/mfa", {"required": False}))["mfa_required"] is False
    [event] = await events(admin, "authentication_weakened")
    assert event["title"] == "Two-factor authentication no longer required"
    [entry, _] = await audit_actions(admin, "tenant.mfa.update")
    assert entry["details"] == {"before": True, "after": False}
    await viewer.client.aclose()


async def test_turning_the_factor_off_takes_the_password_and_a_code(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, clock: FixedClock
) -> None:
    secret = await enable_mfa(admin, ADMIN_PASSWORD, clock)
    bad = await admin.post(
        "/v1/auth/mfa/disable", {"password": "wrong-password-1", "code": code_now(secret, clock)}
    )
    assert (bad.status_code, bad.json()["error"]["code"]) == (403, "reauthentication_failed")
    bad = await admin.post(
        "/v1/auth/mfa/disable", {"password": ADMIN_PASSWORD, "code": wrong_code(secret, clock)}
    )
    assert bad.status_code == 403
    await admin.ok(
        "post", "/v1/auth/mfa/disable", {"password": ADMIN_PASSWORD, "code": code_now(secret, clock)}
    )
    me = await admin.ok("get", "/v1/auth/me")
    assert me["user"]["mfa"] == {
        "enabled": False,
        "verified": False,
        "required": False,
        "setup_required": False,
    }
    [event] = await events(admin, "authentication_weakened")
    assert event["title"] == "Two-factor authentication turned off"
    failures = [e for e in await audit_actions(admin, "auth.mfa.disable") if e["outcome"] == "failure"]
    assert [e["details"].get("factor") for e in failures] == ["totp", None]  # newest first
    signed_in = await password_step(client, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
    assert "csrf_token" in signed_in.json()


async def test_an_administrator_resets_a_lost_factor_and_its_sessions_end(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    viewer = await role_session(admin, services, tenant, "viewer")
    await enable_mfa(viewer, USER_PASSWORD, clock)
    viewer_id = viewer.user["user_id"]
    denied = await viewer.post(f"/v1/admin/users/{viewer_id}/mfa/reset")
    assert (denied.status_code, denied.json()["error"]["code"]) == (403, "forbidden")
    own = await admin.post(f"/v1/admin/users/{admin.user['user_id']}/mfa/reset")
    assert (own.status_code, own.json()["error"]["code"]) == (409, "self_reset")
    missing = await admin.post("/v1/admin/users/00000000-0000-4000-8000-000000000000/mfa/reset")
    assert missing.status_code == 404

    view = await admin.ok("post", f"/v1/admin/users/{viewer_id}/mfa/reset")
    assert view["mfa_enabled"] is False
    assert (await viewer.get("/v1/auth/me")).status_code == 401  # the viewer's sessions ended
    none_left = await admin.post(f"/v1/admin/users/{viewer_id}/mfa/reset")
    assert (none_left.status_code, none_left.json()["error"]["code"]) == (409, "mfa_not_enabled")
    [event] = await events(admin, "authentication_weakened")
    assert event["title"] == "Two-factor authentication reset by an administrator"
    assert event["user_subject"] == f"viewer@{tenant.slug}.example"
    [entry] = await audit_actions(admin, "user.mfa.reset")
    assert entry["details"] == {"was_enabled": True, "sessions_revoked": 1}
    # Next time the password is enough again (and the tenant does not require a factor).
    signed_in = await password_step(client, tenant.slug, f"viewer@{tenant.slug}.example", USER_PASSWORD)
    assert "csrf_token" in signed_in.json()
    await viewer.client.aclose()


async def test_factor_routes_need_a_session_and_the_csrf_token(
    client: httpx.AsyncClient, admin: Session
) -> None:
    assert (await client.post("/v1/auth/mfa/setup")).status_code == 401
    r = await admin.client.post("/v1/auth/mfa/setup")  # the session cookie, but no CSRF header
    assert (r.status_code, r.json()["error"]["code"]) == (403, "csrf_failed")
    r = await admin.client.post("/v1/auth/mfa/disable", json={"password": ADMIN_PASSWORD, "code": "123456"})
    assert r.status_code == 403


async def test_a_session_flag_alone_does_not_satisfy_the_requirement(
    admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock, owner_database: Database
) -> None:
    """The requirement needs a verified session of a user who still has a factor: a session
    marked verified for a user without one (a stale row) is still held back."""
    from sqlalchemy import update

    from honeybee.db.models import UserSession

    viewer = await role_session(admin, services, tenant, "viewer")
    await enable_mfa(admin, ADMIN_PASSWORD, clock)
    await admin.ok("put", "/v1/admin/tenant/mfa", {"required": True})
    async with owner_database.tenant_tx(tenant.id) as tx:
        await tx.execute(
            update(UserSession).where(UserSession.user_id == viewer.user["user_id"]).values(mfa_verified=True)
        )
    held = await viewer.get("/v1/admin/tenant")
    assert (held.status_code, held.json()["error"]["code"]) == (403, "mfa_required")
    assert (await viewer.ok("get", "/v1/auth/me"))["user"]["mfa"]["verified"] is False
    await viewer.client.aclose()
