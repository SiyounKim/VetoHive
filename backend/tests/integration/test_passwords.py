"""Dashboard passwords: a temporary one can only be replaced, and it expires; changing and resetting
(RR-7, ADR-0012, T92)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import httpx
import pytest
from argon2 import PasswordHasher
from sqlalchemy import select, text

from honeybee.clock import FixedClock
from honeybee.db.models import User
from honeybee.security.passwords import needs_rehash
from honeybee.services import Services
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    TEMPORARY_PASSWORD,
    USER_PASSWORD,
    Session,
    TenantInfo,
    login,
    new_user,
    role_session,
)
from tests.integration.test_mfa import code_now, code_step, enable_mfa, password_step

pytestmark = pytest.mark.db

NEXT_PASSWORD = "third-choice-is-a-charm-91"


async def create(admin: Session, email: str, role: str = "viewer") -> dict[str, Any]:
    body = {"email": email, "display_name": role, "password": TEMPORARY_PASSWORD, "roles": [role]}
    view: dict[str, Any] = await admin.ok("post", "/v1/admin/users", body)
    return view


def change(current: str, new: str) -> dict[str, str]:
    return {"current_password": current, "new_password": new}


def error(r: httpx.Response) -> tuple[int, str]:
    return r.status_code, r.json()["error"]["code"]


async def audit(admin: Session, action: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = (await admin.ok("get", f"/v1/admin/audit?action={action}"))["entries"]
    return entries


async def test_a_first_sign_in_can_only_choose_another_password(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    """Whoever creates an account knows its password, so it opens a session that can do nothing else."""
    email = f"analyst@{tenant.slug}.example"
    created = await create(admin, email, "security_analyst")
    assert created["password_change_required"] is True
    assert datetime.fromisoformat(created["password_expires_at"]) > clock.now()

    user = await login(services, tenant.slug, email, TEMPORARY_PASSWORD)
    elsewhere = await login(services, tenant.slug, email, TEMPORARY_PASSWORD)
    assert user.user["password_change_required"] is True
    for method, path in [
        ("get", "/v1/admin/events"),
        ("get", "/v1/admin/agents"),
        ("post", "/v1/admin/tenant/kill-switch"),
        ("get", "/v1/admin/users"),  # not even whether the role would allow it
    ]:
        r = await (user.get(path) if method == "get" else user.post(path, {"engaged": True, "reason": "x"}))
        assert error(r) == (403, "password_change_required"), path

    done = await user.ok("post", "/v1/auth/password", change(TEMPORARY_PASSWORD, USER_PASSWORD))
    assert done == {"changed": True, "sessions_revoked": 1}
    assert (await user.ok("get", "/v1/auth/me"))["user"]["password_change_required"] is False
    await user.ok("get", "/v1/admin/events")
    assert error(await user.get("/v1/admin/users")) == (403, "forbidden")
    assert (await elsewhere.get("/v1/auth/me")).status_code == 401

    old = await password_step(client, tenant.slug, email, TEMPORARY_PASSWORD)
    assert error(old) == (401, "invalid_credentials")
    assert (await password_step(client, tenant.slug, email, USER_PASSWORD)).status_code == 200
    view = next(u for u in (await admin.ok("get", "/v1/admin/users"))["users"] if u["email"] == email)
    assert (view["password_change_required"], view["password_expires_at"]) == (False, None)

    clock.advance(days=30)  # only the temporary password expires
    assert (await password_step(client, tenant.slug, email, USER_PASSWORD)).status_code == 200


async def test_passwords_never_reach_the_audit_log_or_events(
    admin: Session, services: Services, tenant: TenantInfo
) -> None:
    user = await role_session(admin, services, tenant, "viewer")
    await user.post("/v1/auth/password", change("not-the-current-one-1", NEXT_PASSWORD))
    await user.ok("post", "/v1/auth/password", change(USER_PASSWORD, NEXT_PASSWORD))
    user_id = user.user["user_id"]
    await admin.ok("post", f"/v1/admin/users/{user_id}/password/reset", {"password": TEMPORARY_PASSWORD})
    changes = await audit(admin, "auth.password.change")
    assert [(e["outcome"], e["details"].get("was_temporary")) for e in changes] == [
        ("success", False),
        ("failure", None),
        ("success", True),
    ]
    async with services.db.tenant_tx(tenant.id) as tx:
        for table in ("audit_log", "security_events"):
            rows = (await tx.execute(text(f"SELECT t::text FROM {table} t"))).scalars().all()  # noqa: S608
            assert rows
            for secret in (
                TEMPORARY_PASSWORD,
                USER_PASSWORD,
                NEXT_PASSWORD,
                "not-the-current-one-1",
                "$argon2id",
            ):
                assert not [r for r in rows if secret in r], (table, secret)


async def test_a_temporary_password_expires(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    email = f"late@{tenant.slug}.example"
    created = await create(admin, email)
    hours = services.settings.temporary_password_hours
    clock.advance(hours=hours, seconds=-1)
    assert (await password_step(client, tenant.slug, email, TEMPORARY_PASSWORD)).status_code == 200
    clock.advance(seconds=1)
    for _ in range(services.settings.login_max_failures + 1):  # not a guess, so no lockout either
        r = await password_step(client, tenant.slug, email, TEMPORARY_PASSWORD)
        assert error(r) == (401, "password_expired")
    wrong = await password_step(client, tenant.slug, email, "some-other-password-1")
    assert error(wrong) == (401, "invalid_credentials")

    admin = await login(
        services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD
    )  # the old session timed out
    view = next(u for u in (await admin.ok("get", "/v1/admin/users"))["users"] if u["email"] == email)
    assert view["locked"] is False
    assert datetime.fromisoformat(view["password_expires_at"]) <= clock.now()
    failures = [e for e in await audit(admin, "auth.login") if e["outcome"] == "failure"]
    assert {e["details"].get("reason") for e in failures} == {"password_expired", None}

    again = {"password": "a-second-slip-of-paper-63"}
    renewed = await admin.ok("post", f"/v1/admin/users/{created['id']}/password/reset", again)
    assert datetime.fromisoformat(renewed["password_expires_at"]) > clock.now()
    assert (await password_step(client, tenant.slug, email, again["password"])).status_code == 200


async def test_changing_a_password_takes_the_current_one(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    user = await role_session(admin, services, tenant, "viewer")
    path = "/v1/auth/password"
    assert (await client.post(path, json=change(USER_PASSWORD, NEXT_PASSWORD))).status_code == 401
    r = await user.client.post(path, json=change(USER_PASSWORD, NEXT_PASSWORD))  # no CSRF token
    assert error(r) == (403, "csrf_failed")

    for _ in range(services.settings.login_max_failures):
        r = await user.post(path, change("wrong-password-123", NEXT_PASSWORD))
        assert error(r) == (403, "reauthentication_failed")
    r = await user.post(path, change(USER_PASSWORD, NEXT_PASSWORD))  # right, but the account is locked
    assert error(r) == (403, "reauthentication_failed")
    events = await admin.ok("get", "/v1/admin/events?category=authentication_failure")
    assert any("locked" in e["title"] for e in events["events"])
    clock.advance(minutes=services.settings.login_lockout_minutes)
    await user.ok("post", path, change(USER_PASSWORD, NEXT_PASSWORD))


async def test_a_new_password_has_to_be_strong_and_new(admin: Session, tenant: TenantInfo) -> None:
    path = "/v1/auth/password"
    for weak in ("too-short", "password1234", f"{tenant.slug}-2026"):
        assert error(await admin.post(path, change(ADMIN_PASSWORD, weak))) == (422, "weak_password"), weak
    assert error(await admin.post(path, change(ADMIN_PASSWORD, ADMIN_PASSWORD))) == (
        422,
        "password_unchanged",
    )
    for _ in range(6):
        await admin.post(path, change(ADMIN_PASSWORD, "password1234"))
    assert error(await admin.post(path, change(ADMIN_PASSWORD, NEXT_PASSWORD))) == (429, "rate_limited")


async def test_an_administrator_resets_a_forgotten_password(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    user = await role_session(admin, services, tenant, "approver")
    user_id, email = user.user["user_id"], user.user["email"]
    secret = await enable_mfa(user, USER_PASSWORD, clock)
    for _ in range(services.settings.login_max_failures):
        await password_step(client, tenant.slug, email, "wrong-password-123")
    path = f"/v1/admin/users/{user_id}/password/reset"
    body = {"password": "a-second-slip-of-paper-63"}

    assert error(await user.post(path, body)) == (403, "forbidden")
    own = await admin.post(f"/v1/admin/users/{admin.user['user_id']}/password/reset", body)
    assert error(own) == (409, "self_reset")
    missing = await admin.post(f"/v1/admin/users/{uuid.uuid4()}/password/reset", body)
    assert error(missing) == (404, "not_found")
    assert error(await admin.post(path, {"password": "password1234"})) == (422, "weak_password")
    assert (await user.get("/v1/auth/me")).status_code == 200  # nothing has changed so far

    view = await admin.ok("post", path, body)
    assert (view["locked"], view["mfa_enabled"], view["password_change_required"]) == (False, True, True)
    assert (await user.get("/v1/auth/me")).status_code == 401
    events = (await admin.ok("get", "/v1/admin/events?category=authentication_weakened"))["events"]
    assert [(e["title"], e["severity"]) for e in events] == [("Password reset by an administrator", "medium")]
    assert admin.user["email"] in events[0]["description"]
    entry = (await audit(admin, "user.password.reset"))[0]
    assert (entry["target_id"], entry["details"]["sessions_revoked"]) == (user_id, 1)

    # The temporary password alone does not get past the second factor, and only replaces itself.
    clock.advance(minutes=1)
    challenge = (await password_step(client, tenant.slug, email, body["password"])).json()["challenge"]
    signed_in = await code_step(client, tenant.slug, challenge, code_now(secret, clock))
    assert signed_in.json()["user"]["password_change_required"] is True
    assert error(await client.get("/v1/admin/approvals")) == (403, "password_change_required")


async def test_a_sign_in_that_waits_for_a_code_does_not_survive_a_password_change(
    client: httpx.AsyncClient, admin: Session, clock: FixedClock, tenant: TenantInfo
) -> None:
    secret = await enable_mfa(admin, ADMIN_PASSWORD, clock)
    clock.advance(minutes=1)
    challenge = (await password_step(client, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)).json()[
        "challenge"
    ]
    await admin.ok("post", "/v1/auth/password", change(ADMIN_PASSWORD, NEXT_PASSWORD))
    late = await code_step(client, tenant.slug, challenge, code_now(secret, clock))
    assert error(late) == (401, "challenge_invalid")


async def test_the_password_comes_before_the_second_factor_the_tenant_requires(
    admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    await enable_mfa(admin, ADMIN_PASSWORD, clock)
    await admin.ok("put", "/v1/admin/tenant/mfa", {"required": True})
    email = f"both@{tenant.slug}.example"
    await create(admin, email)
    user = await login(services, tenant.slug, email, TEMPORARY_PASSWORD)
    assert error(await user.get("/v1/admin/events")) == (403, "password_change_required")
    await user.ok("post", "/v1/auth/password", change(TEMPORARY_PASSWORD, USER_PASSWORD))
    assert error(await user.get("/v1/admin/events")) == (403, "mfa_required")
    await enable_mfa(user, USER_PASSWORD, clock)
    await user.ok("get", "/v1/admin/events")


async def test_a_user_added_without_a_word_on_the_password_has_to_change_it(
    services: Services, tenant: TenantInfo
) -> None:
    """The column's default, which is also what the migration gives the users that exist already:
    whoever created them still knows their passwords."""
    async with services.db.tenant_tx(tenant.id) as tx:
        row = await tx.execute(
            text(
                "INSERT INTO users (id, tenant_id, email, display_name, password_hash, roles, status,"
                " failed_login_count) VALUES (gen_random_uuid(), :t, 'old@x.example', 'Old', 'x', '{viewer}',"
                " 'active', 0) RETURNING password_change_required, password_expires_at"
            ),
            {"t": tenant.id},
        )
        assert tuple(row.one()) == (True, None)


async def test_an_old_weak_password_still_signs_its_owner_in(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo
) -> None:
    """The strength check is for new passwords. Bringing an old hash up to today's parameters at
    sign-in must not lock out someone whose password would be refused now."""
    user = await new_user(admin, services, tenant, f"old@{tenant.slug}.example", ["viewer"])
    weak = "password1234"
    old_hash = PasswordHasher(time_cost=1, memory_cost=8 * 1024, parallelism=1).hash(weak)
    async with services.db.tenant_tx(tenant.id) as tx:
        (
            await tx.execute(select(User).where(User.email == user.user["email"]))
        ).scalar_one().password_hash = old_hash
    assert (await password_step(client, tenant.slug, user.user["email"], weak)).status_code == 200
    async with services.db.tenant_tx(tenant.id) as tx:
        stored = (await tx.execute(select(User).where(User.email == user.user["email"]))).scalar_one()
        assert stored.password_hash != old_hash
        assert not needs_rehash(stored.password_hash)
