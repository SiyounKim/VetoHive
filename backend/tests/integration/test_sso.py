"""People sign in at their company's identity provider (RR-7, ADR-0023; T122)."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlsplit

import httpx
import pytest
from sqlalchemy import select, update

from honeybee.app import create_app
from honeybee.auth.rbac import ALL_ROLES
from honeybee.clock import FixedClock
from honeybee.config import Settings
from honeybee.db.models import User, UserSession
from honeybee.security import totp
from honeybee.services import Services
from tests.conftest import BACKEND_DIR, TEST_DB_URL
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
from tests.issuer_helpers import StandInProvider, by_hand, private_key

pytestmark = pytest.mark.db

CONSOLE = "https://console.acme.example"
GROUPS = {"role_claim": "groups", "roles": {"secops": ["security_analyst", "approver"], "it": ["admin"]}}
EXPIRED, REJECTED = "/login?sso=expired", "/login?sso=rejected"


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return settings.model_copy(update={"console_url": CONSOLE})


@pytest.fixture
def provider(services: Services) -> StandInProvider:
    def now() -> float:
        return services.clock.now().timestamp()

    company = StandInProvider(now)
    services.issuers = company.reader(now)
    return company


def set_up_of(provider: StandInProvider, tenant: TenantInfo, **more: Any) -> dict[str, Any]:
    return {
        "name": "Acme", "issuer": provider.url, "client_id": provider.client_id,
        "client_secret": provider.client_secret, "email_domains": [f"{tenant.slug}.example"], **more,
    }  # fmt: skip


async def set_up(
    admin: Session, provider: StandInProvider, tenant: TenantInfo, **more: Any
) -> dict[str, Any]:
    return dict(await admin.ok("put", "/v1/admin/sso", set_up_of(provider, tenant, **more)))


class Browser(Session):
    """Somebody's browser: it keeps the cookies that it is given, and goes where it is sent."""

    def __init__(self, services: Services) -> None:
        transport = httpx.ASGITransport(app=create_app(services.settings, services))
        super().__init__(httpx.AsyncClient(transport=transport, base_url="http://testserver"), "", {})

    async def begin(self, tenant: TenantInfo, next_page: str = "/") -> str:
        r = await self.client.post("/v1/auth/sso/start", json={"tenant": tenant.slug, "next": next_page})
        assert r.status_code == 200, r.text
        return str(r.json()["url"])

    async def back(self, slug: str, answer: dict[str, str], **more: Any) -> str:
        """The page where the provider's answer leads to."""
        r = await self.client.get(f"/v1/auth/sso/{slug}/callback", params=answer, **more)
        assert r.status_code == 303, r.text
        return str(r.headers["location"])

    async def sign_in(self, tenant: TenantInfo, provider: StandInProvider, **person: Any) -> str:
        return await self.back(tenant.slug, provider.sign_in(await self.begin(tenant), **person))

    async def me(self) -> dict[str, Any] | None:
        r = await self.client.get("/v1/auth/me")
        if r.status_code == 401:
            return None
        self.csrf, self.user = r.json()["csrf_token"], r.json()["user"]
        return self.user


def riley(tenant: TenantInfo, **more: Any) -> dict[str, Any]:
    address = f"riley@{tenant.slug}.example"
    return {"sub": "riley-1", "email": address, "email_verified": True, "name": "Riley", **more}


async def account(admin: Session, tenant: TenantInfo, *roles: str) -> str:
    """Riley's account, which has no password."""
    body = {"email": riley(tenant)["email"], "display_name": "Riley", "roles": list(roles) or ["viewer"]}
    return str((await admin.ok("post", "/v1/admin/users", body))["id"])


async def signed_in(services: Services, tenant: TenantInfo, provider: StandInProvider, **who: Any) -> Browser:
    browser = Browser(services)
    assert await browser.sign_in(tenant, provider, **who) == "/"
    assert await browser.me() is not None
    return browser


async def another_administrator(admin: Session, services: Services, tenant: TenantInfo) -> Session:
    return await new_user(admin, services, tenant, f"second@{tenant.slug}.example", ["admin"])


async def users(admin: Session) -> dict[str, dict[str, Any]]:
    return {u["email"]: u for u in (await admin.ok("get", "/v1/admin/users"))["users"]}


async def told(admin: Session) -> list[tuple[str, str]]:
    """Why sign-ins were refused, as the tenant's events have it."""
    events = (await admin.ok("get", "/v1/admin/events?category=authentication_failure"))["events"]
    details = [await admin.ok("get", f"/v1/admin/events/{e['id']}") for e in events]
    return [(d["severity"], d["evidence"]["reason"]) for d in details if "reason" in d["evidence"]]


async def weakened(admin: Session) -> list[str]:
    events = await admin.ok("get", "/v1/admin/events?category=authentication_weakened")
    return [e["title"] for e in events["events"]]


async def audited(admin: Session, action: str) -> list[dict[str, Any]]:
    return list((await admin.ok("get", f"/v1/admin/audit?action={action}"))["entries"])


def counted(services: Services, kind: str) -> float:
    return services.metrics.auth_failures.labels(kind)._value.get()


# --- Signing in -----------------------------------------------------------------------


async def test_somebody_signs_in_at_their_companys_provider(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    shown = await set_up(admin, provider, tenant)
    back = f"{CONSOLE}/v1/auth/sso/{tenant.slug}/callback"
    assert shown["redirect_uri"] == back  # what to register there
    await account(admin, tenant)

    browser = Browser(services)
    url = await browser.begin(tenant, "/approvals?tab=mine")
    asked = parse_qs(urlsplit(url).query)
    assert (asked["redirect_uri"], asked["scope"]) == ([back], ["openid email profile"])
    kept = browser.client.cookies["hb_sso"]
    assert not any(value in kept for value in (asked["state"][0], asked["nonce"][0], tenant.slug))

    path = f"/v1/auth/sso/{tenant.slug}/callback"
    r = await browser.client.get(path, params=provider.sign_in(url, **riley(tenant)))
    assert (r.status_code, r.headers["location"]) == (303, "/approvals?tab=mine")
    [session] = [c for c in r.headers.get_list("set-cookie") if c.startswith("hb_session=")]
    assert {"httponly", "samesite=strict"} <= {part.strip().lower() for part in session.split(";")}
    assert "hb_sso" not in browser.client.cookies  # it was good for one sign-in

    me = await browser.me()
    assert me is not None
    assert (me["roles"], me["signed_in_with"], me["has_password"]) == (["viewer"], "sso", False)
    assert me["sso"] == {"available": True, "connected": True}
    [connected] = await audited(admin, "user.sso.connect")
    assert connected["details"]["how"] == "verified_address"
    assert (await audited(admin, "auth.login"))[0]["details"]["method"] == "sso"

    # From now on the subject says who it is, whatever the address.
    again = await signed_in(services, tenant, provider, sub="riley-1", email="new-name@elsewhere.example")
    assert again.user["email"] == riley(tenant)["email"]
    assert len(await audited(admin, "user.sso.connect")) == 1


async def test_a_sign_in_belongs_to_the_browser_that_began_it(
    services: Services, admin: Session, tenant: TenantInfo, stranger: Session, provider: StandInProvider,
    clock: FixedClock,
) -> None:  # fmt: skip
    await set_up(admin, provider, tenant)
    await account(admin, tenant)
    await stranger.ok("put", "/v1/admin/sso", set_up_of(provider, tenant))
    another = str((await stranger.ok("get", "/v1/admin/tenant"))["slug"])

    async def begun() -> tuple[Browser, dict[str, str]]:
        browser = Browser(services)
        return browser, provider.sign_in(await browser.begin(tenant), **riley(tenant))

    async def leads_to(browser: Browser, answer: dict[str, str], slug: str = tenant.slug, **more: Any) -> str:
        page = await browser.back(slug, answer, **more)
        assert await browser.me() is None
        return page

    _, answer = await begun()
    assert await leads_to(Browser(services), answer) == EXPIRED  # a link that somebody was sent
    theirs, _ = await begun()
    assert await leads_to(theirs, answer) == EXPIRED  # nor does a sign-in of their own go on with it
    without_state, their_answer = await begun()
    assert await leads_to(without_state, {"code": their_answer["code"]}) == EXPIRED
    elsewhere, for_us = await begun()
    assert await leads_to(elsewhere, for_us, another) == EXPIRED  # for one organization, not for another
    changed, their_answer = await begun()
    cookie = changed.client.cookies["hb_sso"]
    for forged in (cookie[:-8] + "AAAAAAAA", cookie[:40], "x", ""):
        headers = {"Cookie": f"hb_sso={forged}"}
        assert await leads_to(Browser(services), their_answer, headers=headers) == EXPIRED
    late, their_answer = await begun()
    clock.advance(minutes=10, seconds=1)
    assert await leads_to(late, their_answer) == EXPIRED

    assert len(provider.codes) == 6  # and none of the codes was handed in
    assert counted(services, "user_sso") == 9
    assert await told(admin) == []  # nothing says that anybody has been at the provider


@pytest.mark.parametrize(
    ("lies", "why"),
    [
        ({"nonce": "of another sign-in"}, "nonce"),
        ({"nonce": None}, "nonce"),
        ({"aud": "another application"}, "audience"),
        ({"azp": "another application"}, "authorized_party"),
        ({"iss": "https://login.evil.example"}, "issuer"),
        ({"iat": 1_000_000_000}, "stale"),
        ({"exp": 1_000_000_000}, "expired"),
        ({"sub": None}, "claims"),
        ({"sub": 7}, "claims"),
    ],
)
async def test_a_token_that_was_not_made_for_this_sign_in_is_refused(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider, lies: dict[str, Any],
    why: str,
) -> None:  # fmt: skip
    await set_up(admin, provider, tenant)
    await account(admin, tenant)
    provider.lies = lies
    browser = Browser(services)
    assert await browser.sign_in(tenant, provider, **riley(tenant)) == REJECTED
    assert await browser.me() is None
    assert await told(admin) == [("medium", why)]


async def test_an_answer_that_is_not_the_providers_is_refused(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant)
    await account(admin, tenant)

    async def refused_with(answer: dict[str, str] | None = None) -> str:
        browser = Browser(services)
        genuine = provider.sign_in(await browser.begin(tenant), **riley(tenant))
        page = await browser.back(tenant.slug, genuine if answer is None else {**genuine, **answer})
        assert await browser.me() is None
        assert page == REJECTED  # and not a word of what the provider said
        return (await told(admin))[0][1]

    provider.signing_key = private_key("somebody else's", "RS256")
    assert await refused_with() == "signature"
    provider.signing_key = None
    claims = {"iss": provider.url, "aud": provider.client_id, "sub": "riley-1", "iat": 1, "exp": 9e9}
    provider.instead = httpx.Response(200, json={"id_token": by_hand({"alg": "none"}, claims)})
    assert await refused_with() == "algorithm"
    provider.instead = httpx.Response(200, json={"access_token": "only this"})
    assert await refused_with() == "no_id_token"
    provider.instead = None
    assert await refused_with({"iss": "https://login.evil.example"}) == "issuer"
    assert await refused_with({"code": ""}) == "no_code"
    assert await refused_with({"code": "made up"}) == "invalid_grant"
    provider.client_secret = "changed there"
    assert await refused_with() == "invalid_client"


async def test_a_code_from_another_sign_in_is_of_no_use(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    """Somebody has got hold of Riley's code, and slips it into a sign-in that they have begun."""
    await set_up(admin, provider, tenant)
    await account(admin, tenant)
    stolen = provider.sign_in(await Browser(services).begin(tenant), **riley(tenant))["code"]
    thief = Browser(services)
    url = await thief.begin(tenant)
    own = provider.sign_in(url, sub="thief-1")
    assert await thief.back(tenant.slug, {**own, "code": stolen}) == REJECTED
    assert (await told(admin))[0] == (
        "medium",
        "invalid_grant",
    )  # the verifier of the other sign-in is missing

    # At a provider that does not look at the verifier, the token still names the other sign-in.
    stolen = provider.sign_in(await Browser(services).begin(tenant), **riley(tenant))["code"]
    url = await thief.begin(tenant)
    own = provider.sign_in(url, sub="thief-1")
    [challenge] = parse_qs(urlsplit(url).query)["code_challenge"]
    provider.codes[stolen]["code_challenge"] = challenge
    assert await thief.back(tenant.slug, {**own, "code": stolen}) == REJECTED
    assert (await told(admin))[0] == ("medium", "nonce")
    assert await thief.me() is None


async def test_whoever_says_no_at_the_provider_or_finds_it_away_is_told_so(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant)
    browser = Browser(services)
    state = provider.sign_in(await browser.begin(tenant))["state"]
    said = {"state": state, "error": "access_denied", "error_description": "<script>alert(1)</script>"}
    assert await browser.back(tenant.slug, said) == "/login?sso=refused"
    answer = provider.sign_in(await browser.begin(tenant), **riley(tenant))
    provider.trouble = 503
    assert await browser.back(tenant.slug, answer) == "/login?sso=unavailable"
    assert counted(services, "user_issuer_unavailable") == 1
    assert await told(admin) == []  # neither is a sign of an attack


async def test_nobody_learns_which_organizations_there_are(
    client: httpx.AsyncClient, tenant: TenantInfo
) -> None:
    answers = [
        (await client.post("/v1/auth/sso/start", json={"tenant": slug})).json()["error"]
        for slug in (tenant.slug, "no-such-organization")
    ]
    assert answers[0]["code"] == answers[1]["code"] == "sso_unavailable"
    assert answers[0]["message"] == answers[1]["message"]


async def test_sign_ins_are_limited_by_address(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant)
    browser = Browser(services)
    for _ in range(60):
        await browser.begin(tenant)
    r = await browser.client.post("/v1/auth/sso/start", json={"tenant": tenant.slug})
    assert (r.status_code, r.json()["error"]["code"]) == (429, "rate_limited")
    assert await browser.back(tenant.slug, {}) == "/login?sso=too_many"


# --- Who it is ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "person",
    [
        {"email_verified": False},
        {"email_verified": None},
        {"email_verified": "true"},
        {"email": None, "email_verified": True, "preferred_username": "riley@{slug}.example"},
    ],
)
async def test_an_address_that_nobody_vouches_for_opens_no_account(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider, person: dict[str, Any]
) -> None:
    """The provider passes on what the user has typed in: the address of an administrator, say."""
    await set_up(admin, provider, tenant, **GROUPS, create_users=True)
    await account(admin, tenant, "admin")
    filled = {k: v.format(slug=tenant.slug) if isinstance(v, str) else v for k, v in person.items()}
    browser = Browser(services)
    page = await browser.sign_in(tenant, provider, **{**riley(tenant, groups=["secops"]), **filled})
    assert (page, await browser.me()) == ("/login?sso=account_exists", None)
    assert await told(admin) == [("medium", "address_not_verified")]
    assert not (await users(admin))[riley(tenant)["email"]]["sso_connected"]


async def test_an_address_in_a_domain_that_was_not_named_opens_no_account(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant, email_domains=["elsewhere.example"])
    await account(admin, tenant)
    assert await Browser(services).sign_in(tenant, provider, **riley(tenant)) == "/login?sso=account_exists"


async def test_an_address_that_somebody_else_has_now_does_not_bring_the_account(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant)
    user = await account(admin, tenant)
    await signed_in(services, tenant, provider, **riley(tenant))
    successor = riley(tenant, sub="another-riley")
    assert await Browser(services).sign_in(tenant, provider, **successor) == "/login?sso=account_exists"
    assert await told(admin) == [("medium", "address_of_another_account")]
    # It takes an administrator to say that the account goes with the address.
    r = await admin.ok("post", f"/v1/admin/users/{user}/sso/disconnect")
    assert r == {"disconnected": True, "sessions_revoked": 1}
    await signed_in(services, tenant, provider, **successor)
    assert await Browser(services).sign_in(tenant, provider, **riley(tenant)) == "/login?sso=account_exists"


async def test_nobody_gets_in_whom_nobody_has_let_in(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant, required_claims={"tid": "acme-directory"})
    guest = riley(tenant, tid="acme-directory")
    assert await Browser(services).sign_in(tenant, provider, **guest) == "/login?sso=no_account"
    user = await account(admin, tenant)
    for tid in ("another-directory", None, ["acme-directory"]):
        page = await Browser(services).sign_in(tenant, provider, **riley(tenant, tid=tid))
        assert page == "/login?sso=no_account"
    browser = await signed_in(services, tenant, provider, **guest)
    await admin.ok("patch", f"/v1/admin/users/{user}", {"status": "disabled"})
    assert await browser.me() is None
    assert await browser.sign_in(tenant, provider, **guest) == "/login?sso=disabled"
    assert [why for _, why in await told(admin)] == ["disabled", *["required_claim"] * 3, "no_account"]


# --- Roles that the provider brings ---------------------------------------------------


async def test_groups_bring_an_account_and_its_roles_and_take_them_again(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant, **GROUPS, create_users=True, scopes=["groups"])
    email = riley(tenant)["email"]
    assert "groups" in parse_qs(urlsplit(await Browser(services).begin(tenant)).query)["scope"][0]

    outsider = riley(tenant, groups=["canteen"])
    assert await Browser(services).sign_in(tenant, provider, **outsider) == "/login?sso=no_role"
    assert email not in await users(admin)

    browser = await signed_in(services, tenant, provider, **riley(tenant, groups=["secops", "canteen"]))
    assert browser.user["roles"] == ["approver", "security_analyst"]
    created = (await users(admin))[email]
    assert (created["has_password"], created["sso_connected"]) == (False, True)
    assert (await admin.patch(f"/v1/admin/users/{created['id']}", {"roles": ["viewer"]})).json()["error"][
        "code"
    ] == "roles_from_provider"  # it would last until the next sign-in
    await admin.ok("patch", f"/v1/admin/users/{created['id']}", {"display_name": "Riley R."})

    promoted = await signed_in(services, tenant, provider, **riley(tenant, groups=["it"]))
    assert promoted.user["roles"] == ["admin"]
    assert await promoted.sign_in(tenant, provider, **riley(tenant, groups=[])) == "/login?sso=no_role"
    assert (await users(admin))[email]["roles"] == []
    assert await promoted.me() is None  # what was open has ended
    assert await browser.me() is None
    changes = [e["details"]["roles"] for e in await audited(admin, "user.update") if "roles" in e["details"]]
    assert changes == [[["admin"], []], [["approver", "security_analyst"], ["admin"]]]


async def test_a_mistake_in_the_mapping_leaves_the_last_administrator(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant, role_claim="groups", roles={"it": ["viewer"]})
    only = {"sub": "admin-1", "email": tenant.admin_email, "email_verified": True, "groups": ["it"]}
    for groups in (["it"], []):
        page = await Browser(services).sign_in(tenant, provider, **{**only, "groups": groups})
        assert page == "/login?sso=last_admin"  # not let in as what the provider does not say
    assert (await users(admin))[tenant.admin_email]["roles"] == ["admin"]
    assert await told(admin) == [("medium", "last_admin")] * 2
    # Somebody else could correct it now, so the provider's word counts.
    await another_administrator(admin, services, tenant)
    demoted = await signed_in(services, tenant, provider, **only)
    assert demoted.user["roles"] == ["viewer"]


async def test_of_two_administrators_who_lose_the_role_together_one_keeps_it(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    second = await another_administrator(admin, services, tenant)
    append = services.audit.append
    both_are_there = asyncio.Barrier(2)

    async def together(tx: Any, **entry: Any) -> Any:
        if entry["action"] == "user.update":  # both have looked at the roles by now
            await asyncio.wait_for(both_are_there.wait(), 10)
        return await append(tx, **entry)

    monkeypatch.setattr(services.audit, "append", together)

    async def demotes(who: Session, whom: Session) -> int:
        r = await who.patch(f"/v1/admin/users/{whom.user['user_id']}", {"roles": ["viewer"]})
        assert r.status_code == 200 or r.json()["error"]["code"] == "last_admin", r.text
        return r.status_code

    answers = await asyncio.gather(demotes(admin, second), demotes(second, admin))
    assert sorted(answers) == [200, 409]

    monkeypatch.undo()
    boss = admin if (await admin.get("/v1/admin/users")).status_code == 200 else second
    other = second if boss is admin else admin
    await boss.ok("patch", f"/v1/admin/users/{other.user['user_id']}", {"roles": ["admin"]})
    domains = sorted({s.user["email"].rpartition("@")[2] for s in (boss, other)})
    roles = {"it": ["admin"], "staff": ["viewer"]}
    await boss.ok(
        "put", "/v1/admin/sso",
        set_up_of(provider, tenant, role_claim="groups", roles=roles, email_domains=domains),
    )  # fmt: skip

    async def arrives(who: Session, group: str) -> str:
        address = who.user["email"]
        return await Browser(services).sign_in(
            tenant, provider, sub=address, email=address, email_verified=True, groups=[group]
        )

    for who in (boss, other):  # connected beforehand: only one at a time can be put on record
        assert await arrives(who, "it") == "/"
    monkeypatch.setattr(services.audit, "append", together)
    pages = await asyncio.gather(arrives(boss, "staff"), arrives(other, "staff"))
    assert sorted(pages) == ["/", "/login?sso=last_admin"]


# --- The second factor ----------------------------------------------------------------


async def test_the_second_factor_is_the_providers_or_the_users_own(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider, clock: FixedClock
) -> None:
    await set_up(admin, provider, tenant)
    user = await new_user(admin, services, tenant, riley(tenant)["email"], ["viewer"])
    with_it = await signed_in(services, tenant, provider, **riley(tenant, amr=["pwd", "mfa"]))
    assert with_it.user["mfa"] == {
        "enabled": False, "verified": True, "required": False, "setup_required": False,
    }  # fmt: skip
    without = await signed_in(services, tenant, provider, **riley(tenant, amr=["pwd"]))
    assert not without.user["mfa"]["verified"]

    secret: str = (await user.ok("post", "/v1/auth/mfa/setup"))["secret"]
    code = totp.code_at(secret, totp.step_of(clock.now()))
    await user.ok("post", "/v1/auth/mfa/enable", {"password": USER_PASSWORD, "code": code})
    clock.advance(seconds=30)
    assert (await signed_in(services, tenant, provider, **riley(tenant, amr=["mfa"]))).user["mfa"]["verified"]

    browser = Browser(services)
    page = await browser.sign_in(tenant, provider, **riley(tenant, amr=["pwd"]))
    assert await browser.me() is None  # not yet
    path, _, behind = page.partition("#")
    waiting = dict(parse_qsl(behind))
    assert (path, waiting["tenant"], waiting["next"]) == ("/login", tenant.slug, "/")
    step = {"tenant": tenant.slug, "challenge": waiting["challenge"]}
    wrong = await browser.client.post("/v1/auth/login/code", json={**step, "code": "000000"})
    assert wrong.status_code == 401
    right = totp.code_at(secret, totp.step_of(clock.now()))
    r = await browser.client.post("/v1/auth/login/code", json={**step, "code": right})
    assert r.status_code == 200, r.text
    assert (r.json()["user"]["signed_in_with"], r.json()["user"]["mfa"]["verified"]) == ("sso", True)
    async with services.db.tenant_tx(tenant.id) as tx:
        found = await tx.execute(select(UserSession.method, UserSession.factor).distinct())
        assert {("sso", "provider"), ("sso", None), ("sso", "totp")} <= {tuple(row) for row in found}


async def test_a_tenant_that_requires_a_second_factor_lets_nobody_in_without(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant)
    await account(admin, tenant, "admin")
    boss = await signed_in(services, tenant, provider, **riley(tenant, amr=["mfa"]))
    await boss.ok("put", "/v1/admin/tenant/mfa", {"required": True})  # the provider's counts for this as well
    assert (await boss.get("/v1/admin/users")).status_code == 200
    page = await Browser(services).sign_in(tenant, provider, **riley(tenant))
    assert page == "/login?sso=second_factor"
    body = {
        k: v for k, v in set_up_of(provider, tenant, asks_second_factor=True).items() if k != "client_secret"
    }
    await boss.ok("put", "/v1/admin/sso", body)  # an administrator says that everybody is asked for one
    assert (await signed_in(services, tenant, provider, **riley(tenant))).user["mfa"]["verified"]


async def test_somebody_without_a_password_is_told_where_theirs_is(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant)
    await account(admin, tenant)
    browser = await signed_in(services, tenant, provider, **riley(tenant))
    code = {"password": "whatever it is", "code": "123456"}
    for path, body in {
        "password": {"current_password": "whatever it is", "new_password": USER_PASSWORD},
        "mfa/setup": None,
        "mfa/enable": code,
        "sso/connect": {"password": "whatever it is"},
    }.items():
        r = await browser.post(f"/v1/auth/{path}", body)
        assert (r.status_code, r.json()["error"]["code"]) == (409, "no_password"), path
    # And an account like this cannot be opened with one.
    step = {"tenant": tenant.slug, "email": riley(tenant)["email"], "password": "whatever it is"}
    assert (await browser.client.post("/v1/auth/login", json=step)).status_code == 401


# --- Connecting one's own account -----------------------------------------------------


async def test_a_user_connects_their_own_account(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider, clock: FixedClock
) -> None:
    """For a provider that vouches for no address (Entra ID, for one)."""
    unverified = riley(tenant, email_verified=None)
    session = await new_user(admin, services, tenant, riley(tenant)["email"], ["viewer"])
    r = await session.post("/v1/auth/sso/connect", {"password": USER_PASSWORD})
    assert (r.status_code, r.json()["error"]["code"]) == (404, "sso_unavailable")
    await set_up(admin, provider, tenant)
    browser = Browser(services)
    browser.client.cookies, browser.csrf = session.client.cookies, session.csrf

    async def connect(**person: Any) -> str:
        url = (await browser.ok("post", "/v1/auth/sso/connect", {"password": USER_PASSWORD}))["url"]
        return await browser.back(tenant.slug, provider.sign_in(url, **person))

    r = await browser.post("/v1/auth/sso/connect", {"password": "not the password"})
    assert (r.status_code, r.json()["error"]["code"]) == (403, "reauthentication_failed")  # it was left open
    assert await connect(**unverified) == "/settings/account?sso=connected"
    me = await browser.me()
    assert me is not None and me["sso"]["connected"] and me["signed_in_with"] == "password"
    await signed_in(services, tenant, provider, **unverified)

    # Riley's identity stays Riley's.
    colleague = await new_user(admin, services, tenant, f"kim@{tenant.slug}.example", ["viewer"])
    browser.client.cookies, browser.csrf = colleague.client.cookies, colleague.csrf
    assert await connect(**unverified) == "/settings/account?sso=account_exists"
    url = (await browser.ok("post", "/v1/auth/sso/connect", {"password": USER_PASSWORD}))["url"]
    answer = provider.sign_in(url, sub="kim-1")
    kept = dict(browser.client.cookies)
    await browser.ok("post", "/v1/auth/logout")
    cookies = {"Cookie": f"hb_sso={kept['hb_sso']}"}
    assert (
        await Browser(services).back(tenant.slug, answer, headers=cookies) == "/settings/account?sso=expired"
    )
    assert [e["details"]["how"] for e in await audited(admin, "user.sso.connect")] == ["by_the_user"]


# --- Without passwords ----------------------------------------------------------------


async def test_without_passwords_the_provider_is_the_only_way_in(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider, client: httpx.AsyncClient,
    clock: FixedClock,
) -> None:  # fmt: skip
    r = await admin.put("/v1/admin/sso/passwords", {"allowed": False})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "sso_unavailable")
    await set_up(admin, provider, tenant)
    await account(admin, tenant, "admin")
    r = await admin.put("/v1/admin/sso/passwords", {"allowed": False})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "sign_in_through_it_first")

    kim = f"kim@{tenant.slug}.example"
    waiting = await new_user(admin, services, tenant, kim, ["viewer"])
    secret: str = (await waiting.ok("post", "/v1/auth/mfa/setup"))["secret"]
    code = totp.code_at(secret, totp.step_of(clock.now()))
    await waiting.ok("post", "/v1/auth/mfa/enable", {"password": USER_PASSWORD, "code": code})
    clock.advance(seconds=30)
    step = {"tenant": tenant.slug, "email": kim, "password": USER_PASSWORD}
    challenge = (await client.post("/v1/auth/login", json=step)).json()["challenge"]

    boss = await signed_in(services, tenant, provider, **riley(tenant))
    ended = await boss.ok("put", "/v1/admin/sso/passwords", {"allowed": False})
    assert ended == {"passwords_allowed": False, "sessions_revoked": 2}
    assert (await admin.get("/v1/auth/me")).status_code == 401
    code = totp.code_at(secret, totp.step_of(clock.now()))
    body = {"tenant": tenant.slug, "challenge": challenge, "code": code}
    assert (await client.post("/v1/auth/login/code", json=body)).json()["error"][
        "code"
    ] == "challenge_invalid"
    right = {"tenant": tenant.slug, "email": tenant.admin_email, "password": ADMIN_PASSWORD}
    r = await client.post("/v1/auth/login", json=right)
    assert (r.status_code, r.json()["error"]["code"]) == (401, "invalid_credentials")
    async with services.db.tenant_tx(tenant.id) as tx:  # a session that was missed is worth nothing either
        await tx.execute(update(UserSession).values(revoked_at=None))
    assert (await admin.get("/v1/auth/me")).status_code == 401

    new = {"email": f"a@{tenant.slug}.example", "display_name": "A", "roles": ["viewer"]}
    r = await boss.post("/v1/admin/users", {**new, "password": TEMPORARY_PASSWORD})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "passwords_refused")
    r = await boss.post(
        f"/v1/admin/users/{admin.user['user_id']}/password/reset", {"password": USER_PASSWORD}
    )
    assert (r.status_code, r.json()["error"]["code"]) == (409, "passwords_refused")
    for more in ({"enabled": False}, {"client_id": "another", "client_secret": "s"}):
        if "client_id" in more:
            provider.client_id, provider.client_secret = "another", "s"
        r = await boss.put("/v1/admin/sso", set_up_of(provider, tenant, **more))
        assert (r.status_code, r.json()["error"]["code"]) == (409, "passwords_refused"), r.text

    await boss.ok("put", "/v1/admin/sso/passwords", {"allowed": True})
    assert (await client.post("/v1/auth/login", json=right)).status_code == 200
    assert "Passwords are accepted again" in await weakened(boss)
    assert [e["details"]["allowed"] for e in await audited(boss, "sso.passwords.update")] == [True, False]


async def test_the_operator_can_always_let_passwords_in_again(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    def command() -> dict[str, Any]:
        done = subprocess.run(  # noqa: S603 - fixed interpreter and module
            [sys.executable, "-m", "honeybee.cli", "allow-passwords", "--tenant-id", str(tenant.id)],
            cwd=BACKEND_DIR, capture_output=True, text=True, timeout=60, check=True,
            env={"PATH": os.environ.get("PATH", ""), "HONEYBEE_DATABASE_URL": TEST_DB_URL},
        )  # fmt: skip
        return dict(json.loads(done.stdout))

    assert command()["changed"] is False
    await set_up(admin, provider, tenant)
    await account(admin, tenant, "admin")
    boss = await signed_in(services, tenant, provider, **riley(tenant))
    await boss.ok("put", "/v1/admin/sso/passwords", {"allowed": False})
    assert command() == {"changed": True}
    again = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
    assert (await audited(again, "sso.passwords.update"))[0]["actor_id"] == "system:cli"
    assert (await again.ok("get", "/v1/admin/audit/verify"))["ok"] is True


# --- Setting it up --------------------------------------------------------------------


async def test_a_provider_is_tried_before_it_is_kept(
    admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    async def refused(**more: Any) -> str:
        r = await admin.put("/v1/admin/sso", set_up_of(provider, tenant, **more))
        assert r.status_code == 422, r.text
        return str(r.json()["error"]["code"])

    genuine = dict(provider.says)

    async def refused_if_it_says(**said: Any) -> str:
        provider.says = {name: v for name, v in {**genuine, **said}.items() if v is not None}
        try:
            return await refused()
        finally:
            provider.says = dict(genuine)

    assert await refused(client_secret="a typo") == "client_refused"
    assert await refused(client_id="a typo") == "client_refused"
    assert await refused(issuer="http://login.acme.example") == "address_not_allowed"
    assert await refused(issuer="https://login.internal") == "address_not_allowed"
    assert await refused_if_it_says(issuer="https://login.evil.example") == "issuer_differs"
    assert await refused_if_it_says(token_endpoint=None) == "issuer_unreadable"
    assert await refused_if_it_says(token_endpoint="https://token.internal/") == "address_not_allowed"
    assert await refused_if_it_says(authorization_endpoint="javascript:alert(1)") == "address_not_allowed"
    assert await refused_if_it_says(code_challenge_methods_supported=["plain"]) == "pkce_not_supported"
    only = {"token_endpoint_auth_methods_supported": ["private_key_jwt"]}
    assert await refused_if_it_says(**only) == "client_secret_not_supported"
    assert await refused_if_it_says(jwks_uri=f"{provider.url}/nothing") == "issuer_refused"
    provider.trouble = 503
    assert await refused() in ("issuer_refused", "issuer_unreachable")
    provider.trouble = None
    assert (await admin.ok("get", "/v1/admin/sso"))["provider"] is None  # none of them was kept
    assert await audited(admin, "sso.update") == []

    provider.says["token_endpoint_auth_methods_supported"] = ["client_secret_post"]
    shown = await set_up(admin, provider, tenant)
    assert shown["provider"]["passwords_allowed"] is True


async def test_the_client_secret_is_never_shown_and_can_be_kept(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    shown = await set_up(admin, provider, tenant)
    await account(admin, tenant)
    body = {k: v for k, v in set_up_of(provider, tenant, name="Acme SSO").items() if k != "client_secret"}
    again = await admin.ok("put", "/v1/admin/sso", body)
    assert again["provider"]["name"] == "Acme SSO"
    await signed_in(services, tenant, provider, **riley(tenant))
    for r in (shown, again, await admin.ok("get", "/v1/admin/sso"), await audited(admin, "sso.update")):
        assert provider.client_secret not in json.dumps(r)
    # It was given for this issuer and this client.
    for more in ({"issuer": "https://login.evil.example"}, {"client_id": "another"}):
        r = await admin.put("/v1/admin/sso", {**body, **more})
        assert (r.status_code, r.json()["error"]["code"]) == (422, "client_secret_required")
    assert (await weakened(admin)).count("Another identity provider signs people in") == 1


async def test_another_provider_starts_without_the_sessions_of_the_last(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant)
    await account(admin, tenant)
    browser = await signed_in(services, tenant, provider, **riley(tenant))
    begun = Browser(services)
    answer = provider.sign_in(await begun.begin(tenant), **riley(tenant))
    body = {k: v for k, v in set_up_of(provider, tenant).items() if k != "client_secret"}
    await admin.ok("put", "/v1/admin/sso", {**body, "enabled": False})
    assert await browser.me() is None
    assert await begun.back(tenant.slug, answer) == EXPIRED
    r = await begun.client.post("/v1/auth/sso/start", json={"tenant": tenant.slug})
    assert r.status_code == 404

    await admin.ok("put", "/v1/admin/sso", body)
    async with services.db.tenant_tx(tenant.id) as tx:  # the same person, as another issuer knew them
        await tx.execute(
            update(User).where(User.sso_subject == "riley-1").values(sso_issuer="https://login.old.example")
        )
        await tx.execute(update(UserSession).values(revoked_at=None))
    assert await browser.me() is None
    await signed_in(services, tenant, provider, **riley(tenant))  # the address connects them once more
    entry = (await audited(admin, "user.sso.connect"))[0]
    assert entry["details"]["instead_of_another"] is True


async def test_only_an_administrator_says_who_signs_people_in(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider, stranger: Session
) -> None:
    await set_up(admin, provider, tenant)
    user = await account(admin, tenant)
    for role in sorted(ALL_ROLES - {"admin"}):
        session = await role_session(admin, services, tenant, role)
        for method, path, body in (
            ("get", "/v1/admin/sso", None),
            ("put", "/v1/admin/sso", set_up_of(provider, tenant)),
            ("put", "/v1/admin/sso/passwords", {"allowed": True}),
            ("post", f"/v1/admin/users/{user}/sso/disconnect", None),
        ):
            await session.ok(method, path, body, status=403)
    # And of their own organization only.
    assert (await stranger.ok("get", "/v1/admin/sso"))["provider"] is None
    await stranger.ok("post", f"/v1/admin/users/{user}/sso/disconnect", status=404)
    r = await admin.post(f"/v1/admin/users/{user}/sso/disconnect")
    assert (r.status_code, r.json()["error"]["code"]) == (409, "not_connected")
    r = await admin.post(f"/v1/admin/users/{admin.user['user_id']}/sso/disconnect")
    assert (r.status_code, r.json()["error"]["code"]) == (409, "self_lockout")


async def test_without_the_consoles_address_there_is_no_single_sign_on(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    """It is where the provider sends people back to: it cannot be taken from what a request says."""
    await set_up(admin, provider, tenant)
    services.settings = services.settings.model_copy(update={"console_url": None})
    assert (await admin.ok("get", "/v1/admin/sso"))["redirect_uri"] is None
    r = await admin.put("/v1/admin/sso", set_up_of(provider, tenant))
    assert (r.status_code, r.json()["error"]["code"]) == (409, "console_url_missing")
    headers = {"Host": "evil.example", "X-Forwarded-Host": "evil.example"}
    r = await admin.client.post("/v1/auth/sso/start", json={"tenant": tenant.slug}, headers=headers)
    assert r.status_code == 404


async def test_somebody_who_comes_through_the_provider_is_not_held_up_by_a_temporary_password(
    services: Services, admin: Session, tenant: TenantInfo, provider: StandInProvider
) -> None:
    await set_up(admin, provider, tenant)
    body = {"email": riley(tenant)["email"], "display_name": "Riley", "roles": ["viewer"]}
    await admin.ok("post", "/v1/admin/users", {**body, "password": TEMPORARY_PASSWORD})
    held = await login(services, tenant.slug, riley(tenant)["email"], TEMPORARY_PASSWORD)
    assert (await held.get("/v1/admin/events")).status_code == 403
    browser = await signed_in(services, tenant, provider, **riley(tenant))
    assert (await browser.get("/v1/admin/events")).status_code == 200


async def test_a_user_without_a_password_needs_a_provider(admin: Session, tenant: TenantInfo) -> None:
    body = {"email": riley(tenant)["email"], "display_name": "Riley", "roles": ["viewer"]}
    r = await admin.post("/v1/admin/users", body)
    assert (r.status_code, r.json()["error"]["code"]) == (422, "password_required")
