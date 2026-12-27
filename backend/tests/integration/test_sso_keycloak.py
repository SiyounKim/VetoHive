"""People sign in at a real identity provider (RR-7, ADR-0023): the stand-in of test_sso.py answers as the
specifications say, and Keycloak as Keycloak does.

Skipped unless HONEYBEE_KEYCLOAK_HOME names an unpacked release (tests/keycloak.py).
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from honeybee.clock import SystemClock
from honeybee.config import Settings
from honeybee.security import issuers
from honeybee.services import Services
from tests import keycloak
from tests.integration.conftest import Session, TenantInfo
from tests.integration.test_sso import Browser, audited, told, users
from tests.keycloak import AtTheProvider, Keycloak, person

pytestmark = [
    pytest.mark.db,
    pytest.mark.skipif(keycloak.HOME is None, reason="HONEYBEE_KEYCLOAK_HOME names no release of Keycloak"),
]

SECRET_OF_ADA = "twenty bytes of Ada's"
GROUPS = {"secops": ["security_analyst", "approver"], "it": ["admin"]}


@pytest.fixture(scope="module")
def company(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Keycloak]:
    people = [
        person("riley", "secops"), person("sasha", "sales"), person("kim"), person("noa", verified=False),
        person("ada", "secops", otp=SECRET_OF_ADA), person("robin", "secops"), person("toni", "secops"),
    ]  # fmt: skip
    with keycloak.running(tmp_path_factory.mktemp("provider"), *people) as server:
        yield server


@pytest.fixture
def settings(settings: Settings, company: Keycloak) -> Settings:
    """As docs/deployment.md has it for a provider in the company's own network."""
    return settings.model_copy(update={
        "console_url": keycloak.CONSOLE, "issuer_private_hosts": ["localhost"], "outbound_ca_file": company.ca_file,
    })  # fmt: skip


@pytest.fixture
def clock() -> SystemClock:
    """The provider has the time of this machine."""
    return SystemClock()


def set_up_of(company: Keycloak, **more: Any) -> dict[str, Any]:
    return {
        "name": "Acme", "issuer": company.issuer, "client_id": keycloak.CLIENT_ID,
        "client_secret": keycloak.CLIENT_SECRET, **more,
    }  # fmt: skip


def by_group(company: Keycloak, **more: Any) -> dict[str, Any]:
    return set_up_of(company, role_claim="groups", roles=GROUPS, create_users=True, **more)


async def sign_in(
    services: Services, tenant: TenantInfo, company: Keycloak, name: str, *, at: AtTheProvider | None = None,
    otp: str | None = None,
) -> tuple[str | None, Browser]:  # fmt: skip
    """The page of the console that somebody ends up on (None: the provider kept them), and their browser."""
    browser, there = Browser(services), at or AtTheProvider(company)
    answer = there.sign_in(await browser.begin(tenant), name, otp)
    return (None if answer is None else await browser.back(tenant.slug, answer)), browser


async def roles_of(browser: Browser) -> list[str]:
    me = await browser.me()
    assert me is not None
    return sorted(me["roles"])


async def test_a_group_there_brings_an_account_and_its_roles_and_takes_them_again(
    services: Services, admin: Session, tenant: TenantInfo, company: Keycloak
) -> None:
    await admin.ok("put", "/v1/admin/sso", by_group(company))
    there = AtTheProvider(company)
    page, first = await sign_in(services, tenant, company, "riley", at=there)
    assert page == "/" and await roles_of(first) == ["approver", "security_analyst"]
    assert first.user["email"] == "riley@acme.example" and first.user["signed_in_with"] == "sso"
    account = (await users(admin))["riley@acme.example"]
    assert account["sso_connected"] and not account["has_password"]

    # The provider remembers Riley and asks for nothing. The groups are those of today.
    company.put_into("riley", "it", "sales")
    page, second = await sign_in(services, tenant, company, "riley", at=there)
    assert page == "/" and there.forms == 1 and await roles_of(second) == ["admin"]
    company.put_into("riley", "sales")
    page, third = await sign_in(services, tenant, company, "riley", at=there)
    assert page == "/login?sso=no_role" and await third.me() is None
    assert await second.me() is None  # and the sessions before it have ended
    assert [u["email"] for u in (await users(admin)).values() if u["sso_connected"]] == ["riley@acme.example"]

    page, _ = await sign_in(services, tenant, company, "sasha")  # nobody has let Sasha in
    assert page == "/login?sso=no_role" and "sasha@acme.example" not in await users(admin)


async def test_an_address_counts_if_the_provider_has_verified_it(
    services: Services, admin: Session, tenant: TenantInfo, company: Keycloak
) -> None:
    await admin.ok("put", "/v1/admin/sso", set_up_of(company, email_domains=["acme.example"]))
    for name in ("kim", "noa"):
        body = {"email": f"{name}@acme.example", "display_name": name.title(), "roles": ["viewer"]}
        await admin.ok("post", "/v1/admin/users", body)
    page, kim = await sign_in(services, tenant, company, "kim")
    assert page == "/" and await roles_of(kim) == ["viewer"]
    page, _ = await sign_in(services, tenant, company, "noa")
    assert page == "/login?sso=account_exists"
    assert [e["details"]["how"] for e in await audited(admin, "user.sso.connect")] == ["verified_address"]


async def test_a_second_factor_there_counts_once_keycloak_says_so(
    services: Services, admin: Session, tenant: TenantInfo, company: Keycloak
) -> None:
    """Its tokens name the ways to sign in that an administrator has given a name, and only for as long as
    the administrator has said."""
    await admin.ok("put", "/v1/admin/sso", by_group(company))
    there = AtTheProvider(company)
    page, ada = await sign_in(services, tenant, company, "ada", at=there, otp=SECRET_OF_ADA)
    assert page == "/" and there.forms == 2  # the password, then the code
    assert await ada.me() is not None and not ada.user["mfa"]["verified"]

    steps = company.admin("GET", "/authentication/flows/browser/executions")
    [step] = [s["id"] for s in steps if s.get("providerId") == "auth-otp-form"]
    named = {"default.reference.value": "mfa", "default.reference.maxAge": "36000"}
    company.admin("POST", f"/authentication/executions/{step}/config", {"alias": "code", "config": named})
    page, ada = await sign_in(services, tenant, company, "ada", at=there)
    assert page == "/" and there.forms == 2  # not asked again
    assert await ada.me() is not None and ada.user["mfa"]["verified"]
    page, robin = await sign_in(services, tenant, company, "robin")  # has none there
    assert page == "/" and await robin.me() is not None and not robin.user["mfa"]["verified"]


async def test_what_keycloak_refuses_is_refused(
    services: Services, admin: Session, tenant: TenantInfo, company: Keycloak
) -> None:
    wrong = by_group(company) | {"client_secret": "not the secret"}
    for body, code in (
        (wrong, "client_refused"),
        (by_group(company) | {"client_id": "somebody-else"}, "client_refused"),
        (by_group(company) | {"issuer": f"{company.url}/realms/other"}, "issuer_refused"),
    ):
        r = await admin.put("/v1/admin/sso", body)
        assert (r.status_code, r.json()["error"]["code"]) == (422, code), r.text
    await admin.ok("put", "/v1/admin/sso", by_group(company))

    # A code is good once, there as here.
    browser = Browser(services)
    answer = AtTheProvider(company).sign_in(await browser.begin(tenant), "robin")
    assert answer is not None and answer["iss"] == company.issuer
    cookies = {"Cookie": "; ".join(f"{k}={v}" for k, v in browser.client.cookies.items())}
    assert await browser.back(tenant.slug, answer) == "/"
    assert await Browser(services).back(tenant.slug, answer, headers=cookies) == "/login?sso=rejected"
    assert await told(admin) == [("medium", "invalid_grant")]

    # Somebody who is disabled there does not come back from there.
    company.admin("PUT", f"/users/{company.user_id('toni')}", {"enabled": False})
    there = AtTheProvider(company)
    page, _ = await sign_in(services, tenant, company, "toni", at=there)
    assert page is None and "disabled" in there.page


async def test_keycloak_can_change_its_keys(
    services: Services, admin: Session, tenant: TenantInfo, company: Keycloak, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(issuers, "ASK_AGAIN_SECONDS", 0)
    await admin.ok("put", "/v1/admin/sso", by_group(company))
    company.put_into("kim", "secops")
    there = AtTheProvider(company)
    assert (await sign_in(services, tenant, company, "kim", at=there))[0] == "/"
    before = {k["kid"] for k in company.admin("GET", "/keys")["keys"]}
    for kind, algorithm in (("rsa-generated", "RS256"), ("ecdsa-generated", "ES256")):
        config = {"priority": ["200"], "active": ["true"], "enabled": ["true"]}
        body = {
            "name": kind,
            "providerId": kind,
            "providerType": "org.keycloak.keys.KeyProvider",
            "config": config,
        }
        company.admin("POST", "/components", body)
        [client] = company.admin("GET", f"/clients?clientId={keycloak.CLIENT_ID}")
        client["attributes"]["id.token.signed.response.alg"] = algorithm
        company.admin("PUT", f"/clients/{client['id']}", client)
        assert (await sign_in(services, tenant, company, "kim", at=there))[0] == "/", algorithm
    assert len({k["kid"] for k in company.admin("GET", "/keys")["keys"]} - before) == 2
