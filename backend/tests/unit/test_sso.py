"""Single sign-on: what decides without the database (RR-7, ADR-0023)."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import ValidationError

from honeybee.api.sso import ProviderBody
from honeybee.auth import sso, users
from honeybee.config import Settings
from honeybee.db.models import SsoProvider, User
from honeybee.security.issuers import IssuerError, TokenError
from tests.issuer_helpers import StandInProvider

ISSUER = "https://login.acme.example"
NOW = 1_800_000_000.0


def provider(**more: Any) -> SsoProvider:
    return SsoProvider(**{
        "issuer": ISSUER, "client_id": "honeybee", "email_domains": ["acme.example"], "role_claim": "groups",
        "roles": {"secops": ["security_analyst", "approver"], "platform": ["admin"]}, "enabled": True,
        "passwords_allowed": True, "asks_second_factor": False, "create_users": False, **more,
    })  # fmt: skip


# --- What a token brings ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("groups", "roles"),
    [
        (["secops"], ["approver", "security_analyst"]),
        (["secops", "platform", "canteen"], ["admin", "approver", "security_analyst"]),
        ("platform", ["admin"]),  # one value can come without a list
        (["canteen"], []),
        ([], []),
        (["Platform"], []),  # to the letter
        ([["platform"], {"platform": 1}, 7, None], []),
        ({"platform": True}, []),
        (None, []),
        (True, []),
    ],
)
def test_roles_come_only_from_the_values_that_were_mapped(groups: Any, roles: list[str]) -> None:
    assert sso.roles_from(provider(), {"groups": groups}) == roles


def test_a_claim_that_is_not_there_brings_no_role() -> None:
    # What Entra ID does for somebody in more than 200 groups.
    claims = {"_claim_names": {"groups": "src1"}, "_claim_sources": {"src1": {"endpoint": "https://…"}}}
    assert sso.roles_from(provider(), claims) == []
    assert sso.roles_from(provider(role_claim=None, roles={}), {"groups": ["platform"]}) is None


def test_a_mapping_brings_only_roles_that_exist() -> None:
    assert sso.roles_from(provider(roles={"platform": ["root", "viewer"]}), {"groups": ["platform"]}) == [
        "viewer"
    ]


@pytest.mark.parametrize(
    ("claims", "vouched"),
    [
        ({"email": "Riley@Acme.example", "email_verified": True}, True),
        ({"email": "riley@acme.example"}, False),
        ({"email": "riley@acme.example", "email_verified": False}, False),
        ({"email": "riley@acme.example", "email_verified": "true"}, False),
        ({"email": "riley@acme.example", "email_verified": 1}, False),
        ({"email": "riley@evil.example", "email_verified": True}, False),
        ({"email": "riley@sub.acme.example", "email_verified": True}, False),
        ({"email": "riley@acme.example.evil.example", "email_verified": True}, False),
        ({"email": "riley@evil.example@acme.example@evil.example", "email_verified": True}, False),
        ({"preferred_username": "riley@acme.example", "email_verified": True}, False),
        ({"email": ["riley@acme.example"], "email_verified": True}, False),
    ],
)
def test_an_address_counts_only_if_the_provider_vouches_for_it_in_a_named_domain(
    claims: dict[str, Any], vouched: bool
) -> None:
    assert sso.verified_address(provider(), claims) is vouched


@pytest.mark.parametrize(
    ("claims", "called"),
    [
        ({"email": " Riley@Acme.example "}, "riley@acme.example"),
        ({"preferred_username": "riley@acme.example"}, "riley@acme.example"),
        ({"email": "no address", "preferred_username": "riley@acme.example"}, "riley@acme.example"),
        ({"email": "riley@acme.example\n<script>"}, None),
        ({"email": "a@b@acme.example"}, None),
        ({"email": "x" * 400 + "@acme.example"}, None),
        ({"preferred_username": "riley"}, None),
        ({}, None),
    ],
)
def test_what_an_account_is_called(claims: dict[str, Any], called: str | None) -> None:
    assert sso.address(claims) == called


@pytest.mark.parametrize(
    ("amr", "declared", "counts"),
    [
        (["pwd", "mfa"], False, True),
        (["pwd"], False, False),
        ("mfa", False, False),  # the claim is a list
        (None, False, False),
        (["pwd"], True, True),
    ],
)
def test_the_providers_second_factor(amr: Any, declared: bool, counts: bool) -> None:
    assert sso.second_factor(provider(asks_second_factor=declared), {"amr": amr}) is counts


CLAIMS = {"aud": "honeybee", "nonce": "n-1", "iat": NOW + 5}


@pytest.mark.parametrize(
    ("claims", "why"),
    [
        ({}, None),
        ({"azp": "honeybee"}, None),
        ({"aud": ["honeybee"]}, None),
        ({"aud": ["honeybee", "other"], "azp": "honeybee"}, None),
        ({"aud": ["honeybee", "other"]}, "authorized_party"),
        ({"azp": "other"}, "authorized_party"),
        ({"nonce": "n-2"}, "nonce"),
        ({"nonce": None}, "nonce"),
        ({"nonce": ["n-1"]}, "nonce"),
        ({"nonce": "ñ"}, "nonce"),
        ({"iat": NOW - 61}, "stale"),
        ({"iat": NOW - 59}, None),
    ],
)
def test_an_id_token_is_for_this_sign_in(claims: dict[str, Any], why: str | None) -> None:
    said = {**CLAIMS, **claims}
    if why is None:
        sso.check_id_token(said, client_id="honeybee", nonce="n-1", started=NOW)
        return
    with pytest.raises(TokenError) as refused:
        sso.check_id_token(said, client_id="honeybee", nonce="n-1", started=NOW)
    assert refused.value.code == why


# --- Where a sign-in goes on -----------------------------------------------------------


@pytest.mark.parametrize(
    "path", ["/", "/approvals", "/approvals?id=3&tab=a", "/agents/2f0c%20x", "/settings/account"]
)
def test_a_sign_in_goes_on_to_a_page_of_the_console(path: str) -> None:
    assert sso.safe_path(path) == path


@pytest.mark.parametrize(
    "path",
    ["", "//evil.example", "/\\evil.example", "\\\\evil.example", "https://evil.example", "javascript:alert(1)",
     "/ok\r\nSet-Cookie: a=b", "/x y", "/login?next=/login", "/v1/auth/logout", "/ö", "/" + "a" * 501,
     "/\t/evil.example", "/#x"],
)  # fmt: skip
def test_and_never_to_another_site(path: str) -> None:
    assert sso.safe_path(path) == "/"


def test_the_code_challenge_of_rfc_7636() -> None:
    # Appendix B of the RFC.
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert sso.code_challenge(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


# --- Ways in ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "provided", "users_issuer", "is_open"),
    [
        ("password", None, None, True),
        ("password", provider(), ISSUER, True),
        ("password", provider(passwords_allowed=False), ISSUER, False),
        ("sso", provider(), ISSUER, True),
        ("sso", provider(passwords_allowed=False), ISSUER, True),
        ("sso", provider(enabled=False), ISSUER, False),
        ("sso", provider(issuer="https://login.other.example"), ISSUER, False),
        ("sso", provider(), None, False),  # disconnected
        ("sso", None, ISSUER, False),
    ],
)
def test_a_session_is_good_for_as_long_as_its_way_in_is_open(
    method: str, provided: SsoProvider | None, users_issuer: str | None, is_open: bool
) -> None:
    assert users.way_in_open(method, User(sso_issuer=users_issuer), provided) is is_open


# --- What an administrator may set up --------------------------------------------------

BODY = {"name": "Acme", "issuer": ISSUER, "client_id": "honeybee", "client_secret": "s"}


@pytest.mark.parametrize(
    "more",
    [
        {"role_claim": "groups"},  # with no values
        {"roles": {"secops": ["viewer"]}},  # of which claim?
        {"role_claim": "groups", "roles": {"secops": ["root"]}},
        {"role_claim": "groups", "roles": {"secops": []}},
        {"role_claim": "groups", "roles": {"": ["viewer"]}},
        {"create_users": True},  # and with which roles?
        {"scopes": ["groups offline_access"]},
        {"scopes": ['"']},
        {"email_domains": ["*.acme.example"]},
        {"email_domains": ["example"]},
        {"email_domains": ["riley@acme.example"]},
        {"required_claims": {"hd": ""}},
        {"issuer": "https://accounts.google.com"},  # it signs for everybody
        {"issuer": "https://accounts.google.com", "required_claims": {"aud": "x"}},
        {"issuer": "https://login.acme.example /x"},
        {"passwords_allowed": False},  # has a way of its own
    ],
)
def test_a_set_up_that_would_let_in_the_wrong_people_or_nobody_is_refused(more: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ProviderBody.model_validate({**BODY, **more})


def test_a_set_up_is_kept_in_one_form() -> None:
    body = ProviderBody.model_validate(
        {
            **BODY,
            "issuer": "https://accounts.google.com",
            "required_claims": {"hd": "acme.example"},
            "scopes": ["openid", "groups", "groups"],
            "email_domains": ["ACME.example", "acme.example "],
            "role_claim": "groups",
            "roles": {"b": ["viewer", "viewer"], "a": ["admin"]},
            "create_users": True,
        }
    )
    assert (body.scopes, body.email_domains) == (["groups"], ["acme.example"])
    assert body.roles == {"a": ["admin"], "b": ["viewer"]}


@pytest.mark.parametrize(
    ("url", "kept"),
    [
        ("https://console.acme.example/", "https://console.acme.example"),
        ("https://console.acme.example:8443", "https://console.acme.example:8443"),
        ("http://localhost:3000", "http://localhost:3000"),
        ("", ""),  # as in a Compose file that leaves it open
        ("https://console.acme.example/honeybee", None),
        ("https://console.acme.example?x", None),
        ("https://me@console.acme.example", None),
        ("console.acme.example", None),
        ("https://", None),
    ],
)
def test_the_consoles_address_is_an_origin(url: str, kept: str | None) -> None:
    if kept is None:
        with pytest.raises(ValidationError):
            Settings(env="test", console_url=url)
    else:
        assert (Settings(env="test", console_url=url).console_url or "") == kept


# --- The token endpoint ----------------------------------------------------------------


async def test_a_client_is_named_as_the_rfc_wants_it() -> None:
    """RFC 6749, section 2.3.1: both are encoded like a form before they go into the header."""
    seen: list[httpx.Request] = []
    login = StandInProvider(lambda: NOW)
    asked = login.answer

    async def answer(request: httpx.Request) -> httpx.Response | None:
        seen.append(request)
        return await asked(request)

    login.answer = answer  # type: ignore[method-assign]
    with pytest.raises(IssuerError) as refused:
        await login.reader().redeem(f"{ISSUER}/token", {"code": "x"}, (login.client_id, login.client_secret))
    assert (refused.value.code, refused.value.detail) == ("issuer_refused", "invalid_grant")  # it knows us
    assert seen[0].headers["content-type"] == "application/x-www-form-urlencoded"
    assert parse_qs(seen[0].content.decode()) == {"code": ["x"]}


@pytest.mark.parametrize(
    ("response", "code", "detail"),
    [
        (httpx.Response(400, json={"error": "invalid_grant"}), "issuer_refused", "invalid_grant"),
        # Nothing that a provider writes reaches a page or a record.
        (httpx.Response(400, json={"error": "<script>"}), "issuer_refused", "it answers 400"),
        (httpx.Response(400, json={"error": ["x"]}), "issuer_refused", "it answers 400"),
        (httpx.Response(403, text="<html>blocked"), "issuer_refused", "it answers 403"),
        (
            httpx.Response(302, headers={"location": "https://evil.example"}),
            "issuer_refused",
            "it answers 302",
        ),
        (httpx.Response(429), "issuer_unreachable", "it answers 429"),
        (httpx.Response(503), "issuer_unreachable", "it answers 503"),
        (httpx.Response(200, text="ok"), "issuer_unreadable", "its answer is not JSON"),
        (httpx.Response(200, json=["x"]), "issuer_unreadable", "its answer is not an object"),
        (httpx.Response(200, content=b" " * 300_000), "issuer_unreadable", "its answer is too long"),
    ],
)
async def test_what_a_token_endpoint_can_answer(response: httpx.Response, code: str, detail: str) -> None:
    login = StandInProvider(lambda: NOW)

    async def answer(_: httpx.Request) -> httpx.Response:
        return response

    login.answer = answer  # type: ignore[method-assign]
    with pytest.raises(IssuerError) as refused:
        await login.reader().redeem(f"{ISSUER}/token", {})
    assert (refused.value.code, refused.value.detail) == (code, detail)


async def test_an_internal_token_endpoint_is_never_asked() -> None:
    login = StandInProvider(lambda: NOW)
    for url in ("https://login.internal/token", "http://login.acme.example/token", "https://127.0.0.1/token"):
        with pytest.raises(IssuerError) as refused:
            await login.reader().redeem(url, {"code": "x"})
        assert refused.value.code == "address_not_allowed"
        with pytest.raises(IssuerError):
            await login.reader().check(url)
    assert login.requests == []
