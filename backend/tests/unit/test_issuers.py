"""Tokens that somebody else signs (honeybee.security.issuers): which are accepted, and whose keys count."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization

from honeybee.security.issuers import (
    ASK_AGAIN_SECONDS,
    FRESH_SECONDS,
    KEPT_SECONDS,
    LEEWAY_SECONDS,
    MAX_DOCUMENT_BYTES,
    MAX_KEYS,
    MAX_TOKEN_BYTES,
    IssuerError,
    TokenError,
    check_url,
    key_set,
    read,
    verify,
)
from tests.issuer_helpers import (
    StandInIssuer,
    by_hand,
    private_key,
    public_jwk,
    signed_with_a_secret,
)

NOW = 1_800_000_000.0
AUDIENCE = "honeybee/acme"
WHO = {"sub": "system:serviceaccount:shop:refunds", "aud": AUDIENCE}


def checked(token: str, keys: Any, *, now: float = NOW, minutes: float = 60, **more: Any) -> dict[str, Any]:
    expected = {"issuer": "https://platform.example", "audience": AUDIENCE} | more
    return verify(token, keys, now=now, max_lifetime_seconds=minutes * 60, **expected)


def refused(token: str, keys: Any, **more: Any) -> str:
    with pytest.raises(TokenError) as raised:
        checked(token, keys, **more)
    return raised.value.code


# --- Genuine tokens -------------------------------------------------------------------


@pytest.mark.parametrize(
    "algorithm", ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
)
def test_a_genuine_token_is_accepted(algorithm: str) -> None:
    issuer = StandInIssuer(algorithm=algorithm)
    claims = checked(issuer.token(NOW, **WHO), key_set(issuer.jwks()))
    assert claims["sub"] == WHO["sub"]


def test_a_token_may_be_meant_for_several_and_name_no_key_if_there_is_one_only() -> None:
    issuer = StandInIssuer()
    key = issuer.key("key-1")
    said = {"iss": issuer.url, "iat": NOW, "exp": NOW + 60, "sub": "s", "aud": ["other", AUDIENCE]}
    nameless = jwt.encode(said, key, algorithm="ES256")
    assert checked(nameless, key_set(issuer.jwks()))["sub"] == "s"
    assert checked(nameless, key_set({"keys": [public_jwk(key)]}))["sub"] == "s"
    issuer.published["key-2"] = issuer.key("key-2")
    assert refused(nameless, key_set(issuer.jwks())) == "unknown_key"  # which of the two?


# --- Forged tokens --------------------------------------------------------------------


def test_a_token_that_somebody_else_signed_is_refused() -> None:
    issuer = StandInIssuer()
    keys = key_set(issuer.jwks())
    assert refused(issuer.token(NOW, key=private_key("a thief"), **WHO), keys) == "signature"
    head, body, signature = issuer.token(NOW, **WHO).split(".")
    other_body = issuer.token(NOW, **{**WHO, "sub": "system:serviceaccount:shop:payroll"}).split(".")[1]
    assert refused(f"{head}.{other_body}.{signature}", keys) == "signature"
    assert refused(f"{head}.{body}.", keys) == "signature"


def test_a_token_cannot_choose_how_it_is_checked() -> None:
    """The classic: "none", and the issuer's public key as the secret of a symmetric signature."""
    for algorithm in ("ES256", "RS256"):
        issuer = StandInIssuer(algorithm=algorithm)
        keys = key_set(issuer.jwks())
        claims = {"iss": issuer.url, "iat": NOW, "exp": NOW + 60, **WHO}
        public = issuer.key("key-1").public_key()
        for encoding, form in (
            (serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
            (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
        ):
            header = {"alg": "HS256", "kid": "key-1"}
            forged = signed_with_a_secret(header, claims, public.public_bytes(encoding, form))
            assert refused(forged, keys) == "algorithm"
        for name in ("none", "None", "NONE", "", "HS512", "ES256K"):
            assert refused(by_hand({"alg": name, "kid": "key-1"}, claims), keys) == "algorithm"


def test_a_key_verifies_only_the_algorithms_that_fit_it() -> None:
    rsa = StandInIssuer(algorithm="RS256")
    key = rsa.key("key-1")
    only_rs256 = key_set({"keys": [public_jwk(key, kid="key-1", alg="RS256")]})
    rsa.algorithm = "PS256"
    with_pss = jwt.encode(
        {"iss": rsa.url, "iat": NOW, "exp": NOW + 60, **WHO}, key, algorithm="PS256", headers={"kid": "key-1"}
    )
    assert refused(with_pss, only_rs256) == "algorithm"
    assert checked(with_pss, key_set({"keys": [public_jwk(key, kid="key-1")]}))


# --- Tokens that are not meant for us, or not now -------------------------------------


def test_a_token_for_somebody_else_is_refused() -> None:
    issuer = StandInIssuer()
    keys = key_set(issuer.jwks())
    for audience in ("honeybee/globex", "honeybee", "https://kubernetes.default.svc", ["a", "b"], []):
        assert refused(issuer.token(NOW, **{**WHO, "aud": audience}), keys) in ("audience", "claims")
    assert refused(issuer.token(NOW, **{**WHO, "iss": "https://platform.example/"}), keys) == "issuer"


def test_a_token_counts_only_in_its_time() -> None:
    issuer = StandInIssuer()
    keys = key_set(issuer.jwks())
    token = issuer.token(NOW, minutes=10, **WHO)
    assert checked(token, keys, now=NOW + 600 + LEEWAY_SECONDS)
    assert refused(token, keys, now=NOW + 601 + LEEWAY_SECONDS) == "expired"
    assert checked(token, keys, now=NOW - LEEWAY_SECONDS)
    assert refused(token, keys, now=NOW - LEEWAY_SECONDS - 1) == "not_yet_valid"
    later = issuer.token(NOW, nbf=NOW + 120, **WHO)
    assert refused(later, keys) == "not_yet_valid"
    # A token that is good for years is a stored secret by another name.
    assert refused(issuer.token(NOW, minutes=62, **WHO), keys) == "lifetime"
    assert checked(issuer.token(NOW, minutes=62, **WHO), keys, minutes=1440)


def test_a_token_without_what_it_has_to_say_is_refused() -> None:
    issuer = StandInIssuer()
    keys = key_set(issuer.jwks())
    for name in ("iss", "sub", "aud", "exp", "iat"):
        assert refused(issuer.token(NOW, **{**WHO, name: None}), keys) in ("claims", "issuer", "audience")
    for name in ("exp", "iat", "nbf"):
        for value in (True, "soon", str(NOW), [NOW], float("inf"), float("nan")):
            code = refused(issuer.token(NOW, **{**WHO, name: value}), keys)
            assert code in ("claims", "malformed"), (name, value, code)
    for subject in ("", 7, ["a"], "x" * 513):
        assert refused(issuer.token(NOW, **{**WHO, "sub": subject}), keys) == "claims"


# --- What a token looks like ----------------------------------------------------------


def test_only_well_formed_tokens_are_read() -> None:
    issuer = StandInIssuer()
    good = issuer.token(NOW, **WHO)
    assert read(good).claims["sub"] == WHO["sub"]
    header = {"alg": "ES256", "kid": "key-1"}
    claims = {"iss": issuer.url, **WHO}
    for bad in (
        "", "a.b", "a.b.c", good + ".x", good.replace(".", ". ", 1), "é." + good.split(".", 1)[1],
        by_hand([], claims), by_hand(header, []), by_hand(header, "text"), by_hand(b"{", claims),
        by_hand({"kid": "key-1"}, claims), by_hand({"alg": 5}, claims), by_hand({"alg": "ES256", "kid": 5}, claims),
        # Two values for one name: one reader takes the first, another one the last.
        by_hand(header, b'{"iss": "https://platform.example", "sub": "me", "sub": "somebody else"}'),
        # Extensions that a verifier has to understand, and that we do not.
        by_hand({**header, "crit": ["b64"], "b64": False}, claims),
        by_hand({**header, "b64": False}, claims),
        by_hand(header, claims | {"padding": "x" * MAX_TOKEN_BYTES}),
        by_hand(header, b"[" * 5000),
    ):  # fmt: skip
        with pytest.raises(TokenError) as raised:
            read(bad)
        assert raised.value.code == "malformed", bad[:60]


# --- Keys -----------------------------------------------------------------------------


def test_only_keys_that_verify_signatures_count() -> None:
    good = public_jwk(private_key("good"), kid="good")
    ignored = [
        public_jwk(private_key("encrypts"), kid="1", use="enc"),
        public_jwk(private_key("wraps"), kid="2") | {"key_ops": ["wrapKey"]},
        public_jwk(private_key("short", "RS256", 1024), kid="3"),  # can be broken
        public_jwk(private_key("fits not"), kid="4", alg="RS256"),
        {"kty": "of tomorrow", "kid": "5"},
        {"kty": "EC", "crv": "P-256", "kid": "6"},
        good | {"kid": 7},
    ]
    assert set(key_set({"keys": [*ignored, good]})) == {"good"}
    with pytest.raises(IssuerError, match="no key that verifies"):
        key_set({"keys": ignored})


def test_a_key_set_that_makes_no_sense_or_holds_secrets_is_refused() -> None:
    good = public_jwk(private_key("good"), kid="good")
    for document in (None, [], {}, {"keys": {}}, {"keys": ["x"]}, {"keys": []}, {"keys": [good, good]},
                     {"keys": [good | {"kid": str(n)} for n in range(MAX_KEYS + 1)]}):  # fmt: skip
        with pytest.raises(IssuerError) as raised:
            key_set(document)
        assert raised.value.code == "keys_unreadable"
    for secret in (good | {"d": "AAAA"}, {"kty": "oct", "k": "c2VjcmV0", "kid": "s"}):
        with pytest.raises(IssuerError) as raised:
            key_set({"keys": [good, secret]})
        assert raised.value.code == "keys_private"  # everybody can sign with it now


# --- Asking an issuer -----------------------------------------------------------------


class Ticks:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


async def test_keys_are_kept_for_a_while_and_a_new_one_is_asked_for() -> None:
    issuer, time = StandInIssuer(), Ticks()
    reader = issuer.reader(time)
    url = f"{issuer.url}/keys"
    for _ in range(3):
        assert "key-1" in await reader.keys(url, "key-1")
    assert issuer.requests == ["/keys"]
    time.now += FRESH_SECONDS + 1
    assert "key-1" in await reader.keys(url, "key-1")
    assert len(issuer.requests) == 2

    issuer.change_key("key-2")  # an issuer changes its keys whenever it wants to
    assert "key-2" not in await reader.keys(url, "key-2")  # asked a moment ago
    time.now += ASK_AGAIN_SECONDS
    assert set(await reader.keys(url, "key-2")) == {"key-2"}  # the old key is gone at once
    assert len(issuer.requests) == 3

    for n in range(50):  # tokens with made-up key ids do not make us flood the issuer
        assert f"made-up-{n}" not in await reader.keys(url, f"made-up-{n}")
    assert len(issuer.requests) == 3


@pytest.mark.parametrize("trouble", [500, 404, 302, httpx.ConnectError("refused"), httpx.ReadTimeout("slow")])
async def test_an_issuer_that_is_away_for_an_hour_stops_nobody(trouble: int | Exception) -> None:
    issuer, time = StandInIssuer(), Ticks()
    reader = issuer.reader(time)
    url = f"{issuer.url}/keys"
    await reader.keys(url, "key-1")
    issuer.trouble = trouble
    asked = len(issuer.requests)
    time.now += KEPT_SECONDS
    assert "key-1" in await reader.keys(url, "key-1")
    assert len(issuer.requests) == asked + 1  # it was asked, and did not answer
    time.now += ASK_AGAIN_SECONDS
    with pytest.raises(IssuerError, match="keys_unavailable"):  # it may have withdrawn the key since
        await reader.keys(url, "key-1")
    issuer.trouble = None
    time.now += ASK_AGAIN_SECONDS
    assert "key-1" in await reader.keys(url, "key-1")


async def test_nobody_waits_for_a_slow_issuer_whose_keys_are_known() -> None:
    issuer, time = StandInIssuer(), Ticks()
    reader = issuer.reader(time)
    url = f"{issuer.url}/keys"
    await reader.keys(url, "key-1")
    time.now += FRESH_SECONDS + 1
    asked, answer = asyncio.Event(), asyncio.Event()

    async def slowly() -> None:
        asked.set()
        await answer.wait()

    issuer.before_it_answers = slowly
    first = asyncio.create_task(reader.keys(url, "key-1"))
    await asked.wait()
    for _ in range(20):
        assert "key-1" in await asyncio.wait_for(reader.keys(url, "key-1"), 0.5)
    unknown = [asyncio.create_task(reader.keys(url, "key-9")) for _ in range(20)]
    await asyncio.sleep(0)
    answer.set()
    await asyncio.gather(first, *unknown)
    assert len(issuer.requests) == 2  # all of them were answered by one question


async def test_many_new_agents_at_once_ask_once() -> None:
    issuer = StandInIssuer()
    reader = issuer.reader(Ticks())
    answers = await asyncio.gather(*(reader.keys(f"{issuer.url}/keys", "key-1") for _ in range(50)))
    assert all("key-1" in keys for keys in answers)
    assert len(issuer.requests) == 1


async def test_an_issuer_is_asked_over_https_at_a_public_address_and_not_sent_elsewhere() -> None:
    issuer = StandInIssuer()
    reader = issuer.reader()
    for url in ("http://platform.example/keys", "https://me:secret@platform.example/keys", "https://", "keys",
                "file:///etc/passwd", "https://[::1/keys", "https://platform.example:x/keys",
                "https://platform.example/keys#here"):  # fmt: skip
        with pytest.raises(IssuerError) as raised:
            check_url(url)
        assert raised.value.code == "address_not_allowed"
        with pytest.raises(IssuerError):
            await reader.document(url)
    for url in ("https://cluster.internal/keys", "https://127.0.0.1/keys", "https://169.254.169.254/latest"):
        with pytest.raises(IssuerError) as raised:
            await reader.document(url)
        assert raised.value.code == "address_not_allowed", url
    assert issuer.requests == []


async def test_an_answer_of_an_issuer_has_limits() -> None:
    async def answer(content: bytes, status: int = 200) -> str:
        issuer = StandInIssuer()

        async def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(status, content=content, headers={"Location": "https://elsewhere.example/"})

        issuer.handler = handler  # type: ignore[method-assign]
        with pytest.raises(IssuerError) as raised:
            await issuer.reader().document("https://platform.example/keys")
        return raised.value.code

    assert await answer(b" " * (MAX_DOCUMENT_BYTES + 1)) == "issuer_unreadable"
    assert await answer(b"<html>") == "issuer_unreadable"
    assert await answer(b'{"keys": [], "keys": []}') == "issuer_unreadable"
    assert await answer(b'{"keys": []}', 302) == "issuer_refused"


async def test_an_issuer_describes_itself_under_its_own_name() -> None:
    issuer = StandInIssuer()
    reader = issuer.reader()
    assert (await reader.describe(issuer.url))["jwks_uri"] == "https://platform.example/keys"
    for changed, code in (
        ({"issuer": "https://platform.example/"}, "issuer_differs"),
        ({"issuer": None}, "issuer_differs"),
        ({"jwks_uri": None}, "issuer_unreadable"),
        ({"jwks_uri": "http://platform.example/keys"}, "address_not_allowed"),
    ):
        issuer.says = {"issuer": issuer.url, "jwks_uri": f"{issuer.url}/keys"} | changed
        with pytest.raises(IssuerError) as raised:
            await reader.describe(issuer.url)
        assert raised.value.code == code
