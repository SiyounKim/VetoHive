"""The signed statement of the financial authority: what counts as its word, and what does not (ADR-0026).

Every attack here is tried on the very functions that the gateway uses. ``tests/integration`` tries the
same through the gateway, with a refund that would run by itself if the statement were believed.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from hypothesis import given
from hypothesis import strategies as st
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from honeybee.records import (
    Asked,
    Kind,
    Record,
    Refund,
    SourceConfigError,
    UnusableRecordError,
    UnverifiedRecordError,
    combine,
    parse_sources,
    record_before,
)
from honeybee.records.authority import STATEMENT_TYPE, thumbprint
from honeybee_demo.authority import AUDIENCE, ISSUER, Signer
from tests import authority
from tests.authority import FINANCE
from tests.unit.records.test_intercom import ASKED

NOW = 1_798_550_000
NONCE = "a-nonce-of-this-very-question-32"
APPROVED: dict[str, Any] = {
    "id": "RA-1",
    "operation": "refund",
    "status": "approved",
    "customer": "cus_9",
    "amount": 4_950,
    "currency": "usd",
    "approved_by": "controller-7",
    "approved_at": NOW - 3_600,
    "valid_from": NOW - 3_600,
    "valid_until": NOW + 86_400,
    "constraints": {"uses": 1},
}
STRIPE = {"provider": "stripe", "id": "payment_id", "secret": "stripe-read", "objects": "charge",
          "mode": "test"}  # fmt: skip


def one(**changes: Any) -> Any:
    sources = {"payment": STRIPE, "authorization": authority.source(**changes)}
    return parse_sources(sources, frozenset())[Kind.AUTHORIZATION]


def answered(payload: Mapping[str, Any], payment: str = "pi_1", at: int = NOW, **source: Any) -> Record:
    """What the gateway makes of an answer to its question about a payment."""
    configured = one(**source)
    said, proof = configured.adapter.opened(configured.source, payload, Asked(NONCE, at))
    assert proof["statement"] == payload["statement"]
    record: Record = configured.adapter.read(configured.source, payment, said, Kind.AUTHORIZATION)
    return record


def signed(
    authorization: Any = APPROVED, signer: Signer = FINANCE, payment: str = "pi_1", **more: Any
) -> Any:
    kw = {"nonce": NONCE, "now": NOW} | more
    return {"statement": signer.statement(payment, authorization, **kw)}


def part(token: str, n: int) -> dict[str, Any]:
    text = token.split(".")[n]
    return dict(json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))))


def encoded(value: Any) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


# --------------------------------------------------------------------------- what it says, when genuine
def test_what_finance_has_decided() -> None:
    assert dict(answered(signed()).values) == {
        "found": True, "id": "RA-1", "operation": "refund", "status": "approved", "payment": "pi_1",
        "customer": "cus_9", "approved_amount": 4_950, "currency": "usd", "approved_by": "controller-7",
        "approved_at": NOW - 3_600, "valid_from": NOW - 3_600, "valid_until": NOW + 86_400, "uses": 1,
    }  # fmt: skip
    assert dict(answered(signed(None)).values) == {"found": False}
    other = answered(signed(APPROVED | {"operation": "payout"}))
    assert other.values["operation"] == "other"
    for status in ("pending", "rejected", "revoked"):
        only = {k: APPROVED[k] for k in ("id", "operation", "customer", "amount", "currency")}
        assert answered(signed(only | {"status": status})).values["status"] == status


def test_each_kind_of_key_signs_in_its_own_way() -> None:
    """The gateway knows the algorithm by the key. The statement does not choose it."""
    made = {
        "ES256": (ec.generate_private_key(ec.SECP256R1()), ECAlgorithm),
        "RS256": (rsa.generate_private_key(65537, 2048), RSAAlgorithm),
    }
    claims = part(signed()["statement"], 1)
    for algorithm, (key, kind) in made.items():
        public = kind.to_jwk(key.public_key(), as_dict=True) | {"kid": algorithm, "use": "sig"}  # type: ignore[arg-type]
        headers = {"typ": STATEMENT_TYPE, "kid": algorithm}
        token = jwt.encode(claims, key, algorithm=algorithm, headers=headers)
        assert answered({"statement": token}, keys=[public]).values["status"] == "approved"
        renamed = jwt.encode(claims, key, algorithm=algorithm, headers=headers | {"kid": "synthetic-1"})
        with pytest.raises(UnverifiedRecordError, match="does not sign with this algorithm"):
            answered({"statement": renamed}, keys=[public, FINANCE.public()])


def test_a_key_is_changed_by_naming_both_for_a_while() -> None:
    new = Signer(key_id="synthetic-2")
    both = [FINANCE.public(), new.public()]
    for signer in (FINANCE, new):
        assert answered(signed(signer=signer), keys=both).values["status"] == "approved"
        with pytest.raises(UnverifiedRecordError, match="no key of the authority has signed it"):
            answered(signed(signer=signer), keys=[k for k in both if k["kid"] != signer.key_id])


# ----------------------------------------------------------------------------------- what is no word of it
def _public_as_secret(claims: dict[str, Any]) -> str:
    """The oldest trick: the public key as a password, for a check that lets the token choose."""
    raw = base64.urlsafe_b64decode(FINANCE.public()["x"] + "=").ljust(32, b"\0")
    headers = {"typ": STATEMENT_TYPE, "kid": FINANCE.key_id}
    return jwt.encode(claims, raw, algorithm="HS256", headers=headers)


def _unsigned(claims: dict[str, Any]) -> str:
    return f"{encoded({'alg': 'none', 'typ': STATEMENT_TYPE, 'kid': FINANCE.key_id})}.{encoded(claims)}."


def _with_other_contents(token: str, **changes: Any) -> str:
    head, _, signature = token.split(".")
    claims = part(token, 1)
    return f"{head}.{encoded(claims | {'authorization': claims['authorization'] | changes})}.{signature}"


GENUINE: str = signed()["statement"]
CLAIMS = part(GENUINE, 1)
IMPOSTOR = Signer(key_id=FINANCE.key_id)
FORGED: dict[str, tuple[Mapping[str, Any], str]] = {
    "not signed at all": ({"payment": "pi_1", "authorization": APPROVED}, "no signed statement"),
    "no text": ({"statement": CLAIMS}, "no signed statement"),
    "no token": ({"statement": "approved"}, "it is no signed statement"),
    "without a signature": ({"statement": _unsigned(CLAIMS)}, "is no signed statement|algorithm"),
    "signature left out": ({"statement": GENUINE.rpartition(".")[0] + "."}, "no signed|not genuine"),
    "the public key as a password": ({"statement": _public_as_secret(CLAIMS)}, "with this algorithm"),
    "another key under the same name": (signed(signer=IMPOSTOR), "signature is not genuine"),
    "a key nobody has named": (signed(signer=Signer(key_id="mine")), "no key of the authority"),
    "a larger amount": (
        {"statement": _with_other_contents(GENUINE, amount=1_000_000)}, "signature is not genuine"),
    "another customer": (
        {"statement": _with_other_contents(GENUINE, customer="cus_1")}, "signature is not genuine"),
    "another kind of token of the same key": (
        {"statement": jwt.encode(CLAIMS, FINANCE.key, "EdDSA", {"typ": "JWT", "kid": FINANCE.key_id})},
        "token of another type"),
    "of another issuer": (signed(iss="https://other.example"), "names another issuer"),
    "for another gateway": (signed(audience="honeybee-staging"), "for another gateway"),
    "an older one, sent again": (signed(nonce="the-nonce-of-an-earlier-question"), "answers another question"),
    "for no question": (signed(nonce=""), "answers another question"),
    "without a nonce": (
        {"statement": jwt.encode({k: v for k, v in CLAIMS.items() if k != "nonce"}, FINANCE.key, "EdDSA",
                                 {"typ": STATEMENT_TYPE, "kid": FINANCE.key_id})},
        "lacks what a statement has to have"),
    "about another payment": (signed(payment="pi_2"), "about another payment"),
    "of a length that hides something": (signed(APPROVED | {"note": "x" * 9_000}), "longer than 8192"),
}  # fmt: skip


@pytest.mark.parametrize("name", FORGED)
def test_what_is_no_word_of_the_authority(name: str) -> None:
    payload, said = FORGED[name]
    with pytest.raises(UnverifiedRecordError, match=said) as caught:
        answered(payload)
    assert caught.value.code == "unverified"


@given(st.integers(0, len(GENUINE) - 1), st.characters(codec="ascii"))
def test_a_changed_statement_says_what_was_signed_or_nothing(where: int, character: str) -> None:
    """The last character of a signature has bits that mean nothing, so a few changes are none."""
    changed = GENUINE[:where] + character + GENUINE[where + 1 :]
    try:
        record = answered({"statement": changed})
    except UnusableRecordError:
        return
    assert dict(record.values) == dict(answered({"statement": GENUINE}).values)


def test_a_404_without_a_signature_says_nothing() -> None:
    """Otherwise whoever sits between could make finance's "no" out of nothing, or hide a refusal."""
    configured = one()
    for payload in ({}, {"error": "not_found"}, {"statement": GENUINE}, None):
        assert configured.adapter.says_absent(payload) is False


# ------------------------------------------------------------ genuine, and still nothing to go by
@pytest.mark.parametrize(
    ("statement", "code"),
    [
        (signed(ver=2), "unsupported"),
        (signed(ver="1"), "unsupported"),
        (signed(ver=True), "unsupported"),
        # A condition that this gateway does not know must not be passed over.
        (signed(conditions=["only on weekdays"]), "unsupported"),
        (signed(exp=NOW + 60), "unsupported"),
        (signed(APPROVED | {"second_signature_required": True}), "unsupported"),
        (signed(APPROVED | {"constraints": {"uses": 1, "channel": "phone"}}), "unsupported"),
        (signed(now=NOW - 61), "clocks_differ"),
        (signed(now=NOW + 61), "clocks_differ"),
        (signed(iat=str(NOW)), "clocks_differ"),
        (signed("approved"), "unreadable"),
        (signed(APPROVED | {"status": "Approved"}), "unreadable"),
        (signed(APPROVED | {"amount": 4_950.5}), "unreadable"),
        (signed(APPROVED | {"amount": "4950"}), "unreadable"),
        (signed(APPROVED | {"amount": True}), "unreadable"),
        (signed(APPROVED | {"amount": -1}), "unreadable"),
        (signed(APPROVED | {"currency": "dollars"}), "unreadable"),
        (signed(APPROVED | {"valid_until": "tomorrow"}), "unreadable"),
        (signed(APPROVED | {"valid_until": NOW - 3_600}), "unreadable"),
        (signed(APPROVED | {"constraints": {"uses": 0}}), "unreadable"),
        *(
            (signed({k: v for k, v in APPROVED.items() if k != left_out}), "unreadable")
            for left_out in ("id", "operation", "status", "customer", "amount", "currency", "approved_by",
                             "approved_at", "valid_from", "valid_until")
        ),
    ],
)  # fmt: skip
def test_a_statement_that_does_not_fit_is_no_record(statement: Any, code: str) -> None:
    with pytest.raises(UnusableRecordError) as caught:
        answered(statement)
    assert caught.value.code == code
    assert not isinstance(caught.value, UnverifiedRecordError)


def test_its_number_for_the_authoritys_own_books_is_no_condition() -> None:
    assert answered(signed(jti="4711")).values["status"] == "approved"


# ------------------------------------------------------------------------------------ what it comes to
def payment(*refunds: Refund, listed: bool = True, **changes: Any) -> Record:
    values = {"found": True, "id": "pi_1", "status": "paid", "currency": "usd", "customer": "cus_9"}
    return Record(values | changes, refunds=refunds if listed else None)


def left(authorization: Mapping[str, Any], paid: Record | None) -> Any:
    record = answered(signed(authorization))
    records = {Kind.AUTHORIZATION: record} | ({} if paid is None else {Kind.PAYMENT: paid})
    return combine(records)["authorization"].get("open_amount")


def test_an_authorization_is_used_up() -> None:
    at = APPROVED["approved_at"]
    before, one_part, rest = Refund(1_000, at - 600), Refund(1_000, at + 60), Refund(3_950, at + 70)
    twice = APPROVED | {"constraints": {"uses": 2}}
    often = APPROVED | {"constraints": {}}
    assert left(APPROVED, payment()) == 4_950
    assert left(APPROVED, payment(before)) == 4_950, "what went back before was decided on before"
    assert left(APPROVED, payment(one_part)) == 0, "it was good for one refund, of any size"
    assert left(twice, payment(one_part)) == 3_950
    assert left(twice, payment(one_part, Refund(1, at + 65))) == 0
    assert left(often, payment(one_part, Refund(1, at + 65))) == 3_949
    assert left(often, payment(one_part, rest)) == 0


def test_an_authority_that_keeps_track_itself_can_only_lower_what_is_left() -> None:
    at = APPROVED["approved_at"]
    keeps = APPROVED | {"constraints": {}, "open_amount": 2_000}
    assert left(keeps, payment()) == 2_000
    assert left(keeps, payment(Refund(4_000, at + 60))) == 950
    assert left(APPROVED | {"open_amount": 9_000}, payment()) == 4_950
    # Without the list of refunds, only it can say what is left; otherwise nobody can.
    assert left(keeps, payment(listed=False)) == 2_000
    assert left(APPROVED, payment(listed=False)) is None


def test_an_authorization_of_something_else_leaves_nothing_to_go_by() -> None:
    assert left(APPROVED, None) is None
    assert left(APPROVED, payment(id="pi_2")) is None
    assert left(APPROVED, payment(currency="eur")) is None
    for status in ("pending", "rejected", "revoked"):
        assert left(APPROVED | {"status": status, "open_amount": 100}, payment()) is None


def test_what_it_said_last_week() -> None:
    """For a replay: what finance has decided since is no evidence about then."""
    configured = one()

    def then(authorization: Any, at: int) -> Record:
        said, _ = configured.adapter.opened(configured.source, signed(authorization), Asked(NONCE, NOW))
        return record_before(configured, "pi_1", said, at)

    assert then(APPROVED, NOW).values["status"] == "approved"
    assert dict(then(APPROVED, NOW - 7_200).values) == {"found": False}
    for status in ("revoked", "rejected"):
        changed = then(APPROVED | {"status": status}, NOW)
        assert "status" not in changed.values
        assert changed.notes == (f"It is {status} now. Whether it was then, it does not say",)
    assert dict(then(None, NOW).values) == {"found": False}


# ------------------------------------------------------------------------------------- how it is named
SECRET_KEY = FINANCE.public() | {
    "d": base64.urlsafe_b64encode(
        FINANCE.key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ).decode()
}


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"keys": []}, "at least 1 item"),
        ({"keys": [SECRET_KEY]}, "one of these has its secret part"),
        ({"keys": [{"kty": "oct", "kid": "a", "k": "c2VjcmV0"}]}, "public keys only"),
        ({"keys": [{k: v for k, v in FINANCE.public().items() if k != "kid"}]}, "a kid of its own"),
        ({"keys": [FINANCE.public(), FINANCE.public()]}, "a kid of its own"),
        ({"keys": [FINANCE.public() | {"use": "enc"}]}, "for signatures"),
        ({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "a", "x": "AA"}]}, "Ed25519, P-256"),
        ({"keys": [Signer(key_id=str(n)).public() for n in range(6)]}, "at most 5 items"),
        ({"url": "https://finance.example/statements"}, "{id}"),
        ({"url": "https://a:b@finance.example/statements/{id}"}, "credentials go into auth"),
        ({"url": "https://api.intercom.io/statements/{id}"}, "has an adapter of its own"),
        ({"issuer": ""}, "issuer"),
        ({"audience": ""}, "audience"),
        ({"trust": "everything"}, "trust"),
        ({"id": "ticket_id"}, "asked about the payment"),
        ({"auth": {"type": "bearer", "secret": "stripe-read"}}, "records.payment reads with it as well"),
    ],
)
def test_an_authority_that_cannot_be_one(changes: dict[str, Any], said: str) -> None:
    with pytest.raises(SourceConfigError) as caught:
        one(**changes)
    assert said in str(caught.value)
    assert SECRET_KEY["d"] not in str(caught.value)


def test_the_authority_is_no_part_of_the_support_desk() -> None:
    """One broken-into system, or one stolen token, must not be both."""
    own = {
        "provider": "json", "id": "ticket_id", "url": "https://desk.example/tickets/{id}",
        "auth": {"type": "bearer", "secret": "desk-read"}, "fields": {"id": "id", "request": "wish"},
        "values": {"request": {"refund": ["refund"]}},
    }  # fmt: skip

    def named(ticket: Mapping[str, Any], **changes: Any) -> Any:
        sources = {"payment": STRIPE, "ticket": ticket, "authorization": authority.source(**changes)}
        return parse_sources(sources, frozenset())

    assert named(own) and named(ASKED)
    for url in ("https://desk.example/statements/{id}", "https://DESK.example:443/statements/{id}"):
        with pytest.raises(SourceConfigError, match="Whoever can write a ticket must not be able"):
            named(own, url=url)
    with pytest.raises(SourceConfigError, match=r"records\.ticket reads with it as well"):
        named(own, auth={"type": "bearer", "secret": "desk-read"})
    with pytest.raises(SourceConfigError, match="asked about the payment"):
        parse_sources({"authorization": authority.source()}, frozenset())
    with pytest.raises(SourceConfigError, match="authorization"):  # only a signed statement authorizes
        parse_sources({"payment": STRIPE, "authorization": own | {"id": "payment_id"}}, frozenset())


def test_the_name_of_a_key_by_its_content() -> None:
    """The examples of RFC 8037 (A.3) and RFC 7638 (3.1)."""
    ed25519 = {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
    assert thumbprint(ed25519 | {"kid": "any", "use": "sig"}) == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    modulus = (
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjB"
        "ZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8"
        "KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_"
        "xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
    )
    rsa_key = {"kty": "RSA", "n": modulus, "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"}
    assert thumbprint(rsa_key) == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def test_the_reference_names_itself_as_the_gateway_expects() -> None:
    from honeybee_demo import authority as reference

    assert reference.STATEMENT_TYPE == STATEMENT_TYPE
    assert (CLAIMS["iss"], CLAIMS["aud"]) == (ISSUER, AUDIENCE)
