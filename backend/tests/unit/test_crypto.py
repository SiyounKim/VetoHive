"""Encryption at rest, credential formats, delegation tokens, receipts (SR-01, SR-08, SR-22)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from dataclasses import replace
from typing import Any

import jwt
import pytest

from honeybee.canonical import arguments_sha256
from honeybee.security.crypto import DecryptionError, KeyRing
from honeybee.security.delegation import (
    DelegationError,
    issue_user_context_token,
    verify_user_context_token,
)
from honeybee.security.passwords import (
    WeakPasswordError,
    hash_password,
    validate_password_strength,
    verify_password,
)
from honeybee.security.receipts import (
    RECEIPT_TTL_SECONDS,
    Authorization,
    ReceiptSigner,
    RequestBinding,
    verify_receipt,
)
from honeybee.security.tokens import generate_api_key, keyed_hash, parse_api_key, verify_keyed_hash


def test_aes_gcm_roundtrip_and_context_binding() -> None:
    ring = KeyRing({1: os.urandom(32)})
    ct = ring.encrypt("whsec_123", context="webhook:tenant-a:1")
    assert "whsec_123" not in ct
    assert ring.decrypt(ct, context="webhook:tenant-a:1") == "whsec_123"
    # Copying a ciphertext to another tenant's row must not decrypt.
    with pytest.raises(DecryptionError):
        ring.decrypt(ct, context="webhook:tenant-b:1")


def test_tampered_ciphertext_rejected() -> None:
    ring = KeyRing({1: os.urandom(32)})
    ct = ring.encrypt("secret", context="c")
    raw = bytearray(base64.b64decode(ct.split(":", 1)[1]))
    raw[-1] ^= 1
    with pytest.raises(DecryptionError):
        ring.decrypt("v1:" + base64.b64encode(bytes(raw)).decode(), context="c")


def test_key_rotation() -> None:
    k1, k2 = os.urandom(32), os.urandom(32)
    old = KeyRing({1: k1}).encrypt("value", context="c")
    ring = KeyRing({1: k1, 2: k2})
    assert ring.decrypt(old, context="c") == "value"
    assert ring.needs_reencryption(old)
    assert ring.encrypt("value", context="c").startswith("v2:")


def test_a_mac_is_for_one_purpose_and_one_key() -> None:
    old, new = os.urandom(32), os.urandom(32)
    ring = KeyRing({1: old})
    version, mac = ring.mac(b"message", purpose="memory")
    assert version == 1 and ring.verify_mac(b"message", 1, mac, purpose="memory")
    assert not ring.verify_mac(b"massage", 1, mac, purpose="memory")
    assert not ring.verify_mac(b"message", 1, mac, purpose="something-else")
    assert not ring.verify_mac(b"message", 1, mac[:-2], purpose="memory")
    assert not ring.verify_mac(b"message", 1, "\u00e9" * 64, purpose="memory")
    rotated = KeyRing({1: old, 2: new})
    assert rotated.verify_mac(b"message", 1, mac, purpose="memory")
    assert rotated.mac(b"message", purpose="memory")[0] == 2
    assert not rotated.verify_mac(b"message", 2, mac, purpose="memory")
    assert not KeyRing({2: new}).verify_mac(b"message", 1, mac, purpose="memory")


def test_api_key_format_and_keyed_hash() -> None:
    full, key_id, secret = generate_api_key()
    parsed = parse_api_key(full)
    assert parsed is not None
    assert (parsed.key_id, parsed.secret) == (key_id, secret)
    digest = keyed_hash("pepper-1", secret)
    assert verify_keyed_hash("pepper-1", secret, digest)
    assert not verify_keyed_hash("pepper-2", secret, digest)  # DB dump alone is not enough
    for bad in ["", "hb_ak_short_x", full + "x", full.replace("hb_ak_", "hb_xx_"), "a" * 500]:
        assert parse_api_key(bad) is None


@pytest.mark.parametrize(
    ("password", "why"),
    [
        ("short-one", "at least 12 characters"),
        ("aaaabbbbccccdddd", "repeats too few characters"),
        ("x7" * 513, "too long"),
        ("password1234", "very common password"),
        ("Password2026!", "similar to a commonly used password"),
        ("qwertyuiop12", "similar to a commonly used password"),
        ("abcdefghijkl", "Sequences"),
        ("P@ssw0rd!P@ssw0rd!", "Repeats"),
        ("Honeybee2026!", "too easy to guess"),  # the product's own name
        ("riley.rep-2026", "too easy to guess"),  # the user's own name and address
        ("acme-retail-2026", "too easy to guess"),
    ],
)
def test_passwords_that_are_easy_to_guess_are_refused(password: str, why: str) -> None:
    with pytest.raises(WeakPasswordError, match=why):
        hash_password(password, context=("riley.rep@acme-retail.example", "Riley Rep"))


@pytest.mark.parametrize(
    "password",
    ["correct horse battery staple", "tomato bicycle seven", "8f3a9c1d77b2", "나는 매일 아침 커피를 마신다"],
)
def test_passphrases_and_random_passwords_need_no_special_characters(password: str) -> None:
    validate_password_strength(password, context=("riley.rep@acme-retail.example", "Riley Rep"))


def test_a_password_written_to_slow_the_check_down_is_answered_quickly() -> None:
    # 72 of these characters take zxcvbn seconds; the check looks at the first 32 (a third of a second).
    started = time.perf_counter()
    validate_password_strength("4@8({[<3690!|7105$+%2" * 48)
    assert time.perf_counter() - started < 5


def test_password_verification() -> None:
    h = hash_password("correct horse battery staple")
    assert h.startswith("$argon2id$")
    assert verify_password(h, "correct horse battery staple")
    assert not verify_password(h, "wrong password entirely")
    assert not verify_password(None, "honeybee-timing-equalizer-not-a-real-password")


AGENT = uuid.uuid4()
SECRET = "tenant-delegation-secret-for-tests-0123456789"


def test_delegation_token_valid() -> None:
    tok = issue_user_context_token(SECRET, subject="cust-42", roles=["customer"], agent_id=AGENT)
    user = verify_user_context_token(tok, secret=SECRET, agent_id=AGENT)
    assert user.subject == "cust-42"
    assert user.roles == frozenset({"customer"})


def test_delegation_token_bound_to_agent() -> None:
    tok = issue_user_context_token(SECRET, subject="u", roles=["r"], agent_id=AGENT)
    with pytest.raises(DelegationError) as exc:
        verify_user_context_token(tok, secret=SECRET, agent_id=uuid.uuid4())
    assert exc.value.code == "token_agent_mismatch"


def test_delegation_token_rejects_forgery_expiry_and_alg_none() -> None:
    tok = issue_user_context_token(
        "attacker-secret-0000000000000000000000", subject="admin", roles=["admin"], agent_id=AGENT
    )
    with pytest.raises(DelegationError):
        verify_user_context_token(tok, secret=SECRET, agent_id=AGENT)

    expired = issue_user_context_token(SECRET, subject="u", roles=[], agent_id=AGENT, now=time.time() - 3600)
    with pytest.raises(DelegationError) as exc:
        verify_user_context_token(expired, secret=SECRET, agent_id=AGENT)
    assert exc.value.code == "token_expired"

    unsigned = jwt.encode(
        {
            "sub": "admin",
            "roles": ["admin"],
            "agt": str(AGENT),
            "aud": "honeybee",
            "iat": int(time.time()),
            "exp": int(time.time()) + 60,
        },
        key=None,
        algorithm="none",
    )
    with pytest.raises(DelegationError):
        verify_user_context_token(unsigned, secret=SECRET, agent_id=AGENT)


def test_delegation_token_lifetime_cap() -> None:
    now = int(time.time())
    long_lived = jwt.encode(
        {"sub": "u", "roles": [], "agt": str(AGENT), "aud": "honeybee", "iat": now, "exp": now + 86400},
        SECRET,
        algorithm="HS256",
    )
    with pytest.raises(DelegationError) as exc:
        verify_user_context_token(long_lived, secret=SECRET, agent_id=AGENT)
    assert exc.value.code == "token_lifetime_too_long"


DECISION = Authorization(
    tenant_id="t", agent_id="a", user_subject="zoe", tool="orders.note", operation_hash="op1", tool_call_id="tc",
    resource="order:o-1", arguments_sha256=arguments_sha256({"note": "zebra"}), policy_version=4,
    policy_hash="ph", approval_id="ap", facts_sha256="fc",
)  # fmt: skip
SENT = RequestBinding(
    "post", b"/orders/o-1?mode=fast", b'{"note":"zebra"}', "https://orders.internal", "zoe", "key-1"
)


def test_a_receipt_states_the_decision_and_the_request() -> None:
    signer = ReceiptSigner.from_b64(None)
    receipt = signer.sign(DECISION, SENT)
    claims = verify_receipt(receipt, signer.private_key.public_key(), authorization=DECISION, request=SENT)
    plain = ("v", "mod", "tid", "agt", "tool", "op", "tc", "pol", "poh", "apr", "fct")
    assert {k: claims[k] for k in plain} == {
        "v": 2, "mod": "execute", "tid": "t", "agt": "a", "tool": "orders.note", "op": "op1", "tc": "tc",
        "pol": 4, "poh": "ph", "apr": "ap", "fct": "fc",
    }  # fmt: skip
    digests = {k: claims[k] for k in ("usr", "res", "arg", "pth", "bdy")}
    assert digests == {
        "usr": hashlib.sha256(b"zoe").hexdigest(),
        "res": hashlib.sha256(b"order:o-1").hexdigest(),
        "arg": hashlib.sha256(b'{"note":"zebra"}').hexdigest(),
        "pth": hashlib.sha256(b"/orders/o-1?mode=fast").hexdigest(),
        "bdy": hashlib.sha256(b'{"note":"zebra"}').hexdigest(),
    }
    assert (claims["mth"], claims["ori"], claims["key"]) == ("POST", "https://orders.internal", "key-1")
    body = base64.urlsafe_b64decode(receipt.partition(".")[0])
    for value in (b"zebra", b"o-1", b"zoe"):  # a header ends up in logs: digests, not values
        assert value not in body
    other = ReceiptSigner.from_b64(None).private_key.public_key()
    with pytest.raises(ValueError, match="signature"):
        verify_receipt(receipt, other, authorization=DECISION, request=SENT)


@pytest.mark.parametrize(
    ("field", "claim"),
    [
        ("tenant_id", "tid"), ("agent_id", "agt"), ("tool", "tool"), ("operation_hash", "op"),
        ("tool_call_id", "tc"), ("resource", "res"), ("arguments_sha256", "arg"), ("policy_hash", "poh"),
        ("approval_id", "apr"), ("facts_sha256", "fct"),
    ],
)  # fmt: skip
def test_a_receipt_is_for_one_decision(field: str, claim: str) -> None:
    signer = ReceiptSigner.from_b64(None)
    receipt = signer.sign(DECISION, SENT)
    for value in ("another", None):
        altered = replace(DECISION, **{field: value})  # type: ignore[arg-type]
        with pytest.raises(ValueError, match=f"something else: {claim}$"):
            verify_receipt(receipt, signer.private_key.public_key(), authorization=altered, request=SENT)


@pytest.mark.parametrize(
    ("change", "claim"),
    [
        ({"method": "GET"}, "mth"),
        ({"target": b"/orders/o-1?mode=slow"}, "pth"),
        ({"body": b'{"note":"zebra","x":1}'}, "bdy"),
        ({"origin": "https://billing.internal"}, "ori"),
        ({"user": "eve"}, "usr"),
        ({"user": None}, "usr"),
        ({"idempotency_key": "key-2"}, "key"),
        ({"idempotency_key": None}, "key"),
    ],
)
def test_a_receipt_is_for_one_request(change: dict[str, Any], claim: str) -> None:
    signer = ReceiptSigner.from_b64(None)
    receipt = signer.sign(DECISION, SENT)
    with pytest.raises(ValueError, match=f"something else: {claim}$"):
        verify_receipt(
            receipt, signer.private_key.public_key(), authorization=DECISION, request=replace(SENT, **change)
        )


def test_no_receipt_is_like_another() -> None:
    """A resource accepts each one once, and the gateway asks about the same record twice in a moment."""
    signer = ReceiptSigner.from_b64(None)
    asked = {signer.sign(DECISION, SENT, question="facts") for _ in range(50)}
    assert len({receipt.partition(".")[0] for receipt in asked}) == 50


def test_receipts_say_what_they_are_for_and_for_how_long() -> None:
    signer = ReceiptSigner.from_b64(None)

    def claims(receipt: str) -> dict[str, Any]:
        body: dict[str, Any] = json.loads(base64.urlsafe_b64decode(receipt.partition(".")[0]))
        return body

    handed_out = claims(signer.sign(DECISION))
    assert handed_out["mod"] == "authorize_only"
    assert [handed_out[k] for k in ("mth", "pth", "bdy", "ori", "key")] == [None] * 5  # bound to no request
    assert handed_out["usr"] == hashlib.sha256(b"zoe").hexdigest()
    assert claims(signer.sign(DECISION, SENT, question="lookup"))["mod"] == "lookup"
    # Asked before the decision, so there is none to state.
    asking = replace(DECISION, policy_version=None, policy_hash=None, approval_id=None, facts_sha256=None)
    question = claims(signer.sign(asking, SENT, question="facts"))
    assert [question[k] for k in ("mod", "pol", "poh", "apr", "fct")] == ["facts", None, None, None, None]
    key, unbound = signer.private_key.public_key(), signer.sign(DECISION)
    with pytest.raises(ValueError, match=r"something else: bdy, key, mth, ori, pth$"):
        verify_receipt(unbound, key, authorization=DECISION, request=SENT)

    lifetimes = {40.0: 40, 0: 1, 9_999: RECEIPT_TTL_SECONDS}  # never longer than the limit
    for asked, given in lifetimes.items():
        c = claims(signer.sign(DECISION, SENT, ttl_seconds=asked))
        assert c["exp"] - c["iat"] == given


def test_token_lifetime_is_checked_against_the_callers_clock() -> None:
    """Expiry follows the injected clock (the policy engine's notion of now), not wall time."""
    issued_at = 2_000_000_000.0  # far from the real clock on purpose
    tok = issue_user_context_token(
        SECRET, subject="u", roles=[], agent_id=AGENT, ttl_seconds=120, now=issued_at
    )
    assert verify_user_context_token(tok, secret=SECRET, agent_id=AGENT, now=issued_at + 60).subject == "u"
    with pytest.raises(DelegationError) as exc:
        verify_user_context_token(tok, secret=SECRET, agent_id=AGENT, now=issued_at + 120 + 31)
    assert exc.value.code == "token_expired"
    with pytest.raises(DelegationError) as exc:
        verify_user_context_token(tok, secret=SECRET, agent_id=AGENT, now=issued_at - 600)
    assert exc.value.code == "token_issued_in_future"


@pytest.mark.parametrize(
    "times",
    [
        {"iat": "yesterday", "exp": "never"},
        # Every comparison with NaN is false, so no limit would hold for such a token.
        {"iat": 2_000_000_000, "exp": float("nan")},
        {"iat": float("nan"), "exp": 2_000_000_300},
        {"iat": 2_000_000_000, "exp": 2_000_000_300, "nbf": float("nan")},
        {"iat": float("-inf"), "exp": float("-inf")},
    ],
)
def test_token_with_time_claims_that_are_no_times_is_rejected(times: dict[str, Any]) -> None:
    claims = {"sub": "u", "roles": [], "agt": str(AGENT), "aud": "honeybee", **times}
    bad = jwt.encode(claims, SECRET, algorithm="HS256")
    with pytest.raises(DelegationError) as exc:
        verify_user_context_token(bad, secret=SECRET, agent_id=AGENT, now=2_000_000_100)
    assert exc.value.code == "token_invalid"
