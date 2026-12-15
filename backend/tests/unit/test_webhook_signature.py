"""Webhook signatures: the reference receiver check (SR-26)."""

from __future__ import annotations

import hashlib
import hmac

from honeybee.webhooks import REPLAY_WINDOW_SECONDS, secret_fingerprint, sign, verify_signature

SECRET = "whsec_" + "a" * 43
BODY = b'{"id":"d-1","type":"webhook.test"}'
NOW = 1_900_000_000


def test_signature_is_hmac_sha256_over_timestamp_and_body() -> None:
    header = sign(SECRET, NOW, BODY)
    expected = hmac.new(SECRET.encode(), f"{NOW}.".encode() + BODY, hashlib.sha256).hexdigest()
    assert header == f"t={NOW},v1={expected}"
    assert verify_signature(SECRET, header, BODY, now=NOW)


def test_any_change_breaks_the_signature() -> None:
    header = sign(SECRET, NOW, BODY)
    assert not verify_signature(SECRET + "x", header, BODY, now=NOW)
    assert not verify_signature(SECRET, header, BODY + b" ", now=NOW)
    assert not verify_signature(SECRET, header.replace(f"t={NOW}", f"t={NOW + 1}"), BODY, now=NOW)


def test_stale_and_future_timestamps_are_rejected() -> None:
    header = sign(SECRET, NOW, BODY)
    assert verify_signature(SECRET, header, BODY, now=NOW + REPLAY_WINDOW_SECONDS)
    assert not verify_signature(SECRET, header, BODY, now=NOW + REPLAY_WINDOW_SECONDS + 1)
    assert not verify_signature(SECRET, header, BODY, now=NOW - REPLAY_WINDOW_SECONDS - 1)
    assert verify_signature(SECRET, header, BODY, now=NOW + 3600, tolerance=3600)


def test_malformed_headers_are_rejected() -> None:
    mac = sign(SECRET, NOW, BODY).split("v1=", 1)[1]
    for header in ("", "garbage", f"v1={mac}", f"t={NOW}", f"t=abc,v1={mac}", f"t=-{NOW},v1={mac}"):
        assert not verify_signature(SECRET, header, BODY, now=NOW), header


def test_several_signatures_allow_secret_rotation_on_the_receiver() -> None:
    good = sign(SECRET, NOW, BODY).split("v1=", 1)[1]
    header = f"t={NOW}, v1={'0' * 64}, v1={good}"
    assert verify_signature(SECRET, header, BODY, now=NOW)


def test_fingerprint_identifies_without_revealing() -> None:
    fp = secret_fingerprint(SECRET)
    assert len(fp) == 12
    assert fp == hashlib.sha256(SECRET.encode()).hexdigest()[:12]
    assert fp not in SECRET
