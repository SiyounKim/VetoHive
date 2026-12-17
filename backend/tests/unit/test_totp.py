"""TOTP second factor (RR-7): the published RFC test vectors, drift and single use."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from honeybee.security import totp


def _b32(ascii_seed: str) -> str:
    return base64.b32encode(ascii_seed.encode()).decode().rstrip("=")


RFC_SEED = _b32("12345678901234567890")


def test_hotp_matches_rfc_4226_appendix_d() -> None:
    expected = [
        "755224",
        "287082",
        "359152",
        "969429",
        "338314",
        "254676",
        "287922",
        "162583",
        "399871",
        "520489",
    ]
    assert [totp.code_at(RFC_SEED, counter) for counter in range(10)] == expected


SEEDS = {
    "sha1": _b32("12345678901234567890"),
    "sha256": _b32("12345678901234567890123456789012"),
    "sha512": _b32("1234567890123456789012345678901234567890123456789012345678901234"),
}
RFC_6238 = [  # Appendix B: (Unix time, SHA-1, SHA-256, SHA-512), eight digits
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
]


@pytest.mark.parametrize(("unix", "sha1", "sha256", "sha512"), RFC_6238)
def test_totp_matches_rfc_6238_appendix_b(unix: int, sha1: str, sha256: str, sha512: str) -> None:
    step = unix // totp.STEP_SECONDS
    for digest, expected in (("sha1", sha1), ("sha256", sha256), ("sha512", sha512)):
        assert totp.code_at(SEEDS[digest], step, digits=8, digest=digest) == expected


def test_new_secrets_are_160_random_bits_in_unpadded_base32() -> None:
    secrets_ = {totp.new_secret() for _ in range(50)}
    assert len(secrets_) == 50
    for secret in secrets_:
        assert len(secret) == 32 and "=" not in secret
        assert len(base64.b32decode(secret)) == 20


NOW = datetime(2026, 12, 17, 12, 0, 10, tzinfo=UTC)


def test_a_code_is_accepted_one_step_either_side_and_no_further() -> None:
    secret = totp.new_secret()
    current = totp.step_of(NOW)
    for offset in (-1, 0, 1):
        code = totp.code_at(secret, current + offset)
        assert totp.matching_step(secret, code, now=NOW, last_step=None) == current + offset
    for offset in (-2, 2):
        code = totp.code_at(secret, current + offset)
        if code not in {totp.code_at(secret, current + d) for d in (-1, 0, 1)}:  # a collision is possible
            assert totp.matching_step(secret, code, now=NOW, last_step=None) is None


def test_a_code_works_once() -> None:
    secret = totp.new_secret()
    code = totp.code_at(secret, totp.step_of(NOW))
    step = totp.matching_step(secret, code, now=NOW, last_step=None)
    assert step is not None
    assert totp.matching_step(secret, code, now=NOW, last_step=step) is None
    # Nor does an older code, once a newer one was used.
    older = totp.code_at(secret, step - 1)
    if older != code:
        assert totp.matching_step(secret, older, now=NOW, last_step=step) is None


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", "12 34 5x", "１２３４５６"])
def test_malformed_codes_never_match(bad: str) -> None:
    assert totp.matching_step(totp.new_secret(), bad, now=NOW, last_step=None) is None


def test_spaces_inside_a_code_are_ignored() -> None:
    secret = totp.new_secret()
    code = totp.code_at(secret, totp.step_of(NOW))
    assert totp.matching_step(secret, f" {code[:3]} {code[3:]} ", now=NOW, last_step=None) is not None


def test_the_provisioning_uri_is_what_authenticator_apps_read() -> None:
    uri = totp.provisioning_uri("JBSWY3DPEHPK3PXP", account="acme/admin@acme.example", issuer="Honeybee")
    parts = urlsplit(uri)
    assert (parts.scheme, parts.netloc) == ("otpauth", "totp")
    assert unquote(parts.path) == "/Honeybee:acme/admin@acme.example"
    query = {key: values[0] for key, values in parse_qs(parts.query).items()}
    assert query == {"secret": "JBSWY3DPEHPK3PXP", "issuer": "Honeybee", "algorithm": "SHA1", "digits": "6",
                     "period": "30"}  # fmt: skip
