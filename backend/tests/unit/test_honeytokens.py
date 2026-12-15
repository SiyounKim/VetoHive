"""Honeytoken formats: exact matching, randomness, keyed hashes, interaction with DLP (SR-27)."""

from __future__ import annotations

import pytest

from honeybee.deception.tokens import FORMATS, candidates, generate, hint, token_mac, valid_domain
from honeybee.detection.dlp import DATA_TYPES, find_sensitive

CREDENTIAL_TYPES = {t.name for t in DATA_TYPES if t.kind == "credential"}


@pytest.mark.parametrize("token_type", sorted(FORMATS))
def test_generated_values_match_their_format_and_are_unique(token_type: str) -> None:
    fmt = FORMATS[token_type]
    values = {generate(token_type, "acme.example") for _ in range(300)}
    assert len(values) == 300  # random, not templated
    for v in values:
        assert fmt.pattern.fullmatch(v), v
        assert candidates(f"see: {v}\n(rotate soon)") == {v}


def test_candidates_pick_tokens_out_of_text_and_nothing_else() -> None:
    key = generate("aws_access_key_id")
    url = generate("database_url")
    text = f'config = {{"key": "{key}", "dsn": "{url}"}} and a normal sentence about AKIA rules'
    assert candidates(text) == {key, url}
    assert candidates("no tokens here: sk_short, AKIA123, bob@example.com") == set()


def test_keyed_hash_is_deterministic_and_key_dependent() -> None:
    v = generate("api_key")
    assert token_mac(b"k1", v) == token_mac(b"k1", v)
    assert token_mac(b"k1", v) != token_mac(b"k2", v)
    assert v not in token_mac(b"k1", v)


def test_hint_does_not_reveal_the_value() -> None:
    v = generate("api_key")
    h = hint(v)
    assert h == f"{v[:4]}…{v[-2:]}"  # 6 of 43 characters
    assert v not in h


def test_canary_email_uses_the_given_domain() -> None:
    assert generate("canary_email", "acme.example").endswith("@acme.example")
    assert generate("canary_email").endswith("@example.com")


@pytest.mark.parametrize(
    ("domain", "ok"),
    [
        ("acme.example", True),
        ("mail.acme-corp.example", True),
        ("localhost", False),
        ("not a domain", False),
        ("acme..example", False),
        ("ACME.example", False),
        ("a" * 64 + ".example", False),
        ("acme.example/evil", False),
    ],
)
def test_domain_validation(domain: str, ok: bool) -> None:
    assert valid_domain(domain) is ok


def test_how_core_dlp_sees_each_format() -> None:
    """Credential-shaped tokens are redacted from tool outputs like real credentials; the
    generic API key and the canary address pass through, so they can be carried further and
    trip the detector when an agent uses them."""
    seen = {t: {m.type for m in find_sensitive(generate(t, "acme.example"))} for t in FORMATS}
    assert seen["aws_access_key_id"] & CREDENTIAL_TYPES
    assert seen["database_url"] & CREDENTIAL_TYPES
    assert not seen["api_key"] & CREDENTIAL_TYPES
    assert seen["canary_email"] == {"email_address"}
