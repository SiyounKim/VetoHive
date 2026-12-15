"""Strict parsing and canonicalization (SR-07, design review W13)."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from honeybee.canonical import (
    CanonicalizationError,
    canonical_json,
    canonicalize,
    operation_hash,
    parse_json_strict,
)

LIMITS = {"max_bytes": 10_000, "max_depth": 8}


def test_duplicate_keys_rejected() -> None:
    # A permissive parser keeps the last value; a validator may have seen the first.
    with pytest.raises(CanonicalizationError) as exc:
        parse_json_strict('{"amount": 10, "amount": 100000}', **LIMITS)
    assert exc.value.code == "duplicate_key"


def test_nested_duplicate_keys_rejected() -> None:
    with pytest.raises(CanonicalizationError):
        parse_json_strict('{"a": {"to": "x@corp.com", "to": "evil@ext.com"}}', **LIMITS)


@pytest.mark.parametrize("raw", ['{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}'])
def test_non_finite_numbers_rejected(raw: str) -> None:
    with pytest.raises(CanonicalizationError):
        parse_json_strict(raw, **LIMITS)


def test_size_and_depth_limits() -> None:
    with pytest.raises(CanonicalizationError) as exc:
        parse_json_strict("[" * 9 + "]" * 9, **LIMITS)
    assert exc.value.code == "too_deep"
    with pytest.raises(CanonicalizationError) as exc:
        parse_json_strict('"' + "a" * 20_000 + '"', **LIMITS)
    assert exc.value.code == "payload_too_large"


@pytest.mark.parametrize(
    "text",
    [
        "pay\u202eevil",  # right-to-left override (Trojan Source style)
        "hello\u200bworld",  # zero-width space
        "ignore\U000e0069\U000e0067",  # Unicode tag characters: invisible "ASCII smuggling"
        "bom\ufeff",
        "bell\x07",
        "c1\x85",
    ],
)
def test_invisible_and_control_characters_rejected(text: str) -> None:
    with pytest.raises(CanonicalizationError) as exc:
        canonicalize({"note": text})
    assert exc.value.code == "forbidden_character"


def test_legitimate_text_preserved() -> None:
    value = {"note": "환불 요청드립니다\n감사합니다", "emoji": "👩\u200d💻", "tab": "a\tb"}
    assert canonicalize(value) == value


def test_nfc_normalization_and_key_collision() -> None:
    decomposed = "é"  # e + combining acute
    assert canonicalize(decomposed) == "é"
    with pytest.raises(CanonicalizationError):
        canonicalize({"café": 1, "café": 2})


def test_integer_range_and_float_normalization() -> None:
    assert canonicalize(5.0) == 5
    with pytest.raises(CanonicalizationError):
        canonicalize(2**60)


def test_operation_hash_binds_every_component() -> None:
    base = {
        "tenant_id": "t",
        "agent_id": "a",
        "user_subject": "u",
        "tool_name": "payments.refund",
        "tool_definition_hash": "d",
        "canonical_args": {"amount": 20, "order_id": "o-1"},
    }
    h = operation_hash(**base)  # type: ignore[arg-type]
    for key, changed in [
        ("tenant_id", "t2"),
        ("agent_id", "a2"),
        ("user_subject", None),
        ("tool_name", "payments.charge"),
        ("tool_definition_hash", "d2"),
        ("canonical_args", {"amount": 20000, "order_id": "o-1"}),
    ]:
        assert operation_hash(**{**base, key: changed}) != h, key  # type: ignore[arg-type]


json_values = st.recursive(
    st.none() | st.booleans() | st.integers(-(2**53) + 1, 2**53 - 1) | st.text(max_size=20),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=8), children, max_size=4)
    ),
    max_leaves=20,
)


@given(json_values)
def test_canonicalization_is_idempotent_and_order_independent(value: object) -> None:
    try:
        c1 = canonicalize(value)
    except CanonicalizationError:
        return
    assert canonicalize(c1) == c1
    assert canonical_json(c1) == canonical_json(canonicalize(c1))
    if isinstance(c1, dict):
        reordered = dict(reversed(list(c1.items())))
        assert canonical_json(reordered) == canonical_json(c1)
