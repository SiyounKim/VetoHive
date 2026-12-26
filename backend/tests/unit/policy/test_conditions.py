"""Tri-state condition semantics, domain parsing and linear-time globbing (SR-09)."""

from __future__ import annotations

import time

import pytest

from honeybee.policy.conditions import Tri, evaluate_all, evaluate_condition
from honeybee.policy.document import Condition
from honeybee.policy.glob import glob_match

CTX = {
    "args": {"amount": 250, "to": "ops@acme.example", "tags": ["vip", "eu"], "note": "hello", "flag": True},
    "tool": {"data_classification": "confidential", "side_effect": "write"},
    "risk": {"level": "medium"},
    "user": None,
}


def c(attr: str, op: str, value: object = None) -> Tri:
    return evaluate_condition(Condition(attr=attr, op=op, value=value), CTX)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("attr", "op", "value", "expected"),
    [
        ("args.amount", "gt", 100, Tri.TRUE),
        ("args.amount", "lte", 100, Tri.FALSE),
        ("args.amount", "between", [200, 300], Tri.TRUE),
        ("args.amount", "not_between", [200, 300], Tri.FALSE),
        ("args.amount", "eq", 250.0, Tri.TRUE),
        ("args.amount", "eq", "250", Tri.INDETERMINATE),  # type confusion never silently false
        ("args.missing", "gt", 1, Tri.INDETERMINATE),
        ("args.missing", "exists", None, Tri.FALSE),
        ("args.missing", "not_exists", None, Tri.TRUE),
        ("args.note", "gt", 1, Tri.INDETERMINATE),
        ("args.flag", "gt", 0, Tri.INDETERMINATE),  # booleans are not numbers
        ("args.tags", "contains", "vip", Tri.TRUE),
        ("args.tags", "contains_any", ["x", "eu"], Tri.TRUE),
        ("args.tags", "in", ["vip"], Tri.INDETERMINATE),
        ("args.note", "in", ["hello", "bye"], Tri.TRUE),
        ("args.note", "glob", "he*", Tri.TRUE),
        ("args.note", "not_glob", ["x*", "h*o"], Tri.FALSE),
        ("tool.data_classification", "gte", "internal", Tri.TRUE),
        ("tool.data_classification", "gte", "restricted", Tri.FALSE),
        ("risk.level", "lt", "high", Tri.TRUE),
        ("tool.side_effect", "gte", "irreversible", Tri.FALSE),
        ("user.roles", "contains", "admin", Tri.INDETERMINATE),  # no delegated user
    ],
)
def test_condition_truth_table(attr: str, op: str, value: object, expected: Tri) -> None:
    assert c(attr, op, value) is expected


@pytest.mark.parametrize(
    ("value", "allowed", "expected_not_in"),
    [
        ("ops@acme.example", ["acme.example"], Tri.FALSE),
        ("ops@ACME.example", ["acme.example"], Tri.FALSE),
        ("ops@mail.acme.example", ["*.acme.example"], Tri.FALSE),
        ("ops@evil-acme.example", ["*.acme.example"], Tri.TRUE),
        ("https://acme.example/x?y=1", ["acme.example"], Tri.FALSE),
        ("https://acme.example.evil.example/", ["acme.example"], Tri.TRUE),
        ("https://user@evil.example/", ["acme.example"], Tri.TRUE),
        (["a@acme.example", "b@gmail.com"], ["acme.example"], Tri.TRUE),
        ("a@acme.example@evil.example", ["acme.example"], Tri.INDETERMINATE),
        ("@acme.example", ["acme.example"], Tri.INDETERMINATE),
        ("http://", ["acme.example"], Tri.INDETERMINATE),
        (12, ["acme.example"], Tri.INDETERMINATE),
    ],
)
def test_domain_not_in(value: object, allowed: list[str], expected_not_in: Tri) -> None:
    ctx = {"args": {"to": value}}
    cond = Condition(attr="args.to", op="domain_not_in", value=allowed)
    assert evaluate_condition(cond, ctx) is expected_not_in


@pytest.mark.parametrize(
    ("actual", "op", "expected", "result"),
    [
        (100, "lte", 100, Tri.TRUE),
        (100.01, "lte", 100, Tri.FALSE),
        (100, "gt", 99.99, Tri.TRUE),
        ("p-1", "eq", "p-1", Tri.TRUE),
        ("p-1", "neq", "p-2", Tri.TRUE),
        ("c-1", "in", ["c-1", "c-2"], Tri.TRUE),
        ("c-3", "not_in", ["c-1"], Tri.TRUE),
        (["a", "b"], "all_in", ["a", "b", "c"], Tri.TRUE),
        (["a", "x"], "all_in", ["a", "b", "c"], Tri.FALSE),
        ([], "all_in", ["a"], Tri.TRUE),
        ([], "all_in", [], Tri.TRUE),
        (["a"], "all_in", [], Tri.FALSE),  # a record that lists nobody
        (["a", "x"], "not_all_in", ["a", "b", "c"], Tri.TRUE),
        (["a", "b"], "not_all_in", ["a", "b", "c"], Tri.FALSE),
        ([], "not_all_in", [], Tri.FALSE),
        (["a"], "not_all_in", [], Tri.TRUE),
        (["a"], "contains_any", [], Tri.FALSE),
        (["a", "b"], "contains", "b", Tri.TRUE),
        ("ops@acme.example", "domain_in", ["acme.example"], Tri.TRUE),
        ("ops@evil.example", "domain_not_in", ["acme.example"], Tri.TRUE),
        # Nothing to compare with, or another kind of thing: neither true nor false.
        (100, "lte", None, Tri.INDETERMINATE),
        (100, "lte", "100", Tri.INDETERMINATE),
        (100, "lte", True, Tri.INDETERMINATE),
        (100, "lte", [200], Tri.INDETERMINATE),
        ("c-1", "in", "c-1,c-2", Tri.INDETERMINATE),  # not a search for a part of a text
        (["a"], "all_in", "abc", Tri.INDETERMINATE),
        ("a", "all_in", ["a"], Tri.INDETERMINATE),
        (["a"], "not_all_in", "abc", Tri.INDETERMINATE),
        ("a", "not_all_in", ["a"], Tri.INDETERMINATE),
        ("ops@acme.example", "domain_in", "acme.example", Tri.INDETERMINATE),
        (None, "eq", "p-1", Tri.INDETERMINATE),
    ],
)
def test_two_attributes_are_compared(actual: object, op: str, expected: object, result: Tri) -> None:
    cond = Condition(attr="args.x", op=op, value_from="facts.y")  # type: ignore[arg-type]
    ctx = {"args": {"x": actual}, "facts": {"y": expected}}
    assert evaluate_condition(cond, ctx) is result


def test_a_missing_attribute_to_compare_with_is_indeterminate() -> None:
    for ctx in ({"args": {"x": 1}, "facts": {}}, {"args": {"x": 1}, "facts": None}, {"args": {"x": 1}}):
        for op in ("eq", "neq", "lte", "gt"):
            cond = Condition(attr="args.x", op=op, value_from="facts.y")  # type: ignore[arg-type]
            assert evaluate_condition(cond, ctx) is Tri.INDETERMINATE


@pytest.mark.parametrize(
    ("first", "second", "op", "limit", "result"),
    [
        (400, 100, "gt", 500, Tri.FALSE),
        (400, 101, "gt", 500, Tri.TRUE),
        (400, 100, "gte", 500, Tri.TRUE),
        (400, 100, "lte", 500, Tri.TRUE),
        (400, 100, "lt", 500, Tri.FALSE),
        (0, 0, "gt", 0, Tri.FALSE),
        (0.5, 0.25, "gt", 0.7, Tri.TRUE),
        # Not two amounts: neither above the limit nor below it. A negative part would hide the other.
        (501, None, "gt", 500, Tri.INDETERMINATE),
        (None, 501, "gt", 500, Tri.INDETERMINATE),
        (501, "100", "gt", 500, Tri.INDETERMINATE),
        ("501", 100, "gt", 500, Tri.INDETERMINATE),
        (501, True, "gt", 500, Tri.INDETERMINATE),
        (501, [100], "gt", 500, Tri.INDETERMINATE),
        (501, -100, "gt", 500, Tri.INDETERMINATE),
        (-100, 501, "gt", 500, Tri.INDETERMINATE),
        (501, float("nan"), "gt", 500, Tri.INDETERMINATE),
    ],
)
def test_the_total_of_two_amounts_is_compared(
    first: object, second: object, op: str, limit: object, result: Tri
) -> None:
    ctx = {"args": {"x": first}, "facts": {"before": second, "limit": limit}}
    for measure in ({"value": limit}, {"value_from": "facts.limit"}):
        cond = Condition.model_validate({"attr": "args.x", "plus": "facts.before", "op": op, **measure})
        assert evaluate_condition(cond, ctx) is result
    assert evaluate_condition(cond, {"args": {"x": first}, "facts": {"limit": limit}}) is Tri.INDETERMINATE


def test_kleene_conjunction() -> None:
    t = Condition(attr="args.amount", op="gt", value=1)
    f = Condition(attr="args.amount", op="lt", value=1)
    i = Condition(attr="args.nope", op="gt", value=1)
    assert evaluate_all([t, t], CTX) is Tri.TRUE
    assert evaluate_all([t, i], CTX) is Tri.INDETERMINATE
    assert evaluate_all([i, f], CTX) is Tri.FALSE
    assert evaluate_all([], CTX) is Tri.TRUE


@pytest.mark.parametrize(
    ("pattern", "value", "expected"),
    [
        ("*", "", True),
        ("crm.*", "crm.get_customer", True),
        ("crm.*", "crm", False),
        ("*.read", "docs.read", True),
        ("a*b*c", "aXbYc", True),
        ("a*b*c", "aXbY", False),
        ("exact", "exact", True),
        ("exact", "Exact", False),
        ("crm:customer/*", "crm:customer/42", True),
    ],
)
def test_glob(pattern: str, value: str, expected: bool) -> None:
    assert glob_match(pattern, value) is expected


def test_glob_is_not_exponential() -> None:
    # The classic catastrophic-backtracking input for naive regex/recursive matchers.
    pattern = "a*" * 30 + "b"
    value = "a" * 5000
    start = time.perf_counter()
    assert glob_match(pattern, value) is False
    assert time.perf_counter() - start < 1.0
