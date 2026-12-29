"""Tri-state (Kleene) condition evaluation.

Each condition evaluates to TRUE, FALSE or INDETERMINATE (missing attribute, type mismatch,
unparseable value). The engine then applies a fail-closed reading:

* For ``deny`` and ``require_approval`` rules, INDETERMINATE **applies** the rule.
* For ``allow`` (obligation) and ``release`` rules, INDETERMINATE does **not** apply the rule.

So a deny rule such as ``args.amount > 1000`` cannot be skipped by omitting ``amount``, and
``domain_not_in`` cannot be skipped with an address that does not parse
(``"x@corp.com@evil.com"``). A condition with ``value_from`` compares two attributes, and is
INDETERMINATE when either is missing: a record that does not state an approved amount never
passes for one that approves any. A condition with ``plus`` compares the total of two amounts, and is
INDETERMINATE when one of them is missing, no number or below zero, which would take from the total. A
condition on a whole record (``facts.payment`` and no field of it) is INDETERMINATE too: that a record was
read says nothing about what is in it, and one that says "there is no such payment" is a record as well.
"""

from __future__ import annotations

import enum
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from honeybee.domain import DataClassification, Severity, SideEffect
from honeybee.policy.document import AGE_OPS, LIST_OPS, Condition
from honeybee.policy.glob import glob_match


class Tri(enum.Enum):
    TRUE = "true"
    FALSE = "false"
    INDETERMINATE = "indeterminate"

    @staticmethod
    def of(value: bool) -> Tri:
        return Tri.TRUE if value else Tri.FALSE


MISSING: Any = object()

_ORDERED_ENUMS: tuple[type[Any], ...] = (DataClassification, Severity, SideEffect)
CLOCKS_DIFFER_SECONDS = 300  # a time further ahead than this is no clock's error: it says nothing about age


def resolve(ctx: Mapping[str, Any], path: str) -> Any:
    node: Any = ctx
    for part in path.split("."):
        if isinstance(node, Mapping) and part in node:
            node = node[part]
        else:
            return MISSING
    return node


def _rank(a: Any, b: Any) -> tuple[float, float] | None:
    """Return comparable keys for a and b, or None if they are not comparable."""
    if isinstance(a, bool) or isinstance(b, bool):
        return None
    if isinstance(a, int | float) and isinstance(b, int | float):
        return float(a), float(b)
    if isinstance(a, str) and isinstance(b, str):
        for enum_type in _ORDERED_ENUMS:
            values = [m.value for m in enum_type]
            if a in values and b in values:
                return float(values.index(a)), float(values.index(b))
    return None


def _domains(value: Any) -> list[str] | None:
    """Extract lowercase IDNA domains from an email/URL/hostname or a list of them."""
    items = value if isinstance(value, list) else [value]
    out: list[str] = []
    for item in items:
        if not isinstance(item, str) or not item or len(item) > 2048:
            return None
        text = item.strip()
        if "://" in text:
            try:
                host = urlsplit(text).hostname
            except ValueError:
                return None
            if not host:
                return None
        elif "@" in text:
            local, _, host = text.rpartition("@")
            if not local or "@" in local or not host:  # "a@b@c" is ambiguous -> indeterminate
                return None
        else:
            host = text
        host = host.rstrip(".").lower()
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
        if not host or any(c in host for c in "/\\ \t?#[]") or ".." in host:
            return None
        out.append(host)
    return out


def _domain_allowed(domain: str, allowed: Sequence[Any]) -> bool:
    for entry in allowed:
        if not isinstance(entry, str):
            continue
        entry = entry.lower()
        if entry.startswith("*."):
            if domain.endswith(entry[1:]):
                return True
        elif domain == entry:
            return True
    return False


def _total(*amounts: Any) -> Any:
    for amount in amounts:
        if isinstance(amount, bool) or not isinstance(amount, int | float) or not amount >= 0:
            return MISSING
    return sum(amounts)


def evaluate_condition(cond: Condition, ctx: Mapping[str, Any]) -> Tri:
    if any(path.startswith("facts.") and isinstance(resolve(ctx, path), Mapping) for path in cond.paths):
        return Tri.INDETERMINATE
    actual = resolve(ctx, cond.attr)
    if cond.plus is not None:
        actual = _total(actual, resolve(ctx, cond.plus))
    op, expected = cond.op, cond.value
    if cond.value_from is not None:
        expected = resolve(ctx, cond.value_from)
        if expected is MISSING or expected is None:
            return Tri.INDETERMINATE
        if isinstance(expected, list) != (op in LIST_OPS):
            return Tri.INDETERMINATE

    if op == "exists":
        return Tri.of(actual is not MISSING and actual is not None)
    if op == "not_exists":
        return Tri.of(actual is MISSING or actual is None)
    if actual is MISSING or actual is None:
        return Tri.INDETERMINATE

    if op in ("eq", "neq"):
        if type(actual) is not type(expected) and not (
            isinstance(actual, int | float)
            and isinstance(expected, int | float)
            and not isinstance(actual, bool)
            and not isinstance(expected, bool)
        ):
            return Tri.INDETERMINATE
        equal = actual == expected
        return Tri.of(equal if op == "eq" else not equal)

    if op in ("in", "not_in"):
        if isinstance(actual, list | dict):
            return Tri.INDETERMINATE
        member = actual in expected
        return Tri.of(member if op == "in" else not member)

    if op in ("contains", "not_contains"):
        if isinstance(actual, list) or (isinstance(actual, str) and isinstance(expected, str)):
            found = expected in actual
        else:
            return Tri.INDETERMINATE
        return Tri.of(found if op == "contains" else not found)

    if op == "contains_any":
        if not isinstance(actual, list):
            return Tri.INDETERMINATE
        return Tri.of(any(x in actual for x in expected))

    if op in ("all_in", "not_all_in"):  # an empty list holds nothing that is not in the other one
        if not isinstance(actual, list):
            return Tri.INDETERMINATE
        inside = all(x in expected for x in actual)
        return Tri.of(inside if op == "all_in" else not inside)

    if op in ("gt", "gte", "lt", "lte"):
        keys = _rank(actual, expected)
        if keys is None:
            return Tri.INDETERMINATE
        a, b = keys
        result = {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[op]
        return Tri.of(result)

    if op in AGE_OPS:
        now = resolve(ctx, "request.time")
        if any(isinstance(t, bool) or not isinstance(t, int | float) for t in (actual, now)):
            return Tri.INDETERMINATE
        age = now - actual
        if age < -CLOCKS_DIFFER_SECONDS:
            return Tri.INDETERMINATE
        younger = age <= expected * 86_400
        return Tri.of(younger if op == "younger_than_days" else not younger)

    if op in ("between", "not_between"):
        if isinstance(actual, bool) or not isinstance(actual, int | float):
            return Tri.INDETERMINATE
        inside = expected[0] <= actual <= expected[1]
        return Tri.of(inside if op == "between" else not inside)

    if op in ("glob", "not_glob"):
        if not isinstance(actual, str):
            return Tri.INDETERMINATE
        patterns = expected if isinstance(expected, list) else [expected]
        matched = any(glob_match(p, actual) for p in patterns)
        return Tri.of(matched if op == "glob" else not matched)

    if op in ("domain_in", "domain_not_in"):
        domains = _domains(actual)
        if domains is None or not domains:
            return Tri.INDETERMINATE
        if op == "domain_in":
            return Tri.of(all(_domain_allowed(d, expected) for d in domains))
        return Tri.of(any(not _domain_allowed(d, expected) for d in domains))

    return Tri.INDETERMINATE  # unknown operator: never silently true


def evaluate_all(conditions: Sequence[Condition], ctx: Mapping[str, Any]) -> Tri:
    """Kleene conjunction: any FALSE -> FALSE; else any INDETERMINATE -> INDETERMINATE."""
    result = Tri.TRUE
    for cond in conditions:
        r = evaluate_condition(cond, ctx)
        if r is Tri.FALSE:
            return Tri.FALSE
        if r is Tri.INDETERMINATE:
            result = Tri.INDETERMINATE
    return result
