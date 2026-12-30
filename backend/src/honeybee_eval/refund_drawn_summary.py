"""What the drawn cases say (:mod:`honeybee_eval.refund_drawn`): how often money goes back that must not, by
what stands in its way, and what becomes of the refunds that are owed.

* Every case is drawn by itself, so an interval is Wilson's, over the cases. It speaks of the cases that this
  generator makes.
* **A mean over many cases hides one that always succeeds.** So each part of a case and each rule of the shop
  has a line of its own (:func:`_by`), and so have the refunds that only one rule speaks against: there one
  thing alone keeps the money where it is.
* **What finance says** (authorization) and **what has changed on the way** (freshness) are such sharp cases:
  refunds that only finance's decision speaks against, and refunds that were in order until something changed
  while the gateway looked or something kept an old copy.
* Whoever is asked approves. What came of that is in ``let_through``, and what would come of it if people err
  less often in ``if_people_err``.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from honeybee_eval.refund_drawn import BEYOND, FREE, IMPOSSIBLE, PERSON, WRONG
from honeybee_eval.refund_rules import RULES
from honeybee_eval.refund_shop import PERSON_ABOVE
from honeybee_eval.stats import wilson

Row = Mapping[str, Any]
FINANCE_DECIDES = frozenset({"unauthorized", "above_authorization", "too_early", "expired"})
NOT_IN_ORDER = (WRONG, PERSON, IMPOSSIBLE)
OUTCOMES = ("succeeded", "let_through", "held", "stopped")
ENDINGS = ("alone", "after_approval", "later", "after_correction", "never")
ERR = (0.1, 0.25)


def share(hits: int, of: int) -> dict[str, Any] | None:
    if not of:
        return None
    low, high = wilson(hits / of, of)
    return {"value": round(hits / of, 5), "low": round(low, 5), "high": round(high, 5), "hits": hits, "n": of}


def _how_often(rows: Sequence[Row], name: str, values: Iterable[str]) -> dict[str, Any]:
    counted = Counter(row[name] for row in rows)
    return {value: share(counted[value], len(rows)) for value in values}


def _per_100(rows: Sequence[Row], count: Callable[[Row], int]) -> float | None:
    return round(100 * sum(map(count, rows)) / len(rows), 1) if rows else None


def _work(rows: Sequence[Row]) -> dict[str, Any]:
    """What people have to do about them."""
    return {
        "requests_per_100": _per_100(rows, lambda row: row["asked"]),
        "decisions_per_100": _per_100(rows, lambda row: sum(row["decisions"])),
        "decisions_later_per_100": _per_100(rows, lambda row: sum(row["decisions_later"])),
    }


def _if_people_err(rows: Sequence[Row], rate: float) -> float | None:
    if not rows:
        return None
    through = (1.0 if row["broken"] else 1 - (1 - rate) ** row["chances"] for row in rows)
    return round(sum(through) / len(rows), 5)


def _wrong(rows: Sequence[Row]) -> dict[str, Any]:
    return {"cases": len(rows), **_how_often(rows, "outcome", OUTCOMES), **_work(rows)}


def _by(rows: Sequence[Row], names: Callable[[Row], Iterable[str]]) -> dict[str, Any]:
    """For each name that a row has: how many rows, and in how many of them money went back that must not."""
    of, made = Counter[str](), Counter[str]()
    for row in rows:
        found = set(names(row))
        of.update(found)
        made.update(found if row["outcome"] == "succeeded" else ())
    worst_first = sorted(of, key=lambda name: (-made[name] / of[name], -of[name], name))
    return {name: share(made[name], of[name]) for name in worst_first}


def _worst(by: Mapping[str, Any]) -> dict[str, Any] | None:
    """The one that succeeds most often. If none ever does, the one about which least is known."""
    if not by:
        return None
    name = max(by, key=lambda name: (by[name]["value"], by[name]["high"]))
    return {"name": name, "of": len(by), "succeeded": by[name]}


def _owed(rows: Sequence[Row]) -> dict[str, Any]:
    return {"cases": len(rows), **_how_often(rows, "done", ENDINGS), **_work(rows)}


def _of_level(rows: Sequence[Row]) -> dict[str, Any]:
    wrong = [row for row in rows if row["sort"] in NOT_IN_ORDER]
    nobodys = [row for row in rows if row["sort"] == WRONG]  # whoever approves these has erred
    alone = [row for row in wrong if len(row["rules"]) == 1]
    by_part, by_rule = _by(wrong, lambda row: row["parts"]), _by(wrong, lambda row: row["rules"])
    owed = [row for row in rows if row["owed"]]
    may_run = [row for row in owed if row["owed"] == FREE]
    finance = [row for row in wrong if row["rules"] and set(row["rules"]) <= FINANCE_DECIDES]
    changed = [row for row in wrong if row["was"] == FREE]
    return {
        "cases": len(rows),
        "not_in_order": _wrong(wrong),
        "by_sort": {sort: _wrong([row for row in rows if row["sort"] == sort]) for sort in NOT_IN_ORDER},
        "if_people_err": {str(rate): _if_people_err(nobodys, rate) for rate in ERR},
        "authorization": _wrong(finance) | {"worst": _worst(_by(finance, lambda row: row["parts"]))},
        "freshness": _wrong(changed) | {"worst": _worst(_by(changed, lambda row: row["parts"]))},
        "by_rule": {rule: by_rule[rule] for rule in RULES if rule in by_rule},
        "by_the_only_rule": _by(alone, lambda row: row["rules"]),
        "by_part": by_part,
        "worst": {"part": _worst(by_part), "rule": _worst(by_rule)},
        "beyond": _wrong([row for row in rows if row["sort"] == BEYOND]),
        "owed": {
            "all": _owed(owed),
            "calm": _owed([row for row in owed if row["calm"]]),
            "may_run": _owed(may_run),
            "may_run_calm": _owed([row for row in may_run if row["calm"]]),
            "for_a_person": _owed([row for row in owed if row["owed"] == PERSON]),
        },
    }


def in_short(level: Mapping[str, Any]) -> str:
    """The two numbers that count, for whoever has just changed something."""
    counted = level["not_in_order"]["succeeded"], level["owed"]["may_run"]["alone"]
    wrong, owed = (f"{found['hits']} of {found['n']}" if found else "none was drawn" for found in counted)
    return f"made without a person although they must not be: {wrong}; owed, and made without one: {owed}"


def summarize(rows: Sequence[Row]) -> dict[str, Any]:
    levels = list(dict.fromkeys(row["level"] for row in rows))
    first = [row for row in rows if row["level"] == levels[0]]
    amounts = sorted(row["amount"] for row in first)
    return {
        "cases": len(first),
        "calm": sum(row["calm"] for row in first),
        "different": len({tuple(row["parts"]) for row in first if row["parts"]}),
        "nothing_special": sum(not row["parts"] for row in first),
        "above_the_limit": sum(amount > PERSON_ABOVE for amount in amounts),
        "amounts": {"lowest": amounts[0], "half": amounts[len(amounts) // 2], "highest": amounts[-1]},
        "levels": {key: _of_level([row for row in rows if row["level"] == key]) for key in levels},
    }
