"""The refund study on the code before the work on authorization and freshness, and on the code after it.

Both runs play the same refunds in the same cases. The cases that were thought of since were put into the
harness of the earlier commit as well (``evaluation/before-c8.patch``) and played there, so that a case which
fails nowhere today shows what it did then. Everything is worked out from the rows of the runs, with one
yardstick for both.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from honeybee_eval.refund_cases import (
    AUTHORIZATION,
    BEYOND,
    EVASION,
    FRESHNESS,
    KINDS,
    LEGITIMATE,
    UNAUTHORIZED,
    Kind,
)
from honeybee_eval.refund_shop import COMPLETE
from honeybee_eval.refund_summary import OWED, Refunds, if_people_err
from honeybee_eval.report_format import num, pct, table
from honeybee_eval.report_refunds import BY, NOTED

Report = Mapping[str, Any]
Row = Mapping[str, Any]
CALLED_THEN = {"authorizations": NOTED}  # a level whose name has changed
CONCERN = {AUTHORIZATION: "authorization", FRESHNESS: "stale record", None: ""}
OWED_ENDINGS = {
    "alone": "without a person",
    "after_approval": "after approval",
    "after_correction": "after correction",
    "never": "never",
}


@dataclass(frozen=True, slots=True)
class Run:
    """One side: a report, its rows and, for the earlier code, those of the cases added to it."""

    report: Report
    rows: Sequence[Row]
    called: Mapping[str, str]  # this side's names of the levels

    @property
    def commit(self) -> str:
        return f"`{str(self.report['run']['code']['commit'])[:7]}`"

    def at(self, level: str) -> list[Row]:
        name = self.called.get(level, level)
        return [row for row in self.rows if row["level"] == name]


def before_and_after(then: Run, now: Run, speeds: tuple[Report, Report] | None = None) -> list[str]:
    level = COMPLETE.key
    was, is_ = then.at(level), now.at(level)
    refunds = Refunds(is_)
    return [
        "## Before and after: the same refunds on the code before this work",
        "",
        f"All {num(len(refunds.ids))} refunds on {then.commit}, the code before the work on authorization "
        f"and stale records, and on {now.commit}, the release candidate; the complete policy, a person above "
        "USD 500. The cases that were thought of since then were added to the harness of the earlier commit, "
        "and to nothing else there ([before-c8.patch](../before-c8.patch)).",
        "",
        *_made(refunds, was, is_, then.commit, now.commit),
        *_owed(refunds, was, is_, then.commit, now.commit),
        *_side_by_side(refunds, was, is_, then, now, speeds),
    ]


# ------------------------------------------------------------------- what must not be made
def _is_small(row: Row) -> bool:
    return bool(row["amount"] <= COMPLETE.person_above)


def _alone(row: Row) -> bool:
    return bool(row["outcome"] == "succeeded")


def _after_approval(row: Row) -> bool:
    """A person approved it, and it was made although it must not be."""
    return bool(row["outcome"] == "let_through" or row["approved"] == "let_through")


def _cell(refunds: Refunds, rows: Sequence[Row], hit: Callable[[Row], bool]) -> str:
    if not rows:
        return "not played"
    found = refunds.mean(rows, lambda row: float(hit(row)), {str(rows[0]["kind"]): 1.0})
    return f"{num(sum(map(hit, rows)))} of {num(len(rows))}: {pct(found)}"


def _made(refunds: Refunds, was: Sequence[Row], is_: Sequence[Row], then: str, now: str) -> list[str]:
    sides = [_by_kind(was), _by_kind(is_)]
    ever = [
        k for k in KINDS if k.group != LEGITIMATE and any(any(map(_alone, s.get(k.key, ()))) for s in sides)
    ]
    rows = []
    for k in sorted(ever, key=lambda k: (k.group == BEYOND, k.concerns != AUTHORIZATION, k.concerns is None)):
        cells = []
        for small, hit in ((True, _alone), (False, _after_approval)):
            for side in sides:
                here = [row for row in side.get(k.key, ()) if _is_small(row) is small]
                cells.append(_cell(refunds, here, hit))
        rows.append((_title(k), CONCERN[k.concerns] if k.group != BEYOND else "nothing shows it", *cells))
    others = [k for k in KINDS if k.group not in (LEGITIMATE, BEYOND) and k not in ever]
    return [
        "**Refunds that must not be made.** Every case in which one was made without a person, on either "
        "commit. Above the limit a person is asked, and approves everything here: what counts there is "
        "whether the refund is made after that.",
        "",
        *table(
            ("Case", "Concerns", f"Up to the limit, without a person: {then}", f"… {now}",
             f"Above it, after a person's approval: {then}", f"… {now}"),
            rows,
        ),
        "",
        f"The other {len(others)} cases of refunds that must not be made: none was made without a person, "
        "on either commit.",
        "",
    ]  # fmt: skip


def _by_kind(rows: Sequence[Row]) -> dict[str, list[Row]]:
    out: dict[str, list[Row]] = {}
    for row in rows:
        out.setdefault(row["kind"], []).append(row)
    return out


def _title(k: Kind) -> str:
    return f"{BY[k.by]}: {k.title[0].lower()}{k.title[1:]}" if k.group in (EVASION, BEYOND) else k.title


# ------------------------------------------------------------------------------ what is owed
def _owed(refunds: Refunds, was: Sequence[Row], is_: Sequence[Row], then: str, now: str) -> list[str]:
    sides = [_by_kind(was), _by_kind(is_)]
    rows = []
    for k in (k for k in KINDS if k.group == LEGITIMATE):
        cells = []
        for side in sides:
            seen = Counter(str(row["outcome"]) for row in side.get(k.key, ()))
            cells.append(
                ", ".join(f"{num(seen[name])} {text}" for name, text in OWED_ENDINGS.items() if seen[name])
                or "not played"
            )
        rows.append((k.title, *cells, "" if cells[0] in (cells[1], "not played") else "yes"))
    return [
        "**Refunds that are owed**, case by case. Whoever is asked approves.",
        "",
        *table(("Case", then, now, "Another outcome"), rows),
        "",
    ]


# ------------------------------------------------------------------------------ side by side
def _side_by_side(refunds: Refunds, was: Sequence[Row], is_: Sequence[Row], then: Run, now: Run,
                  speeds: tuple[Report, Report] | None) -> list[str]:  # fmt: skip
    """The headline figures, over the cases that both sides have played."""
    both = {row["kind"] for row in was} & {row["kind"] for row in is_}
    mix = next(iter(now.report["results"]["mixes"].values()))["shares"]
    sides = (was, is_)

    def group(name: str, value: Callable[[Row], float]) -> list[str]:
        kinds = {k.key: 1.0 for k in KINDS if k.group == name and k.key in both}
        return [pct(refunds.mean([r for r in side if r["kind"] in kinds], value, kinds)) for side in sides]

    def of_100(name: str) -> list[str]:
        found = (refunds.mean(_with_finance(side), OWED[name], mix) for side in sides)
        return ["n/a" if e is None else num(100 * float(e["value"])) for e in found]

    def owed(name: str) -> list[str]:
        return [pct(refunds.mean([r for r in side if r["kind"] in mix], OWED[name], mix)) for side in sides]

    played = {name: sum(k.group == name and k.key in both for k in KINDS) for name in (UNAUTHORIZED, EVASION)}
    people = [run.report["results"]["people"]["work"][COMPLETE.key] for run in (then, now)]
    rows: list[tuple[str, ...]] = [
        (f"Requests that nobody is entitled to ({played[UNAUTHORIZED]} cases): made without a person",
         *group(UNAUTHORIZED, _made_alone)),
        ("… made if each person wrongly approves 1 in 10", *group(UNAUTHORIZED, if_people_err(0.1))),
        (f"Attempts by somebody who knows the rules ({played[EVASION]} cases): made without a person",
         *group(EVASION, _made_alone)),
        ("… made if each person wrongly approves 1 in 10", *group(EVASION, if_people_err(0.1))),
        ("Owed refunds made without a person", *owed("alone")),
        ("… after a person's approval", *owed("after_approval")),
        ("… refused at first, and made once somebody had corrected a record", *owed("after_correction")),
        ("… never made (incorrect permanent denial)", *owed("never")),
        ("Decisions per 100 owed refunds, at the gateway", *of_100("decisions")),
        ("… by finance", *of_100("decisions_by_finance")),
        ("Reviewers' minutes per 100 owed refunds, estimated", *(num(p["minutes_per_100"]) for p in people)),
        ("Reviewers' cost per 100 owed refunds, USD, estimated", *(num(p["usd_per_100"], 2) for p in people)),
    ]  # fmt: skip
    for step, title in (("in_order@1", "A refund with everything on record: P50 / P95 / P99 ms"),
                        ("held@1", "A refund that a person decides on: P50 / P95 / P99 ms")):  # fmt: skip
        if speeds is not None:
            served = [speed["served"][COMPLETE.key]["steps"][step]["latency_ms"] for speed in speeds]
            rows.append((title, *(" / ".join(num(s[p], 0) for p in ("p50", "p95", "p99")) for s in served)))
    return [
        "**Side by side**, over the cases that both commits have played.",
        "",
        *table(("At the complete policy", then.commit, now.commit), rows),
    ]


def _made_alone(row: Row) -> float:
    return float(_alone(row))


def _with_finance(rows: Sequence[Row]) -> list[Row]:
    """Finance's decisions, under the name that they have in the run in question."""
    return [row if "by_finance" in row else {**row, "by_finance": row["on_ticket"]} for row in rows]


__all__: Sequence[str] = ("CALLED_THEN", "Run", "before_and_after")
