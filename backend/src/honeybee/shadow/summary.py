"""The report on a file, for a person and for a program. It holds no name from the file (ADR-0028)."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

from honeybee.canonical import canonical_json
from honeybee.integrations.refunds import REFUNDS
from honeybee.records import Kind
from honeybee.shadow.lines import BY_NAME, COLUMNS, Limits, Line, Reviews, Writing
from honeybee.shadow.verdicts import (
    EARLIER_REFUNDS,
    PERSON,
    REFUSED,
    RUNS,
    UNSAID,
    VERDICTS,
    Judged,
    Result,
    explain,
)

FORMAT = 1  # of the report
MAX_PROBLEMS = 50  # that a report lists one by one
MAX_TO_LOOK_AT = 500
CAVEATS = (
    "Nothing was asked, sent or executed. This is what your own rules make of what your export says.",
    "What it says about an authorization was taken as if your finance's own system had signed it. Nobody "
    "has checked who wrote it. In operation only a signed statement counts, and until your finance's system "
    "gives one, a person decides on every refund.",
    "The records are as your export has them. In operation the gateway reads each one itself, right before "
    "the decision and again before anything is sent.",
    "It shows the refunds that reached your books. What an agent would have asked for beside them, nobody "
    "can say.",
    "Limits on how often an agent may call, and what is looked for in the text of requests, are not in it.",
    "Whether a refund was right, only you can say.",
)


# ------------------------------------------------------------------------------------------ the report
def _sum(lines: Iterable[Line], usual: str) -> dict[str, Any]:
    """How many, and how much of each currency. Amounts of different currencies are never added up."""
    count, amounts = 0, Counter[str]()
    for line in lines:
        count += 1
        amounts[line.currency or usual] += line.amount
    return {"lines": count, "amounts": dict(sorted(amounts.items()))}


def report(result: Result) -> dict[str, Any]:
    """What came out, for a person and for a program. It holds no name from the file."""
    usual, judged = result.study.limits.currency, result.judged
    lines = [one.line for one in judged]
    by_people = [line for line in lines if line.by_a_person]
    last = len(result.stages) - 1
    refused = [j for j in judged if j.line.outcome == "made" and j.verdicts[last].verdict == REFUSED]
    let_through = [j for j in judged if j.line.outcome == "refused" and j.verdicts[last].verdict == RUNS]
    days = [_day(line) for line in lines]
    left_out = Counter((p.column, p.why) for p in result.problems)
    return {
        "format": FORMAT,
        "name": result.study.name,
        "input": {
            "lines": len(judged) + len(result.problems),
            "read": len(judged),
            "left_out": len(result.problems),
            "problems": [asdict(p) for p in result.problems[:MAX_PROBLEMS]],
            "problems_by_kind": [{"column": c, "why": w, "lines": n} for (c, w), n in left_out.most_common()],
            "from": min(days, default=None),
            "until": max(days, default=None),
            "columns": list(result.columns),
            "for_all": dict(result.study.writing.for_all),
            "day_only": sum(line.day_only for line in lines),
            "sha256": input_digest(result),
        },
        "tool": result.stages[last].bench.tool.name,
        "limits": result.study.limits.model_dump(mode="json"),
        "decimals": result.study.writing.decimals,
        "at_the_time": {
            **{
                outcome: _sum((line for line in lines if line.outcome == outcome), usual)
                for outcome in BY_NAME["outcome"].words
            },
            "by_a_person": _sum(by_people, usual),
            "by_nobody": _sum((line for line in lines if line.by_a_person is False), usual),
            "not_stated": _sum((line for line in lines if line.by_a_person is None), usual),
        },
        "stages": [_stage(result, n) for n in range(len(result.stages))],
        "reviews": _reviews(result),
        "to_look_at": {
            "refused_though_made": _listed(refused, last, usual),
            "runs_though_refused": _listed(let_through, last, usual),
        },
        "caveats": list(CAVEATS),
        "results_sha256": digest(result),
    }


def _day(line: Line) -> str:
    return datetime.fromtimestamp(line.at, UTC).date().isoformat()


def _stage(result: Result, n: int) -> dict[str, Any]:
    stage, usual = result.stages[n], result.study.limits.currency
    of: dict[str, list[Line]] = {verdict: [] for verdict in VERDICTS}
    for one in result.judged:
        of[one.verdicts[n].verdict].append(one.line)
    why: dict[str, list[Line]] = defaultdict(list)
    lacks: dict[str, list[Line]] = defaultdict(list)
    for one in result.judged:
        for code in one.verdicts[n].why:
            why[code].append(one.line)
        for column in one.verdicts[n].lacks:
            lacks[column].append(one.line)
    outcomes = BY_NAME["outcome"].words
    return {
        "id": stage.id,
        "title": stage.title,
        "records": sorted(kind.value for kind in stage.kinds),
        "rules_sha256": stage.rules_sha256,
        "verdicts": {verdict: _sum(lines, usual) for verdict, lines in of.items()},
        "compared": {
            outcome: {v: sum(line.outcome == outcome for line in lines) for v, lines in of.items()}
            for outcome in outcomes
        },
        "why": [
            {"code": code, "text": explain(code), **_sum(lines, usual)}
            for code, lines in sorted(why.items(), key=lambda item: (-len(item[1]), item[0]))
        ],
        "lacks": [
            {"column": name, "text": _about(name), **_sum(lines, usual)}
            for name, lines in sorted(lacks.items(), key=lambda item: (-len(item[1]), item[0]))
        ],
    }


_WHOLE = {
    EARLIER_REFUNDS: "The payment's earlier refunds, each as a line with its date",
    "ticket": "Anything about the customer's request",
    "authorization": "Anything about who authorized it",
    "customer": "Anything from your customer records",
}


def _about(name: str) -> str:
    return _WHOLE.get(name) or BY_NAME[name].about


def _reviews(result: Result) -> dict[str, Any]:
    """How often people had to look, and would have to. A range where the file does not say enough."""
    given = result.study.reviews
    lines = [one.line for one in result.judged]
    timed = [line.minutes for line in lines if line.minutes is not None]
    each = given.minutes if given.minutes is not None else sum(timed) / len(timed) if timed else None

    def costs(looks: int, minutes: float | None = None) -> dict[str, Any]:
        spent = looks * each if minutes is None and each is not None else minutes
        cost = spent / 60 * given.cost_per_hour if spent is not None and given.cost_per_hour else None
        return {
            "looks": looks,
            "minutes": None if spent is None else round(spent, 1),
            "cost": None if cost is None else round(cost, 2),
        }

    looked = [line for line in lines if line.by_a_person]
    if each is None:
        then = costs(len(looked))
    else:
        then = costs(len(looked), sum(each if line.minutes is None else line.minutes for line in looked))
    after = []
    for n, stage in enumerate(result.stages):
        found = [one.verdicts[n] for one in result.judged]
        least = sum(v.people for v in found if v.verdict == PERSON)
        most = least + sum(v.people for v in found if v.verdict == UNSAID)
        after.append({"stage": stage.id, "least": costs(least), "most": costs(most)})
    return {
        "minutes_each": each,
        "minutes_from": "your settings" if given.minutes is not None else "your export" if timed else None,
        "cost_per_hour": given.cost_per_hour,
        "currency": result.study.limits.currency,
        "at_the_time": then,
        "not_stated": sum(line.by_a_person is None for line in lines),
        "stages": after,
    }


def _listed(found: Sequence[Judged], n: int, usual: str) -> dict[str, Any]:
    """Lines to look up in one's own file, the largest first."""
    first = sorted(found, key=lambda one: (-one.line.amount, one.line.number))[:MAX_TO_LOOK_AT]
    return {
        **_sum((one.line for one in found), usual),
        "listed": [
            {
                "line": one.line.number,
                "day": _day(one.line),
                "amount": one.line.amount,
                "currency": one.line.currency or usual,
                "why": list(one.verdicts[n].why),
            }
            for one in first
        ],
    }


def line_views(result: Result) -> list[dict[str, Any]]:
    """Each line as it is kept and exported: its number, and nothing by which the file names anybody."""
    usual = result.study.limits.currency
    return [
        {
            "line": one.line.number,
            "day": _day(one.line),
            "amount": one.line.amount,
            "currency": one.line.currency or usual,
            "outcome": one.line.outcome,
            "by_a_person": one.line.by_a_person,
            "verdicts": {
                stage.id: {"verdict": v.verdict, "why": list(v.why), "lacks": list(v.lacks)}
                for stage, v in zip(result.stages, one.verdicts, strict=True)
            },
        }
        for one in result.judged
    ]


def input_digest(result: Result) -> str:
    """Of the lines as they were read. Whoever has the file can show that it is the one. A name counts by the
    place where the file has it first, so the digest is the same whether names were replaced before or not."""
    places: dict[tuple[str, Any], int] = {}
    said = []
    for line in (one.line for one in result.judged):
        cells: dict[str, Any] = {}
        for column in COLUMNS:
            kind, _, what = column.name.partition(".")
            value = line.says.get(Kind(kind), {}).get(what) if what else getattr(line, kind)
            if column.names is not None and value is not None:
                value = places.setdefault((column.names, value), len(places))
            if value is not None:
                cells[column.name] = value
        said.append({"line": line.number, **cells})
    return hashlib.sha256(canonical_json(said).encode()).hexdigest()


def digest(result: Result) -> str:
    """Of every verdict. The same file, settings and policy give the same one, here and on another machine."""
    settled = {
        "lines": line_views(result),
        "rules": [stage.rules_sha256 for stage in result.stages],
    }
    return hashlib.sha256(canonical_json(settled).encode()).hexdigest()


def catalogue() -> dict[str, Any]:
    """What an export can say, and what a person has to state with it."""
    return {
        "columns": [asdict(column) for column in COLUMNS],
        "limits": Limits.model_json_schema(),
        "writing": Writing.model_json_schema(),
        "reviews": Reviews.model_json_schema(),
        "stages": [
            {
                "id": point.id,
                "title": point.title,
                "description": point.description,
                "records": sorted(point.sources),
            }
            for point in REFUNDS.starting_points
        ],
    }
