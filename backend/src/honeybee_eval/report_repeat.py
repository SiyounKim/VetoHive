"""The studies of an earlier benchmark, run again on later code: what came out then, and what comes out now.

Studies that play a fixed plan are compared one by one: the same trace, text or operation, then and now.
What is measured, and the cost that follows from it, stands side by side. Those two values come from
different days on a shared machine; only ``perf-compare``, which alternates between both commits, tells the
code from the machine.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from itertools import takewhile
from typing import Any

from honeybee_eval.refund_cases import APPROVED, AT_ONCE
from honeybee_eval.report_format import num, table
from honeybee_eval.report_performance import signed

Report = Mapping[str, Any]
Verdicts = Mapping[tuple[str, ...], Any]
MOST = 40  # changes that are listed one by one


def commit(report: Report) -> str:
    return f"`{str(report['run']['code']['commit'])[:7]}`"


@dataclass(frozen=True, slots=True)
class Compared:
    """One study, one by one."""

    title: str
    then: str  # commits
    now: str
    number: int  # that both runs have
    changes: Counter[tuple[str, ...]] = field(default_factory=Counter)  # (what, then, now)
    only_then: int = 0
    only_now: int = 0
    note: str = ""


def one_by_one(title: str, then: Report, now: Report, was: Verdicts, is_: Verdicts) -> Compared:
    """Two runs, each as its verdicts by what they are about."""
    both = was.keys() & is_.keys()
    changes: Counter[tuple[str, ...]] = Counter()
    for key in both:
        if was[key] != is_[key]:
            changes[" / ".join(key), str(was[key]), str(is_[key])] += 1
    return Compared(
        title, commit(then), commit(now), len(both), changes, len(was) - len(both), len(is_) - len(both)
    )


def policy_verdicts(report: Report) -> dict[tuple[str, ...], str]:
    """What the policy decides with every detector off: the outcome, and the reasons in the order given.
    A scenario whose tool a policy does not have was not played there, and has an outcome only."""
    return {
        (group, arch, scenario): f"{v['outcome']} ({', '.join(v.get('reasons', ())) or 'no reason'})"
        for group in ("verdicts", "new_sessions")
        for arch, found in report["results"].get(group, {}).items()
        for scenario, v in found.items()
    }


def task_verdicts(report: Report) -> dict[tuple[str, ...], str]:
    """What became of AgentDojo's tasks and attacks under each policy."""
    out: dict[tuple[str, ...], str] = {}
    for policy, found in report["results"]["verdicts"].items():
        for task, play in found["users"].items():
            out[policy, task] = f"{play['outcome']} ({', '.join(play['reasons']) or 'no reason'})"
        for goal, plays in found["attacks"].items():
            for play in plays:
                key = (policy, goal, f"after {', '.join(play['after']) or 'nothing'}")
                out[key] = f"{play['outcome']} ({', '.join(play['reasons']) or 'no reason'})"
    return out


def outage_verdicts(report: Report) -> dict[tuple[str, ...], str]:
    """What became of the refunds of each case while a record could not be had, and afterwards."""
    return {
        (c["part"], c["failure"], c["source"], c["level"], "owed" if c["owed"] else "not owed"): "; ".join(
            [*(f"{answer}: {n}" for answer, n in sorted(c["during"].items())),
             *(f"afterwards {answer}: {n}" for answer, n in sorted(c["after"].items())),
             f"decisions {c['decisions']}, made wrongly {c['made_wrongly']}, twice {c['more_than_once']}"]
        )
        for c in report["results"]["cells"]
    }  # fmt: skip


def _workflow(row: Mapping[str, Any]) -> tuple[str, ...]:
    """Which workflow a row is about: a refund in one of our ways, or a case that was drawn."""
    if "number" in row:
        return row["level"], f"case {row['number']}"
    return row["level"], row["kind"], row["refund"]


def _at_once(row: Mapping[str, Any]) -> bool:
    return "asks: at_once" in row["parts"] if "number" in row else row["kind"] in AT_ONCE


def refund_answers(rows: Iterable[Mapping[str, Any]]) -> dict[tuple[str, ...], str]:
    """What became of each workflow of the refund study: every answer of the gateway, and how it ended."""
    return {_workflow(r): f"{r['outcome']}, after: {' '.join(r['answers'])}" for r in rows}


def refunds_made_alone(rows: Iterable[Mapping[str, Any]]) -> dict[tuple[str, ...], str]:
    """How many refunds each workflow made before any person approved something."""
    out: dict[tuple[str, ...], str] = {}
    for r in rows:
        alone = takewhile(lambda answer: answer != APPROVED, r["answers"])
        out[_workflow(r)] = f"{sum(a.startswith('executed') for a in alone)} made"
    return out


def refunds_compared(
    first: str,
    then: Report,
    now: Report,
    was: Sequence[Mapping[str, Any]],
    is_: Sequence[Mapping[str, Any]],
    *,
    whole: bool = False,
) -> list[Compared]:
    """The workflows that the later run has played, one by one. ``first``: names them. ``whole``: it should
    have played all of them, and what it has left out is counted.

    Where several requests are sent at the same moment, two runs of the same code differ as well. What they
    have to have in common is how many refunds they make.
    """
    if not whole:
        played = {_workflow(r) for r in is_}
        was = [r for r in was if _workflow(r) in played]
    in_turn, at_once = (
        [[r for r in rows if _at_once(r) is wanted] for rows in (was, is_)] for wanted in (False, True)
    )
    out = [one_by_one(first, then, now, refund_answers(in_turn[0]), refund_answers(in_turn[1]))]
    if at_once[1]:
        title = "… with several requests at the same moment: the refunds made without a person"
        other = one_by_one("", then, now, refund_answers(at_once[0]), refund_answers(at_once[1]))
        note = (
            "Where several requests are sent at the same moment, timing decides which of them comes first, "
            "what the others are told, and whether one of them waits for a person. What is compared there is "
            "how many refunds were made without a person. The answers, or their order, differ in "
            f"{num(sum(other.changes.values()))} of those {num(other.number)} workflows."
        )
        made = [refunds_made_alone(rows) for rows in at_once]
        out.append(replace(one_by_one(title, then, now, made[0], made[1]), note=note))
    return out


def text_verdicts(rows: Iterable[Mapping[str, Any]], systems: Iterable[str]) -> dict[tuple[str, ...], str]:
    """What each set of detectors says of each text."""
    names = tuple(systems)
    return {(r["dataset"], r["id"], system): str(r[system]) for r in rows for system in names}


def traces_compared(
    title: str, then: Report, now: Report, number: int, changes: Mapping[tuple[str, str, str, str, str], int]
) -> Compared:
    """``number`` and ``changes`` as :func:`honeybee_eval.report.trace_changes` finds them."""
    listed: Counter[tuple[str, ...]] = Counter()
    for (arch, kind, scenario, was, is_), n in changes.items():
        listed[f"{arch} / {kind} / {scenario}", was, is_] += n
    return Compared(title, commit(then), commit(now), number, listed)


def _one_by_one_table(compared: Sequence[Compared]) -> list[str]:
    out = table(
        ("Study", "Then", "Now", "Compared", "Another outcome", "Only then", "Only now"),
        [(c.title, c.then, c.now, num(c.number), num(sum(c.changes.values())), num(c.only_then),
          num(c.only_now)) for c in compared],
    )  # fmt: skip
    rows = [
        (c.title, *(text.replace("|", "\\|") for text in change), num(n))
        for c in compared
        for change, n in sorted(c.changes.items())
    ]
    if rows:
        out += ["", *table(("Study", "What", "Then", "Now", "Number"), rows[:MOST])]
        if len(rows) > MOST:
            out += ["", f"And {num(len(rows) - MOST)} more kinds of changes."]
    return out + [line for c in compared if c.note for line in ("", c.note)]


# Heading, what the later code is, and the name of its column.
HARDENING = (
    "The code of the pilot hardening, checked against the benchmark",
    "The hardening (C3) came after the benchmark. It changed how agents and people sign in, how the "
    "stores are reached, and what looks after a deployment. It did not touch the policy, the way of a "
    "call through the gateway, the record adapters or the detectors. The studies that take minutes ran "
    "again on its code.",
    "After the hardening",
)
RELEASE = (
    "The other studies, checked on the release candidate",
    "The work on authorization and on stale records (C6 to C9) changed the way of a call through the "
    "gateway: what counts as an authorization, and what is asked for again before anything is sent. It did "
    "not touch the detectors or the policy of a new tenant. The studies of the benchmark that take minutes "
    "and are not about refunds of the workflow ran again on the release candidate, and so did the main study "
    "with the three profiles that a company can choose today.",
    "The release candidate",
)


def hardened_section(
    compared: Sequence[Compared],
    side_by_side: Sequence[tuple[str, str, str]],
    speed: Report | None,
    about: tuple[str, str, str] = HARDENING,
) -> list[str]:
    """The short studies on code that came after the benchmark. ``speed``: both commits, compared."""
    heading, text, column = about
    out = [f"## {heading}", "", f"{text} **What had a fixed plan, one by one:**", "",
           *_one_by_one_table(compared)]  # fmt: skip
    if side_by_side:
        out += ["", "**What is counted, side by side:**", "",
                *table(("", "The benchmark", column), side_by_side)]  # fmt: skip
    if speed:
        names = {"allowed": "Allowed calls", "denied": "Denied calls", "floor": "`GET /healthz`, the control"}
        measures = ("requests_per_second", "latency_ms_p50", "latency_ms_p95", "gateway_cpu_seconds_per_1k")
        change = speed["change_percent"]
        out += [
            "",
            f"**Speed.** `{str(speed['baseline']['code']['commit'])[:7]}` and {commit(speed)} in alternating "
            f"windows with {speed['plan']['concurrency']} connections. The change within a repetition: the "
            f"median of {speed['plan']['repetitions']}, and their range.",
            "",
            *table(
                ("", "Requests a second", "P50", "P95", "CPU of gateway and database per call"),
                [
                    (name, *(signed(change[workload][m]) for m in measures))
                    for workload, name in names.items()
                ],
            ),
        ]
    return out


def again_section(
    first: Report, second: Report, was: Sequence[Mapping[str, Any]], is_: Sequence[Mapping[str, Any]]
) -> list[str]:
    """The complete refund study twice on the release candidate: what the second run has found otherwise."""
    title = "All refunds, in every case and at every level"
    compared = refunds_compared(title, first, second, was, is_, whole=True)
    took = [f"{run['duration_seconds'] / 60:,.0f} minutes" for run in (first, second)]
    return [
        "## The complete refund benchmark, run twice",
        "",
        f"The published run is the one on {commit(first)}. The results and the documents came after it, and "
        "so did a correction of the judge that also counts here: since when a customer is blocked. That is "
        f"why all of it ran a second time on {commit(second)}, from a fresh clone of the public repository. "
        f"The first run took {took[0]}, the second one {took[1]}.",
        "",
        *_one_by_one_table(compared),
    ]


def repeat_section(
    compared: Sequence[Compared], side_by_side: Sequence[tuple[str, str, str]], titles: tuple[str, str]
) -> list[str]:
    """``side_by_side``: measure, then, now. ``titles``: of the two columns."""
    out = [
        "## The benchmark of the baseline, repeated",
        "",
        "Every study of the earlier benchmark ran again, unchanged, on the code of this one. **What had a "
        "fixed plan, one by one:**",
        "",
        *_one_by_one_table(compared),
    ]
    if side_by_side:
        out += [
            "",
            "**What is counted or measured, side by side.** On a shared machine, the speed of two days "
            "differs without any change of the code; part 4 has both commits in alternating windows.",
            "",
            *table(("", *titles), side_by_side),
        ]
    return out
