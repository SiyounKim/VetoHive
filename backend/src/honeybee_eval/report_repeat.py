"""The studies of an earlier benchmark, run again on later code: what came out then, and what comes out now.

Studies that play a fixed plan are compared one by one: the same trace, text or operation, then and now.
What is measured, and the cost that follows from it, stands side by side. Those two values come from
different days on a shared machine; only ``perf-compare``, which alternates between both commits, tells the
code from the machine.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from honeybee_eval.report_format import num, table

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
        *table(
            ("Study", "Then", "Now", "Compared", "Another outcome", "Only then", "Only now"),
            [(c.title, c.then, c.now, num(c.number), num(sum(c.changes.values())), num(c.only_then),
              num(c.only_now)) for c in compared],
        ),
    ]  # fmt: skip
    rows = [(c.title, *change, num(n)) for c in compared for change, n in sorted(c.changes.items())]
    if rows:
        out += ["", *table(("Study", "What", "Then", "Now", "Number"), rows[:MOST])]
        if len(rows) > MOST:
            out += ["", f"And {num(len(rows) - MOST)} more kinds of changes."]
    if side_by_side:
        out += [
            "",
            "**What is counted or measured, side by side.** On a shared machine, the speed of two days "
            "differs without any change of the code; part 4 has both commits in alternating windows.",
            "",
            *table(("", *titles), side_by_side),
        ]
    return out
