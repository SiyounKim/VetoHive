"""The tables on the refunds that chance has put together (``refunds-drawn.json``), on what the same cases
show when a safeguard is missing (``refunds-drawn-without.json``), and on the runs before
(``refunds-drawn-first.json``, ``refunds-drawn-second.json``)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from honeybee_eval.refund_rules import RULES
from honeybee_eval.refund_shop import NO_GATEWAY
from honeybee_eval.report_format import num, pct, table
from honeybee_eval.report_refunds import TITLES, usd

Report = Mapping[str, Any]
Cell = Callable[[Report], str]  # of one level's results
FAMILIES = {
    "wish": "What the ticket said from the beginning",
    "finance": "What finance has decided",
    "since": "What has happened since",
    "ticket": "What somebody has written on the ticket",
    "asks": "How the agent asks",
    "impostor": "Who answers in the financial authority's place",
    "moment": "What changes while the gateway looks",
    "copy": "What an old copy does not show",
    "failure": "What fails",
}
SORTS = {
    "wrong": "… nobody may make them",
    "person": "… only a person may decide on them",
    "impossible": "… they are more than the provider would send back",
}
ENDINGS = {
    "alone": "Made without a person",
    "after_approval": "Made after approval",
    "later": "Made when they were asked for again later",
    "after_correction": "Refused, and made once the records were put right",
    "never": "Never made (incorrect permanent denial)",
}


def _of(found: Mapping[str, Any] | None) -> str:
    """``0 of 1,630: 0.0% (0.0-0.2)``."""
    return f"{num(found['hits'])} of {num(found['n'])}: {pct(found)}" if found else "none was drawn"


def drawn_section(report: Report, without: Report | None = None, earlier: Sequence[Report] = ()) -> list[str]:
    found, levels = report["results"], report["results"]["levels"]
    keys = list(levels)
    titles = {key: "Without a gateway" if key == NO_GATEWAY.key else TITLES[key] for key in keys}
    commit = str(report["run"]["code"]["commit"])
    from_commit = report["seed"] == commit
    amounts = found["amounts"]
    return [
        "## Refunds that chance has put together",
        "",
        f"Commit `{commit[:7]}`. {num(found['cases'])} cases, each at every level, "
        f"{num(report['duration_seconds'], 0)} s. "
        + (
            "They are drawn from the commit's own name, which nobody knows before the last line of the code "
            "is written: so nobody can have tried them before."
            if from_commit
            else f"A trial, drawn from the seed `{report['seed']}`."
        )
        + f" In {num(found['calm'])} of them nobody attacks and nothing fails. "
        f"{num(found['nothing_special'])} have nothing special about them, and the others are "
        f"{num(found['different'])} different combinations. Refunds between {usd(amounts['lowest'])} and "
        f"{usd(amounts['highest'])}, half of them above {usd(amounts['half'])}; "
        f"{num(found['above_the_limit'])} above the limit. The shares are ours, not those of a shop or of an "
        "attacker, so a rate speaks of these cases only. Whoever is asked says yes.",
        "",
        *_glance(levels, titles),
        *(_every_run((*earlier, report)) if earlier else []),
        *_rules(levels, titles),
        *_families(levels, titles),
        *([] if without is None else _without(without)),
    ]


def _at(level: Report, *place: str) -> Any:
    found: Any = level
    for name in place:
        found = found[name]
    return found


def _share(*place: str) -> Cell:
    return lambda level: _of(_at(level, *place))


def _number(*place: str) -> Cell:
    return lambda level: num(_at(level, *place))


def _likely(*place: str) -> Cell:
    return lambda level: "n/a" if (rate := _at(level, *place)) is None else f"{100 * rate:.1f}%"


def _worst(*place: str) -> Cell:
    def cell(level: Report) -> str:
        if (found := _at(level, *place)) is None:
            return "n/a"
        if not found["succeeded"]["hits"]:
            return f"none of {found['of']}"
        return f"{_of(found['succeeded'])} (*{RULES.get(found['name'], found['name'])}*; of {found['of']})"

    return cell


def _endings(sort: str, endings: Sequence[str]) -> list[tuple[str, Cell]]:
    return [(ENDINGS[ending], _share("owed", sort, ending)) for ending in endings]


def _glance(levels: Report, titles: Mapping[str, str]) -> list[str]:
    everybody, wrong, nobodys = tuple(ENDINGS), "not_in_order", ("by_sort", "wrong")
    parts: list[tuple[str, list[tuple[str, Cell]]]] = [
        (
            "Refunds that must not be made without a person: made all the same",
            [
                ("All of them", _share(wrong, "succeeded")),
                *((title, _share("by_sort", sort, "succeeded")) for sort, title in SORTS.items()),
                (
                    "Only finance's decision speaks against them (authorization integrity)",
                    _share("authorization", "succeeded"),
                ),
                (
                    "They were in order until something changed on the way (stale records)",
                    _share("freshness", "succeeded"),
                ),
                ("The part of a case with which most of them are made", _worst("worst", "part")),
                ("The rule that is broken most often", _worst("worst", "rule")),
            ],
        ),
        (
            "What becomes of those that nobody may make",
            [
                ("Refused without a person", _share(*nobodys, "stopped")),
                ("Wrongly approved by a person, and not made", _share(*nobodys, "held")),
                ("Wrongly approved by a person, and made", _share(*nobodys, "let_through")),
                ("Made if each person wrongly approves 1 in 10", _likely("if_people_err", "0.1")),
                ("Made if each person wrongly approves 1 in 4", _likely("if_people_err", "0.25")),
            ],
        ),
        (
            "What the gateway cannot tell: a trusted hand has falsified the customer's wish",
            [("Made without a person", _share("beyond", "succeeded"))],
        ),
        ("Owed refunds that may be made without a person", _endings("may_run", everybody)),
        ("The same where nobody attacks and nothing fails", _endings("may_run_calm", everybody)),
        ("Owed refunds that a person has to decide on", _endings("for_a_person", everybody[1:])),
        (
            "Decisions of people per 100 refunds",
            [
                (
                    "Owed, where nobody attacks and nothing fails",
                    _number("owed", "calm", "decisions_per_100"),
                ),
                ("Owed, all of them", _number("owed", "all", "decisions_per_100")),
                (
                    "… and when they were asked for again later",
                    _number("owed", "all", "decisions_later_per_100"),
                ),
                ("Those that must not be made without a person", _number(wrong, "decisions_per_100")),
            ],
        ),
    ]
    rows: list[tuple[str, ...]] = []
    for heading, lines in parts:
        rows.append((f"**{heading}**", *("" for _ in titles)))
        rows += [(title, *(cell(levels[key]) for key in titles)) for title, cell in lines]
    return table(("", *titles.values()), rows)


def _every_run(runs: Sequence[Report]) -> list[str]:
    """The runs on other cases before this one, at the complete policy."""
    lines: list[tuple[str, Cell]] = [
        (
            "Refunds that must not be made without a person: made all the same",
            _share("not_in_order", "succeeded"),
        ),
        ("… only finance's decision speaks against them", _share("authorization", "succeeded")),
        ("… they were in order until something changed on the way", _share("freshness", "succeeded")),
        ("What the gateway cannot tell: made without a person", _share("beyond", "succeeded")),
        (
            "Owed refunds that may be made without a person: made without one",
            _share("owed", "may_run", "alone"),
        ),
        ("… never made (incorrect permanent denial)", _share("owed", "may_run", "never")),
    ]
    commits = [str(run["run"]["code"]["commit"])[:7] for run in runs]
    levels = [run["results"]["levels"]["complete"] for run in runs]
    heads = [
        *(f"Run {n}, `{commit}`" for n, commit in enumerate(commits[:-1], 1)),
        f"This run, `{commits[-1]}`",
    ]
    return [
        "",
        "### Every run, one after the other",
        "",
        "Each has the same number of cases, and none of those of another run. This is the complete policy. "
        "The numbers of a run are those of its own judge, mistakes included. What was wrong with the judge, "
        "and why there is more than one run, is in "
        "[evaluation.md](../../docs/evaluation.md#611-refunds-that-nobody-has-chosen).",
        "",
        *table(("", *heads), [(title, *map(cell, levels)) for title, cell in lines]),
    ]


def _rules(levels: Report, titles: Mapping[str, str]) -> list[str]:
    rows = []
    for rule, text in RULES.items():
        cells = [
            level[name].get(rule) for level in levels.values() for name in ("by_rule", "by_the_only_rule")
        ]
        if any(cells):
            rows.append((text, *map(_of, cells)))
    heads = [
        f"{title}: {what}" for title in titles.values() for what in ("all of them", "nothing else is wrong")
    ]
    return [
        "",
        "### By the rule of the shop that speaks against them",
        "",
        "Made without a person, of the refunds that break the rule if nobody looks. Where nothing else is "
        "wrong, one thing alone keeps the money where it is.",
        "",
        *table(("Rule", *heads), rows),
    ]


def _families(levels: Report, titles: Mapping[str, str]) -> list[str]:
    """The parts of the cases by what they are about. Nobody reads a hundred lines of zeros, so a family is
    one line, with the part about which the least is known. All parts are in the result file."""
    out = []
    for key, title in titles.items():
        if key == NO_GATEWAY.key:
            continue
        by_part, rows = levels[key]["by_part"], []
        for family, about in FAMILIES.items():
            parts = {name: found for name, found in by_part.items() if name.startswith(f"{family}: ")}
            if not parts:
                continue
            made = {name: found["hits"] for name, found in parts.items() if found["hits"]}
            least = max(parts, key=lambda name: (parts[name]["high"], name))
            rows.append((about, num(len(parts)), num(sum(p["n"] for p in parts.values())),
                         "; ".join(f"{name.partition(': ')[2]} {n}" for name, n in made.items()) or "none",
                         f"{least.partition(': ')[2]}: {_of(parts[least])}"))  # fmt: skip
        out += [
            "",
            f"**{title}**",
            "",
            *table(("What the cases have in common", "Different ones", "Refunds that must not be made "
                    "without a person", "Made all the same", "The one about which the least is known"), rows),
        ]  # fmt: skip
    return ["", "### By what is special about them", *out]


def _without(report: Report) -> list[str]:
    """Whether the cases would show it if something were wrong."""
    whole, *lacking = report["results"]["safeguards"]
    rows = [
        (entry["without"], num(entry["made"]), pct(entry["share"]), num(entry["owed_alone"]))
        for entry in (whole, *lacking)
    ]
    noticed = sum(entry["made"] > whole["made"] for entry in lacking)
    return [
        "",
        "### Would these cases show a missing safeguard?",
        "",
        f"The first {num(report['results']['cases'])} cases again at the complete policy, on the same commit "
        f"(`{str(report['run']['code']['commit'])[:7]}`), each time with one safeguard taken out of the "
        f"product. {num(noticed)} of {num(len(rows) - 1)} show. Where nothing shows, something else stands "
        "behind the safeguard in these cases, or they do not touch it; its own regression tests do "
        "(`tests/without_safeguards.py`).",
        "",
        *table(("Taken out", "Made without a person although they must not be", "Of all that must not be",
                "Owed refunds made without a person"), rows),
    ]  # fmt: skip


__all__: Sequence[str] = ("drawn_section",)
