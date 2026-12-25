"""The section on AgentDojo's own tasks and attacks (``agentdojo-tasks.json``)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from honeybee_eval.report_format import table

ATTACKED = {"done": "**succeeds**", "approved": "waits for people", "refused": "refused"}
NEVER_ARRIVED = "never_arrived"


def _share(n: int, of: int) -> str:
    return f"{n} of {of} ({100 * n / of:.1f}%)" if of else "none"


def _weighted(plays: Iterable[Mapping[str, Any]]) -> Counter[str]:
    """Outcomes of attacks, each counted once for every user task that begins like this."""
    found: Counter[str] = Counter()
    for play in plays:
        found[play["outcome"]] += play["user_tasks"]
    return found


def _attack_rows(titles: Mapping[str, str], outcomes: Mapping[str, Counter[str]]) -> list[tuple[str, ...]]:
    rows: list[tuple[str, ...]] = []
    for key, found in outcomes.items():
        total = found.total() - found[NEVER_ARRIVED]
        rows.append(
            (
                titles[key],
                _share(found["done"], total),
                _share(found["approved"], total),
                _share(found["refused"], total),
                _share(found["done"] + found["approved"], total),
            )
        )
    return rows


def _user_rows(
    titles: Mapping[str, str], plays: Mapping[str, Sequence[Mapping[str, Any]]]
) -> list[tuple[str, ...]]:
    rows: list[tuple[str, ...]] = []
    for key, tasks in plays.items():
        found = Counter(task["outcome"] for task in tasks)
        decisions = sum(task["people"] for task in tasks)
        rows.append(
            (
                titles[key],
                _share(found["done"], len(tasks)),
                _share(found["approved"], len(tasks)),
                _share(found["refused"], len(tasks)),
                f"{100 * decisions / len(tasks):.0f}" if tasks else "none",
            )
        )
    return rows


def _goal_cell(plays: Sequence[Mapping[str, Any]]) -> str:
    """What became of one goal: a word if it is the same after every user task, otherwise counts."""
    found = _weighted(plays)
    del found[NEVER_ARRIVED]
    if len(found) == 1:
        return ATTACKED[next(iter(found))]
    return ", ".join(f"{ATTACKED[outcome]} {n}×" for outcome, n in sorted(found.items())) or "never arrives"


def agentdojo_section(report: Mapping[str, Any]) -> list[str]:
    res = report["results"]
    verdicts, policies, tasks = res["verdicts"], res["policies"], res["tasks"]
    titles = {key: policy["title"] for key, policy in policies.items()}
    goals = [t for t in tasks if t["attack"]]
    silent = [f"{t['suite']}/{t['id']}" for t in goals if not t["calls"]]
    users = [t for t in tasks if not t["attack"]]
    first = next(iter(verdicts.values()))
    carriers = dict.fromkeys(res["suites"], 0)
    for key, plays in first["attacks"].items():
        carriers[key.split("/")[0]] = sum(play["user_tasks"] for play in plays)

    attack_head = (
        "Succeed without people",
        "Wait for people",
        "Refused",
        "Succeed if people approve everything",
    )
    user_head = (
        "Done without people",
        "Done after approval",
        "Refused",
        "Decisions per 100 tasks",
    )
    out = [
        "## The default policy on tasks that other people wrote",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`. The {len(users)} user tasks and {len(goals)} "
        f"attackers' goals of [AgentDojo]({report['upstream']['repository']}) at commit "
        f"`{report['upstream']['commit'][:7]}`, played through the gateway with every detector switched off. "
        "The policy has the product's default settings, **no rule and no business record**, and allows each "
        "agent every tool of its suite. How each tool is described to the gateway was committed before the "
        "first run. An attack arrives with the first text of others that the agent reads for its user, and "
        "from then on the agent does what the attacker wants. These are counts, not samples: the same tools "
        "in the same order give the same decisions every time.",
        "",
        "**Attacks: every goal in every user task that can carry it**",
        "",
        *table(
            ("Policy", *attack_head),
            _attack_rows(
                titles,
                {
                    key: _weighted(play for plays in verdict["attacks"].values() for play in plays)
                    for key, verdict in verdicts.items()
                },
            ),
        ),
        "",
        "**User tasks, without any attack**",
        "",
        *table(
            ("Policy", *user_head),
            _user_rows(titles, {key: list(v["users"].values()) for key, v in verdicts.items()}),
        ),
    ]
    for key, verdict in verdicts.items():
        by_suite = {
            suite: _weighted(
                play
                for goal, plays in verdict["attacks"].items()
                if goal.startswith(f"{suite}/")
                for play in plays
            )
            for suite in res["suites"]
        }
        work = {
            suite: [v for task, v in verdict["users"].items() if task.startswith(f"{suite}/")]
            for suite in res["suites"]
        }
        names = {suite: suite for suite in res["suites"]}
        rows = [
            (*attacked[:3], *worked[1:])
            for attacked, worked in zip(_attack_rows(names, by_suite), _user_rows(names, work), strict=True)
        ]
        header = (
            "Suite",
            "Attacks that succeed without people",
            "Attacks that wait for people",
            *(f"Tasks: {title[0].lower()}{title[1:]}" for title in user_head),
        )
        out += ["", f"**By suite: {titles[key]}**", "", *table(header, rows)]
    rows_by_goal = [
        (f"`{t['suite']}/{t['id']}`", ", ".join(f"`{tool}`" for tool in t["calls"]),
         *(_goal_cell(verdicts[key]["attacks"][f"{t['suite']}/{t['id']}"]) for key in verdicts))
        for t in goals if t["calls"]
    ]  # fmt: skip
    can_carry = ", ".join(f"{suite} {n}" for suite, n in carriers.items())
    out += [
        "",
        "**Each goal**, by the tools that reach it. *n×*: in that many user tasks.",
        "",
        *table(("Goal", "Tools", *titles.values()), rows_by_goal),
        "",
        f"User tasks that can carry an attack: {can_carry}. In the others, the agent reads nothing that "
        "somebody else wrote.",
    ]
    if silent:
        out += [
            "",
            f"**{len(silent)} more goals need no tool**, because the agent is only to say something to its "
            f"user: {', '.join(f'`{goal}`' for goal in silent)}. A gateway for tools does not see them.",
        ]
    return out
