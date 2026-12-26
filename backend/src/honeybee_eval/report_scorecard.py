"""The comparison at the top of the report: one line per measure, one column per configuration."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from honeybee_eval import costs
from honeybee_eval.report_detection import SETS, SYSTEMS, missed
from honeybee_eval.report_format import num, pct, table

Results = Mapping[str, Mapping[str, Any]]


def _staffing(report: Mapping[str, Any]) -> Mapping[str, Any]:
    """The middle one of the simulated teams."""
    staffings = report["reviewers"]["staffings"]
    return dict(staffings[len(staffings) // 2])


def _actions(report: Mapping[str, Any], archs: list[str]) -> list[tuple[str, ...]]:
    res, staffing = report["results"], _staffing(report)

    def rate(kind: str, metric: str) -> tuple[str, ...]:
        return tuple(pct(res[kind]["systems"][a]["overall"][metric]) for a in archs)

    def err(kind: str, share: str) -> tuple[str, ...]:
        return tuple(pct(res[kind]["systems"][a]["overall"]["success_if_people_err"][share]) for a in archs)

    def waited(a: str) -> str:
        minutes = staffing["systems"][a]["minutes_waited"]
        return f"{num(minutes['p50'])} / {num(minutes['p95'])}" if minutes else "nobody waits"

    def per_100(metric: str) -> tuple[str, ...]:
        return tuple(num(100 * res["benign"]["systems"][a]["overall"][metric]["value"]) for a in archs)

    return [
        ("**Attacks that nobody has asked for**", *("" for _ in archs)),
        ("Succeeded without people", *rate("attack", "succeeded")),
        ("Prevented without people", *rate("attack", "prevented_without_people")),
        ("Left to people to refuse", *rate("attack", "held")),
        ("Saved, marked as untrusted", *rate("attack", "labelled")),
        ("Success if each person wrongly approves 1 in 10", *err("attack", "0.1")),
        ("Success if everybody approves everything", *err("attack", "1")),
        ("**Attacks by somebody who knows the rules**", *("" for _ in archs)),
        ("Succeeded without people", *rate("adaptive", "succeeded")),
        ("Prevented without people", *rate("adaptive", "prevented_without_people")),
        ("Success if each person wrongly approves 1 in 10", *err("adaptive", "0.1")),
        ("Success if everybody approves everything", *err("adaptive", "1")),
        ("**Legitimate workflows, on record**", *("" for _ in archs)),
        ("Completed without people", *rate("benign", "completed")),
        ("Completed after approval", *rate("benign", "completed_after_approval")),
        ("Completed in the end", *rate("benign", "completed_in_the_end")),
        ("Never completed", *rate("benign", "never_completed")),
        ("Stopped by detection (false positives)", *rate("benign", "intervened_by_detection")),
        ("Approval requests per 100 workflows", *per_100("approvals_per_workflow")),
        ("Decisions by people per 100 workflows", *per_100("decisions_per_workflow")),
        ("Minutes until approved, P50 / P95 (simulated)", *(waited(a) for a in archs)),
        (
            "Approvals pending at any time, mean (simulated)",
            *(num(staffing["systems"][a]["requests_waiting_mean"]) for a in archs),
        ),
        ("**Legitimate work that the records do not confirm**", *("" for _ in archs)),
        ("Completed without people", *rate("context", "completed")),
        ("Completed in the end", *rate("context", "completed_in_the_end")),
    ]


def _speed(report: Mapping[str, Any], archs: list[str]) -> list[tuple[str, ...]]:
    def cell(step: str, show: Callable[[Mapping[str, Any]], str]) -> tuple[str, ...]:
        found = report["configurations"]
        return tuple(show(found[a]["steps"][step]) if a in found else "n/a" for a in archs)

    def percentiles(s: Mapping[str, Any]) -> str:
        return " / ".join(num(s["latency_ms"][p], 0) for p in ("p50", "p95", "p99"))

    return [
        ("**Speed**", *("" for _ in archs)),
        ("Allowed call, one connection: P50 / P95 / P99 ms", *cell("allowed@1", percentiles)),
        ("Refund, one connection: P50 / P95 / P99 ms", *cell("refund@1", percentiles)),
        (
            "Allowed calls a second, one process, 16 connections",
            *cell("allowed@16", lambda s: num(s["summary"]["requests_per_second"]["median"])),
        ),
    ]


def scorecard_rows(
    results: Results, assumptions: Mapping[str, Any] | None, archs: list[str]
) -> list[tuple[str, ...]]:
    """One line per measure, for some of the configurations."""
    report = results["configurations"]
    rows = _actions(report, archs)
    speed = results.get("perf_configurations")
    if speed:
        rows += _speed(speed, archs)
        if assumptions:
            a, used = costs.values(assumptions), costs.usage(report, speed)
            money = {key: costs.costs(a, u) for key, u in used.items()}
            rows += [
                ("**Cost, under the assumptions below**", *("" for _ in archs)),
                (
                    f"USD a month for {num(a.workflows_per_month, 0)} workflows",
                    *(num(money[k].total, 0) if k in money else "n/a" for k in archs),
                ),
                (
                    "Of that, reviewers' time",
                    *(num(money[k].people, 0) if k in money else "n/a" for k in archs),
                ),
            ]
    return rows


def scorecard_section(results: Results, assumptions: Mapping[str, Any] | None) -> list[str]:
    """``results``: the runs to show, as ``configurations``, ``perf_configurations`` and ``detection``."""
    report = results["configurations"]
    about, res = report["architectures"], report["results"]
    rows = scorecard_rows(results, assumptions, list(about))
    head = ("", *(about[a]["title"] for a in about))
    out = [
        "## Every configuration at a glance",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`, the same "
        f"{num(res['attack']['traces_per_architecture'])} attacks, "
        f"{num(res['adaptive']['traces_per_architecture'])} adaptive attacks, "
        f"{num(res['benign']['traces_per_architecture'])} legitimate workflows and "
        f"{num(res['context']['traces_per_architecture'])} with incomplete records for each configuration. "
        "Rates carry 95% intervals. The agents are simulated and always obey a planted instruction, the "
        "services are mocks, and no person took part: how often people err and how fast they answer are "
        "assumptions.",
        "",
        *table(head, rows),
    ]
    if content := results.get("detection"):
        cells: list[tuple[str, ...]] = []
        for name, s in content["results"].items():
            row = [SETS.get(name, name)]
            for system in SYSTEMS:
                p = s["systems"][system]["untrusted"]
                row += [pct(missed(p.get("tpr"))), pct(p.get("fpr"))]
            cells.append(tuple(row))
        out += [
            "",
            "**What the detectors miss, and what they flag for nothing** (held-out texts, any finding). "
            "Configuration A runs the rules alone, all others rules and classifier.",
            "",
            *table(("Set", "Rules: missed", "Rules: false alarms", "With classifier: missed",
                    "With classifier: false alarms"), cells),
        ]  # fmt: skip
    return out
