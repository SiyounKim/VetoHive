"""The tables on speed and cost: every configuration side by side (``perf-configurations.json``), and
what running Honeybee costs (:mod:`honeybee_eval.costs`)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from honeybee_eval import costs, perf
from honeybee_eval.report_format import num, spread, table

WORKLOADS = {
    "allowed": "Allowed calls: look up a customer, read a document, send an e-mail",
    "denied": "Refused calls",
    "refund": "A refund, with the business record it needs",
    "floor": "HTTP floor (`GET /healthz`, none of the gateway)",
}
MEANING = {
    "202": "held for a person",
    "429": "turned away: too many requests, or too many that wait for a person",
}


def signed(stat: Mapping[str, Any] | None) -> str:
    """Median percentage change over repetitions, with the range: ``+4.1% (+2.0 to +6.3)``."""
    if not stat or stat.get("median") is None:
        return "n/a"
    return f"{stat['median']:+.1f}% ({stat['min']:+.1f} to {stat['max']:+.1f})"


def _range(low: float, high: float) -> str:
    return f"{low:.0f}" if f"{low:.0f}" == f"{high:.0f}" else f"{low:.0f} to {high:.0f}"


def _titles(report: Mapping[str, Any]) -> dict[str, str]:
    return {key: about["title"] for key, about in report["architectures_compared"].items()}


def _connections(step: Mapping[str, Any]) -> str:
    return "one connection" if step["connections"] == 1 else f"{step['connections']} connections"


def _answers(workload: str, windows: Sequence[Mapping[str, Any]]) -> tuple[bool, Counter[str]]:
    """Whether nothing was carried out because a person has to approve it, and how often a request got
    another answer than the usual one, by status."""
    statuses: Counter[str] = Counter()
    for window in windows:
        statuses.update(window["statuses"])
    executed = sum(window["executed"] for window in windows)
    held = workload == "refund" and not executed and statuses["202"] > 0
    usual = "202" if held else str(perf.EXPECTED[workload])
    if usual == "200" and workload != "floor":
        statuses["200"] -= executed  # a 200 that carried nothing out is another answer, too
    else:
        del statuses[usual]
    return held, +statuses


def _workload(report: Mapping[str, Any], step: Mapping[str, Any]) -> list[str]:
    """One step: every configuration, and its change against the reference."""
    titles, reference = _titles(report), report["reference"]
    rows, held, others = [], [], []
    for key, measured in report["configurations"].items():
        s = measured["steps"][step["key"]]
        waits, unusual = _answers(step["workload"], s["windows"])
        if waits:
            held.append(titles[key])
        asked = sum(w["completed"] for w in s["windows"])
        others += [
            f"{titles[key]}: {num(n)} of {num(asked)} {MEANING.get(status, 'answered in another way')} "
            f"(`{status}`)"
            for status, n in sorted(unusual.items())
        ]
        latency, summary, change = s["latency_ms"], s["summary"], s["change_percent"] or {}
        rows.append((
            titles[key], spread(summary["requests_per_second"]),
            *(num(latency[p], 1) for p in ("p50", "p95", "p99")),
            spread(summary["gateway_cpu_seconds_per_1k"], 1),
            "reference" if key == reference else signed(change.get("requests_per_second")),
            "reference" if key == reference else signed(change.get("latency_ms_p95")),
        ))  # fmt: skip
    out = [
        "",
        f"**{WORKLOADS[step['workload']]}; {_connections(step)}**",
        "",
        *table(("Configuration", "Requests/s", "P50 ms", "P95 ms", "P99 ms", "CPU s per 1,000",
                "Requests/s against the reference", "P95 against the reference"), rows),
    ]  # fmt: skip
    if held:
        out += ["", f"{', '.join(held)}: every call waits for a person. The figures are for the decision "
                "alone; nothing was carried out."]  # fmt: skip
    if others:
        out += ["", "Answers other than the usual one, all of them in the figures above:", ""]
        out += [f"- {other}." for other in others]
    return out


def _sweep(report: Mapping[str, Any]) -> list[str]:
    steps = [s for s in report["plan"]["steps"] if s["workload"] == "allowed"]
    titles = _titles(report)
    rows = []
    for key, measured in report["configurations"].items():
        cells = []
        for step in steps:
            s = measured["steps"][step["key"]]
            cells.append(
                f"{num(s['summary']['requests_per_second']['median'])} / {num(s['latency_ms']['p95'], 0)}"
            )
        rows.append((titles[key], *cells))
    return table(("Configuration", *(_connections(s) for s in steps)), rows)


def performance_section(report: Mapping[str, Any]) -> list[str]:
    plan, machine, run = report["plan"], report["machine"], report["run"]
    windows = [
        w for m in report["configurations"].values() for s in m["steps"].values() for w in s["windows"]
    ]
    unusual = sum(
        _answers(step["workload"], m["steps"][step["key"]]["windows"])[1].total()
        for m in report["configurations"].values()
        for step in plan["steps"]
    )
    titles = _titles(report)
    reference = titles.get(report["reference"], "none")
    out = [
        "## Latency and throughput of every configuration",
        "",
        f"Commit `{str(run['code']['commit'])[:7]}`, on {run.get('cpu')}, {run.get('cpu_count')} CPUs, "
        f"{machine['memory_gb']} GB; server, database and load generator share the machine. Every "
        "configuration is served by a process of its own, and only one of them has work at a time. "
        f"{plan['repetitions']} repetitions; within each, every step runs on all configurations back to "
        f"back. The reference is *{reference}*. Requests/s and CPU (server and database) are medians over "
        "the repetitions, with the range; percentiles are over the requests of all repetitions; a change is "
        f"computed within each repetition. Of {num(sum(w['completed'] for w in windows))} requests, "
        f"{num(unusual)} got another answer than the usual one, and "
        f"{num(sum(w['connection_errors'] for w in windows))} failed to connect.",
        "",
        "Latency at 16 connections and above is mostly waiting for the one server process: it is as busy as "
        "it can be. Latency with one connection is what a call takes.",
    ]
    for step in plan["steps"]:
        if step["workload"] != "allowed" or step["connections"] in (1, 16):
            out += _workload(report, step)
    out += ["", "**Throughput as connections grow** (allowed calls a second / P95 in ms, one process):", ""]
    out += _sweep(report)
    if scaling := report.get("scaling"):
        s, busy = scaling["summary"], [w["machine_cpu_busy"] for w in scaling["windows"]]
        stored = scaling["storage"]
        kept = {t: n for t, n in stored["bytes_by_table"].items() if t in costs.KEPT_PER_CALL}
        out += [
            "",
            "### Several processes, and what a call leaves in the database",
            "",
            f"{titles.get('balanced', 'Honeybee as the demo ships it')}, {scaling['server_processes']} "
            f"server processes with {scaling['connections_per_server']} connections each, allowed calls: "
            f"{spread(s['requests_per_second'])} requests/s, P50 {spread(s['latency_ms_p50'])} ms, P95 "
            f"{spread(s['latency_ms_p95'])} ms, P99 {spread(s['latency_ms_p99'])} ms, "
            f"{spread(s['gateway_cpu_seconds_per_1k'])} CPU s per 1,000 requests, the machine's CPUs "
            f"{_range(100 * min(busy), 100 * max(busy))}% busy.",
            "",
            f"{num(stored['calls'])} calls added {num(costs.bytes_per_call(stored), 0)} bytes each to the "
            "tables that keep a row per call, indexes included: "
            + ", ".join(f"`{t}` {num(n / stored['calls'], 0)}" for t, n in kept.items())
            + ".",
        ]
    return [*out, "", f"Duration {num(report['duration_seconds'], 0)} s."]


def _usd(value: float) -> str:
    return f"{value:,.2f}"


def costs_section(
    raw: Mapping[str, Any], configurations: Mapping[str, Any], performance: Mapping[str, Any]
) -> list[str]:
    a, titles = costs.values(raw), _titles(performance)
    used = costs.usage(configurations, performance)
    shipped = "balanced"
    rows: list[Sequence[Any]] = [
        (f"{e['value']:g}", e["unit"], e["basis"], e["source"]) for e in raw["assumptions"]
    ]
    some = used[shipped]
    rows += [
        (num(some.calls_per_workflow, 2), f"calls per workflow ({titles[shipped]})", "measured",
         "the action study: its own legitimate workflows, before any approval"),
        (num(some.cpu_seconds_per_call * 1000, 1), f"CPU seconds per 1,000 calls ({titles[shipped]})",
         "measured", "the performance study, 16 connections, server and database"),
        (num(some.bytes_per_call, 0), "bytes kept per call", "measured",
         "the performance study, several processes"),
    ]  # fmt: skip
    out = [
        "## Operating cost: every assumption, and what follows",
        "",
        "Estimates. Nothing was deployed or billed, and nobody was paid. The measured inputs come from the "
        "studies above, the others from `evaluation/cost-assumptions.json`; change them there.",
        "",
        *table(("Value", "Unit", "Basis", "Source"), rows),
        "",
        f"So an hour of a reviewer costs USD {_usd(a.reviewer_hour)}, and the servers USD "
        f"{_usd(a.servers_per_month)} a month, whether or not there is any work.",
        "",
        f"**USD a month, for {num(a.workflows_per_month, 0)} legitimate workflows**",
        "",
    ]
    rows = []
    for key, u in used.items():
        c = costs.costs(a, u)
        rows.append((titles[key], num(100 * u.decisions_per_workflow), _usd(c.servers), _usd(c.cpu),
                     _usd(c.storage), _usd(c.people), _usd(c.total), f"{c.per_workflow:.4f}"))  # fmt: skip
    out += table(("Configuration", "Decisions per 100 workflows", "Servers", "Of that, CPU for the calls",
                  "Storage and backup", "Reviewers' time", "Total", "Per workflow"), rows)  # fmt: skip
    out += [
        "",
        f"**The two assumptions that weigh most, for {titles[shipped]}** (USD per workflow):",
        "",
    ]
    volumes = (1_000, 10_000, 100_000)
    rows = [
        (f"{num(seconds, 0)} s per decision", *(f"{c.per_workflow:.4f}" for c in by_volume))
        for seconds, by_volume in costs.sensitivity(a, some, volumes=volumes)
    ]
    out += table(("", *(f"{num(n)} workflows a month" for n in volumes)), rows)
    return [*out, "", "**Left out:**", "", *(f"- {item}" for item in raw["left_out"])]
