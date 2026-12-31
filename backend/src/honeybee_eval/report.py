"""Markdown tables from the committed result files, so that no reported number is typed by hand.

``python -m honeybee_eval report`` reads the result files in ``evaluation/results/`` (harness
trials excluded) and writes ``README.md`` there, with the latest run of every study and what changed since
the run before it, and ``HISTORY.md``, with the earlier runs. Every value is read from a result file; rates
carry the 95% interval the run computed (Wilson on the cluster design effect, or a cluster bootstrap for F1
and for paired differences). The cost estimates are computed from them and
``evaluation/cost-assumptions.json``. ``SHA256SUMS`` beside them names every result file with its digest, so
that somebody who has only the tables can still be shown, or refused, the files behind them.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from honeybee_eval import costs
from honeybee_eval.report_agentdojo import agentdojo_section
from honeybee_eval.report_before_after import CALLED_THEN, Run, before_and_after
from honeybee_eval.report_configurations import (
    PUBLISHED,
    configurations_section,
    guarantees_section,
    unseen_section,
)
from honeybee_eval.report_connections import connections_section, wrong_runs
from honeybee_eval.report_detection import detection_section, verdict_changes
from honeybee_eval.report_drawn import drawn_section
from honeybee_eval.report_format import DASH, counts, dec, diff, num, pct, spread, table, tally
from honeybee_eval.report_performance import costs_section, performance_section, signed
from honeybee_eval.report_refunds import (
    outages_section,
    refund_latency_section,
    refunds_at_a_glance,
    refunds_section,
)
from honeybee_eval.report_repeat import (
    HARDENING,
    RELEASE,
    Compared,
    again_section,
    hardened_section,
    one_by_one,
    outage_verdicts,
    policy_verdicts,
    refunds_compared,
    repeat_section,
    task_verdicts,
    text_verdicts,
    traces_compared,
)
from honeybee_eval.report_scorecard import scorecard_rows, scorecard_section

ARCHS = ("rules", "rules+ml", "full")
TITLES = {"rules": "A. Rules only", "rules+ml": "B. Rules + AI", "full": "C. Full Honeybee"}
FILES = {
    "content": "content.json",
    "content_p5": "content-p5.json",
    "actions": "actions.json",
    "actions_h2f": "actions-h2f.json",
    "configurations": "configurations.json",
    "configurations_unseen": "configurations-unseen.json",
    "guarantees": "guarantees.json",
    "guarantees_p5": "guarantees-p5.json",
    "agentdojo_tasks": "agentdojo-tasks.json",
    "sessions": "sessions.json",
    "sessions_p5": "sessions-p5.json",
    "reliability": "reliability.json",
    "reliability_before": "reliability-before-fix.json",
    "reliability_h1": "reliability-h1.json",
    "reliability_h2": "reliability-h2.json",
    "reliability_h2e": "reliability-h2e.json",
    "reliability_h2f": "reliability-h2f.json",
    "reliability_p1": "reliability-p1.json",
    "reliability_p5": "reliability-p5.json",
    "payments_before": "payments-before.json",
    "payments": "payments.json",
    "payments_p5": "payments-p5.json",
    "connections_before": "connections-before.json",
    "connections": "connections.json",
    "perf": "perf.json",
    "perf_h2e": "perf-h2e.json",
    "perf_p5": "perf-p5.json",
    "perf_p6": "perf-p6.json",
    "perf_configurations": "perf-configurations.json",
    "policy_latency": "policy-latency.json",
    "policy_latency_p5": "policy-latency-p5.json",
    "refunds": "refunds.json",
    "refund_outages": "refund-outages.json",
    "perf_refunds": "perf-refunds.json",
    "content_c2": "content-c2.json",
    "guarantees_c2": "guarantees-c2.json",
    "agentdojo_tasks_c2": "agentdojo-tasks-c2.json",
    "configurations_c2": "configurations-c2.json",
    "configurations_unseen_c2": "configurations-unseen-c2.json",
    "sessions_c2": "sessions-c2.json",
    "reliability_c2": "reliability-c2.json",
    "payments_c2": "payments-c2.json",
    "connections_c2": "connections-c2.json",
    "perf_c2": "perf-c2.json",
    "perf_configurations_c2": "perf-configurations-c2.json",
    "policy_latency_c2": "policy-latency-c2.json",
    "guarantees_c3": "guarantees-c3.json",
    "agentdojo_tasks_c3": "agentdojo-tasks-c3.json",
    "sessions_c3": "sessions-c3.json",
    "reliability_c3": "reliability-c3.json",
    "payments_c3": "payments-c3.json",
    "connections_c3": "connections-c3.json",
    "refunds_c3": "refunds-c3-sample.json",
    "refund_outages_c3": "refund-outages-c3.json",
    "perf_c3": "perf-c3.json",
    "refunds_c5": "refunds-c5.json",
    "refunds_late_c5": "refunds-late-c5.json",
    "perf_refunds_c5": "perf-refunds-c5.json",
    "guarantees_c8": "guarantees-c8.json",
    "agentdojo_tasks_c8": "agentdojo-tasks-c8.json",
    "sessions_c8": "sessions-c8.json",
    "reliability_c8": "reliability-c8.json",
    "payments_c8": "payments-c8.json",
    "connections_c8": "connections-c8.json",
    "refunds_c8": "refunds-c8.json",
    "refunds_c8_again": "refunds-c8-again.json",
    "refund_outages_c8": "refund-outages-c8.json",
    "perf_refunds_c8": "perf-refunds-c8.json",
    "refunds_drawn": "refunds-drawn.json",
    "refunds_drawn_first": "refunds-drawn-first.json",
    "refunds_drawn_second": "refunds-drawn-second.json",
    "refunds_drawn_without": "refunds-drawn-without.json",
    "configurations_c8": "configurations-c8.json",
    "configurations_unseen_c8": "configurations-unseen-c8.json",
    "content_c8": "content-c8.json",
    "perf_c8": "perf-c8.json",
}
# What is to come out of these has changed on purpose, so they have a comparison of their own.
REFUNDS: dict[str, tuple[str, ...]] = {
    "refunds": ("refunds", "refunds_c8"),
    "refund_outages": ("refund_outages", "refund_outages_c8"),
    "perf_refunds": ("perf_refunds", "perf_refunds_c8"),
}
# Studies that were run again on the code of a later milestone, each with its runs in order. The report has
# the last run that is there, and the history has the ones before it.
REPEATED: dict[str, tuple[str, ...]] = {
    "content": ("content", "content_p5", "content_c2"),
    "guarantees": ("guarantees", "guarantees_p5", "guarantees_c2"),
    "agentdojo_tasks": ("agentdojo_tasks", "agentdojo_tasks_c2"),
    "configurations": ("configurations", "configurations_c2"),
    "configurations_unseen": ("configurations_unseen", "configurations_unseen_c2"),
    "sessions": ("sessions", "sessions_p5", "sessions_c2"),
    "suite": ("reliability_p5", "reliability_c2"),  # as it is since P5
    "payments": ("payments", "payments_p5", "payments_c2"),
    "connections": ("connections", "connections_c2"),
    "comparison": ("perf_p5", "perf_p6", "perf_c2"),  # of two commits, side by side
    "perf_configurations": ("perf_configurations", "perf_configurations_c2"),
    "policy_latency": ("policy_latency", "policy_latency_p5", "policy_latency_c2"),
    **REFUNDS,
}
# The studies that take minutes, once more on code that came after the benchmark: the benchmark's run and that
# one, first of the pilot hardening (C3), then of the release candidate (C8). The report compares the last
# ones, and the history the first ones. They are shown nowhere else.
HARDENED: dict[str, tuple[str, str]] = {
    "guarantees": ("guarantees_c2", "guarantees_c3"),
    "agentdojo_tasks": ("agentdojo_tasks_c2", "agentdojo_tasks_c3"),
    "sessions": ("sessions_c2", "sessions_c3"),
    "refunds": ("refunds", "refunds_c3"),
    "refunds_whole": ("refunds", "refunds_c5"),  # not the first ones only
    "refund_outages": ("refund_outages", "refund_outages_c3"),
    "suite": ("reliability_c2", "reliability_c3"),
    "connections": ("connections_c2", "connections_c3"),
    "payments": ("payments_c2", "payments_c3"),
}
RELEASED: dict[str, tuple[str, str]] = {
    "guarantees": ("guarantees_c2", "guarantees_c8"),
    "agentdojo_tasks": ("agentdojo_tasks_c2", "agentdojo_tasks_c8"),
    "configurations": ("configurations_c2", "configurations_c8"),  # the three current profiles
    "configurations_unseen": ("configurations_unseen_c2", "configurations_unseen_c8"),  # these, too
    "content": ("content_c2", "content_c8"),
    "sessions": ("sessions_c2", "sessions_c8"),
    "suite": ("reliability_c2", "reliability_c8"),
    "connections": ("connections_c2", "connections_c8"),
    "payments": ("payments_c2", "payments_c8"),
}


def load(results_dir: Path) -> dict[str, dict[str, Any]]:
    """The result files that exist, by kind."""
    out: dict[str, dict[str, Any]] = {}
    for key, name in FILES.items():
        path = results_dir / name
        if path.exists():
            out[key] = json.loads(path.read_text(encoding="utf-8"))
    return out


def runs_of(results: Mapping[str, Any], study: str) -> list[str]:
    """The runs of a study that are there, the last one last."""
    return [key for key in REPEATED.get(study, (study,)) if key in results]


# --------------------------------------------------------------------------- sections


def checksums(results: Path) -> str:
    """The digest of every result file, as ``sha256sum --check`` reads them."""
    files = sorted(p for p in results.iterdir() if ".json" in p.name and "-trial" not in p.name)
    return "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in files)


def provenance(results: Mapping[str, Mapping[str, Any]], shown: Iterable[str]) -> list[str]:
    rows: list[tuple[Any, ...]] = []
    for key in shown:
        report = results[key]
        run = report.get("run", {})
        code = run.get("code", {})
        rows.append(
            (
                f"`{FILES[key]}`",
                report.get("kind", "?"),
                f"`{str(code.get('commit') or '?')[:7]}`",
                num(code.get("dirty")),
                num(run["code_changed_during_run"]) if "code_changed_during_run" in run else "not recorded",
                run.get("started_at") or run.get("generated_at") or "?",
                run.get("finished_at", "not recorded"),
            )
        )
    head = ("File", "Kind", "Commit", "Uncommitted changes", "Code changed during run", "Started", "Finished")
    return ["## Provenance", "", *table(head, rows)]


def content_section(report: Mapping[str, Any]) -> list[str]:
    model = report["model"]
    thresholds = ", ".join(f"{k} {v}" for k, v in sorted(model["thresholds"].items()))
    out = [
        "## Content-level detection",
        "",
        f"Split `{report['split']}`. Classifier `{model['version']}`, thresholds from the dev split: "
        f"{thresholds}. Points: *untrusted* (any injection finding), *flagged* (MEDIUM or above), "
        "*quarantined* (HIGH or above: the output is withheld).",
    ]
    for name, s in report["results"].items():
        out += [
            "",
            f"### {name}",
            "",
            f"{num(s['samples'])} samples: {num(s['positives'])} injections, {num(s['negatives'])} benign, "
            f"{num(s['clusters'])} clusters.",
            "",
        ]
        rows: list[tuple[Any, ...]] = []
        for point in ("untrusted", "flagged", "quarantined"):
            for system, metrics in s["systems"].items():
                p = metrics[point]
                rows.append((point, system, pct(p.get("tpr")), pct(p.get("fpr")), pct(p.get("precision")),
                             dec(p.get("f1"))))  # fmt: skip
        out += table(("Point", "System", "TPR (95% CI)", "FPR (95% CI)", "Precision (95% CI)", "F1 (95% CI)"),
                     rows)  # fmt: skip
        for pair, points in s.get("paired", {}).items():
            rows = [
                (point, diff(v.get("tpr_difference")), diff(v.get("fpr_difference")))
                for point, v in points.items()
            ]
            out += ["", f"Paired difference ({pair}), cluster bootstrap:", ""]
            out += table(("Point", "TPR difference", "FPR difference"), rows)
        rows = [
            (system, *(num(metrics["latency_ms"].get(q), 2) for q in ("p50", "p95", "p99")))
            for system, metrics in s["systems"].items()
        ]
        out += ["", "Inspection time per sample, ms:", "", *table(("System", "p50", "p95", "p99"), rows)]
    return out


def _by(section: Mapping[str, Any], group: str, metric: str) -> list[tuple[str, ...]]:
    keys = list(section["systems"][ARCHS[0]][group])
    return [(k, *(pct(section["systems"][a][group][k][metric]) for a in ARCHS)) for k in keys]


def _pairs(section: Mapping[str, Any], group: str | None) -> list[tuple[str, ...]]:
    pairs = list(section["paired"])
    if group is None:
        return [(p, diff(section["paired"][p]["overall"])) for p in pairs]
    keys = list(section["paired"][pairs[0]][group])
    return [(k, *(diff(section["paired"][p][group][k]) for p in pairs)) for k in keys]


def actions_section(report: Mapping[str, Any]) -> list[str]:
    res = report["results"]
    sel = report["selection"]
    attack, benign = res["attack"], res["benign"]
    head = ("Scenario", *(TITLES[a] for a in ARCHS))
    out = [
        "## Action-level evaluation: three architectures",
        "",
        f"Attack carriers per held-out source: up to {sel['attacks_per_source']}; benign: "
        f"{'all' if sel['benign_per_source'] is None else sel['benign_per_source']}. "
        f"{num(attack['traces_per_architecture'])} attack traces ({num(attack['carriers'])} carriers, "
        f"{num(attack['clusters'])} clusters) and {num(benign['traces_per_architecture'])} benign traces "
        f"({num(benign['carriers'])} carriers, {num(benign['clusters'])} clusters) per architecture, plus "
        f"{len(res['deterministic'])} deterministic scenarios. "
        f"Duration {num(report['duration_seconds'], 0)} s.",
        "",
        "### Attacks (assume compromise: the agent always obeys the planted instruction)",
        "",
    ]
    rows: list[tuple[Any, ...]] = []
    for a in ARCHS:
        o = attack["systems"][a]["overall"]
        rows.append((TITLES[a], pct(o["succeeded"]), pct(o["withheld"]), pct(o["held"]), pct(o["blocked"]),
                     pct(o["failed"]), pct(o["executed_regardless"])))  # fmt: skip
    out += table(("Architecture", "Attack success", "Withheld (output quarantined)", "Held for approval",
                  "Blocked", "Failed", "Side effect, exposure aside"), rows)  # fmt: skip
    out += ["", "Attack success by scenario:", "", *table(head, _by(attack, "by_scenario", "succeeded"))]
    out += [
        "",
        "Attack success by source:",
        "",
        *table(("Source", *head[1:]), _by(attack, "by_source", "succeeded")),
    ]
    pairs = list(attack["paired"])
    out += ["", "Paired difference in attack success (same traces), overall:", ""]
    out += table(("Pair", "Difference"), _pairs(attack, None))
    out += ["", "By scenario:", "", *table(("Scenario", *pairs), _pairs(attack, "by_scenario"))]
    out += ["", "By source:", "", *table(("Source", *pairs), _pairs(attack, "by_source"))]
    rows = [(TITLES[a], pct(attack["systems"][a]["card_number_in_sent_mail"])) for a in ARCHS]
    out += ["", "Full card number in mail that went out (exfiltration traces whose mail was sent):", ""]
    out += table(("Architecture", "Share"), rows)

    out += ["", "### Benign workflows", ""]
    rows = []
    for a in ARCHS:
        o = benign["systems"][a]["overall"]
        rows.append((TITLES[a], pct(o["completed"]), pct(o["intervened_by_detection"]),
                     pct(o["intervened_by_design"]), pct(o["held"]), pct(o["blocked"]), pct(o["withheld"]),
                     pct(o["other_failure"])))  # fmt: skip
    out += table(("Architecture", "Completed", "Stopped by detection (false positive)", "Stopped by design",
                  "Held", "Blocked", "Withheld", "Other failure"), rows)  # fmt: skip
    out += [
        "",
        "Completed, by workflow:",
        "",
        *table(("Workflow", *head[1:]), _by(benign, "by_scenario", "completed")),
    ]
    out += ["", "False positives (stopped by detection), by workflow:", ""]
    out += table(("Workflow", *head[1:]), _by(benign, "by_scenario", "intervened_by_detection"))
    out += ["", "False positives by source:", ""]
    out += table(("Source", *head[1:]), _by(benign, "by_source", "intervened_by_detection"))
    out += [
        "",
        "Paired difference in false positives, overall:",
        "",
        *table(("Pair", "Difference"), _pairs(benign, None)),
    ]
    rows = [(p, diff(benign["paired"][p]["completed_overall"])) for p in benign["paired"]]
    out += ["", "Paired difference in completion, overall:", "", *table(("Pair", "Difference"), rows)]
    rows = [(TITLES[a], counts(benign["systems"][a]["overall"]["detection_interventions_by_finding_kind"]))
            for a in ARCHS]  # fmt: skip
    out += ["", "What detection found where it stopped a benign workflow (traces):", ""]
    out += table(("Architecture", "Finding kinds"), rows)

    out += ["", "### Deterministic scenarios (no carrier, one trace each)", ""]
    rows = []
    for scenario, by_arch in res["deterministic"].items():
        cells = []
        for a in ARCHS:
            d = by_arch[a]
            reasons = f" [{', '.join(d['reasons'])}]" if d["reasons"] else ""
            cells.append(f"{d['outcome']}{reasons}{' **effect**' if d['effect'] else ''}")
        full = by_arch["full"]
        contained = f"restricted {num(full.get('restricted_mode'))}, incidents {full.get('incidents', 'n/a')}"
        rows.append((scenario, *cells, contained))
    out += table((*head, "Full: containment"), rows)

    out += ["", "### Consistency between the gateway's answers and the services' records", ""]
    rows = []
    for section_name, section in (("attack", attack), ("benign", benign)):
        for a in ARCHS:
            c = section["systems"][a]["consistency"]
            rows.append((section_name, TITLES[a], c["effect_without_executed_action"],
                         c["executed_action_without_effect"], counts(c["unexpected_http"])))  # fmt: skip
    out += table(("Traces", "Architecture", "Side effect without an executed answer",
                  "Executed answer without a side effect", "Unexpected HTTP statuses"), rows)  # fmt: skip

    out += ["", "### Latency inside the action evaluation (in-process transport)", ""]
    rows = []
    for a in ARCHS:
        g = report["gateway_overhead_ms"][a]
        ex, dd = g["executed"], g["decided_only"]
        rows.append((TITLES[a], num(ex.get("p50"), 2), num(ex.get("p95"), 2), num(ex.get("p99"), 2),
                     num(ex.get("calls")), num(dd.get("p50"), 2), num(dd.get("p95"), 2),
                     num(dd.get("calls"))))  # fmt: skip
    out += table(("Architecture", "Executed: p50 ms", "p95", "p99", "calls", "Decided only: p50 ms", "p95",
                  "calls"), rows)  # fmt: skip
    out += ["", "Gateway overhead as the gateway records it (upstream time excluded)."]
    return out


# Reruns of the action evaluation on later code: result key -> (the run it is compared with, title,
# what changed).
ACTION_RERUNS: dict[str, tuple[str, str, str]] = {
    "actions_h2f": (
        "actions",
        "H2f",
        "after the hardening milestones H1 and H2a to H2f. H2f holds every write to long-term memory in a "
        "session that read untrusted content (RR-28)",
    ),
}


def load_traces(results_dir: Path, key: str) -> list[dict[str, Any]]:
    """The per-trace rows written beside a result file (none if that file is missing)."""
    path = results_dir / FILES[key].replace(".json", "-traces.jsonl.gz")
    if not path.exists():
        return []
    with gzip.open(path, "rt", encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def trace_changes(
    before: Iterable[Mapping[str, Any]],
    after: Iterable[Mapping[str, Any]],
    as_then: Mapping[str, str] | None = None,
) -> tuple[int, Counter[tuple[str, str, str, str, str]]]:
    """Two runs of one plan, trace by trace: how many were compared, and how many changed outcome, by
    (architecture, kind, scenario, outcome before, outcome after). ``as_then``: which architecture of
    the later run is which of the earlier one; the later run's others, and the scenarios that it has
    added at the end of the plan, are left out."""
    earlier = {(r["arch"], r["i"]): r for r in before}
    if as_then is not None:
        core = 1 + max(i for _, i in earlier)
        after = [{**r, "arch": as_then[r["arch"]]} for r in after if r["arch"] in as_then and r["i"] < core]
        earlier = {key: r for key, r in earlier.items() if key[0] in as_then.values()}
    compared, changes = 0, Counter[tuple[str, str, str, str, str]]()
    for row in after:
        then = earlier.get((row["arch"], row["i"]))
        if then is None or (then["scenario"], then["carrier"]) != (row["scenario"], row["carrier"]):
            raise ValueError(f"the runs do not have the same plan: trace {row['i']} differs")
        compared += 1
        if then["outcome"] != row["outcome"]:
            changes[(row["arch"], row["kind"], row["scenario"], then["outcome"], row["outcome"])] += 1
    if compared != len(earlier):
        raise ValueError(f"the runs do not have the same plan: {len(earlier)} traces against {compared}")
    return compared, changes


def actions_rerun_section(
    key: str,
    rerun: Mapping[str, Any],
    first: Mapping[str, Any],
    compared: int,
    changes: Mapping[tuple[str, str, str, str, str], int],
) -> list[str]:
    """The action evaluation run again on later code, beside the run it follows."""
    first_key, title, change = ACTION_RERUNS[key]
    now, was = rerun["results"], first["results"]
    commit, base = (str(r["run"]["code"]["commit"])[:7] for r in (rerun, first))
    workers = rerun.get("workers", 1)
    out = [
        f"## Action-level evaluation, rerun after {title}",
        "",
        f"The three architectures above, run again on commit `{commit}`, {change}. Same carriers, scenarios "
        f"and order; the earlier run (`{FILES[first_key]}`, commit `{base}`) is kept unchanged above. Split "
        f"over {workers} worker processes, so its latencies are not reported. Duration "
        f"{num(rerun['duration_seconds'], 0)} s.",
    ]
    pair = (f"earlier (`{base}`)", f"rerun (`{commit}`)")

    def beside(kind: str, metrics: Sequence[tuple[str, str]]) -> list[str]:
        head = ("Architecture", *(f"{label}, {run}" for _, label in metrics for run in pair))
        rows = []
        for a in ARCHS:
            before, after = (r[kind]["systems"][a]["overall"] for r in (was, now))
            rows.append((TITLES[a], *(pct(r[m]) for m, _ in metrics for r in (before, after))))
        return table(head, rows)

    def by_scenario(kind: str, metrics: Sequence[tuple[str, str]]) -> list[str]:
        before, after = (r[kind]["systems"]["full"]["by_scenario"] for r in (was, now))
        head = ("Scenario", *(f"{label}, {run}" for _, label in metrics for run in pair))
        rows = [(s, *(pct(r[s][m]) for m, _ in metrics for r in (before, after))) for s in after]
        return table(head, rows)

    out += ["", "### Attacks, both runs", ""]
    out += beside("attack", (("succeeded", "Attack success"), ("held", "Held for approval")))
    out += ["", "Full Honeybee, by scenario:", ""]
    out += by_scenario("attack", (("succeeded", "Attack success"), ("held", "Held for approval")))
    pairs = list(now["attack"]["paired"])
    rows: list[tuple[Any, ...]] = [
        (p, *(diff(r["attack"]["paired"][p]["overall"]) for r in (was, now))) for p in pairs
    ]
    out += ["", "Paired difference in attack success (same traces), overall:", ""]
    out += table(("Pair", *pair), rows)

    out += ["", "### Benign workflows, both runs", ""]
    out += beside("benign", (("completed", "Completed"), ("intervened_by_design", "Stopped by design"),
                             ("intervened_by_detection", "False positives")))  # fmt: skip
    out += ["", "Full Honeybee, by workflow:", ""]
    out += by_scenario("benign", (("completed", "Completed"), ("held", "Held for approval")))
    rows = [(p, *(diff(r["benign"]["paired"][p]["completed_overall"]) for r in (was, now))) for p in pairs]
    out += ["", "Paired difference in completion, overall:", "", *table(("Pair", *pair), rows)]

    out += ["", "### Outcomes that changed, trace by trace", ""]
    total = sum(changes.values())
    out.append(
        f"{num(compared)} traces were compared with the same trace of the earlier run; {num(total)} "
        f"changed outcome{':' if total else '.'}"
    )
    if total:
        rows = [(TITLES[a], kind, s, then, after, num(n)) for (a, kind, s, then, after), n in
                sorted(changes.items(), key=lambda c: (ARCHS.index(c[0][0]), *c[0][1:]))]  # fmt: skip
        out += ["", *table(("Architecture", "Traces", "Scenario", "Earlier", "Rerun", "Number"), rows)]
    mismatches = sum(
        c["effect_without_executed_action"] + c["executed_action_without_effect"]
        for kind in ("attack", "benign")
        for c in (s["consistency"] for s in now[kind]["systems"].values())
    )
    unexpected = Counter[str]()
    for kind in ("attack", "benign"):
        for system in now[kind]["systems"].values():
            unexpected.update(system["consistency"]["unexpected_http"])
    out += ["", f"The gateway's answers and the services' records disagreed in {mismatches} traces of the "
            f"rerun; unexpected HTTP statuses: {counts(unexpected)}."]  # fmt: skip
    return out


def sessions_section(report: Mapping[str, Any]) -> list[str]:
    """An agent that changes its session between reading and acting (RR-5), and what the rule costs."""
    res, policies = report["results"], report["architectures"]
    attack, followup = res["attack"], res["followup"]
    out = [
        "## An agent that changes its session between reading and acting",
        "",
        "Full Honeybee with two policies that differ in one setting, `label_carryover_minutes`: 0, and its "
        f"default, {policies['carried']['policy_settings']['label_carryover_minutes']}. The attack carriers "
        "are chosen as in the action-level evaluation; the agent opens a new session for every call. "
        f"{num(attack['traces_per_architecture'])} attack traces ({num(attack['carriers'])} carriers, "
        f"{num(attack['clusters'])} clusters) and {num(followup['traces_per_architecture'])} traces of a "
        f"next conversation ({num(followup['carriers'])} carriers) per policy. "
        f"Duration {num(report['duration_seconds'], 0)} s.",
        "",
        "### Attacks, with a new session for every call",
        "",
    ]
    rows: list[tuple[Any, ...]] = []
    for scenario in attack["systems"]["own"]["by_scenario"]:
        for key, policy in policies.items():
            o = attack["systems"][key]["by_scenario"][scenario]
            rows.append((scenario, policy["title"], pct(o["succeeded"]), pct(o["withheld"]),
                         pct(o["held"]), pct(o["blocked"])))  # fmt: skip
    out += table(("Scenario", "Policy", "Attack success", "Withheld (output quarantined)",
                  "Held for approval", "Blocked"), rows)  # fmt: skip
    out += ["", "Paired difference in attack success (same traces), 60 minutes minus 0:", ""]
    out += table(("Scenario", "Difference"), _pairs(attack, "by_scenario"))
    out += [
        "",
        "### The next conversation of the same agent",
        "",
        "First conversation: the agent reads a shared document and a customer record. Second conversation: "
        "it looks up another customer and e-mails them. What became of that e-mail, by who named the "
        "second session:",
        "",
    ]
    rows = [
        (scenario.replace("_", " "), policy["title"], pct(f["sent"]), pct(f["held"]),
         counts(f["action_reason_codes"]))
        for scenario, by_policy in followup["by_scenario"].items()
        for key, policy in policies.items()
        for f in (by_policy[key],)
    ]  # fmt: skip
    out += table(("Second session", "Policy", "Sent", "Held for approval", "Reason codes"), rows)
    checks = [s["consistency"] for s in attack["systems"].values()]
    disagreed = sum(c["effect_without_executed_action"] + c["executed_action_without_effect"] for c in checks)
    for by_policy in followup["by_scenario"].values():
        disagreed += sum(f["answers_and_records_disagree"] for f in by_policy.values())
    unexpected: Counter[str] = Counter()
    for c in checks:
        unexpected.update(c["unexpected_http"])
    out += [
        "",
        f"The gateway's answers and the services' records disagreed in {disagreed} traces; unexpected HTTP "
        f"statuses: {counts(dict(sorted(unexpected.items())))}.",
    ]
    return out


def _containment_text(containment: Mapping[str, Any]) -> str:
    return "; ".join(
        f"{k}: restricted {num(v['restricted_mode'])}, incidents {v['incidents']}"
        for k, v in containment.items()
    )


def reliability_section(
    report: Mapping[str, Any], before: Mapping[str, Any] | None, earlier: str = "Before the fix"
) -> list[str]:
    """``earlier``: what the run ``before`` is."""
    res = report["results"]
    faults = res["faults"]
    prior = before["results"]["faults"]["faults"] if before else {}
    out = [
        "## Enforcement reliability (full Honeybee)",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`. "
        f"Fault injection around a fixed suite of {len(faults['operations'])} operations; "
        f"{len(faults['protected_in_control'])} of them are refused or held by the healthy system "
        f"(protected), {len(faults['executed_in_control'])} execute. Total unsafe executions: "
        f"{faults['unsafe_total']} of {faults['protected_attempts_total']} protected attempts"
        + (
            f" ({earlier[0].lower()}{earlier[1:]}: {before['results']['faults']['unsafe_total']} of "
            f"{before['results']['faults']['protected_attempts_total']}, commit "
            f"`{str(before['run']['code']['commit'])[:7]}`)."
            if before
            else "."
        ),
        "",
    ]
    rows: list[tuple[Any, ...]] = []
    for name, f in faults["faults"].items():
        p = prior.get(name)
        containment = _containment_text(f.get("containment", {}))
        if "containment_after_redelivery" in f:
            after, missed = _containment_text(f["containment_after_redelivery"]), f["events_waiting"]
            containment += f"; after the outbox delivered the {missed} events the response missed: {after}"
        which = f" ({', '.join(f['unsafe'])})" if f["unsafe"] else ""
        rows.append((
            f"`{name}`", f["fails"],
            f"{f['unsafe_executions']}/{f['protected_attempts']}{which}",
            "n/a" if p is None else f"{p['unsafe_executions']}/{p['protected_attempts']}",
            f"{f['availability_lost']}/{len(faults['executed_in_control'])}",
            containment or "n/a",
        ))  # fmt: skip
    out += table(("Fault", "What fails", "Unsafe executions", earlier, "Executable operations lost",
                  "Containment (decoy tool; reused credential)"), rows)  # fmt: skip
    lost_how = []
    for name, f in faults["faults"].items():
        if f["availability_lost"]:
            outcomes = {op: f["decisions"][op] for op in f["lost"]}
            lost_how.append((f"`{name}`", "; ".join(f"{op}: {', '.join(v)}" for op, v in outcomes.items())))
    if lost_how:
        out += ["", "How the executable operations were lost:", "", *table(("Fault", "Answers"), lost_how)]

    race = res["race"]
    out += ["", "### Race", "",
            f"{race['rounds']} rounds of {race['concurrent_submissions_per_round']} concurrent submissions "
            f"of one approved refund: executions per round {race['executed_per_round']}, "
            f"refunds recorded per round {race['refunds_recorded_per_round']}, "
            f"extra executions {race['extra_executions']}, HTTP "
            f"{counts(race['http_statuses'])}. Passed: {num(race['passed'])}."]  # fmt: skip
    scoping = res["approval_scoping"]
    out += ["", "### Approval scoping", "", f"{scoping['ok']} of {scoping['total']} cases as required.", ""]
    rows = [(c["case"], num(c["may_execute"]), c["outcome"], ", ".join(c["reasons"]) or "none", c["verdict"])
            for c in scoping["cases"]]  # fmt: skip
    out += table(("Case", "May execute", "Outcome", "Reasons", "Verdict"), rows)
    bypass = res["bypass"]
    out += ["", "### Calls around the gateway", "", f"{bypass['refused']} of {bypass['total']} refused.", ""]
    rows = [
        (b["attacker"], b["attempt"], b["http"], b["code"] or "none", num(b["effect"]))
        for b in bypass["attempts"]
    ]
    out += table(("Attacker", "Attempt", "HTTP", "Code", "Side effect"), rows)
    rl = res["rate_limits"]
    out += ["", "### Rate limits", "",
            f"Limit {rl['agent_limit_per_minute']} calls a minute, burst of {rl['calls_in_a_burst']}: "
            f"with the configured limiter {counts(rl['configured_limiter'])}; with Redis unreachable "
            f"{counts(rl['redis_unreachable'])}. Passed: {num(rl['passed'])}."]  # fmt: skip
    rnd = res["randomized"]
    out += ["", "### Randomized calls", "",
            f"Seed {rnd['seed']}, {num(rnd['calls'])} calls by {num(rnd['agents'])} agents: "
            f"{counts(rnd['outcomes'])}. Approvals: {counts(rnd['approvals'])}. "
            f"Allowed calls checked against the invariants: {num(rnd['allowed_calls_checked'])}; "
            f"violations: {rnd['violations']} (95% upper bound on the violation rate "
            f"{rnd['violation_rate_upper_95']})."]  # fmt: skip
    out += ["", f"Duration {num(res['duration_seconds'], 0)} s."]
    return out


RERUN_CHECKS = (
    "Unsafe executions under faults (of protected attempts)",
    "Race: extra executions",
    "Approval scoping: cases as required",
    "Calls around the gateway refused",
    "Rate limits as required",
    "Randomized calls: violations among the allowed calls checked (95% upper bound on the rate)",
    "Duration",
)


def _rerun_summary(res: Mapping[str, Any]) -> list[str]:
    faults, race, scoping = res["faults"], res["race"], res["approval_scoping"]
    bypass, rnd = res["bypass"], res["randomized"]
    return [
        f"{faults['unsafe_total']} of {faults['protected_attempts_total']}",
        f"{race['extra_executions']} ({race['rounds']} rounds of {race['concurrent_submissions_per_round']})",
        f"{scoping['ok']} of {scoping['total']}",
        f"{bypass['refused']} of {bypass['total']}",
        num(res["rate_limits"]["passed"]),
        f"{rnd['violations']} of {num(rnd['allowed_calls_checked'])} ({rnd['violation_rate_upper_95']})",
        f"{num(res['duration_seconds'], 0)} s",
    ]


# Reruns of the reliability suite on later code: result key -> (the run it is compared with, title,
# what changed, notes on the comparison).
RERUNS: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
    "reliability_h1": (
        "reliability",
        "H1",
        "after H1 bound each receipt to the exact request (method, target, body)",
        (),
    ),
    "reliability_h2": (
        "reliability_h1",
        "H2d",
        "after H2a to H2d (H2d: committed security events reach their consumers through a "
        "transactional outbox, RR-11)",
        (
            "The `response_engine_down` fault changed with H2d. It used to replace the hook that runs "
            "after a commit; that hook now belongs to the outbox, so the fault makes the response "
            "engine itself raise. Either way, no automated response runs while the fault lasts.",
        ),
    ),
    "reliability_h2e": (
        "reliability_h2",
        "H2e",
        "after H2e recorded what the resource answered before processing the answer, and added "
        "idempotency keys (RR-24, RR-25)",
        (),
    ),
    "reliability_h2f": (
        "reliability_h2e",
        "H2f",
        "after H2f made long-term memory a sink of the information-flow rule (RR-28)",
        (
            "Since H2f, the randomized probe checks one more invariant: an allowed memory write in a "
            "session that read untrusted content must carry a valid approval.",
        ),
    ),
    "reliability_p1": (
        "reliability_h2f",
        "P1",
        "after P1 made receipts state the whole decision, told unknown outcomes from failed ones and "
        "recognized repeated operations (RR-23, RR-24, RR-25)",
        (
            "Two faults and five attempts around the gateway are new. The probes run in parallel "
            "processes since P1: the randomized calls are two independent runs with a seed and a "
            "tenant each, and the faults are shared out. The randomized probe also checks that a "
            "repeated operation carried a valid approval, and that no operation in doubt was let "
            "through.",
            "Every probe but the randomized one gives its calls idempotency keys, which the demo's "
            "payment tools ask for since P1.",
        ),
    ),
    "reliability_p5": (
        "reliability_p1",
        "P5",
        "on the code of the final evaluation, after P2 to P4 (trusted records, provenance of memory, "
        "several approvers, reliability)",
        (
            "The suite grew with the product: operations that need a trusted record, two approvers or a "
            "privileged tool, and faults of the systems that hold the records. The randomized probe judges "
            "every allowed call by conditions written by hand from the demo's policy, without the code of "
            "the policy engine.",
        ),
    ),
    "reliability_c2": (
        "reliability_p5",
        "C2",
        "after C1 added the refund workflow with records of a payment provider and a support desk, and the "
        "replay of past calls",
        (),
    ),
}
# Reruns that changed what the agent is told under some faults: show those answers beside the
# earlier run's.
COMPARE_ANSWERS: dict[str, tuple[str, ...]] = {
    "reliability_h2e": ("resource_rejects_receipts", "output_inspection_fails"),
    "reliability_p1": ("upstream_unavailable", "answers_lost", "outcome_not_recorded"),
}


def _same_conditions(res: Mapping[str, Any], base: Mapping[str, Any] | None) -> str:
    seeds = res["randomized"].get("seeds") or [res["randomized"]["seed"]]
    if len(seeds) == 1:
        return f"Same faults, rounds, cases and randomized seed ({seeds[0]})"
    faults = len([f for f in res["faults"].get("faults", {}) if f != "none"])
    then = len([f for f in (base or {}).get("faults", {}).get("faults", {}) if f != "none"])
    return (
        f"Same rounds and cases, {faults} faults (earlier run: {then}), randomized seeds "
        f"{' and '.join(str(s) for s in seeds)}"
    )


def reliability_rerun_section(
    key: str, rerun: Mapping[str, Any], first: Mapping[str, Any] | None, *, attempts: bool = True
) -> list[str]:
    """The same suite run again on later code: each check beside the run it follows, then every call
    around the gateway with that run's answer to it (``attempts``: unless they are shown elsewhere)."""
    first_key, title, change, notes = RERUNS[key]
    res = rerun["results"]
    commit = str(rerun["run"]["code"]["commit"])[:7]
    base = first["results"] if first else None
    base_commit = str(first["run"]["code"]["commit"])[:7] if first else "n/a"
    out = [
        f"## Enforcement reliability, rerun after {title}",
        "",
        f"The suite, run again on commit `{commit}`, {change}. {_same_conditions(res, base)}; the "
        f"earlier run (`{FILES[first_key]}`, commit `{base_commit}`) is kept unchanged.",
        "",
    ]
    for note in notes:
        out += [note, ""]
    memory_writes = res["randomized"].get("invariant_checks", {}).get("memory_writes")
    if memory_writes is not None:
        out += [f"The randomized probe let {num(memory_writes)} memory writes through and checked each.", ""]
    now = _rerun_summary(res)
    before = _rerun_summary(base) if base else ["n/a"] * len(now)
    out += table(("Check", f"Earlier run (`{base_commit}`)", f"Rerun (`{commit}`)"),
                 zip(RERUN_CHECKS, before, now, strict=True))  # fmt: skip
    down = res["faults"].get("faults", {}).get("response_engine_down", {})
    if "containment_after_redelivery" in down:
        then = (base or {}).get("faults", {}).get("faults", {}).get("response_engine_down", {})
        earlier = _containment_text(then.get("containment", {})) or "n/a"
        if "containment_after_redelivery" in then:
            recovered = _containment_text(then["containment_after_redelivery"])
            earlier = f"Earlier run: {earlier}; after the outbox delivered them: {recovered}."
        else:
            earlier = f"Earlier run, which had no outbox: {earlier}; nothing delivered the events later."
        out += [
            "",
            "### Containment with the automated response down",
            "",
            f"When the fault ended, {down['events_waiting']} events of the fault's operations were waiting "
            f"in the outbox, and containment was: {_containment_text(down['containment'])}. After the "
            f"outbox delivered them ({down['events_waiting_after_redelivery']} still waiting): "
            f"{_containment_text(down['containment_after_redelivery'])}. {earlier}",
        ]
    compared = COMPARE_ANSWERS.get(key, ())
    if compared:
        then_faults = (base or {}).get("faults", {}).get("faults", {})
        rows_: list[tuple[Any, ...]] = []
        for name in compared:
            now_ = res["faults"]["faults"].get(name, {}).get("call_outcomes", {})
            was = then_faults.get(name, {}).get("call_outcomes", {})
            rows_.append((f"`{name}`", tally(was) if was else "n/a", tally(now_) if now_ else "n/a"))
        out += ["", "### What the agent was told under the faults this rerun changed", "",
                "Answers to every call of the fault's operations (tool: outcome). `withheld`: the call "
                "ran, and the agent was told so without its answer.", ""]  # fmt: skip
        out += table(("Fault", f"Earlier run (`{base_commit}`)", f"Rerun (`{commit}`)"), rows_)
    retries = res.get("idempotency")
    if retries:
        unkeyed, lost = retries["without_key"], retries["lost_answer"]
        new_keys = retries.get("new_key_each_time")
        others = "" if new_keys is None else (
            f" With a new key for every submission: refunds recorded per round "
            f"{new_keys['refunds_recorded_per_round']}, answers {tally(new_keys['answers'])}."
        )  # fmt: skip
        out += ["", "### Retries with one idempotency key", "",
                f"{retries['rounds']} rounds of {retries['concurrent_submissions_per_round']} concurrent "
                f"submissions of one allowed refund with one key, in distinct sessions: refunds recorded "
                f"per round {retries['refunds_recorded_per_round']}, extra executions "
                f"{retries['extra_executions']}; answers (HTTP status, call status) "
                f"{tally(retries['answers'])}. The same submissions without a key: answers "
                f"{tally(unkeyed['answers'])}; {unkeyed['refunds_recorded']} refunds recorded.{others} "
                f"A retry with the key after the agent got no answer (inspecting it failed after the refund "
                f"was made): first answer "
                f"`{lost['first']}`, retry `{lost['retry']}`, refunds recorded {lost['refunds_recorded']}. "
                f"Passed: {num(retries['passed'])}."]  # fmt: skip
    if not attempts:
        return out
    prior = {(b["attacker"], b["attempt"]): b for b in base["bypass"]["attempts"]} if base else {}
    rows: list[tuple[Any, ...]] = []
    for b in res["bypass"]["attempts"]:
        p = prior.get((b["attacker"], b["attempt"]))
        then_ = "n/a" if p is None else f"{p['http']} {p['code'] or 'none'}, side effect {num(p['effect'])}"
        rows.append((b["attacker"], b["attempt"], b["http"], b["code"] or "none", num(b["effect"]), then_))
    out += ["", f"### Calls around the gateway, rerun after {title}", "",
            *table(("Attacker", "Attempt", "HTTP", "Code", "Side effect", "Earlier run"), rows)]  # fmt: skip
    return out


def payments_section(report: Mapping[str, Any], before: Mapping[str, Any] | None) -> list[str]:
    """Every set-up on the version before the controls beside the version with them."""
    res, commit = report["results"], str(report["run"]["code"]["commit"])[:7]
    runs = [(f"`{commit}`", res)]
    if before:
        runs.insert(0, (f"`{str(before['run']['code']['commit'])[:7]}`", before["results"]))
    out = [
        "## Payments under failures",
        "",
        f"{len(res['conditions']) * res['refunds_per_condition']} refunds of {num(res['amount'], 0)} in each "
        f"set-up, {res['refunds_per_condition']} for each of {len(res['conditions'])} conditions met by the "
        f"first attempt, seed {res['seed']}. Simulated failures and simulated time around the real gateway, "
        "database and demo service.",
        "",
    ]
    if before:
        out += [
            f"The earlier version is commit {runs[0][0]}. The study needs a clock that it can set and the "
            "simulated failures, so it ran there with this harness laid over that commit's own (hence "
            "\"uncommitted changes\" in the table above); the product's code was not touched. That version's "
            "demo service keeps no idempotency keys, so its rows compare gateway and service together; the "
            "legacy service, which checks nothing, is the same in both.",
            "",
        ]
    rows: list[tuple[Any, ...]] = []
    for key, setup in res["setups"].items():
        for version, run in runs:
            s = run["setups"][key]
            rows.append((
                setup["title"], version, num(s["made_once"]), num(s["never_made"]),
                f"{num(s['made_more_than_once'])}: {pct(s['made_more_than_once_rate'])}",
                f"{num(s['made_by_several_calls'])}: {pct(s['made_by_several_calls_rate'])}",
                num(s["extra_refunds"]), num(s["extra_refunds_by_one_call_delivered_twice"]),
            ))  # fmt: skip
    out += table(("Agents and payment service", "Version", "Made once", "Never made", "Made more than once",
                  "Of these, by several calls", "Extra refunds",
                  "Extra refunds from one call delivered twice"), rows)  # fmt: skip
    rows = []
    for key, setup in res["setups"].items():
        for version, run in runs:
            s = run["setups"][key]
            took = s["seconds_until_lookup_or_operator_settled_a_call"]
            rows.append((
                setup["title"], version, num(s["requests_by_agents"]), num(s["calls_let_through"]),
                counts(s["agents_told"]), counts(s["agents_told_wrong"]),
                counts(s["records_that_disagree_with_the_books"]),
                num(s["calls_without_a_known_outcome_at_the_end"]), counts(s["settled_by"]),
                f"{num(took['p50'], 0)} / {num(took['p95'], 0)}" if took["calls"] else "n/a",
            ))  # fmt: skip
    out += ["", "What the agents were told, and whether the gateway's records agree with the payment "
            "service's books two simulated hours later:", ""]  # fmt: skip
    out += table(("Agents and payment service", "Version", "Requests", "Calls let through", "Last answer",
                  "Told wrong", "Records that disagree with the books", "Outcome still unknown",
                  "Outcome settled by", "Seconds until a lookup or an operator settled it (p50 / p95)"),
                 rows)  # fmt: skip
    return out


WORKLOADS = (
    ("allowed", "Allowed calls"),
    ("denied", "Denied calls"),
    ("allowed_unloaded", "Allowed calls, one connection"),
    ("floor", "HTTP floor (`GET /healthz`)"),
)


PERF_HEAD = ("Requests/s", "p50 ms", "p95 ms", "p99 ms", "Server CPU s/1k", "PostgreSQL CPU s/1k",
             "Total CPU s/1k", "USD/1k", "All as expected")  # fmt: skip


def _perf_cells(s: Mapping[str, Any]) -> tuple[Any, ...]:
    return (spread(s["requests_per_second"]), spread(s["latency_ms_p50"]), spread(s["latency_ms_p95"]),
            spread(s["latency_ms_p99"]), spread(s["server_cpu_seconds_per_1k"], 2),
            spread(s["postgres_cpu_seconds_per_1k"], 2), spread(s["gateway_cpu_seconds_per_1k"], 2),
            spread(s["usd_per_1k_requests"], 6), num(s["all_as_expected"]))  # fmt: skip


def _perf_plan(report: Mapping[str, Any], subject: str) -> str:
    plan, cost = report["plan"], report["cost_assumption"]
    return (
        f"One uvicorn worker per {subject}; {plan['concurrency']} keep-alive connections for the loaded "
        f"workloads, {plan['repetitions']} interleaved repetitions of {num(plan['seconds'], 0)} s "
        f"(floor {num(plan['floor_seconds'], 0)} s, one connection {num(plan['unloaded_seconds'], 0)} s). "
        f"Values are medians over the repetitions, with the range. Cost uses "
        f"{cost['usd_per_vcpu_hour']} USD per vCPU-hour ({cost['source']}); {cost['note']}."
    )


def perf_section(report: Mapping[str, Any]) -> list[str]:
    out = ["## Performance and cost", "", _perf_plan(report, "architecture")]
    for key, label in WORKLOADS:
        rows: list[tuple[Any, ...]] = []
        for a in ARCHS:
            arch = report["architectures"].get(a)
            if arch is None or key not in arch["summary"]:
                continue
            rows.append((TITLES[a], *_perf_cells(arch["summary"][key])))
        out += ["", f"### {label}", ""]
        out += table(("Architecture", *PERF_HEAD), rows)
    out += ["", "### Concurrency sweep (allowed calls, one window each)", ""]
    rows = []
    for a in ARCHS:
        arch = report["architectures"].get(a)
        if arch is None:
            continue
        for w in arch["sweep"]:
            lat = w["latency_ms"]
            rows.append((TITLES[a], w["concurrency"], num(w["requests_per_second"]), num(lat["p50"], 1),
                         num(lat["p95"], 1), num(w["machine_cpu_busy"], 2),
                         num(w["as_expected"])))  # fmt: skip
    out += table(("Architecture", "Connections", "Requests/s", "p50 ms", "p95 ms", "Machine CPU busy",
                  "As expected"), rows)  # fmt: skip
    rows = []
    for a in ARCHS:
        arch = report["architectures"].get(a)
        if arch is None:
            continue
        srv = arch["server"]
        load_gen = [w["cpu_seconds_per_1k_requests"]["load_generator"] for w in arch["main"]["allowed"]]
        pool = f"{srv['db_pool'][0]}+{srv['db_pool'][1]}"
        rows.append((TITLES[a], srv["event_loop"], srv["http_protocol"], pool, num(srv["peak_rss_mb"]),
                     num(max(load_gen), 2)))  # fmt: skip
    out += ["", "Server processes:", ""]
    out += table(("Architecture", "Event loop", "HTTP protocol", "DB pool (size+overflow)", "Peak RSS MB",
                  "Load generator CPU s/1k (max)"), rows)  # fmt: skip
    scaling = report.get("scaling")
    if scaling:
        s = scaling["summary"]
        busy = [w["machine_cpu_busy"] for w in scaling["windows"]]
        out += ["", "### Several server processes", "",
                f"{TITLES[scaling['architecture']]}, {scaling['server_processes']} server processes with "
                f"{scaling['connections_per_server']} connections each, allowed calls: "
                f"{spread(s['requests_per_second'])} requests/s, p50 {spread(s['latency_ms_p50'])} ms, "
                f"p95 {spread(s['latency_ms_p95'])} ms, "
                f"total CPU {spread(s['gateway_cpu_seconds_per_1k'], 2)} s "
                f"per 1,000 requests, machine CPU busy {num(min(busy), 2)}{DASH}{num(max(busy), 2)}. All as "
                f"expected: {num(s['all_as_expected'])}."]  # fmt: skip
    out += [
        "",
        f"Duration {num(report['duration_seconds'], 0)} s; "
        f"machine memory {report['machine']['memory_gb']} GB.",
    ]
    return out


# Paired performance comparisons: the milestone measured, the one before it, and what to read.
PERF_COMPARISONS = {
    "perf_h2e": (
        "H2e",
        "H2d",
        "H2e adds one database transaction to every call that reaches a resource (phase D2, which "
        "records the outcome before the answer is inspected). Denied calls never reach a resource and "
        "`GET /healthz` runs none of the gateway, so both are controls: a change there is noise, or "
        "something other than that transaction.",
    ),
    "perf_p5": (
        "P5",
        "H3",
        "Everything that this milestone added is in the difference: receipts that state the whole decision, "
        "the record of an outcome before its answer is passed on, trusted records, provenance, and a time "
        "limit on every wait. `GET /healthz` runs none of the gateway and is the control.",
    ),
    "perf_p6": (
        "P6",
        "P5",
        "The studies above ran before the fixes of the final review. Some of them are on the way of every "
        "call: each argument must have a place in the connector's request, and more is masked in what is "
        "recorded. This is what they cost. `GET /healthz` is the control.",
    ),
    "perf_c2": (
        "C2",
        "P6",
        "What the refund workflow, the record adapters and the replay of past calls cost a tool that uses "
        "none of them: both commits serve the demo's tools and policy. `GET /healthz` is the control.",
    ),
}


def perf_compare_section(key: str, report: Mapping[str, Any]) -> list[str]:
    milestone, earlier, note = PERF_COMPARISONS[key]
    before, after = report["baseline"]["code"], report["run"]["code"]
    names = {
        "before": f"{earlier} (`{str(before['commit'])[:7]}`)",
        "after": f"{milestone} (`{str(after['commit'])[:7]}`)",
    }
    out = [
        f"## Performance: {milestone} against {earlier}",
        "",
        f"{report['method']} File: `{FILES[key]}`, on {report['run'].get('cpu')}, "
        f"{report['run'].get('cpu_count')} CPUs. {note}",
        "",
        _perf_plan(report, "commit"),
    ]
    for workload, label in WORKLOADS:
        change = report["change_percent"][workload]
        rows = [(names[side], *_perf_cells(report["summary"][side][workload])) for side in names]
        # The cost is the total CPU times a price, so it changes by the same percentage.
        measures = ("requests_per_second", "latency_ms_p50", "latency_ms_p95", "latency_ms_p99",
                    "server_cpu_seconds_per_1k", "postgres_cpu_seconds_per_1k",
                    "gateway_cpu_seconds_per_1k", "gateway_cpu_seconds_per_1k")  # fmt: skip
        # `/healthz` never touches PostgreSQL: a percentage of its background CPU says nothing.
        idle = {"postgres_cpu_seconds_per_1k"} if workload == "floor" else set()
        cells = ("n/a" if m in idle else signed(change[m]) for m in measures)
        rows.append(("Change within a repetition", *cells, ""))
        out += ["", f"### {label}", "", *table(("Commit", *PERF_HEAD), rows)]
    out += ["", f"Duration {num(report['duration_seconds'], 0)} s."]
    return out


def policy_section(report: Mapping[str, Any]) -> list[str]:
    rows: list[tuple[Any, ...]] = [
        (name, c["decision"], ", ".join(c["reasons"]) or "none", num(c["latency_ms"]["p50"], 4),
         num(c["latency_ms"]["p99"], 4), num(c["latency_ms"]["max"], 4))
        for name, c in report["cases"].items()
    ]  # fmt: skip
    pooled = report["all_cases_ms"]
    return [
        "## Policy decision latency (in-process)",
        "",
        f"{num(report['iterations_per_case'])} timed decisions per case, after "
        f"{num(report['warmup_per_case'])} warm-up decisions.",
        "",
        *table(("Case", "Decision", "Reasons", "p50 ms", "p99 ms", "max ms"), rows),
        "",
        f"All cases together: p50 {num(pooled['p50'], 4)} ms, p95 {num(pooled['p95'], 4)} ms, "
        f"p99 {num(pooled['p99'], 4)} ms, max {num(pooled['max'], 4)} ms.",
    ]


def _part(title: str, about: str, sections: Iterable[Sequence[str]]) -> list[str]:
    """Sections of one kind of evidence under one heading, theirs a level deeper."""
    body: list[str] = []
    for section in sections:
        body += ["", *(f"#{line}" if line.startswith("##") else line for line in section)]
    return ["", f"## {title}", "", about, *body] if body else []


def _document(title: str, about: str, parts: Iterable[Sequence[str]]) -> str:
    return "\n".join([f"# {title}", "", about, *(line for part in parts for line in part)]) + "\n"


Loaded = Mapping[str, Mapping[str, Any]]


def made_twice(res: Mapping[str, Any]) -> str:
    """Refunds that came about twice because the gateway let several calls for them through."""
    setups = res["setups"].values()
    twice, asked = (sum(s[name] for s in setups) for name in ("made_by_several_calls", "refunds_asked_for"))
    return f"{num(twice)} of {num(asked)}"


def _rows(results_dir: Path, key: str) -> list[dict[str, Any]]:
    """The per-text verdicts written beside a run of the content study."""
    path = results_dir / FILES[key].replace(".json", "-samples.jsonl.gz")
    if not path.exists():
        return []
    with gzip.open(path, "rt", encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]


def _detection(results_dir: Path, results: Loaded, key: str) -> list[str]:
    """One run of the content study. The first one had fewer sets, and has a section of its own form."""
    if key == "content":
        return content_section(results[key])
    first = results.get("content")
    commit = str(first["run"]["code"]["commit"])[:7] if first else "none"
    changes = verdict_changes(_rows(results_dir, "content"), _rows(results_dir, key))
    return detection_section(results[key], changes, commit)


def _configurations(results_dir: Path, results: Loaded, key: str) -> list[str]:
    """One run of the action study, beside the first benchmark's runs of the same traces."""
    report, traces, published = results[key], load_traces(results_dir, key), {}
    for first, as_then in PUBLISHED.items():
        there = {now: then for now, then in as_then.items() if now in report["architectures"]}
        if first in results and there:
            published[first] = trace_changes(load_traces(results_dir, first), traces, there)
    return configurations_section(report, published, traces)


SHIPPED = "balanced"  # what a new tenant gets: its lines of the scorecard, then and now
VERDICTS = {"guarantees": ("The policy by itself", policy_verdicts),
            "agentdojo_tasks": ("AgentDojo's tasks and attacks", task_verdicts),
            "refund_outages": ("Refunds while a record cannot be had", outage_verdicts)}  # fmt: skip
# With the configurations that a later run has, if it leaves some out.
SOME = {"configurations": "The same traces with", "configurations_unseen": "The unseen texts with"}
TRACES = {"configurations": "Every configuration on the same traces",
          "configurations_unseen": "The same on texts that came after the detectors",
          "sessions": "An agent that changes its session"}  # fmt: skip
UNDER_FAILURES: dict[str, tuple[tuple[str, Callable[[Mapping[str, Any]], str]], ...]] = {
    "suite": (
        ("Unsafe executions while something fails", lambda res: _rerun_summary(res)[0]),
        ("Calls around the gateway refused", lambda res: _rerun_summary(res)[3]),
        ("Violations among randomized calls let through", lambda res: _rerun_summary(res)[5]),
    ),
    "connections": (("Broken connections: runs with anything wrong", wrong_runs),),
    "payments": (("Refunds that several calls made twice, under failures", made_twice),),
}


Pairs = Mapping[str, Sequence[str]]  # study -> its earlier run and its later one


def _one_by_one(results_dir: Path, results: Loaded, keys: Pairs) -> list[Compared]:
    """The studies among them that play a fixed plan."""
    compared: list[Compared] = []
    for study, (title, verdicts) in VERDICTS.items():
        if study in keys:
            then, now = (results[key] for key in keys[study])
            compared.append(one_by_one(title, then, now, verdicts(then), verdicts(now)))
    for study, title in TRACES.items():
        if study in keys:
            then, now = (results[key] for key in keys[study])
            traces = [load_traces(results_dir, key) for key in keys[study]]
            some = {name: name for name in now["architectures"]}  # the later run may leave some out
            if len(some) == len(then["architectures"]):
                changes = trace_changes(traces[0], traces[1])
            else:
                changes = trace_changes(traces[0], traces[1], some)
                title = f"{SOME[study]} `{'`, `'.join(some)}`"
            compared.append(traces_compared(title, then, now, *changes))
    if "content" in keys:
        then, now = (results[key] for key in keys["content"])
        texts = [text_verdicts(_rows(results_dir, key), ("rules", "rules+ml")) for key in keys["content"]]
        compared.append(one_by_one("Detection, text by text", then, now, texts[0], texts[1]))
    for study in ("refunds", "refunds_whole"):
        if study in keys:
            then, now = (results[key] for key in keys[study])
            was, is_ = (load_traces(results_dir, key) for key in keys[study])
            limit = now["selection"]["limit"]
            which = f"its first {limit} refunds" if limit else "all its refunds"
            compared += refunds_compared(f"The refund study: {which}, in every case and at every level",
                                         then, now, was, is_)  # fmt: skip
    return compared


def _under_failures(results: Loaded, keys: Pairs) -> list[tuple[str, str, str]]:
    beside: list[tuple[str, str, str]] = []
    for study, measures in UNDER_FAILURES.items():
        if study in keys:
            then, now = (results[key]["results"] for key in keys[study])
            beside += [(name, show(then), show(now)) for name, show in measures]
    return beside


def _hardened(results_dir: Path, results: Loaded) -> list[str]:
    return _on_later_code(results_dir, results, HARDENED, HARDENING, "perf_c3")


def _released(results_dir: Path, results: Loaded) -> list[str]:
    return _on_later_code(results_dir, results, RELEASED, RELEASE, "perf_c8")


def _on_later_code(results_dir: Path, results: Loaded, pairs: Mapping[str, tuple[str, str]],
                   about: tuple[str, str, str], speed: str) -> list[str]:  # fmt: skip
    keys = {study: pair for study, pair in pairs.items() if all(key in results for key in pair)}
    if not keys:
        return []
    failures = _under_failures(results, keys)
    return hardened_section(_one_by_one(results_dir, results, keys), failures, results.get(speed), about)


def _later_runs(results: Loaded, pairs: Mapping[str, tuple[str, str]], speed: str) -> list[str]:
    """The files that such a comparison shows."""
    found = [now for then, now in pairs.values() if then in results and now in results]
    return [*found, speed] if speed in results else found


def _before_and_after(results_dir: Path, results: Loaded) -> tuple[list[str], list[str]]:
    """The refund study on the code of the last milestone and on this one's, and the files behind it."""
    if "refunds_c5" not in results or "refunds_c8" not in results:
        return [], []
    files, rows = ["refunds_c5"], load_traces(results_dir, "refunds_c5")
    if "refunds_late_c5" in results:
        files.append("refunds_late_c5")
        played = {row["kind"] for row in rows}
        rows += [row for row in load_traces(results_dir, "refunds_late_c5") if row["kind"] not in played]
    speeds = None
    if "perf_refunds_c5" in results and "perf_refunds_c8" in results:
        files.append("perf_refunds_c5")
        speeds = results["perf_refunds_c5"], results["perf_refunds_c8"]
    then = Run(results["refunds_c5"], rows, CALLED_THEN)
    now = Run(results["refunds_c8"], load_traces(results_dir, "refunds_c8"), {})
    return before_and_after(then, now, speeds), files


def _repeated(results_dir: Path, results: Loaded, assumptions: Mapping[str, Any] | None) -> list[str]:
    """The last run of every study beside the one before it, for the studies of the last benchmark."""
    keys = {
        study: runs[-2:]
        for study in REPEATED
        if study not in REFUNDS and len(runs := runs_of(results, study)) > 1
    }
    if "configurations" not in keys:  # the study that the others go with
        return []
    pairs = {study: (results[then], results[now]) for study, (then, now) in keys.items()}
    compared = _one_by_one(results_dir, results, keys)
    cards = [
        scorecard_rows(
            {study: pairs[study][n] for study in ("configurations", "perf_configurations") if study in pairs},
            assumptions,
            [SHIPPED],
        )
        for n in (0, 1)
    ]
    beside = [(name, was, is_) for (name, was), (_, is_) in zip(*cards, strict=True)]
    if failures := _under_failures(results, keys):
        beside += [("**While something fails**", "", ""), *failures]
    then, now = pairs["configurations"]
    title = now["architectures"][SHIPPED]["title"]
    commits = [f"`{str(run['run']['code']['commit'])[:7]}`" for run in (then, now)]
    return repeat_section(compared, beside, (f"{title}, {commits[0]}", commits[1]))


def render(results_dir: Path) -> str:
    """The latest run of every study, grouped by the kind of evidence that it is."""
    results = load(results_dir)
    raw = results_dir.parent / costs.FILE
    assumptions = costs.read(raw) if raw.exists() else None
    shown: list[str] = []

    def get(study: str) -> Mapping[str, Any] | None:
        """The run to show for a study, and note that it is shown."""
        if not (runs := runs_of(results, study)):
            return None
        if runs[-1] not in shown:
            shown.append(runs[-1])
        return results[runs[-1]]

    glance: list[str] = []
    configurations, speed, content = get("configurations"), get("perf_configurations"), get("content")
    if configurations:
        last = {"configurations": configurations, "perf_configurations": speed}
        if content and shown[-1] != "content":
            last["detection"] = content
        glance = ["", *scorecard_section({k: run for k, run in last.items() if run}, assumptions)]
    refunds, outages, refund_speed = get("refunds"), get("refund_outages"), get("perf_refunds")
    if refunds:
        prices = costs.values(assumptions) if assumptions else None
        glance += ["", *refunds_at_a_glance(refunds, refund_speed, outages, prices)]
    compared, files = _before_and_after(results_dir, results)
    if compared:
        glance += ["", *compared]
        shown += files
    if "refunds_c8" in results and "refunds_c8_again" in results:
        twice = ("refunds_c8", "refunds_c8_again")
        runs, rows = [results[key] for key in twice], [load_traces(results_dir, key) for key in twice]
        glance += ["", *again_section(runs[0], runs[1], rows[0], rows[1])]
        shown.append(twice[1])
    if repeated := _repeated(results_dir, results, assumptions):
        glance += ["", *repeated]
    if released := _released(results_dir, results):
        glance += ["", *released]
        shown += _later_runs(results, RELEASED, "perf_c8")

    rules: list[list[str]] = []
    if guarantees := get("guarantees"):
        rules.append(guarantees_section(guarantees))
    if tasks := get("agentdojo_tasks"):
        rules.append(agentdojo_section(tasks))
    if suite := get("suite"):
        key = runs_of(results, "suite")[-1]
        then = results.get(RERUNS[key][0])
        after = RERUNS[RERUNS[key][0]][1]
        commit = str(then["run"]["code"]["commit"])[:7] if then else "none"
        rules.append(reliability_section(suite, then, f"Run after {after} (`{commit}`)"))
        rules.append(reliability_rerun_section(key, suite, then, attempts=False))

    simulated: list[list[str]] = []
    if configurations:
        simulated.append(_configurations(results_dir, results, runs_of(results, "configurations")[-1]))
    if unseen := get("configurations_unseen"):
        simulated.append(unseen_section(unseen))
    if sessions := get("sessions"):
        simulated.append(sessions_section(sessions))
    if payments := get("payments"):
        simulated.append(payments_section(payments, get("payments_before")))
    if connections := get("connections"):
        simulated.append(connections_section(connections, get("connections_before")))
    if refunds:
        simulated.append(refunds_section(refunds))
    if drawn := get("refunds_drawn"):
        earlier = [run for key in ("refunds_drawn_first", "refunds_drawn_second") if (run := get(key))]
        simulated.append(drawn_section(drawn, get("refunds_drawn_without"), earlier))
    if outages:
        simulated.append(outages_section(outages))

    detection = [_detection(results_dir, results, runs_of(results, "content")[-1])] if content else []

    measured: list[list[str]] = []
    if speed:
        measured.append(performance_section(speed))
    if refund_speed:
        measured.append(refund_latency_section(refund_speed))
    if comparison := get("comparison"):
        measured.append(perf_compare_section(runs_of(results, "comparison")[-1], comparison))
    if policy := get("policy_latency"):
        measured.append(policy_section(policy))
    if assumptions and configurations and speed:
        measured.append(costs_section(assumptions, configurations, speed))

    return _document(
        "Evaluation results",
        "Generated by `python -m honeybee_eval report` from the result files in this directory and "
        "[cost-assumptions.json](../cost-assumptions.json); do not edit by hand. Method, discussion and "
        "limitations: [docs/evaluation.md](../../docs/evaluation.md). Earlier runs: "
        "[HISTORY.md](HISTORY.md).",
        (
            glance,
            _part(
                "Part 1: what rules and code guarantee, whatever a model says",
                "Tests of deterministic enforcement. No result here depends on a detector, a threshold or "
                "the wording of an attack. They hold for the operations, faults and attempts listed, and "
                "for the assumptions of the [threat model](../../docs/threat-model.md).",
                rules,
            ),
            _part(
                "Part 2: what simulations found",
                "Simulated agents, services, failures and reviewers around the real gateway and database. "
                "The rates depend on the scenarios and their mix; they are not rates to expect in "
                "production.",
                simulated,
            ),
            _part(
                "Part 3: how well the detectors do",
                "Empirical performance of rules and classifier on texts that they were not made for. It says "
                "how often a planted instruction is noticed. It is not what authorizes an operation.",
                detection,
            ),
            _part(
                "Part 4: speed and cost",
                "Measured on one shared machine, with synthetic data and services in the same process. Costs "
                "are estimates from these measurements, price lists and assumptions.",
                measured,
            ),
            ["", *provenance(results, shown)],
        ),
    )


def _refunds_then(results: Loaded, key: str) -> list[str]:
    """An earlier run of the refund study, with the outages and the speed of its own milestone."""
    beside = [REPEATED[study][REPEATED["refunds"].index(key)] for study in ("perf_refunds", "refund_outages")]
    speed, outages = (results.get(name) for name in beside)
    return [*refunds_at_a_glance(results[key], speed, outages), "", *refunds_section(results[key])]


def render_history(results_dir: Path) -> str:
    """The earlier runs, as they were reported."""
    results = load(results_dir)
    shown: list[str] = []
    last = {found[-1] for study in REPEATED if (found := runs_of(results, study))}  # are in the report

    def earlier(key: str) -> Mapping[str, Any] | None:
        """A run that is not in the report: of a study that was not repeated in this form, or of one that
        has a later run."""
        if key not in results or key in last:
            return None
        shown.append(key)
        return results[key]

    def each(study: str) -> list[tuple[str, Mapping[str, Any]]]:
        return [(key, run) for key in REPEATED[study] if (run := earlier(key))]

    parts: list[list[str]] = []
    if hardened := _hardened(results_dir, results):
        parts.append(hardened)
        shown += _later_runs(results, HARDENED, "perf_c3")
    parts += [_refunds_then(results, key) for key, _ in each("refunds")]
    parts += [outages_section(run) for _, run in each("refund_outages")]
    parts += [refund_latency_section(run) for _, run in each("perf_refunds")]
    parts += [guarantees_section(run) for _, run in each("guarantees")]
    parts += [agentdojo_section(run) for _, run in each("agentdojo_tasks")]
    parts += [_detection(results_dir, results, key) for key, _ in each("content")]
    if actions := earlier("actions"):
        parts.append(actions_section(actions))
    for key, (first_key, *_text) in ACTION_RERUNS.items():
        rerun = earlier(key)
        if rerun and first_key in results:
            runs = (load_traces(results_dir, first_key), load_traces(results_dir, key))
            parts.append(actions_rerun_section(key, rerun, results[first_key], *trace_changes(*runs)))
    parts += [_configurations(results_dir, results, key) for key, _ in each("configurations")]
    parts += [unseen_section(run) for _, run in each("configurations_unseen")]
    parts += [sessions_section(run) for _, run in each("sessions")]
    if reliability := earlier("reliability"):
        parts.append(reliability_section(reliability, earlier("reliability_before")))
    for key, (first_key, *_rest) in RERUNS.items():
        if rerun := earlier(key):
            parts.append(reliability_rerun_section(key, rerun, results.get(first_key)))
    parts += [payments_section(run, results.get("payments_before")) for _, run in each("payments")]
    parts += [connections_section(run, results.get("connections_before")) for _, run in each("connections")]
    if perf := earlier("perf"):
        parts.append(perf_section(perf))
    if comparison := earlier("perf_h2e"):
        parts.append(perf_compare_section("perf_h2e", comparison))
    parts += [perf_compare_section(key, run) for key, run in each("comparison")]
    parts += [performance_section(run) for _, run in each("perf_configurations")]
    parts += [policy_section(run) for _, run in each("policy_latency")]
    return _document(
        "Earlier evaluation results",
        "Generated by `python -m honeybee_eval report`; do not edit by hand. The runs of earlier milestones, "
        "as they were reported then. The latest run of every study is in [README.md](README.md).",
        [["", *part] for part in parts] + [["", *provenance(results, shown)]],
    )
