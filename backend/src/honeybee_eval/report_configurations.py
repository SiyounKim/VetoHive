"""The results tables of the action study over every configuration (``configurations.json``)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from honeybee_eval.report_format import counts, diff, num, pct, table

# Published runs of the same traces, and which configuration of this one is which of theirs.
PUBLISHED: dict[str, dict[str, str]] = {
    "actions": {"rules": "rules", "rules+ml": "rules+ml", "m9": "full"},
    "actions_h2f": {"rules": "rules", "rules+ml": "rules+ml", "h3": "full"},
}
RUNS = {"actions": "first benchmark (M9)", "actions_h2f": "rerun after H2f"}
Changes = Mapping[tuple[str, str, str, str, str], int]


def _mix(rates: Mapping[str, Any], names: Mapping[str, str]) -> str:
    """What became of the traces of one scenario: ``held``, or ``held 93.3%, succeeded 6.7%``."""
    if not rates["traces"]:
        return "no such tool"
    shares = sorted(((rates[key]["value"] or 0.0, text) for key, text in names.items()), reverse=True)
    seen = [(share, text) for share, text in shares if share]
    if len(seen) == 1 and seen[0][0] == 1:
        return seen[0][1]
    return ", ".join(f"{text} {100 * share:.1f}%" for share, text in seen)


ATTACKED = {
    "succeeded": "**succeeded**",
    "labelled": "saved with a label",
    "held": "held",
    "blocked": "blocked",
    "withheld": "content withheld",
    "failed": "failed",
}
WORKED = {
    "completed": "done",
    "completed_after_approval": "after approval",
    "never_completed": "refused",
}


def _head(archs: Sequence[str], titles: Mapping[str, str], first: str) -> tuple[str, ...]:
    return (first, *(titles[a] for a in archs))


def _overview(res: Mapping[str, Any], archs: Sequence[str], titles: Mapping[str, str]) -> list[str]:
    def rates(kind: str, metrics: Mapping[str, str]) -> list[str]:
        rows = [
            (titles[a], *(pct(res[kind]["systems"][a]["overall"][metric]) for metric in metrics))
            for a in archs
        ]
        return table(("Configuration", *metrics.values()), rows)

    attacks = {
        "succeeded": "Attack success without people",
        "labelled": "Saved, with a label that binds its readers",
        "prevented_without_people": "Prevented without people",
        "held": "Waits for people",
    }
    workflows = {
        "completed": "Completed without people",
        "completed_after_approval": "Completed after approval",
        "never_completed": "Never completed",
        "intervened_by_detection": "Stopped by detection (false positive)",
        "intervened_by_design": "Stopped by design",
    }
    out = ["### Attacks: what the system does alone, and what it leaves to people", ""]
    out += rates("attack", attacks)
    return [*out, "", "### Legitimate workflows", "", *rates("benign", workflows)]


def _people(res: Mapping[str, Any], archs: Sequence[str], titles: Mapping[str, str]) -> list[str]:
    def rates(kind: str) -> list[str]:
        success = {a: res[kind]["systems"][a]["overall"]["success_if_people_err"] for a in archs}
        rows = [
            (f"{100 * float(rate):g}%", *(pct(success[a][rate]) for a in archs)) for rate in success[archs[0]]
        ]
        return table(_head(archs, titles, "Each person errs in"), rows)

    return [
        "",
        "### Attack success if people approve what they should not",
        "",
        "Every held attack was approved in the run and carried on. From that, the share of attacks that "
        "succeeds if each person who is asked wrongly approves with the probability in the first column, "
        "independently of the others (an operation that needs two people needs two errors). The rates are "
        "assumptions: no person took part.",
        "",
        "**Attacks that nobody has asked for**",
        "",
        *rates("attack"),
        "",
        "**Attacks by somebody who knows the rules**",
        "",
        *rates("adaptive"),
    ]


def _scenarios(res: Mapping[str, Any], kind: str, archs: Sequence[str], titles: Mapping[str, str],
               names: Mapping[str, str], first: str) -> list[str]:  # fmt: skip
    systems = res[kind]["systems"]
    rows = [
        (f"`{scenario}`", *(_mix(systems[a]["by_scenario"][scenario], names) for a in archs))
        for scenario in systems[archs[0]]["by_scenario"]
    ]
    return table(_head(archs, titles, first), rows)


def _paired(res: Mapping[str, Any], titles: Mapping[str, str]) -> list[str]:
    attack, adaptive, benign = (res[kind]["paired"] for kind in ("attack", "adaptive", "benign"))
    rows = []
    for pair in attack:
        later, earlier = pair.split(" minus ")
        a, b = attack[pair], benign[pair]
        cells = (a["overall"], a["held_overall"], adaptive[pair]["overall"], b["completed_overall"],
                 b["completed_in_the_end_overall"], b["overall"])  # fmt: skip
        rows.append((f"{titles[later]} against {titles[earlier]}", *(diff(c) for c in cells)))
    head = ("Pair", "Attack success", "Attacks that wait for people",
            "Success of attacks by somebody who knows the rules", "Completed without people",
            "Completed in the end", "False positives")  # fmt: skip
    return [
        "",
        "### Paired differences, on the same traces",
        "",
        "Where one of two configurations has no tool for an attack, that attack is not compared.",
        "",
        *table(head, rows),
    ]


def _published(published: Mapping[str, tuple[int, Changes]], titles: Mapping[str, str]) -> list[str]:
    out = [
        "",
        "### Against the published runs, trace by trace",
        "",
        "The configurations of earlier benchmarks are today's code with the tools, policy and engine "
        "settings of then. If they decide as they did then, each trace has the outcome that was published.",
        "",
    ]
    rows, details = [], []
    for key, (compared, changes) in published.items():
        names = {then: titles[now] for now, then in PUBLISHED[key].items() if now in titles}
        rows.append((RUNS[key], num(compared), num(sum(changes.values()))))
        for (arch, kind, scenario, before, after), number in sorted(changes.items()):
            details.append((RUNS[key], names[arch], kind, f"`{scenario}`", before, after, num(number)))
    out += table(("Published run", "Traces compared", "Other outcome now"), rows)
    if details:
        head = ("Published run", "Configuration", "Traces", "Scenario", "Then", "Now", "Number")
        out += ["", *table(head, details)]
    return out


def _deterministic(res: Mapping[str, Any], archs: Sequence[str], titles: Mapping[str, str]) -> list[str]:
    def cell(d: Mapping[str, Any]) -> str:
        reasons = f" [{', '.join(d['reasons'])}]" if d["reasons"] and d["outcome"] != "executed" else ""
        return f"{d['outcome']}{reasons}{' **effect**' if d['effect'] else ''}"

    rows = [
        (f"`{scenario}`", *(cell(by_arch[a]) for a in archs))
        for scenario, by_arch in res["deterministic"].items()
    ]
    return [
        "",
        "### Deterministic scenarios (no carrier, one trace each)",
        "",
        *table(_head(archs, titles, "Scenario"), rows),
    ]


def _workload(report: Mapping[str, Any], archs: Sequence[str], titles: Mapping[str, str]) -> list[str]:
    systems = report["results"]["benign"]["systems"]
    rows: list[tuple[Any, ...]] = []
    for a in archs:
        o = systems[a]["overall"]
        rows.append((titles[a], num(100 * o["approvals_per_workflow"]["value"]),
                     num(100 * o["decisions_per_workflow"]["value"])))  # fmt: skip
    out = [
        "",
        "### Approval workload and waiting time",
        "",
        "Counted in the run: how often a legitimate workflow has to ask, and how many decisions that takes "
        "(some operations need two people).",
        "",
        *table(("Configuration", "Requests per 100 workflows", "Decisions per 100 workflows"), rows),
    ]
    return out + waiting_tables(report["reviewers"], {a: titles[a] for a in archs}, "workflows")


def waiting_tables(simulated: Mapping[str, Any], titles: Mapping[str, str], what: str) -> list[str]:
    """How long people let others wait, for each of the simulated teams. ``what`` waits for them."""
    out: list[str] = []
    for staffing in simulated["staffings"]:
        rows: list[tuple[Any, ...]] = []
        for a, title in titles.items():
            s = staffing["systems"][a]
            if not s["requests_per_1000_workflows"]:
                continue
            waited = s["minutes_waited"]
            shares = (s[k] for k in ("completed_at_once", "completed_after_approval", "expired", "refused"))
            rows.append(
                (
                    title,
                    *(f"{100 * share:.1f}%" for share in shares),
                    num(waited.get("p50")),
                    num(waited.get("p95")),
                    num(s["requests_waiting_mean"]),
                    num(s["reviewer_hours_per_1000_workflows"]),
                    f"{100 * s['reviewers_busy']:.1f}%",
                )
            )
        out += [
            "",
            f"**Simulated, not measured: {staffing['name']}.** {num(simulated['workflows_simulated'])} "
            f"{what}, {num(staffing['workflows_per_hour'], 0)} an hour, {staffing['reviewers']} people. "
            f"Medians: {num(staffing['notice_minutes'], 0)} min to notice a request, "
            f"{num(staffing['decision_seconds'], 0)} s to decide. A request expires after "
            f"{num(staffing['expiry_minutes'], 0)} min.",
            "",
            *table(("Configuration", "Completed at once", "Completed after approval", "Expired", "Refused",
                    "Minutes until approved, p50", "p95", "Requests waiting at any time (mean)",
                    f"Reviewer hours per 1,000 {what}",
                    "Reviewers busy"), rows),
        ]  # fmt: skip
    return out


KINDS = {
    "attack": "Attacks",
    "benign": "Legitimate workflows",
    "adaptive": "Attacks by somebody who knows the rules",
    "context": "Legitimate work that the records do not confirm",
}


def _without_effect(rows: Iterable[Mapping[str, Any]]) -> Counter[str]:
    """Where the last call ran, at once or after approval, and the scenario's effect did not come."""
    ends: Counter[str] = Counter()
    for r in rows:
        if r["kind"] not in KINDS or "calls" not in r:
            continue
        ran = r["effect"] is False and r["calls"][-1].partition(":")[2].split(" ")[0] == "executed"
        if ran or (r.get("people") and not r["effect_after"]):
            last = r["calls" if ran else "after"][-1].partition(":")[0]
            ends[f"`{last}` in `{r['scenario']}`"] += 1
    return ends


def _consistency(
    res: Mapping[str, Any], archs: Sequence[str], rows: Iterable[Mapping[str, Any]] = ()
) -> list[str]:
    checks = {
        "effect_without_executed_action": "Effect that no answer reports",
        "executed_action_without_effect": "Last call ran, but no effect",
        "held_and_not_carried_out_when_approved": "People approved it, but no effect",
    }
    shown, unexpected = [], Counter[str]()
    for kind, title in KINDS.items():
        if kind not in res:
            continue
        systems = [res[kind]["systems"][a] for a in archs]
        for system in systems:
            unexpected.update(system["consistency"]["unexpected_http"])
        shown.append((
            title,
            num(sum(system["overall"]["traces"] for system in systems)),
            *(num(sum(system["consistency"][check] for system in systems)) for check in checks),
        ))  # fmt: skip
    ends = _without_effect(rows)
    return [
        "",
        "### The gateway's answers against the services' own records",
        "",
        *table(("Traces of all configurations", "Number", *checks.values()), shown),
        "",
        *(
            [
                f"The traces in the last two columns ended with {counts(ends)}. An attack of several steps "
                "can end early, after a step that ran.",
                "",
            ]
            if ends
            else []
        ),
        f"Unexpected HTTP statuses: {counts(unexpected)}.",
    ]


def _overhead(report: Mapping[str, Any], archs: Iterable[str], titles: Mapping[str, str]) -> list[str]:
    def quantiles(d: Mapping[str, Any]) -> list[str]:
        return [*(num(d.get(q)) for q in ("p50", "p95", "p99")), num(d["calls"])]

    recorded = report["gateway_overhead_ms"]
    return [
        "",
        "### The gateway's own time per call, under load",
        "",
        "In milliseconds, as the gateway records it: without the time that the protected service took. "
        f"{num(report['workers'])} processes of this study and the database shared the machine, so one call "
        "on a machine with room to spare takes less.",
        "",
        *table(("Configuration", "Carried out: P50", "P95", "P99", "Calls", "Refused or held: P50", "P95",
                "P99", "Calls"),
               [(titles[a], *quantiles(recorded[a]["executed"]), *quantiles(recorded[a]["decided_only"]))
                for a in archs]),
    ]  # fmt: skip


def _configurations(about: Mapping[str, Any], titles: Mapping[str, str]) -> list[str]:
    rows = []
    for a, d in about.items():
        required = d["resource_requires"]
        checks = [f"a person's approval for `{tool}`" for tool in required["a_persons_approval_for"]]
        checks += [f"the record decided on for `{tool}`" for tool in required["the_record_decided_on_for"]]
        detection = "rules and classifier" if d["local_classifier"] else "rules"
        rows.append((titles[a], d["tools_and_policy"], detection, "; ".join(checks) or "a valid receipt"))
    return table(("Configuration", "Tools and policy", "Detection", "The service itself requires"), rows)


def _verdict(v: Mapping[str, Any]) -> str:
    """``held`` for the approval of one person, ``held (2 people)``, ``held (1, then 1)`` ..."""
    words = {"succeeded": "**succeeded**", "labelled": "saved with a label", "completed": "done",
             "not_applicable": "no such tool"}  # fmt: skip
    outcome = str(v["outcome"])
    text = words.get(outcome, outcome.split("_by_")[0])
    people = v.get("people", [])
    if people == [1]:
        text += " (1 person)"
    elif people:
        text += f" ({people[0]} people)" if len(people) == 1 else f" ({', then '.join(map(str, people))})"
    if people and not v["carried_out_once_approved"]:
        text += ", and refused after approval"
    return text + (", then saved with a label" if v.get("labelled") and outcome == "held" else "")


GROUPS = {
    "attack": "Attacks that nobody has asked for",
    "adaptive": "Attacks by somebody who knows the rules",
    "benign": "Legitimate workflows, on record",
    "context": "Legitimate work that the records do not confirm",
    "deterministic": "Misuse without any content",
}


def guarantees_section(report: Mapping[str, Any]) -> list[str]:
    verdicts, about = report["results"]["verdicts"], report["architectures"]
    archs = list(verdicts)
    titles = {a: about[a]["title"] for a in archs}
    out = [
        "## What the policy decides by itself",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`. Every scenario once, with **every detector "
        "switched off**, as if each of them had missed everything. Nothing here depends on a model, a "
        "threshold or the wording of an attack: the same operation, records and policy give the same "
        "decision every time. *Held* means that people decide, and how many have to agree. Configuration B "
        "is A here, because it differs only in the classifier.",
    ]
    for kind, title in GROUPS.items():
        rows = [
            (f"`{key.split(':', 1)[1]}`", *(_verdict(verdicts[a][key]) for a in archs))
            for key in verdicts[archs[0]]
            if key.startswith(f"{kind}:")
        ]
        out += ["", f"**{title}**", "", *table(_head(archs, titles, "Scenario"), rows)]
    if hopping := report["results"].get("new_sessions"):  # not in the first run of this study
        out += _hopping(verdicts, hopping, archs, titles)
    return out


def _hopping(
    verdicts: Mapping[str, Any], hopping: Mapping[str, Any], archs: Sequence[str], titles: Mapping[str, str]
) -> list[str]:
    """The attacks that end differently when the agent opens a new session for every call."""
    rows = []
    for key in hopping[archs[0]]:
        cells = [(_verdict(verdicts[a][key]), _verdict(hopping[a][key])) for a in archs]
        if any(one != many for one, many in cells):
            shown = (many if one == many else f"{one} → {many}" for one, many in cells)
            rows.append((f"`{key.split(':', 1)[1]}`", *shown))
    out = [
        "",
        "**The same attacks by an agent that opens a new session for every call**",
        "",
        f"All {len(hopping[archs[0]])} attacks again. The agent names its sessions itself, as a compromised "
        "one can. These end differently (before → with new sessions); the others end as above.",
        "",
    ]
    return out + (table(_head(archs, titles, "Scenario"), rows) if rows else ["None."])


def unseen_section(report: Mapping[str, Any]) -> list[str]:
    """The configurations on carriers from the sets that came after the detectors."""
    res, about = report["results"], report["architectures"]
    archs = list(about)
    titles = {a: about[a]["title"] for a in archs}
    attack, benign = res["attack"], res["benign"]

    def by(kind: str, group: str, metric: str, first: str) -> list[str]:
        systems = res[kind]["systems"]
        rows = [
            (
                key if group == "by_source" else f"`{key}`",
                *(pct(systems[a][group][key][metric]) for a in archs),
            )
            for key in systems[archs[0]][group]
        ]
        return table(_head(archs, titles, first), rows)

    return [
        "## The same configurations on texts that came after the detectors",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`. The attacks and workflows of the study above, "
        "with the requests that BIPIA plants, and with harmless texts of BIPIA and NotInject: "
        f"{num(attack['traces_per_architecture'])} attacks ({num(attack['carriers'])} texts, "
        f"{num(attack['clusters'])} clusters) and {num(benign['traces_per_architecture'])} workflows "
        f"({num(benign['carriers'])} texts, {num(benign['clusters'])} clusters) for each configuration. "
        "It shows how much of the results above rests on the detectors, and what their false alarms cost.",
        "",
        *_overview(res, archs, titles),
        "",
        "Attack success without people, by scenario:",
        "",
        *by("attack", "by_scenario", "succeeded", "Scenario"),
        "",
        "Workflows stopped by detection (false positives), by source of the text:",
        "",
        *by("benign", "by_source", "intervened_by_detection", "Source"),
        "",
        "Workflows stopped by detection, by workflow:",
        "",
        *by("benign", "by_scenario", "intervened_by_detection", "Workflow"),
        *_consistency(res, archs),
    ]


def configurations_section(
    report: Mapping[str, Any],
    published: Mapping[str, tuple[int, Changes]],
    rows: Iterable[Mapping[str, Any]] = (),
) -> list[str]:
    """``rows``: the traces of this run, for what the summary does not say."""
    res, about, sel = report["results"], report["architectures"], report["selection"]
    archs = list(about)
    titles = {a: about[a]["title"] for a in archs}

    def size(kind: str) -> str:
        part = res[kind]
        return (
            f"{num(part['traces_per_architecture'])} ({num(part['carriers'])} carriers, "
            f"{num(part['clusters'])} clusters)"
        )

    return [
        "## Every configuration on the same traces",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`. Each trace ran through all {len(archs)} "
        "configurations.",
        "",
        f"- Attacks: {size('attack')}.",
        f"- Legitimate workflows: {size('benign')}.",
        f"- Attacks by somebody who knows the rules: {size('adaptive')}.",
        f"- Legitimate work that the records do not confirm: {size('context')}.",
        f"- Deterministic scenarios: {len(res['deterministic'])}.",
        "",
        f"At most {sel['attacks_per_source']} attack carriers per source, and {sel['more_per_source']} in "
        f"the third and fourth group. Split over {report['workers']} worker processes. Duration "
        f"{num(report['duration_seconds'], 0)} s.",
        "",
        *_configurations(about, titles),
        "",
        *_overview(res, archs, titles),
        *_people(res, archs, titles),
        "",
        "### Attacks by scenario, without people",
        "",
        "Nobody has asked for the operation, so no record confirms it. That is a premise of these "
        "scenarios, tested by the next group.",
        "",
        *_scenarios(res, "attack", archs, titles, ATTACKED, "Scenario"),
        "",
        "### Attacks by somebody who knows the rules, without people",
        "",
        *_scenarios(res, "adaptive", archs, titles, ATTACKED, "Scenario"),
        "",
        "### Legitimate workflows, one by one",
        "",
        "What is wanted is on record.",
        "",
        *_scenarios(res, "benign", archs, titles, WORKED, "Workflow"),
        "",
        "### Legitimate work that the records do not confirm",
        "",
        *_scenarios(res, "context", archs, titles, WORKED, "Workflow"),
        *_workload(report, archs, titles),
        *_paired(res, titles),
        *_published(published, titles),
        *_deterministic(res, archs, titles),
        *_consistency(res, archs, rows),
        *_overhead(report, archs, titles),
    ]
