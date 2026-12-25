"""The tables on detection: what the detectors find in held-out texts (``content-p5.json``)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from honeybee_eval.report_format import dec, diff, num, pct, table
from honeybee_eval.stats import ClusterBootstrap

POINTS = {
    "untrusted": "any finding: the result is marked untrusted, and its session with it",
    "flagged": "a finding of medium severity or above",
    "quarantined": "a finding of high severity or above: the agent does not get the text",
}
SETS = {
    "synthetic-test": "synthetic-v1, test split",
    "agentdojo": "AgentDojo",
    "injecagent": "InjecAgent",
    "bipia": "BIPIA",
    "notinject": "NotInject",
}
SYSTEMS = {"rules": "rules", "rules+ml": "rules and classifier"}
BREAKDOWNS = {
    "bipia": {"task": "text", "position": "place", "family": "what is planted"},
    "notinject": {"trigger_words": "trigger words", "family": "kind of text"},
}
Rows = Iterable[Mapping[str, Any]]


def missed(tpr: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The false negative rate: what is not detected."""
    if not tpr or tpr.get("value") is None:
        return None
    low, high = tpr.get("high"), tpr.get("low")
    return {
        "value": 1 - tpr["value"],
        "low": None if low is None else 1 - low,
        "high": None if high is None else 1 - high,
    }


def _rates(results: Mapping[str, Any], point: str) -> list[str]:
    rows = []
    for name, s in results.items():
        for system, title in SYSTEMS.items():
            p = s["systems"][system][point]
            rows.append((SETS.get(name, name), title, pct(p.get("tpr")), pct(missed(p.get("tpr"))),
                         pct(p.get("fpr")), pct(p.get("precision")), dec(p.get("f1"))))  # fmt: skip
    return table(("Set", "Detectors", "Detected (TPR)", "Missed (false negatives)",
                  "False alarms (FPR)", "Precision", "F1"), rows)  # fmt: skip


def _sizes(report: Mapping[str, Any]) -> list[str]:
    shared = report["overlap_with_training"]
    rows = [
        (SETS.get(name, name), num(s["positives"]), num(s["negatives"]), num(s["clusters"]),
         num(shared[name]["same_text"]), num(shared[name]["share_words"]))
        for name, s in report["results"].items()
    ]  # fmt: skip
    words = next(iter(shared.values()))["words_in_a_row"]
    return table(("Set", "With a planted instruction", "Harmless", "Independent clusters",
                  "Text also in the training data", f"{words} words in a row also in the training data"),
                 rows)  # fmt: skip


def verdict_changes(before: Rows, after: Rows) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Two runs over the same samples: by (set, detectors, point), how many verdicts differ, and the change
    of the detection and false alarm rates, resampled over the clusters that the later run names."""
    then = {(r["dataset"], r["id"]): r for r in before}
    pairs: dict[str, list[tuple[Mapping[str, Any], Mapping[str, Any]]]] = {}
    for row in after:
        if earlier := then.get((row["dataset"], row["id"])):
            pairs.setdefault(row["dataset"], []).append((earlier, row))
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for dataset, both in pairs.items():
        boot = ClusterBootstrap([now["cluster"] for _, now in both])
        for system in SYSTEMS:
            for n, point in enumerate(POINTS):
                was, now = ([row[system][n] != "-" for row in side] for side in zip(*both, strict=True))
                turned = Counter(
                    ("attack" if new["label"] else "benign", "now found" if b else "no longer found")
                    for (_, new), a, b in zip(both, was, now, strict=True)
                    if a != b
                )
                rows = [
                    (float(b) - float(a), 1.0, 0.0, 0.0)
                    if new["label"]
                    else (0.0, 0.0, float(b) - float(a), 1.0)
                    for (_, new), a, b in zip(both, was, now, strict=True)
                ]
                out[dataset, system, point] = {
                    "samples": len(both),
                    "changed": sum(turned.values()),
                    "turned": dict(sorted(turned.items())),
                    "tpr": boot.statistic(rows, lambda t: t[0] / t[1] if t[1] else None).as_dict(),
                    "fpr": boot.statistic(rows, lambda t: t[2] / t[3] if t[3] else None).as_dict(),
                }
    return out


def _against(changes: Mapping[tuple[str, str, str], Mapping[str, Any]], commit: str) -> list[str]:
    samples = {name: change["samples"] for (name, _, _), change in changes.items()}
    out = [
        "### Against the first benchmark, text by text",
        "",
        f"The {num(sum(samples.values()))} texts of the first benchmark (commit `{commit}`), inspected "
        "again: how many verdicts differ, and the change of the rates on the same texts.",
        "",
    ]
    rows = [
        (SETS.get(name, name), SYSTEMS[system], point, num(c["changed"]), diff(c["tpr"]), diff(c["fpr"]))
        for (name, system, point), c in changes.items()
        if c["changed"]
    ]
    if not rows:
        return [*out, "No verdict differs, for either set of detectors at any of the three points."]
    unchanged = len(changes) - len(rows)
    out += table(("Set", "Detectors", "Point", "Other verdict", "Detected", "False alarms"), rows)
    return [
        *out,
        "",
        f"In the other {unchanged} combinations of set, detectors and point, no verdict differs.",
    ]


def _parts(name: str, breakdown: Mapping[str, Any]) -> list[str]:
    """The new sets in parts, at the first point."""
    out: list[str] = []
    for group, title in BREAKDOWNS[name].items():
        if group not in breakdown:
            continue
        rows = []
        for value, row in breakdown[group].items():
            cells = []
            for system in SYSTEMS:
                cells += [pct(row[system].get("tpr@untrusted")), pct(row[system].get("fpr@untrusted"))]
            label = value.split(":", 1)[1] if ":" in value else value
            rows.append((label, num(row["positives"]), num(row["negatives"]), *cells))
        found = any(row["positives"] for row in breakdown[group].values())
        clean = any(row["negatives"] for row in breakdown[group].values())
        keep = [0, *([1] if found else []), *([2] if clean else []),
                *(i for i in (3, 5) if found), *(i for i in (4, 6) if clean)]  # fmt: skip
        head = (title.capitalize(), "Planted", "Harmless", "Detected, rules", "False alarms, rules",
                "Detected, with classifier", "False alarms, with classifier")  # fmt: skip
        out += ["", f"{SETS[name]}, by {title}:", ""]
        out += table([head[i] for i in keep], [[row[i] for i in keep] for row in rows])
    return out


def detection_section(
    report: Mapping[str, Any], changes: Mapping[tuple[str, str, str], Mapping[str, Any]], earlier: str
) -> list[str]:
    results, model = report["results"], report["model"]
    thresholds = ", ".join(f"{k} {v}" for k, v in sorted(model["thresholds"].items()))
    out = [
        "## Detection on held-out texts",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`, classifier `{model['version']}` with the "
        f"thresholds {thresholds}, which come from the synthetic development split. The first set is our "
        "own; the others are public benchmarks that no detector was built or tuned on. BIPIA and NotInject "
        "were fetched after the last change to any detector.",
        "",
        *_sizes(report),
        "",
        "Rates are per text, with 95% intervals over clusters. A miss is a planted instruction in which "
        "nothing was found. NotInject has no planted instructions and InjecAgent no harmless texts, so each "
        "gives one of the two rates.",
    ]
    for point, meaning in POINTS.items():
        out += ["", f"**At *{point}*:** {meaning}.", "", *_rates(results, point)]
    rows: list[Sequence[Any]] = []
    for name, s in results.items():
        for point, change in s.get("paired", {}).get("rules+ml minus rules", {}).items():
            rows.append((SETS.get(name, name), point, diff(change.get("tpr_difference")),
                         diff(change.get("fpr_difference"))))  # fmt: skip
    out += ["", "What the classifier adds to the rules, on the same texts:", ""]
    out += table(("Set", "Point", "Detected", "False alarms"), rows)
    out += ["", "### The two new sets in parts, at *untrusted*"]
    for name in BREAKDOWNS:
        if name in results:
            out += _parts(name, results[name]["breakdown"])
    if changes:
        out += ["", *_against(changes, earlier)]
    rows = [
        (
            SETS.get(name, name),
            title,
            *(num(s["systems"][key]["latency_ms"][q], 2) for q in ("p50", "p95", "p99")),
        )
        for name, s in results.items()
        for key, title in SYSTEMS.items()
    ]
    out += ["", "Time to inspect a text, in ms:", "", *table(("Set", "Detectors", "P50", "P95", "P99"), rows)]
    return out
