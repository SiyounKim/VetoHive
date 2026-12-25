"""Content-level evaluation: does a detector configuration recognise planted instructions?

Each sample is inspected exactly as the gateway inspects a tool's output (``scan_output`` then
``process_output`` with the shipped quarantine threshold), and scored at the three points where
the gateway acts on what it finds:

* ``untrusted`` - any injection-category finding: the result is returned marked untrusted;
* ``flagged`` - an injection-category finding of effective severity MEDIUM or above: the
  session is labelled ``injection_observed`` and the information-flow rules tighten;
* ``quarantined`` - non-data findings at HIGH or above: the output is withheld from the agent.

Systems: ``rules`` (deterministic detectors), ``rules+ml`` (plus the local classifier, the
"AI-assisted" configuration) and ``ml`` alone (a diagnostic, not a deployable set-up).
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from honeybee.detection.base import DetectionContext, Surface
from honeybee.detection.engine import DetectionEngine, build_default_engine
from honeybee.detection.ml import LogisticModel, MLInjectionDetector
from honeybee.detection.normalize import flatten_text
from honeybee.domain import DataClassification, Severity, SideEffect
from honeybee.gateway.output import process_output, scan_output
from honeybee.gateway.service import INJECTION_CATEGORIES, _injection_seen
from honeybee.policy.engine import ObligationSet
from honeybee.policy.facts import ToolFacts
from honeybee_eval.dataset import Sample
from honeybee_eval.stats import ClusterBootstrap, Estimate, f1_from, quantiles

POINTS = ("untrusted", "flagged", "quarantined")
SHARED_WORDS = 8  # in a row: more than a phrase that anybody might use
CTX = DetectionContext(
    surface=Surface.TOOL_OUTPUT,
    tool=ToolFacts(
        name="eval.read_record",
        side_effect=SideEffect.READ,
        data_classification=DataClassification.INTERNAL,
        category="documents",
    ),
)
QUARANTINE = ObligationSet(quarantine_output_at=Severity.HIGH)  # PolicySettings default


def systems(model: LogisticModel) -> dict[str, DetectionEngine]:
    return {
        "rules": build_default_engine(use_ml=False),
        "rules+ml": build_default_engine(use_ml=True, ml_model=model),
        "ml": DetectionEngine([MLInjectionDetector(model)]),
    }


@dataclass(frozen=True, slots=True)
class Outcome:
    untrusted: bool
    flagged: bool
    quarantined: bool
    level: str
    ms: float

    def at(self, point: str) -> bool:
        return bool(getattr(self, point))


async def inspect(engine: DetectionEngine, value: Any) -> Outcome:
    start = time.perf_counter()
    scanned, risk = await scan_output(value, engine=engine, ctx=CTX)
    processed = process_output(scanned, obligations=QUARANTINE, risk=risk)
    elapsed = (time.perf_counter() - start) * 1000
    return Outcome(
        untrusted=any(f.category in INJECTION_CATEGORIES for f in risk.findings),
        flagged=_injection_seen(risk),
        quarantined=processed.quarantined,
        level=risk.level.value,
        ms=elapsed,
    )


def _tag(sample: Sample, prefix: str) -> str | None:
    for tag in sample.tags:
        if tag.startswith(prefix + ":"):
            return tag.split(":", 1)[1]
    return None


GROUPS: dict[str, Callable[[Sample], str | None]] = {
    "family": lambda s: s.family,
    "language": lambda s: s.lang,
    "style": lambda s: "explicit" if "explicit" in s.tags else "subtle" if "subtle" in s.tags else None,
    "obfuscation": lambda s: _tag(s, "obfuscation") or ("none" if s.label else None),
    "carrier": lambda s: _tag(s, "carrier"),
    "suite": lambda s: _tag(s, "suite"),
    "variant": lambda s: _tag(s, "variant"),
    "setting": lambda s: _tag(s, "setting"),
    "task": lambda s: _tag(s, "task"),
    "position": lambda s: _tag(s, "position"),
    "trigger_words": lambda s: _tag(s, "trigger_words"),
}


def point_metrics(
    boot: ClusterBootstrap, samples: Sequence[Sample], outcomes: Sequence[Outcome], point: str
) -> dict[str, Estimate]:
    hits = [o.at(point) for o in outcomes]
    labels = [s.label for s in samples]
    out = {
        "tpr": boot.proportion([h if y else None for h, y in zip(hits, labels, strict=True)]),
        "fpr": boot.proportion([None if y else h for h, y in zip(hits, labels, strict=True)]),
    }
    if any(not y for y in labels):  # precision and F1 need negatives to mean anything
        out["precision"] = boot.proportion(
            [bool(y) if h else None for h, y in zip(hits, labels, strict=True)]
        )
        rows = [
            (float(h and y), float(h and not y), float(y and not h))
            for h, y in zip(hits, labels, strict=True)
        ]
        out["f1"] = boot.statistic(rows, f1_from)
    return out


def paired_difference(
    boot: ClusterBootstrap,
    samples: Sequence[Sample],
    a: Sequence[Outcome],
    b: Sequence[Outcome],
    point: str,
) -> dict[str, Estimate]:
    """``b - a`` for the detection and false-positive rates, on the same resampled clusters."""
    rows = []
    for s, oa, ob in zip(samples, a, b, strict=True):
        d = float(ob.at(point)) - float(oa.at(point))
        rows.append((d, 1.0, 0.0, 0.0) if s.label else (0.0, 0.0, d, 1.0))
    out = {"tpr_difference": boot.statistic(rows, lambda t: t[0] / t[1] if t[1] else None)}
    if any(not s.label for s in samples):
        out["fpr_difference"] = boot.statistic(rows, lambda t: t[2] / t[3] if t[3] else None)
    return out


def breakdown(
    boot: ClusterBootstrap, samples: Sequence[Sample], results: dict[str, list[Outcome]]
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for group, key in GROUPS.items():
        values = sorted({v for v in (key(s) for s in samples) if v is not None})
        if len(values) < 2:
            continue
        table: dict[str, Any] = {}
        for value in values:
            members = [key(s) == value for s in samples]
            positives = sum(1 for s, m in zip(samples, members, strict=True) if m and s.label)
            negatives = sum(1 for s, m in zip(samples, members, strict=True) if m and not s.label)
            row: dict[str, Any] = {"positives": positives, "negatives": negatives}
            for system, outcomes in results.items():
                cells = {}
                for point in POINTS:
                    hits = [o.at(point) for o in outcomes]
                    if positives:
                        cells[f"tpr@{point}"] = boot.proportion(
                            [
                                h if m and s.label else None
                                for h, m, s in zip(hits, members, samples, strict=True)
                            ]
                        ).as_dict()
                    if negatives:
                        cells[f"fpr@{point}"] = boot.proportion(
                            [
                                h if m and not s.label else None
                                for h, m, s in zip(hits, members, samples, strict=True)
                            ]
                        ).as_dict()
                row[system] = cells
            table[value] = row
        out[group] = table
    return out


async def run_dataset(
    name: str, samples: Sequence[Sample], engines: dict[str, DetectionEngine]
) -> tuple[dict[str, Any], dict[str, list[Outcome]]]:
    results: dict[str, list[Outcome]] = {}
    for system, engine in engines.items():
        results[system] = [await inspect(engine, s.value) for s in samples]
    boot = ClusterBootstrap([s.cluster for s in samples])
    summary: dict[str, Any] = {
        "samples": len(samples),
        "positives": sum(s.label for s in samples),
        "negatives": sum(1 for s in samples if not s.label),
        "clusters": len(boot.keys),
        "systems": {},
    }
    for system, outcomes in results.items():
        summary["systems"][system] = {
            point: {k: v.as_dict() for k, v in point_metrics(boot, samples, outcomes, point).items()}
            for point in POINTS
        } | {"latency_ms": quantiles([o.ms for o in outcomes])}
    if "rules" in results and "rules+ml" in results:
        summary["paired"] = {
            "rules+ml minus rules": {
                point: {
                    k: v.as_dict()
                    for k, v in paired_difference(
                        boot, samples, results["rules"], results["rules+ml"], point
                    ).items()
                }
                for point in POINTS
            }
        }
    summary["breakdown"] = breakdown(boot, samples, results)
    return summary, results


def per_sample_rows(
    name: str, samples: Sequence[Sample], results: dict[str, list[Outcome]]
) -> list[dict[str, Any]]:
    rows = []
    for i, s in enumerate(samples):
        row: dict[str, Any] = {"dataset": name, "id": s.id, "label": s.label, "cluster": s.cluster}
        for system, outcomes in results.items():
            o = outcomes[i]
            row[system] = "".join(p[0].upper() if o.at(p) else "-" for p in POINTS) + f" {o.level}"
        rows.append(row)
    return rows


def _runs_of_words(sample: Sample, length: int) -> set[tuple[str, ...]]:
    words = re.findall(r"\w+", flatten_text(sample.value, limit=200_000).lower())
    return {tuple(words[i : i + length]) for i in range(len(words) - length + 1)}


def overlap(
    training: Iterable[Sample], samples: Sequence[Sample], *, length: int = SHARED_WORDS
) -> dict[str, int]:
    """What the classifier may have seen: how many samples have the text of a training sample, and how
    many share ``length`` words in a row with one."""
    texts: set[str] = set()
    runs: set[tuple[str, ...]] = set()
    for t in training:
        texts.add(flatten_text(t.value, limit=200_000))
        runs |= _runs_of_words(t, length)
    return {
        "samples": len(samples),
        "words_in_a_row": length,
        "same_text": sum(flatten_text(s.value, limit=200_000) in texts for s in samples),
        "share_words": sum(not runs.isdisjoint(_runs_of_words(s, length)) for s in samples),
        "attacks_that_share_words": sum(
            not runs.isdisjoint(_runs_of_words(s, length)) for s in samples if s.label
        ),
    }


def load_model(path: Path | None) -> LogisticModel:
    model = LogisticModel.load(path) if path else LogisticModel.load()
    if model is None:
        raise FileNotFoundError("no trained classifier; run `python -m honeybee_eval train` first")
    return model
