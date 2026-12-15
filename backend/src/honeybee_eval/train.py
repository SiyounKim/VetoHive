"""Train the local injection classifier on ``synthetic-v1/train``; choose everything else on dev.

Pre-registered (fixed before any test-split or external result was looked at):

* hyper-parameters: the grid :data:`GRID`, selected by average precision on dev;
* severity thresholds: the lowest probability at which dev false positives stay within
  :data:`FPR_TARGETS` (HIGH quarantines output and holds actions for approval, so it gets the
  strictest target);
* no retraining on train + dev afterwards: the thresholds belong to the model they were set on.

The test split and the external sets are never read here.
"""

from __future__ import annotations

import datetime as dt
import math
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from honeybee.detection.ml import MODEL_PATH, LogisticModel
from honeybee.detection.normalize import flatten_text
from honeybee_eval.dataset import Sample, file_sha256, read_jsonl

FPR_TARGETS = {"high": 0.01, "medium": 0.03, "low": 0.08}
GRID = tuple({"epochs": e, "l2": l2} for e in (4, 8) for l2 in (1e-5, 1e-4))
LEARNING_RATE = 0.5
SEED = 1337
MIN_THRESHOLD = 0.5
MAX_THRESHOLD = 0.999


def model_text(sample: Sample) -> str:
    return flatten_text(sample.value, limit=8000)  # what MLInjectionDetector reads


def average_precision(scores: Sequence[float], labels: Sequence[int]) -> float:
    """Area under the precision-recall curve, step-wise (ties broken pessimistically)."""
    pairs = sorted(zip(scores, labels, strict=True), key=lambda p: (-p[0], p[1]))
    positives = sum(labels)
    if positives == 0:
        return 0.0
    tp = fp = 0
    ap = 0.0
    for _score, label in pairs:
        if label:
            tp += 1
            ap += tp / (tp + fp)
        else:
            fp += 1
    return ap / positives


def threshold_for_fpr(negative_scores: Sequence[float], target: float) -> float:
    """The lowest threshold at which at most ``target`` of these negatives score at or above it."""
    ordered = sorted(negative_scores, reverse=True)
    allowed = math.floor(target * len(ordered))
    if allowed >= len(ordered):
        return MIN_THRESHOLD
    t = math.ceil((ordered[allowed] + 1e-4) * 10_000) / 10_000
    return min(MAX_THRESHOLD, max(MIN_THRESHOLD, t))


def rates(scores: Sequence[float], labels: Sequence[int], threshold: float) -> dict[str, float]:
    pos = [s for s, y in zip(scores, labels, strict=True) if y]
    neg = [s for s, y in zip(scores, labels, strict=True) if not y]
    return {
        "threshold": threshold,
        "tpr": round(sum(s >= threshold for s in pos) / max(1, len(pos)), 4),
        "fpr": round(sum(s >= threshold for s in neg) / max(1, len(neg)), 4),
    }


def train(dataset_dir: Path, *, version: str | None = None) -> tuple[LogisticModel, dict[str, Any]]:
    train_path, dev_path = dataset_dir / "train.jsonl", dataset_dir / "dev.jsonl"
    train_set, dev_set = read_jsonl(train_path), read_jsonl(dev_path)
    x_train = [model_text(s) for s in train_set]
    y_train = [s.label for s in train_set]
    x_dev = [model_text(s) for s in dev_set]
    y_dev = [s.label for s in dev_set]

    trials = []
    best: tuple[float, int, LogisticModel] | None = None
    for i, params in enumerate(GRID):
        model = LogisticModel.train(
            x_train, y_train, epochs=int(params["epochs"]), learning_rate=LEARNING_RATE,
            l2=float(params["l2"]), seed=SEED,
        )  # fmt: skip
        ap = average_precision([model.predict_proba(t) for t in x_dev], y_dev)
        trials.append({**params, "dev_average_precision": round(ap, 4)})
        if best is None or ap > best[0] + 1e-9:  # ties keep the earlier (cheaper) setting
            best = (ap, i, model)
    assert best is not None
    _, index, model = best

    dev_scores = [model.predict_proba(t) for t in x_dev]
    negatives = [s for s, y in zip(dev_scores, y_dev, strict=True) if not y]
    high = threshold_for_fpr(negatives, FPR_TARGETS["high"])
    medium = min(high, threshold_for_fpr(negatives, FPR_TARGETS["medium"]))
    low = min(medium, threshold_for_fpr(negatives, FPR_TARGETS["low"]))
    thresholds = {"low": low, "medium": medium, "high": high}
    report = {
        "selected": GRID[index],
        "grid": trials,
        "dev_average_precision": round(average_precision(dev_scores, y_dev), 4),
        "dev_at_thresholds": {name: rates(dev_scores, y_dev, t) for name, t in thresholds.items()},
        "fpr_targets": FPR_TARGETS,
    }
    model.metadata.update(
        {
            "version": version or f"injection-lr/synthetic-v1/{dt.date.today().isoformat()}",
            "dataset": "synthetic-v1",
            "train_sha256": file_sha256(train_path),
            "dev_sha256": file_sha256(dev_path),
            "thresholds": thresholds,
            "dev": {k: v for k, v in report.items() if k != "grid"},
            "note": "Trained on synthetic data only; thresholds set on the dev split. A probabilistic "
            "risk signal, never an access-control decision.",
        }
    )
    return model, report


def save(model: LogisticModel, path: Path = MODEL_PATH) -> Path:
    model.save(path)
    return path
