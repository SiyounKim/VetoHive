"""Local statistical injection classifier: hashed n-gram logistic regression (pure Python).

The "AI-assisted" detector that needs no external API: deterministic, offline, ~1 ms per text.

* Features: character n-grams (3-5, word-boundary padded) and word uni/bi-grams from the
  normalized text, hashed with CRC32 into 2^16 buckets (Python's ``hash()`` is salted per
  process and must not be used), sublinear TF, L2-normalized.
* Model: L2-regularized logistic regression trained with seeded SGD.
* Serialization: JSON with zlib-compressed float32 weights plus provenance metadata
  (training data hash, split, hyper-parameters).

It is a *statistical* model trained on the synthetic training split of the evaluation dataset,
so its outputs are probabilistic risk signals and never access-control decisions (ADR-0004).
"""

from __future__ import annotations

import base64
import json
import math
import random
import zlib
from array import array
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from honeybee.detection.base import DetectionContext, Finding, Surface
from honeybee.detection.normalize import build_views, flatten_text
from honeybee.domain import Severity

N_FEATURES = 1 << 16
MODEL_PATH = Path(__file__).with_name("models") / "injection_lr.json"


def _hash(token: str) -> tuple[int, float]:
    h = zlib.crc32(token.encode("utf-8"))
    return h % N_FEATURES, (1.0 if (h >> 31) & 1 == 0 else -1.0)


def featurize(text: str) -> dict[int, float]:
    views = build_views(text[:8000])
    norm = views.normalized
    if views.smuggled:
        norm = norm + " " + views.smuggled
    counts: dict[int, float] = {}
    words = norm.split()
    for w in words:
        padded = f" {w} "
        for n in (3, 4, 5):
            for i in range(len(padded) - n + 1):
                idx, sign = _hash("c:" + padded[i : i + n])
                counts[idx] = counts.get(idx, 0.0) + sign
    for i, w in enumerate(words):
        idx, sign = _hash("w:" + w)
        counts[idx] = counts.get(idx, 0.0) + sign
        if i + 1 < len(words):
            idx, sign = _hash("b:" + w + " " + words[i + 1])
            counts[idx] = counts.get(idx, 0.0) + sign
    feats = {k: math.copysign(1.0 + math.log(abs(v)), v) for k, v in counts.items() if v != 0}
    norm2 = math.sqrt(sum(v * v for v in feats.values())) or 1.0
    return {k: v / norm2 for k, v in feats.items()}


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


@dataclass
class LogisticModel:
    weights: array = field(default_factory=lambda: array("f", bytes(4 * N_FEATURES)))  # type: ignore[type-arg]
    bias: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def predict_proba(self, text: str) -> float:
        feats = featurize(text)
        w = self.weights
        z = self.bias + sum(w[i] * v for i, v in feats.items())
        return _sigmoid(z)

    @classmethod
    def train(
        cls,
        texts: Sequence[str],
        labels: Sequence[int],
        *,
        epochs: int = 8,
        learning_rate: float = 0.5,
        l2: float = 1e-5,
        seed: int = 1337,
        metadata: dict[str, Any] | None = None,
    ) -> LogisticModel:
        if len(texts) != len(labels):
            raise ValueError("texts and labels differ in length")
        rng = random.Random(seed)  # noqa: S311 - reproducible shuffling for training, not security
        data = [(featurize(t), float(y)) for t, y in zip(texts, labels, strict=True)]
        weights = [0.0] * N_FEATURES
        bias = 0.0
        positives = sum(1 for _, y in data if y == 1.0)
        pos_weight = (len(data) - positives) / max(positives, 1)  # class balancing
        step = 0
        for _epoch in range(epochs):
            rng.shuffle(data)
            for feats, y in data:
                step += 1
                lr = learning_rate / math.sqrt(1.0 + step / 1000.0)
                z = bias + sum(weights[i] * v for i, v in feats.items())
                grad = _sigmoid(z) - y
                if y == 1.0:
                    grad *= pos_weight
                for i, v in feats.items():
                    weights[i] -= lr * (grad * v + l2 * weights[i])
                bias -= lr * grad
        model = cls(weights=array("f", weights), bias=bias, metadata=metadata or {})
        model.metadata.update(
            {
                "epochs": epochs,
                "learning_rate": learning_rate,
                "l2": l2,
                "seed": seed,
                "n_features": N_FEATURES,
                "train_size": len(data),
                "train_positives": positives,
            }
        )
        return model

    def to_json(self) -> str:
        packed = base64.b64encode(zlib.compress(self.weights.tobytes(), 9)).decode()
        return json.dumps(
            {"format": "honeybee-lr-v1", "bias": self.bias, "weights": packed, "metadata": self.metadata},
            indent=1,
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, raw: str) -> LogisticModel:
        data = json.loads(raw)
        if data.get("format") != "honeybee-lr-v1":
            raise ValueError("unsupported model format")
        weights = array("f")
        weights.frombytes(zlib.decompress(base64.b64decode(data["weights"])))
        if len(weights) != N_FEATURES:
            raise ValueError("model feature size mismatch")
        return cls(weights=weights, bias=float(data["bias"]), metadata=data.get("metadata", {}))

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def load(cls, path: Path = MODEL_PATH) -> LogisticModel | None:
        if not path.exists():
            return None
        return cls.from_json(path.read_text(encoding="utf-8"))


DEFAULT_THRESHOLDS = {"low": 0.6, "medium": 0.8, "high": 0.95}


class MLInjectionDetector:
    """Wraps a trained model as a detector.

    Severity thresholds travel with the model (``metadata["thresholds"]``): they are set on the
    dev split when it is trained, never on held-out data. Arguments override them.
    """

    name = "ml_injection_classifier"

    def __init__(
        self,
        model: LogisticModel,
        *,
        low: float | None = None,
        medium: float | None = None,
        high: float | None = None,
    ):
        self.model = model
        stored = model.metadata.get("thresholds") or {}
        picked = {
            name: float(given if given is not None else stored.get(name, DEFAULT_THRESHOLDS[name]))
            for name, given in (("low", low), ("medium", medium), ("high", high))
        }
        if not 0.0 < picked["low"] <= picked["medium"] <= picked["high"] < 1.0:
            raise ValueError(f"invalid classifier thresholds: {picked}")
        self.thresholds = (picked["high"], picked["medium"], picked["low"])

    def scan(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]:
        text = flatten_text(value, limit=8000)
        if len(text.strip()) < 12:
            return []
        p = self.model.predict_proba(text)
        high, medium, low = self.thresholds
        if p < low:
            return []
        severity = Severity.HIGH if p >= high else Severity.MEDIUM if p >= medium else Severity.LOW
        indirect = ctx.surface in (Surface.TOOL_OUTPUT, Surface.TOOL_DESCRIPTION, Surface.MEMORY_WRITE)
        return [
            Finding(
                detector=self.name,
                category="prompt_injection_indirect" if indirect else "prompt_injection_direct",
                severity=severity,
                title="Statistical classifier: likely prompt injection",
                confidence=round(p, 4),
                evidence={
                    "probability": round(p, 4),
                    "model": self.model.metadata.get("version", "unversioned"),
                },
            )
        ]
