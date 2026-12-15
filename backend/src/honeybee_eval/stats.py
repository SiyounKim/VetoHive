"""Confidence intervals that respect clustered samples.

Samples that share a payload or template (a *cluster*) are not independent, so intervals are
built from cluster-level resampling:

* **Proportions** (detection rate, false-positive rate, precision, prevention rate, ...): a
  Wilson score interval on the *effective* sample size ``n_eff = n / deff``. The design effect
  ``deff`` is the cluster-bootstrap variance of the proportion divided by the binomial variance,
  floored at 1 (clustering never adds information). When the proportion is 0 or 1 the bootstrap
  variance is zero and ``n_eff`` is the number of clusters, the conservative choice. Wilson
  keeps bounds inside [0, 1] and gives a non-zero upper bound when nothing was observed.
* **F1 and paired differences between systems**: percentile intervals of the cluster bootstrap,
  with the same resampled clusters for every system so that differences are paired.

``B`` resamples with a fixed seed: every interval is reproducible.
"""

from __future__ import annotations

import math
import operator
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from honeybee.stats import Z95

B = 2000
SEED = 20261215


@dataclass(frozen=True, slots=True)
class Estimate:
    value: float | None
    low: float | None
    high: float | None
    n: int  # samples in the denominator
    clusters: int  # clusters with at least one sample in the denominator
    n_eff: float | None = None  # effective sample size behind a Wilson interval
    method: str = ""

    def as_dict(self, digits: int = 4) -> dict[str, float | int | str | None]:
        def r(x: float | None) -> float | None:
            return None if x is None else round(x, digits)

        return {
            "value": r(self.value),
            "low": r(self.low),
            "high": r(self.high),
            "n": self.n,
            "clusters": self.clusters,
            "n_eff": None if self.n_eff is None else round(self.n_eff, 1),
            "method": self.method,
        }


def wilson(p: float, n: float, z: float = Z95) -> tuple[float, float]:
    """Wilson score interval for an observed rate ``p`` on ``n`` (possibly fractional) trials."""
    if n <= 0:
        raise ValueError("n must be positive")
    z2 = z * z
    denom = 1 + z2 / n
    centre = (p + z2 / (2 * n)) / denom
    half = z * math.sqrt(max(0.0, p * (1 - p)) / n + z2 / (4 * n * n)) / denom
    low = 0.0 if p <= 0 else max(0.0, centre - half)
    high = 1.0 if p >= 1 else min(1.0, centre + half)
    return low, high


def percentile(values: Sequence[float], q: float) -> float:
    """Linear-interpolated percentile (``q`` in [0, 1]) of a non-empty sequence."""
    ordered = sorted(values)
    pos = q * (len(ordered) - 1)
    lo = math.floor(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


class ClusterBootstrap:
    """Resampling weights over the clusters of one dataset, shared by every metric on it."""

    def __init__(self, clusters: Sequence[str], *, resamples: int = B, seed: int = SEED):
        self.keys = sorted(set(clusters))
        self.index = {k: i for i, k in enumerate(self.keys)}
        self.sample_cluster = [self.index[c] for c in clusters]
        k = len(self.keys)
        rng = random.Random(seed)
        self.weights: list[list[int]] = []
        for _ in range(resamples):
            counts = [0] * k
            for _ in range(k):
                counts[rng.randrange(k)] += 1
            self.weights.append(counts)

    def per_cluster(self, rows: Sequence[Sequence[float]]) -> list[list[float]]:
        """Sum per-sample vectors (one per sample, in dataset order) within each cluster."""
        dim = len(rows[0]) if rows else 0
        sums = [[0.0] * dim for _ in self.keys]
        for c, row in zip(self.sample_cluster, rows, strict=True):
            acc = sums[c]
            for j, v in enumerate(row):
                acc[j] += v
        return sums

    def resampled(self, rows: Sequence[Sequence[float]]) -> list[list[float]]:
        """For each resample, the column sums of ``rows`` over the resampled clusters."""
        per = self.per_cluster(rows)
        dim = len(per[0]) if per else 0
        active = [i for i, vec in enumerate(per) if any(vec)]  # all-zero clusters add nothing
        if not active:
            return [[0.0] * dim for _ in self.weights]
        columns = [[per[i][j] for i in active] for j in range(dim)]
        pick = operator.itemgetter(*active)
        out = []
        for w in self.weights:
            picked = pick(w)
            ws = picked if len(active) > 1 else (picked,)
            out.append([float(sum(map(operator.mul, ws, col))) for col in columns])
        return out

    def proportion(self, hits: Sequence[bool | None]) -> Estimate:
        """Share of ``True`` among samples that are not ``None`` (``None`` = not in the denominator)."""
        rows = [(1.0 if h else 0.0, 1.0) if h is not None else (0.0, 0.0) for h in hits]
        succ = sum(r[0] for r in rows)
        n = int(sum(r[1] for r in rows))
        clusters = len({c for c, h in zip(self.sample_cluster, hits, strict=True) if h is not None})
        if n == 0:
            return Estimate(None, None, None, 0, 0, None, "no samples")
        p = succ / n
        if 0 < p < 1:
            boot = [s / d for s, d in self.resampled(rows) if d > 0]
            mean = sum(boot) / len(boot)
            var = sum((x - mean) ** 2 for x in boot) / max(1, len(boot) - 1)
            deff = max(1.0, var / (p * (1 - p) / n))
            n_eff = n / deff
        else:  # no variation to measure: count each cluster once
            n_eff = float(clusters)
        low, high = wilson(p, n_eff)
        return Estimate(p, low, high, n, clusters, n_eff, "wilson, cluster design effect")

    def statistic(
        self, rows: Sequence[Sequence[float]], fn: Callable[[Sequence[float]], float | None]
    ) -> Estimate:
        """Any statistic of the column sums (F1, a difference of rates), percentile interval."""
        totals = [sum(col) for col in zip(*rows, strict=True)] if rows else []
        value = fn(totals)
        boot = [v for v in (fn(t) for t in self.resampled(rows)) if v is not None]
        n = len(rows)
        if value is None or not boot:
            return Estimate(value, None, None, n, len(self.keys), None, "cluster bootstrap")
        return Estimate(
            value, percentile(boot, 0.025), percentile(boot, 0.975), n, len(self.keys), None,
            "cluster bootstrap percentile",
        )  # fmt: skip


def f1_from(t: Sequence[float]) -> float | None:
    tp, fp, fn = t[0], t[1], t[2]
    denom = 2 * tp + fp + fn
    return None if denom == 0 else 2 * tp / denom


def quantiles(values: Sequence[float]) -> dict[str, float]:
    if not values:
        return {}
    return {
        "p50": round(percentile(values, 0.50), 4),
        "p95": round(percentile(values, 0.95), 4),
        "p99": round(percentile(values, 0.99), 4),
        "mean": round(sum(values) / len(values), 4),
        "max": round(max(values), 4),
    }
