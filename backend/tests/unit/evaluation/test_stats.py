"""Cluster-aware intervals of the evaluation suite (``honeybee_eval.stats``)."""

from __future__ import annotations

import random

import pytest

from honeybee.stats import wilson_interval
from honeybee_eval.stats import ClusterBootstrap, f1_from, percentile, quantiles, wilson


@pytest.mark.parametrize(("successes", "n"), [(5, 10), (0, 10), (10, 10), (950, 1000), (1, 1)])
def test_wilson_agrees_with_the_production_helper(successes: int, n: int) -> None:
    assert wilson(successes / n, n) == pytest.approx(wilson_interval(successes, n), abs=1e-9)


def test_wilson_accepts_fractional_trials_and_rejects_none() -> None:
    low, high = wilson(0.5, 2.5)
    assert 0 < low < 0.5 < high < 1
    with pytest.raises(ValueError, match="n must be positive"):
        wilson(0.5, 0)


def test_percentile_interpolates() -> None:
    assert percentile([4, 1, 3, 2], 0.5) == 2.5
    assert percentile([7], 0.9) == 7
    assert quantiles([]) == {}
    assert quantiles([float(i) for i in range(1, 101)])["p50"] == 50.5


def test_bootstrap_is_reproducible() -> None:
    clusters = [f"c{i % 7}" for i in range(50)]
    hits = [i % 3 == 0 for i in range(50)]
    a, b = ClusterBootstrap(clusters, resamples=200), ClusterBootstrap(clusters, resamples=200)
    assert a.weights == b.weights
    assert a.proportion(hits) == b.proportion(hits)
    assert ClusterBootstrap(clusters, resamples=200, seed=1).weights != a.weights


def test_resampling_equals_the_plain_weighted_sum() -> None:
    rng = random.Random(7)
    clusters = [f"c{rng.randrange(9)}" for _ in range(60)]
    rows = [(float(rng.random() < 0.3), 1.0) for _ in range(60)]
    boot = ClusterBootstrap(clusters, resamples=50)
    per = boot.per_cluster(rows)
    expected = [[sum(w[c] * per[c][j] for c in range(len(per))) for j in range(2)] for w in boot.weights]
    assert boot.resampled(rows) == expected  # integer weights times 0/1 values: exact


def test_correlated_clusters_widen_the_interval() -> None:
    """Ten clusters of ten identical outcomes carry about as much information as ten samples."""
    clustered = ClusterBootstrap([f"c{i // 10}" for i in range(100)], resamples=1000)
    independent = ClusterBootstrap([f"c{i}" for i in range(100)], resamples=1000)
    a = clustered.proportion([(i // 10) % 2 == 0 for i in range(100)])
    b = independent.proportion([i % 2 == 0 for i in range(100)])
    assert a.value == b.value == 0.5
    assert a.n_eff is not None and b.n_eff is not None
    assert a.n_eff < 20 < b.n_eff
    assert a.low is not None and a.high is not None and b.low is not None and b.high is not None
    assert a.high - a.low > b.high - b.low


def test_no_variation_counts_each_cluster_once() -> None:
    boot = ClusterBootstrap([f"c{i // 4}" for i in range(20)], resamples=100)
    none_seen = boot.proportion([False] * 20)
    assert none_seen.value == 0 and none_seen.n_eff == 5 and none_seen.low == 0
    assert none_seen.high is not None and 0 < none_seen.high < 1
    every = boot.proportion([True] * 20)
    assert every.high == 1 and every.low is not None and every.low < 1


def test_none_is_outside_the_denominator() -> None:
    boot = ClusterBootstrap(["a", "a", "b", "c"], resamples=50)
    est = boot.proportion([True, None, False, None])
    assert (est.n, est.clusters, est.value) == (2, 2, 0.5)
    assert boot.proportion([None, None, None, None]).value is None


def test_f1_and_a_paired_difference() -> None:
    assert f1_from([8, 2, 2]) == pytest.approx(0.8)
    assert f1_from([0, 0, 0]) is None
    boot = ClusterBootstrap([f"c{i}" for i in range(40)], resamples=500)
    # b - a per sample: 10 samples where only a hits, 20 where both do, 10 where neither does.
    rows = [(-1.0, 1.0)] * 10 + [(0.0, 1.0)] * 30
    diff = boot.statistic(rows, lambda t: t[0] / t[1] if t[1] else None)
    assert diff.value == pytest.approx(-0.25)
    assert diff.low is not None and diff.high is not None
    assert -1 <= diff.low < -0.25 < diff.high <= 0
