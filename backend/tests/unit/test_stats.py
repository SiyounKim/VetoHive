"""Wilson score interval (used for detector precision and the evaluation suite)."""

from __future__ import annotations

import pytest

from honeybee.stats import wilson_interval


@pytest.mark.parametrize(
    ("successes", "n", "low", "high"),
    [
        (5, 10, 0.2366, 0.7634),
        (0, 10, 0.0, 0.2775),
        (10, 10, 0.7225, 1.0),
        (1, 1, 0.2065, 1.0),
        (950, 1000, 0.9347, 0.9619),
    ],
)
def test_known_values(successes: int, n: int, low: float, high: float) -> None:
    interval = wilson_interval(successes, n)
    assert interval is not None
    assert interval == pytest.approx((low, high), abs=1e-4)


def test_no_trials_means_no_estimate() -> None:
    assert wilson_interval(0, 0) is None


@pytest.mark.parametrize(("successes", "n"), [(-1, 5), (6, 5), (0, -1)])
def test_rejects_impossible_counts(successes: int, n: int) -> None:
    with pytest.raises(ValueError, match="successes"):
        wilson_interval(successes, n)


def test_interval_contains_the_point_estimate() -> None:
    for n in range(1, 60):
        for k in range(n + 1):
            interval = wilson_interval(k, n)
            assert interval is not None
            assert 0.0 <= interval[0] <= k / n <= interval[1] <= 1.0
