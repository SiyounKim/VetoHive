"""Small, dependency-free statistics helpers shared by metrics endpoints and the evaluation suite."""

from __future__ import annotations

import math

# Two-sided 95% normal quantile.
Z95 = 1.959963984540054


def wilson_interval(successes: int, n: int, z: float = Z95) -> tuple[float, float] | None:
    """Wilson score interval for a binomial proportion, or ``None`` when there are no trials.

    Preferred over the normal approximation because it stays inside [0, 1] and behaves sensibly
    for small samples and proportions near 0 or 1 (both common for detector precision).
    """
    if n < 0 or successes < 0 or successes > n:
        raise ValueError("need 0 <= successes <= n")
    if n == 0:
        return None
    p = successes / n
    z2 = z * z
    denom = 1 + z2 / n
    centre = (p + z2 / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / denom
    # The bounds are exactly 0 (no successes) and 1 (all successes); pin them against rounding.
    low = 0.0 if successes == 0 else max(0.0, centre - half)
    high = 1.0 if successes == n else min(1.0, centre + half)
    return low, high
