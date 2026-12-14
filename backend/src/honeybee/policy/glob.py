"""Linear-time glob matching for policy patterns.

Policies never contain regular expressions (no ReDoS, no surprising semantics). Patterns
support exactly one wildcard, ``*``, which matches any (possibly empty) sequence of
characters. Everything else matches literally and case-sensitively. The greedy two-pointer
algorithm with single backtrack point runs in O(len(pattern) * len(value)) in the worst
case and O(n) in practice, with no recursion.
"""

from __future__ import annotations

from collections.abc import Iterable
from functools import lru_cache

MAX_PATTERN_LENGTH = 256


def glob_match(pattern: str, value: str) -> bool:
    if pattern == "*":
        return True
    if "*" not in pattern:
        return pattern == value
    p = v = 0
    star_p = -1
    star_v = 0
    plen, vlen = len(pattern), len(value)
    while v < vlen:
        if p < plen and pattern[p] == "*":
            star_p = p
            star_v = v
            p += 1
        elif p < plen and pattern[p] == value[v]:
            p += 1
            v += 1
        elif star_p != -1:
            p = star_p + 1
            star_v += 1
            v = star_v
        else:
            return False
    while p < plen and pattern[p] == "*":
        p += 1
    return p == plen


@lru_cache(maxsize=4096)
def _cached(pattern: str, value: str) -> bool:
    return glob_match(pattern, value)


def any_match(patterns: Iterable[str], value: str) -> bool:
    return any(_cached(p, value) for p in patterns)
