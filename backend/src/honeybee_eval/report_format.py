"""How the results tables write numbers."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

DASH = chr(0x2013)  # en dash, for ranges
Est = Mapping[str, Any] | None


def pct(e: Est) -> str:
    """A rate with its interval: ``12.3% (8.1-17.9)``."""
    if not e or e.get("value") is None:
        return "n/a"
    value, low, high = e["value"], e.get("low"), e.get("high")
    if low is None or high is None:
        return f"{100 * value:.1f}%"
    return f"{100 * value:.1f}% ({100 * low:.1f}{DASH}{100 * high:.1f})"


def diff(e: Est) -> str:
    """A paired difference in percentage points with its interval."""
    if not e or e.get("value") is None:
        return "n/a"
    return f"{100 * e['value']:+.1f} pp ({100 * e['low']:+.1f} to {100 * e['high']:+.1f})"


def dec(e: Est) -> str:
    """A score in [0, 1] (F1) with its interval."""
    if not e or e.get("value") is None:
        return "n/a"
    return f"{e['value']:.3f} ({e['low']:.3f}{DASH}{e['high']:.3f})"


def num(value: Any, digits: int = 1) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return f"{value:,}"
    return f"{value:,.{digits}f}"


def spread(stat: Mapping[str, Any] | None, digits: int = 1) -> str:
    """Median over repetitions, with the range: ``41.2 (40.1-42.0)``."""
    if not stat or stat.get("median") is None:
        return "n/a"
    lo, hi = stat.get("min"), stat.get("max")
    text = num(stat["median"], digits)
    if lo is None or hi is None or lo == hi:
        return text
    return f"{text} ({num(lo, digits)}{DASH}{num(hi, digits)})"


def table(header: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines


def counts(mapping: Mapping[str, Any]) -> str:
    return ", ".join(f"{k} {v}" for k, v in mapping.items()) or "none"


def tally(mapping: Mapping[str, Any]) -> str:
    """Counts of labels that contain spaces or digits: ``3 × `label`; 1 × `other```."""
    return "; ".join(f"{v} × `{k}`" for k, v in mapping.items()) or "none"
