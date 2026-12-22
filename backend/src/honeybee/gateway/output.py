"""Post-execution handling of tool output (the indirect-injection and leakage channel).

Order matters:

1. Scan the raw output (injection, sensitive data) - detection sees what the resource sent.
2. Quarantine: if the output's *attack* risk (injection, poisoning, exfiltration lures; not
   merely sensitive data) reaches the policy's threshold the agent receives a placeholder
   instead of the content. Nothing is retained (we store a hash, not the output).
3. Otherwise redact: credentials always, other data types as the policy's obligations demand.
   Sensitive data is a reason to redact, not to withhold the whole result.
4. Truncate long result lists (``max_output_items``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from honeybee.canonical import sha256_canonical
from honeybee.detection.base import DetectionContext, RiskAssessment
from honeybee.detection.dlp import DATA_TYPES, redact_value
from honeybee.detection.engine import DetectionEngine
from honeybee.jsonutil import jsonable
from honeybee.policy.engine import ObligationSet

ALWAYS_REDACT = frozenset(t.name for t in DATA_TYPES if t.kind == "credential")
DATA_CATEGORIES = frozenset({"sensitive_data_exposure", "credential_exposure"})
_LIST_KEYS = ("items", "results", "data", "records", "rows")


@dataclass(slots=True)
class ProcessedOutput:
    value: Any
    sha256: str
    risk: RiskAssessment
    redactions: dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    quarantined: bool = False


def _truncate(value: Any, limit: int) -> tuple[Any, bool]:
    if isinstance(value, list) and len(value) > limit:
        return value[:limit], True
    if isinstance(value, dict):
        for key in _LIST_KEYS:
            inner = value.get(key)
            if isinstance(inner, list) and len(inner) > limit:
                return {**value, key: inner[:limit]}, True
    return value, False


async def scan_output(
    raw: Any, *, engine: DetectionEngine, ctx: DetectionContext
) -> tuple[Any, RiskAssessment]:
    """Step 1 with every detector, including asynchronous ones (LLM classifier, plugins)."""
    value = jsonable(raw)
    return value, await engine.scan_full_async(value, ctx)


def output_digest(value: Any) -> str:
    """SHA-256 of the output as the resource sent it (canonical JSON); empty if it has no JSON form."""
    try:
        return sha256_canonical(jsonable(value))
    except (TypeError, ValueError):
        return ""


def process_output(
    value: Any, *, obligations: ObligationSet, risk: RiskAssessment, digest: str | None = None
) -> ProcessedOutput:
    """Steps 2-4 for an output already scanned by :func:`scan_output` (``digest``: if known)."""
    if digest is None:
        digest = output_digest(value)
    threshold = obligations.quarantine_output_at
    attack = RiskAssessment(tuple(f for f in risk.findings if f.category not in DATA_CATEGORIES))
    if threshold is not None and attack.findings and attack.level >= threshold:
        placeholder = {
            "quarantined": True,
            "reason": "Tool output withheld by Honeybee: it contains content that looks like an attack "
            "or highly sensitive data. A security reviewer can investigate this tool call.",
            "categories": sorted(risk.categories),
        }
        return ProcessedOutput(placeholder, digest, risk, quarantined=True)
    types = set(ALWAYS_REDACT) | set(obligations.redact_output)
    redacted, counts = redact_value(value, types)
    truncated = False
    if obligations.max_output_items is not None:
        redacted, truncated = _truncate(redacted, obligations.max_output_items)
    return ProcessedOutput(redacted, digest, risk, counts, truncated)
