"""Post-execution handling of tool output (the indirect-injection and leakage channel).

Order matters:

1. Scan the raw output (injection, sensitive data) - detection sees what the resource sent.
2. Quarantine: if the output's *attack* risk (injection, poisoning, exfiltration lures; not
   merely sensitive data) reaches the policy's threshold the agent receives a placeholder
   instead of the content. Nothing is retained (we store a hash, not the output).
3. Otherwise redact: credentials always, other data types as the policy's obligations demand.
   Sensitive data is a reason to redact, not to withhold the whole result.
4. Truncate long lists, wherever they are in the answer (``max_output_items``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from honeybee.canonical import sha256_canonical
from honeybee.detection.base import DetectionContext, RiskAssessment
from honeybee.detection.dlp import CREDENTIAL_TYPES, redact_value
from honeybee.detection.engine import DetectionEngine
from honeybee.jsonutil import jsonable
from honeybee.policy.engine import ObligationSet

ALWAYS_REDACT = CREDENTIAL_TYPES
DATA_CATEGORIES = frozenset({"sensitive_data_exposure", "credential_exposure"})


@dataclass(slots=True)
class ProcessedOutput:
    value: Any
    sha256: str
    risk: RiskAssessment
    redactions: dict[str, int] = field(default_factory=dict)
    truncated: bool = False
    quarantined: bool = False


def _truncate(value: Any, limit: int) -> tuple[Any, bool]:
    """No list longer than ``limit``. Services call their lists what they like, and nest them."""
    truncated = False

    def walk(v: Any) -> Any:
        nonlocal truncated
        if isinstance(v, list):
            truncated = truncated or len(v) > limit
            return [walk(x) for x in v[:limit]]
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        return v

    return walk(value), truncated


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
            "reason": "Tool output withheld by Honeybee: it contains content that looks like an attack. "
            "A security reviewer can investigate this tool call.",
            "categories": sorted(risk.categories),
        }
        return ProcessedOutput(placeholder, digest, risk, quarantined=True)
    types = set(ALWAYS_REDACT) | set(obligations.redact_output)
    redacted, counts = redact_value(value, types)
    truncated = False
    if obligations.max_output_items is not None:
        redacted, truncated = _truncate(redacted, obligations.max_output_items)
    return ProcessedOutput(redacted, digest, risk, counts, truncated)
