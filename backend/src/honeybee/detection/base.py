"""Detection data model: findings, contexts and risk aggregation.

Every finding carries a severity, a confidence (where meaningful), redacted evidence and a
recommended response. Findings feed the policy engine only through ``RiskAssessment``, which
can only *escalate* a decision (ADR-0004).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from honeybee.domain import RecommendedAction, Severity, severity_to_action
from honeybee.policy.facts import RiskFacts, ToolFacts


class Surface(StrEnum):
    """Where the scanned content came from (changes how findings are interpreted)."""

    TOOL_ARGS = "tool_args"  # produced by the (possibly manipulated) model
    TOOL_OUTPUT = "tool_output"  # returned by a resource: untrusted data channel
    LLM_PROMPT = "llm_prompt"
    LLM_COMPLETION = "llm_completion"
    TOOL_DESCRIPTION = "tool_description"  # registry: tool poisoning
    MEMORY_WRITE = "memory_write"


@dataclass(frozen=True, slots=True)
class Finding:
    detector: str
    category: str
    severity: Severity
    title: str
    confidence: float = 1.0
    evidence: Mapping[str, Any] = field(default_factory=dict)
    recommended_action: RecommendedAction | None = None
    counts_toward_score: bool = True  # False for category tags derived from another finding

    @property
    def action(self) -> RecommendedAction:
        return self.recommended_action or severity_to_action(self.severity)

    @property
    def effective_severity(self) -> Severity:
        """Low-confidence findings are discounted by one level."""
        if self.confidence >= 0.5 or self.severity == Severity.INFO:
            return self.severity
        return list(Severity)[self.severity.rank - 1]

    def as_dict(self) -> dict[str, Any]:
        return {
            "detector": self.detector,
            "category": self.category,
            "severity": self.severity.value,
            "confidence": round(self.confidence, 3),
            "title": self.title,
            "evidence": dict(self.evidence),
            "recommended_action": self.action.value,
        }


@dataclass(frozen=True, slots=True)
class DetectionContext:
    surface: Surface
    tool: ToolFacts | None = None
    session_labels: frozenset[str] = frozenset()
    agent_id: str | None = None
    tenant_id: str | None = None
    allowed_domains: frozenset[str] = frozenset()


class Detector(Protocol):
    name: str

    def scan(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]: ...


_SEVERITY_WEIGHT = {
    Severity.INFO: 0.0,
    Severity.LOW: 0.2,
    Severity.MEDIUM: 0.5,
    Severity.HIGH: 0.8,
    Severity.CRITICAL: 0.95,
}


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    findings: tuple[Finding, ...] = ()
    detector_errors: tuple[str, ...] = ()
    elapsed_ms: Mapping[str, float] = field(default_factory=dict)

    @property
    def level(self) -> Severity:
        return max((f.effective_severity for f in self.findings), default=Severity.INFO)

    @property
    def score(self) -> float:
        remaining = 1.0
        for f in self.findings:
            if not f.counts_toward_score:
                continue
            remaining *= 1.0 - _SEVERITY_WEIGHT[f.effective_severity] * max(0.0, min(1.0, f.confidence))
        return round(1.0 - remaining, 4)

    @property
    def categories(self) -> frozenset[str]:
        return frozenset(f.category for f in self.findings if f.severity > Severity.INFO)

    @property
    def recommended_action(self) -> RecommendedAction:
        return max((f.action for f in self.findings), default=RecommendedAction.ALLOW)

    @property
    def failed_detectors(self) -> frozenset[str]:
        return frozenset(error.split(":", 1)[0] for error in self.detector_errors)

    def to_facts(self) -> RiskFacts:
        return RiskFacts(
            score=self.score,
            level=self.level,
            categories=self.categories,
            failed_detectors=self.failed_detectors,
        )

    def merged(self, other: RiskAssessment) -> RiskAssessment:
        return RiskAssessment(
            findings=self.findings + other.findings,
            detector_errors=self.detector_errors + other.detector_errors,
            elapsed_ms={**self.elapsed_ms, **other.elapsed_ms},
        )

    def summary(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "score": self.score,
            "categories": sorted(self.categories),
            "findings": [f.as_dict() for f in self.findings],
            "detector_errors": list(self.detector_errors),
        }


def bump(severity: Severity, levels: int = 1) -> Severity:
    order = list(Severity)
    return order[max(0, min(len(order) - 1, severity.rank + levels))]


def snippet(text: str, start: int, end: int, *, radius: int = 40, mask: bool = False) -> str:
    """Evidence excerpt around a match. Masked when the match itself is sensitive."""
    lo, hi = max(0, start - radius), min(len(text), end + radius)
    middle = text[start:end]
    if mask:
        middle = middle[:2] + "…" + middle[-2:] if len(middle) > 6 else "…"
    excerpt = (text[lo:start] + "⟦" + middle + "⟧" + text[end:hi]).replace("\n", " ")
    return ("…" if lo > 0 else "") + excerpt + ("…" if hi < len(text) else "")
