"""Hybrid threat detection: deterministic rules, statistical models and optional LLM analysis.

Detection produces *risk signals*. It never grants access: the policy engine consumes a
``RiskAssessment`` and can only become stricter because of it (ADR-0004).
"""

from honeybee.detection.base import DetectionContext, Finding, RiskAssessment, Surface
from honeybee.detection.engine import DetectionEngine, build_default_engine

__all__ = [
    "DetectionContext",
    "DetectionEngine",
    "Finding",
    "RiskAssessment",
    "Surface",
    "build_default_engine",
]
