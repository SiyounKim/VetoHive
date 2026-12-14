"""Statistical behavioural anomaly detection per agent.

The gateway computes a ``BehaviorSnapshot`` from the decision log (current windows plus
historical baselines). This detector is pure: it applies robust thresholds with a Poisson
floor on the standard deviation, so low-volume agents do not alert on tiny absolute changes.
During cold start (insufficient history) only absolute thresholds apply.

Signals: request-rate spikes, first use of a tool, resource breadth (enumeration), denial
bursts (probing / privilege escalation attempts) and unusual hours.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from honeybee.detection.base import DetectionContext, Finding
from honeybee.domain import Severity, SideEffect

MIN_HISTORY_BUCKETS = 12  # one hour of 5-minute buckets
MIN_HISTORY_CALLS = 50


@dataclass(frozen=True, slots=True)
class BehaviorSnapshot:
    calls_last_5m: int = 0
    baseline_calls_mean: float | None = None  # per 5-minute bucket
    baseline_calls_std: float | None = None
    baseline_buckets: int = 0
    distinct_resources_15m: int = 0
    baseline_resources_mean: float | None = None  # per 15-minute window
    baseline_resources_std: float | None = None
    denials_last_10m: int = 0
    tool_first_use: bool = False
    total_history_calls: int = 0
    hour_share: float | None = None  # share of historical calls in the current hour-of-day


def robust_z(x: float, mean: float, std: float) -> float:
    floor = max(1.0, math.sqrt(max(mean, 0.0)))  # Poisson floor
    return (x - mean) / max(std, floor)


class BehaviorAnomalyDetector:
    name = "behavior_anomaly"

    def scan(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]:
        if not isinstance(value, BehaviorSnapshot):
            return []
        s = value
        findings: list[Finding] = []
        warm = s.baseline_buckets >= MIN_HISTORY_BUCKETS and s.baseline_calls_mean is not None

        if warm:
            z = robust_z(s.calls_last_5m, s.baseline_calls_mean or 0.0, s.baseline_calls_std or 0.0)
            if z >= 4 and s.calls_last_5m >= 20:
                findings.append(
                    Finding(
                        self.name,
                        "anomalous_behavior",
                        Severity.HIGH if z >= 8 else Severity.MEDIUM,
                        "Request rate far above this agent's baseline",
                        confidence=min(0.99, 0.5 + z / 20),
                        evidence={
                            "calls_last_5m": s.calls_last_5m,
                            "baseline_mean": s.baseline_calls_mean,
                            "z_score": round(z, 2),
                        },
                    )
                )
        elif s.calls_last_5m >= 300:
            findings.append(
                Finding(
                    self.name,
                    "anomalous_behavior",
                    Severity.MEDIUM,
                    "Very high request rate (no baseline yet)",
                    confidence=0.6,
                    evidence={"calls_last_5m": s.calls_last_5m},
                )
            )

        if s.baseline_resources_mean is not None and warm:
            z = robust_z(s.distinct_resources_15m, s.baseline_resources_mean, s.baseline_resources_std or 0.0)
            if z >= 4 and s.distinct_resources_15m >= 25:
                findings.append(
                    Finding(
                        self.name,
                        "excessive_resource_access",
                        Severity.HIGH if z >= 8 else Severity.MEDIUM,
                        "Unusually many distinct resources accessed (possible enumeration)",
                        confidence=min(0.99, 0.5 + z / 20),
                        evidence={"distinct_resources_15m": s.distinct_resources_15m, "z_score": round(z, 2)},
                    )
                )
        elif s.distinct_resources_15m >= 200:
            findings.append(
                Finding(
                    self.name,
                    "excessive_resource_access",
                    Severity.MEDIUM,
                    "Very broad resource access (no baseline yet)",
                    confidence=0.6,
                    evidence={"distinct_resources_15m": s.distinct_resources_15m},
                )
            )

        if s.denials_last_10m >= 5:
            findings.append(
                Finding(
                    self.name,
                    "privilege_escalation",
                    Severity.HIGH if s.denials_last_10m >= 15 else Severity.MEDIUM,
                    "Burst of denied requests (probing for permissions)",
                    confidence=0.8,
                    evidence={"denials_last_10m": s.denials_last_10m},
                )
            )

        if s.tool_first_use and s.total_history_calls >= MIN_HISTORY_CALLS and ctx.tool is not None:
            risky = ctx.tool.side_effect >= SideEffect.WRITE or ctx.tool.egress
            findings.append(
                Finding(
                    self.name,
                    "anomalous_behavior",
                    Severity.MEDIUM if risky else Severity.LOW,
                    "First use of this tool by the agent",
                    confidence=0.6,
                    evidence={"tool": ctx.tool.name, "history_calls": s.total_history_calls},
                )
            )

        if s.hour_share is not None and s.total_history_calls >= 500 and s.hour_share < 0.005:
            findings.append(
                Finding(
                    self.name,
                    "anomalous_behavior",
                    Severity.LOW,
                    "Activity at an unusual hour for this agent",
                    confidence=0.5,
                    evidence={"hour_share": round(s.hour_share, 4)},
                )
            )
        return findings
