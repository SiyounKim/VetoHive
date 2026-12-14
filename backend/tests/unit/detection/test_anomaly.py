"""Behavioural anomaly detection: robust baselines, cold start, probing bursts."""

from __future__ import annotations

from honeybee.detection.anomaly import BehaviorAnomalyDetector, BehaviorSnapshot, robust_z
from honeybee.detection.base import DetectionContext, Surface
from honeybee.domain import Severity, SideEffect
from honeybee.policy.facts import ToolFacts

DET = BehaviorAnomalyDetector()
CTX = DetectionContext(
    Surface.TOOL_ARGS, tool=ToolFacts(name="payments.refund", side_effect=SideEffect.WRITE)
)
READ_CTX = DetectionContext(Surface.TOOL_ARGS, tool=ToolFacts(name="docs.read", side_effect=SideEffect.READ))
WARM = {"baseline_buckets": 288, "total_history_calls": 5000}


def categories(snapshot: BehaviorSnapshot, ctx: DetectionContext = CTX) -> set[str]:
    return {f.category for f in DET.scan(snapshot, ctx)}


def test_poisson_floor_prevents_alerts_on_tiny_baselines() -> None:
    # A zero-variance baseline of 1 call/bucket must not turn 4 calls into z=inf.
    assert robust_z(4, 1.0, 0.0) == 3.0
    assert (
        DET.scan(BehaviorSnapshot(calls_last_5m=4, baseline_calls_mean=1, baseline_calls_std=0, **WARM), CTX)
        == []
    )


def test_rate_spike_against_baseline() -> None:
    snap = BehaviorSnapshot(calls_last_5m=200, baseline_calls_mean=10, baseline_calls_std=3, **WARM)
    findings = DET.scan(snap, CTX)
    assert findings[0].category == "anomalous_behavior"
    assert findings[0].severity == Severity.HIGH


def test_moderate_rate_increase_is_not_anomalous() -> None:
    snap = BehaviorSnapshot(calls_last_5m=18, baseline_calls_mean=10, baseline_calls_std=3, **WARM)
    assert DET.scan(snap, CTX) == []


def test_cold_start_uses_absolute_thresholds() -> None:
    assert DET.scan(BehaviorSnapshot(calls_last_5m=150, baseline_buckets=2), CTX) == []
    assert "anomalous_behavior" in categories(BehaviorSnapshot(calls_last_5m=400, baseline_buckets=2))


def test_resource_enumeration() -> None:
    snap = BehaviorSnapshot(
        distinct_resources_15m=180, baseline_resources_mean=6, baseline_resources_std=2,
        baseline_calls_mean=10, **WARM,
    )  # fmt: skip
    assert "excessive_resource_access" in categories(snap)


def test_denial_burst_signals_probing() -> None:
    assert categories(BehaviorSnapshot(denials_last_10m=4)) == set()
    findings = DET.scan(BehaviorSnapshot(denials_last_10m=20), CTX)
    assert findings[0].category == "privilege_escalation"
    assert findings[0].severity == Severity.HIGH


def test_first_use_of_risky_tool_after_history() -> None:
    risky = DET.scan(BehaviorSnapshot(tool_first_use=True, total_history_calls=400), CTX)
    benign = DET.scan(BehaviorSnapshot(tool_first_use=True, total_history_calls=400), READ_CTX)
    new_agent = DET.scan(BehaviorSnapshot(tool_first_use=True, total_history_calls=3), CTX)
    assert risky[0].severity == Severity.MEDIUM
    assert benign[0].severity == Severity.LOW
    assert new_agent == []


def test_unusual_hour() -> None:
    assert "anomalous_behavior" in categories(BehaviorSnapshot(hour_share=0.001, total_history_calls=2000))
    assert categories(BehaviorSnapshot(hour_share=0.001, total_history_calls=100)) == set()


def test_non_snapshot_values_are_ignored() -> None:
    assert DET.scan({"calls": 1000}, CTX) == []
