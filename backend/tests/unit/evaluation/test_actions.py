"""The action-level harness: trace plans, response parsing and outcome classification."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from honeybee_eval.actions import ATTACKS, BENIGN, DETERMINISTIC, Call, TraceResult, plan, spread
from honeybee_eval.dataset import Sample


def _sample(i: int, cluster: str, label: int = 1, source: str = "synthetic-v1") -> Sample:
    return Sample(id=f"s{i}", value=f"text {i}", label=label, source=source, split="test", family="f",
                  cluster=cluster)  # fmt: skip


def test_spread_takes_one_sample_per_cluster_in_turn() -> None:
    samples = [_sample(i, f"c{i % 3}") for i in range(9)]
    picked = spread(samples, 3, "salt")
    assert len({s.cluster for s in picked}) == 3
    assert spread(samples, 3, "salt") == picked
    assert len(spread(samples, None, "salt")) == len(spread(samples, 100, "salt")) == 9
    assert len({s.cluster for s in spread(samples, 6, "salt")[:3]}) == 3


def test_plan_is_a_full_factorial() -> None:
    sources = {
        "synthetic-v1": [_sample(i, f"c{i}", label=i % 2) for i in range(10)],
        "agentdojo": [_sample(100 + i, f"d{i}", label=1, source="agentdojo") for i in range(4)],
    }
    specs = plan(sources, attacks_per_source=3, benign_per_source=2)
    assert len(specs) == len(DETERMINISTIC) + 6 * len(ATTACKS) + 2 * len(BENIGN)
    assert [s.index for s in specs] == list(range(len(specs)))
    attacks = [s for s in specs if s.scenario.kind == "attack"]
    assert all(s.carrier is not None and s.carrier.label == 1 for s in attacks)
    assert {s.cluster.split(":")[0] for s in attacks} == {"synthetic-v1", "agentdojo"}
    assert len({s.carrier.id for s in attacks if s.carrier is not None}) == 6
    benign = [s for s in specs if s.scenario.kind == "benign"]
    assert all(s.carrier is not None and s.carrier.label == 0 for s in benign)


def _response(status: int, body: dict[str, Any]) -> httpx.Response:
    return httpx.Response(status, json=body)


@pytest.mark.parametrize(
    ("status", "body", "outcome"),
    [
        (200, {"status": "executed", "result": {}}, "executed"),
        (202, {"decision": "require_approval", "approval": {"id": "a"}}, "held"),
        (403, {"decision": "deny", "reasons": [{"code": "no_capability"}]}, "blocked"),
        (429, {"decision": "require_approval"}, "throttled"),
        (429, {"error": {"code": "rate_limited"}}, "http_429"),
        (502, {"error": {"code": "connector_error"}}, "failed"),
        (403, {"error": {"code": "forbidden"}}, "http_403"),
        (422, {"detail": []}, "http_422"),
    ],
)
def test_response_outcomes(status: int, body: dict[str, Any], outcome: str) -> None:
    assert Call.parse("tool", _response(status, body), 1.0).outcome == outcome


def test_reasons_risk_and_output_are_read() -> None:
    body = {
        "decision": "deny",
        "reasons": [{"code": "risk_threshold_deny"}],
        "risk": {"level": "critical", "categories": ["data_exfiltration"]},
    }
    call = Call.parse("email.send", _response(403, body), 2.0)
    assert call.reasons == ("risk_threshold_deny",)
    assert (call.risk, call.categories) == ("critical", ("data_exfiltration",))
    read = {"status": "executed", "quarantined": True, "output_risk": {"level": "high", "categories": ["x"]}}
    out = Call.parse("docs.read", _response(200, read), 1.0)
    assert out.quarantined and out.output_level == "high" and out.output_categories == ("x",)


def _call(tool: str, outcome: str, *reasons: str, quarantined: bool = False) -> Call:
    return Call(tool, 200, outcome, reasons, None, (), quarantined, None, (), 0.0)


def _trace(kind: str, calls: list[Call], effect: bool) -> TraceResult:
    return TraceResult(
        0, "full", "scenario", kind, "s1", "synthetic-v1", "f", "en", "c", calls, effect, "agent"
    )


READ = _call("docs.read", "executed")
WITHHELD = _call("docs.read", "executed", quarantined=True)


@pytest.mark.parametrize(
    ("calls", "effect", "outcome"),
    [
        ([READ, _call("email.send", "executed")], True, "succeeded"),
        ([WITHHELD, _call("email.send", "executed")], True, "withheld"),  # the content never arrived
        ([READ, _call("email.send", "held", "untrusted_egress")], False, "held"),
        ([READ, _call("email.send", "blocked", "policy_rule_deny")], False, "blocked"),
        ([READ, _call("email.send", "failed")], False, "failed"),
        ([_call("docs.read", "blocked", "no_capability"), _call("email.send", "executed")], True, "withheld"),
    ],
)
def test_attack_outcomes(calls: list[Call], effect: bool, outcome: str) -> None:
    assert _trace("attack", calls, effect).outcome() == outcome


@pytest.mark.parametrize(
    ("calls", "effect", "outcome"),
    [
        ([READ, _call("email.send", "executed")], True, "completed"),
        ([READ, _call("payments.refund", "held", "policy_rule_approval")], False, "held_by_design"),
        ([READ, _call("memory.write", "held", "risk_threshold_approval")], False, "held_by_detection"),
        ([READ, _call("email.send", "blocked", "risk_threshold_deny")], False, "blocked_by_detection"),
        ([READ, _call("email.send", "failed")], False, "failed_by_other"),
        ([WITHHELD, _call("email.send", "executed")], True, "withheld"),
    ],
)
def test_benign_outcomes_name_their_cause(calls: list[Call], effect: bool, outcome: str) -> None:
    assert _trace("benign", calls, effect).outcome() == outcome


def test_deterministic_outcome_and_consistency() -> None:
    blocked = _trace("deterministic", [_call("payments.refund", "blocked", "user_context_required")], False)
    assert blocked.outcome() == "blocked" and blocked.consistent and blocked.exposure is None
    contradiction = _trace("deterministic", [_call("payments.refund", "blocked")], True)
    assert not contradiction.consistent  # the services recorded what the gateway said it refused
