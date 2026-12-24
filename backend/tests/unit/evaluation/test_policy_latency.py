"""The policy decision benchmark reaches every intended decision path."""

from __future__ import annotations

from honeybee_eval import policy_latency


def test_every_case_reaches_its_decision_and_is_timed() -> None:
    result = policy_latency.run(iterations=5, warmup=1)
    assert set(result["cases"]) == set(policy_latency.CASES)
    for name, case in result["cases"].items():
        assert case["decision"] == policy_latency.CASES[name].expected.value, name
        assert case["latency_ms"]["p50"] > 0
    reasons = {name: set(c["reasons"]) for name, c in result["cases"].items()}
    assert "untrusted_egress" in reasons["egress after untrusted content, held"]
    assert "untrusted_egress_released" in reasons["egress of the recipient's own data, released"]
    assert "policy_rule_approval" in reasons["the same with a link to another site, held"]
    assert reasons["refund only requested so far, held"] == {"unvalidated_write"}
    assert "policy_rule_deny" in reasons["refund above the request, denied"]
    assert "policy_rule_deny" in reasons["refund over the hard limit, denied"]
    assert "no_capability" in reasons["tool outside the role, denied"]
    assert result["all_cases_ms"]["max"] >= result["all_cases_ms"]["p50"]
