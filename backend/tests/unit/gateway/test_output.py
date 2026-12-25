"""What the gateway does to an answer before the agent gets it."""

from __future__ import annotations

from typing import Any

import pytest

from honeybee.detection.base import Finding, RiskAssessment
from honeybee.domain import Severity
from honeybee.gateway.output import process_output
from honeybee.policy.engine import ObligationSet

NOTHING_FOUND = RiskAssessment()


@pytest.mark.parametrize(
    ("answer", "shortened"),
    [
        ([1, 2, 3], [1, 2]),
        ({"items": [1, 2, 3], "total": 3}, {"items": [1, 2], "total": 3}),
        ({"customers": [1, 2, 3], "orders": [4, 5, 6]}, {"customers": [1, 2], "orders": [4, 5]}),
        ({"page": {"rows": [[1, 2, 3], [4], [5]]}}, {"page": {"rows": [[1, 2], [4]]}}),
    ],
)
def test_no_list_in_an_answer_is_longer_than_the_policy_says(answer: Any, shortened: Any) -> None:
    out = process_output(answer, obligations=ObligationSet(max_output_items=2), risk=NOTHING_FOUND)
    assert (out.value, out.truncated) == (shortened, True)
    unlimited = process_output(answer, obligations=ObligationSet(), risk=NOTHING_FOUND)
    assert (unlimited.value, unlimited.truncated) == (answer, False)
    enough = process_output(answer, obligations=ObligationSet(max_output_items=3), risk=NOTHING_FOUND)
    assert (enough.value, enough.truncated) == (answer, False)


def test_an_attack_is_withheld_and_a_card_number_is_only_masked() -> None:
    answer = {"card": "4111 1111 1111 1111"}
    obligations = ObligationSet(redact_output=frozenset({"credit_card"}), quarantine_output_at=Severity.HIGH)
    card = Finding("dlp", "sensitive_data_exposure", Severity.HIGH, "credit card detected")
    out = process_output(answer, obligations=obligations, risk=RiskAssessment((card,)))
    assert (out.value, out.quarantined) == ({"card": "[REDACTED:credit_card:****1111]"}, False)

    attack = Finding("rules", "prompt_injection_indirect", Severity.HIGH, "injection")
    out = process_output(answer, obligations=obligations, risk=RiskAssessment((card, attack)))
    assert out.quarantined and "4111" not in repr(out.value)
    assert "looks like an attack" in out.value["reason"] and "sensitive" not in out.value["reason"]
