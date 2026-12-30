"""The estimate of how long the set-up takes: what is counted is what the template asks for."""

from __future__ import annotations

import pytest

from honeybee.integrations.onboarding import starting_point
from honeybee.integrations.refunds import TEMPLATE
from honeybee_eval import refund_effort
from honeybee_eval.refund_effort import Hands, credentials, leaves, names, set_up
from honeybee_eval.refund_shop import AUDIENCE, FINANCE_HOST, ISSUER, LEVELS, PERSON_ABOVE, choices, level


def test_the_times_of_the_model_add_up() -> None:
    hands = Hands()
    hands.click()
    assert (hands.clicks, hands.keys) == (1, 0) and hands.seconds == pytest.approx(1.35 + 1.1 + 0.2)
    hands = Hands()
    hands.type("4500")  # mark what is there with two keys, then four more
    assert (hands.clicks, hands.keys, hands.fields) == (1, 6, 1)
    assert hands.seconds == pytest.approx(2.65 + 2 * 0.4 + 6 * 0.28)
    hands = Hands()
    hands.paste()
    assert (hands.clicks, hands.keys, hands.fields) == (5, 4, 1)
    assert hands.seconds == pytest.approx(1.35 + 4 * 1.1 + 10 * 0.1 + 4 * 0.4 + 4 * 0.28)


def test_what_somebody_types_is_what_the_study_has_set_up() -> None:
    typed: list[str] = []
    pasted: list[None] = []
    switched: list[None] = []

    class Recorded(Hands):
        def type(self, text: str) -> None:
            typed.append(text)

        def paste(self) -> None:
            pasted.append(None)

        def click(self, *, times: int = 1) -> None:
            switched.extend([None] * times)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(refund_effort, "Hands", Recorded)
        set_up(level("complete"), own_names=False)
    statements = f"https://{FINANCE_HOST}/v1/refund-authorizations/{{id}}"
    assert sorted(typed) == sorted([statements, ISSUER, AUDIENCE, str(PERSON_ABOVE), "4500"])
    chosen = choices(level("complete"))
    # The authority's public key, every credential, and the ids of one real case.
    assert len(pasted) == 1 + len(credentials(chosen)) + len(chosen["sources"])
    # Twelve clicks go from page to page, one stores each credential, and one says who creates tickets.
    assert len(switched) == 12 + len(credentials(chosen)) + 1


def test_a_company_with_names_of_its_own_types_all_of_them() -> None:
    found = names(starting_point(TEMPLATE, "customers").sources)
    for name in ("Request type", "Payment ID", "customer.id", "customer.state", "blocked"):
        assert name in found
    for text in ("stripe", "stripe-read", "usd", "payment_intent", "ticket_id", "bearer", "honeybee"):
        assert text not in found
    assert not any("refund-authorizations" in name for name in found)  # it is among the choices already


def test_every_further_source_takes_longer() -> None:
    found = refund_effort.estimate()
    assert list(found) == [wanted.key for wanted in LEVELS if wanted.start is not None]
    assert [entry["credentials"] for entry in found.values()] == [2, 3, 4, 5]
    for case in ("named_alike", "names_of_its_own"):
        minutes = [entry[case]["minutes"] for entry in found.values()]
        assert minutes == sorted(minutes) and minutes[0] > 0.5 and minutes[-1] < 10
    assert all(e["named_alike"]["keys"] <= e["names_of_its_own"]["keys"] for e in found.values())


def test_every_credential_of_the_choices_has_to_be_stored() -> None:
    assert credentials(choices(level("complete"))) == [
        "crm-read", "finance-read", "intercom-read", "stripe-read", "stripe-refunds",
    ]  # fmt: skip


def test_a_list_is_typed_as_one_text() -> None:
    assert list(leaves({"a": {"b": ["x", "y"]}, "c": 3})) == [(("a", "b"), "x, y"), (("c",), "3")]
