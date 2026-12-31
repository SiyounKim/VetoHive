"""The Stripe-compatible adapter against Stripe's published description and its example objects."""

from __future__ import annotations

from typing import Any

import pytest

from honeybee.records import HELD_BACK, UNDER_WAY, Kind, Record, Refund, UnusableRecordError, left_open
from honeybee.records.stripe import API_VERSION, HOST, StripePayment, StripePayments
from tests.unit.records.samples import (
    CHARGE_ID,
    INTENT_ID,
    OFFICIAL,
    PAID_AT,
    charge,
    example,
    fits,
    intent,
    refund,
)

ADAPTER = StripePayments()


def source(**changes: Any) -> StripePayment:
    given = {"provider": "stripe", "id": "payment_id", "secret": "stripe-read", "objects": "charge",
             "mode": "test"}  # fmt: skip
    return StripePayment.model_validate(given | changes)


INTENTS = source(objects="payment_intent")


def read(payload: dict[str, Any], given: StripePayment | None = None, record_id: str = CHARGE_ID) -> Record:
    return ADAPTER.read(given or source(), record_id, payload, Kind.PAYMENT)


def test_the_requests_are_those_that_stripe_describes() -> None:
    described = OFFICIAL["stripe"]
    assert (described["version"], described["server"]) == (API_VERSION, f"https://{HOST}/")
    assert described["commit"][:7] in ADAPTER.about.checked_against
    assert described["date"] in ADAPTER.about.checked_against
    asked = {
        "/v1/charges/{charge}": (source(), CHARGE_ID, "charge"),
        "/v1/payment_intents/{intent}": (INTENTS, INTENT_ID, "payment_intent"),
    }
    for path, (given, record_id, name) in asked.items():
        request = ADAPTER.request(given, record_id)
        assert request.url == f"https://{HOST}{path.split('{')[0]}{record_id}"
        assert "expand" in described["operations"][f"GET {path}"]["parameters"]
        assert {key for key, _ in request.params} == {"expand[]"}
        for _, expanded in request.params:  # latest_charge.refunds: of the charge in latest_charge
            owner, _, field = expanded.rpartition(".")
            assert field in described["expandable"]["charge" if owner else name]
        assert request.headers == {"Stripe-Version": API_VERSION}
        assert request.auth == {"type": "bearer", "secret": "stripe-read"}


def test_stripes_own_examples_are_read() -> None:
    given = example("stripe", "charge")
    assert fits("stripe", "charge", given)
    record = read(given)
    assert record.values["status"] == "authorized", "it succeeded, but nothing has been captured"
    assert (record.values["remaining_amount"], record.refunds) == (0, ())
    unpaid = example("stripe", "payment_intent")
    assert fits("stripe", "payment_intent", unpaid)
    assert dict(read(unpaid, INTENTS, INTENT_ID).values) == {
        "found": True, "id": INTENT_ID, "status": "pending",
    }  # fmt: skip


def test_a_collected_payment_with_refunds() -> None:
    given = charge(refund(30), refund(10, status="pending"), refund(50, status="failed"), amount_refunded=30)
    assert fits("stripe", "charge", given)
    record = read(given)
    assert dict(record.values) == {
        "found": True,
        "id": CHARGE_ID,
        "status": "paid",
        "captured_amount": 100,
        "refunded_amount": 40,  # the one under way counts, although Stripe's own sum leaves it out here
        "remaining_amount": 60,
        "currency": "usd",
        "customer": "cus_ada",
        "disputed": False,
        "created_at": PAID_AT,
        "live": False,
    }
    assert record.refunds == (Refund(30, PAID_AT + 100), Refund(10, PAID_AT + 100))
    same = read(intent(given), INTENTS, INTENT_ID)
    assert dict(same.values) == {**record.values, "id": INTENT_ID}
    assert same.refunds == record.refunds


@pytest.mark.parametrize(
    ("changes", "field", "expected"),
    [
        ({"captured": False, "amount_captured": 0}, "status", "authorized"),
        ({"paid": False}, "status", "authorized"),
        ({"status": "pending", "paid": False}, "status", "pending"),
        ({"status": "pending", "paid": False}, "remaining_amount", 0),
        ({"status": "failed", "paid": False}, "remaining_amount", 0),
        ({"amount_refunded": 70}, "remaining_amount", 30),
        ({"amount_captured": 80}, "remaining_amount", 80),  # partly captured
        ({"disputed": True}, "disputed", True),
        ({"disputed": None}, "disputed", None),
        ({"customer": None}, "customer", None),
        ({"customer": {"id": "cus_bob", "object": "customer"}}, "customer", "cus_bob"),  # expanded
        ({"currency": "EUR"}, "currency", "eur"),
        ({"created": "yesterday"}, "created_at", None),
    ],
)
def test_what_a_charge_says(changes: dict[str, Any], field: str, expected: Any) -> None:
    assert read(charge(**changes)).values.get(field) == expected


@pytest.mark.parametrize(
    ("path", "changes", "expected"),
    [
        ("receipt_email", {"receipt_email": "Ada@Example.com"}, "ada@example.com"),
        ("billing_details.email", {"billing_details": {"email": "ada@example.com"}}, "ada@example.com"),
        ("metadata.customer_id", {"metadata": {"customer_id": "c-1"}}, "c-1"),
        ("metadata.customer_id", {"metadata": {}}, None),
        ("metadata.customer_id", {"metadata": {"customer_id": ""}}, None),
    ],
)
def test_who_paid_can_be_named_in_another_field(path: str, changes: dict[str, Any], expected: Any) -> None:
    assert read(charge(**changes), source(customer=path)).values.get("customer") == expected
    on_intent = intent(charge(metadata={}, receipt_email=None), **changes)
    found = read(on_intent, INTENTS.model_copy(update={"customer": path}), INTENT_ID).values.get("customer")
    assert found == expected, "an intent names it when the charge does not"


@pytest.mark.parametrize(
    "listed",
    [
        None,
        {"object": "list", "data": [refund()], "has_more": True},
        {"object": "list", "data": [refund()]},
        {"object": "list", "data": None, "has_more": False},
        {"object": "list", "data": ["re_1"], "has_more": False},
        {"object": "list", "data": [refund(currency="eur")], "has_more": False},
        {"object": "list", "data": [refund(created=None)], "has_more": False},
        # Less than Stripe's own sum: the list lags behind, or a refund that has failed is still in the sum.
        {"object": "list", "data": [], "has_more": False},
        {"object": "list", "data": [refund(30)], "has_more": False},
        {"object": "list", "data": [refund(status="failed")], "has_more": False},
    ],
)
def test_an_incomplete_list_of_refunds_is_unknown(listed: Any) -> None:
    record = read(charge(refunds=listed, amount_refunded=40))
    assert record.refunds is None
    assert record.values["remaining_amount"] == 60, "Stripe's sum still says how much is left"
    assert record.notes


@pytest.mark.parametrize(
    ("payload", "given", "record_id", "code"),
    [
        (refund(), source(), CHARGE_ID, "unexpected_object"),
        ({}, source(), CHARGE_ID, "unexpected_object"),
        (charge(id="ch_other"), source(), CHARGE_ID, "wrong_record"),
        (charge(livemode=True), source(), CHARGE_ID, "wrong_mode"),
        (charge(), source(mode="live"), CHARGE_ID, "wrong_mode"),
        (charge(status="refunded"), source(), CHARGE_ID, "inconsistent"),
        (charge(amount_captured=None), source(), CHARGE_ID, "inconsistent"),
        (charge(amount_refunded=-1), source(), CHARGE_ID, "inconsistent"),
        (charge(amount_refunded=101), source(), CHARGE_ID, "inconsistent"),
        (intent(CHARGE_ID), INTENTS, INTENT_ID, "unexpected_object"),  # not expanded
        (intent(charge(payment_intent="pi_other")), INTENTS, INTENT_ID, "wrong_record"),
        (charge(), INTENTS, CHARGE_ID, "unexpected_object"),
    ],
)
def test_an_answer_that_does_not_fit_is_no_record(
    payload: dict[str, Any], given: StripePayment, record_id: str, code: str
) -> None:
    with pytest.raises(UnusableRecordError) as caught:
        read(payload, given, record_id)
    assert caught.value.code == code


def test_only_a_restricted_key_of_the_right_mode_is_used() -> None:
    assert ADAPTER.secret_problem(source(), "rk_test_synthetic-read-only") is None
    for wrong in ("sk_test_x", "pk_test_x", "rk_live_x", "", "whsec_x"):
        problem = ADAPTER.secret_problem(source(), wrong)
        assert problem, wrong
        assert not wrong or wrong not in problem
    assert ADAPTER.secret_problem(source(mode="live"), "rk_live_x") is None


def test_which_errors_of_stripe_do_not_mean_that_a_refund_is_off() -> None:
    """By Stripe's documentation of approvals and of its error codes. Its command line tool has the description
    with the list of codes (github.com/stripe/stripe-cli, commit 9d96810, api/openapi-spec/spec3.cli.json)."""
    error = {"type": "invalid_request_error", "code": "approval_required", "message": "Requires approval"}
    assert fits("stripe", "error", {"error": error})
    assert left_open({"error": error}) == HELD_BACK
    assert left_open({"error": error | {"code": "idempotency_key_in_use"}}) == UNDER_WAY
    for code in ("action_blocked", "charge_already_refunded", "lock_timeout", None):
        assert left_open({"error": error | {"code": code}}) is None, code
    others: tuple[Any, ...] = ({"error": "approval_required"}, {"code": "approval_required"}, {}, None, [])
    for other in others:
        assert left_open(other) is None, other


def test_what_stripe_counts_in_another_unit() -> None:
    """docs.stripe.com/currencies: no fractions of a krona or a shilling, and yet two zeros after them."""
    assert {c: ADAPTER.unusual_unit(c) for c in ("isk", "ugx", "mga")} == {"isk": 500, "ugx": 500, "mga": 5}
    for usual in ("usd", "jpy", "huf", "twd", "kwd"):
        assert ADAPTER.unusual_unit(usual) is None


def test_which_names_a_payment_can_have() -> None:
    assert ADAPTER.recognizes(source(), CHARGE_ID)
    assert ADAPTER.recognizes(source(), "py_1Pg")
    assert ADAPTER.recognizes(INTENTS, INTENT_ID)
    for name in (INTENT_ID, "ch_", "ch_1/../../refunds", "ch_1?expand[]=customer", "", f"{CHARGE_ID}\n"):
        assert not ADAPTER.recognizes(source(), name), name
    assert not ADAPTER.recognizes(INTENTS, CHARGE_ID)


def test_which_404_says_that_there_is_no_such_payment() -> None:
    error = {"error": {"type": "invalid_request_error", "message": "No such charge", "param": "id"}}
    assert fits("stripe", "error", error)
    assert ADAPTER.says_absent(error)
    for other in ({"error": {"type": "api_error"}}, {"text": "<h1>404</h1>"}, None, {"error": "not found"}):
        assert not ADAPTER.says_absent(other)
