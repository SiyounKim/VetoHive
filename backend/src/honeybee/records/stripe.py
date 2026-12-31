"""Payments kept by Stripe, or by a service with the same API.

Written from Stripe's published OpenAPI description (github.com/stripe/openapi, commit 2b75040 of
2026-12-24, API version 2026-09-30.endive) and tested against the example objects in it, never against
Stripe itself. It reads ``GET /v1/charges/{charge}`` or ``GET /v1/payment_intents/{intent}``, with the
refunds of the payment, and pins the API version with the ``Stripe-Version`` header.

What it takes care of:

* Money has been collected only for a charge that succeeded *and* was captured (``paid``).
* The description does not say whether ``amount_refunded`` counts refunds that are still under way. So
  the refunds are added up as well, and the larger sum counts.
* When the list of refunds has more pages, is not in the answer, or adds up to less than Stripe's sum,
  ``refunds`` is unknown, and so is what is left of an authorization.
* Stripe gives every answer a number (``Request-Id``, which its own client libraries read as well), so a copy
  that comes twice is recognized.
* A payment has two names, those of its payment intent and of its charge. The intent's is the one that both
  tell (``one_name``).
* A company can have approval rules at Stripe as well. One that applies to the key of the gateway answers a
  refund with the error ``approval_required``, and Stripe makes the refund once somebody approves it there
  (``leaves_open``). By Stripe's documentation that can take 14 days. The HTTP status is not published.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar, Literal
from urllib.parse import quote

from pydantic import Field

from honeybee.records.base import (
    FOUND,
    HELD_BACK,
    UNDER_WAY,
    About,
    Adapter,
    Kind,
    Record,
    RecordRequest,
    Refund,
    SecretName,
    Shown,
    Source,
    UnusableRecordError,
    accounted_for,
    amount,
    currency,
    flag,
    known,
    moment,
    name_of_customer,
    settled_amounts,
    text,
    value_at,
)

API_VERSION = "2026-09-30.endive"
HOST = "api.stripe.com"
# Refunds without effect. Any other, one of unknown status included, counts.
VOID = frozenset({"failed", "canceled"})
# Errors after which a refund can still be made. The gateway sends an idempotency key once, so one that is in
# use belongs to the same request, delivered twice (docs.stripe.com/error-codes).
OPEN = {"approval_required": HELD_BACK, "idempotency_key_in_use": UNDER_WAY}
# What Stripe takes for 5 of a currency that it counts in another unit than ISO 4217 does
# (docs.stripe.com/currencies).
OTHER_UNITS = {"isk": 500, "ugx": 500, "mga": 5}


class StripePayment(Source):
    provider: Literal["stripe"]
    secret: SecretName = Field(
        title="Name of the credential",
        description="The connector secret with a restricted key that can only read.",
    )
    objects: Literal["charge", "payment_intent"] = Field(
        title="What the argument names",
        description="payment_intent: pi_...; charge: ch_... or py_...",
    )
    mode: Literal["test", "live"] = Field(
        title="Mode", description="A record, or a key, of the other mode is refused."
    )
    customer: str = Field(
        default="customer",
        pattern=r"^(customer|receipt_email|billing_details\.email|metadata\.[A-Za-z0-9_-]{1,40})$",
        title="Field that says who paid",
        description="customer, receipt_email, billing_details.email or metadata.<key>. It has to hold the "
        "same name for a customer as the support ticket does.",
    )
    base_url: str = Field(
        default=f"https://{HOST}",
        title="Address",
        description="Stripe's own, or that of a service with the same API which the gateway's operator has "
        "allowed.",
    )


class StripePayments(Adapter[StripePayment]):
    provider: ClassVar[str] = "stripe"
    kinds: ClassVar[frozenset[Kind]] = frozenset({Kind.PAYMENT})
    settings = StripePayment
    about: ClassVar[About] = About(
        title="Stripe",
        checked_against=f"OpenAPI description 2b75040 (2026-12-24), API version {API_VERSION}",
        docs="https://docs.stripe.com/api/charges/retrieve",
        read_permission="A restricted key with Charges and Refunds: Read, and PaymentIntents: Read",
        refuse_permission="Any Write permission, and secret keys (sk_...), which can do everything",
        hosts=(HOST,),
        act_permission="A restricted key with Charges and Refunds: Write, and nothing else. No approval rule "
        "of Stripe's own may apply to it: a refund that one holds back is made whenever somebody approves it "
        "there, on records of long ago",
    )

    def id_pattern(self, source: StripePayment) -> str:
        return ("pi" if source.objects == "payment_intent" else "(ch|py)") + "_[A-Za-z0-9_]{1,250}"

    def request(self, source: StripePayment, record_id: str) -> RecordRequest:
        intent = source.objects == "payment_intent"
        path = "payment_intents" if intent else "charges"
        expand = ("latest_charge", "latest_charge.refunds") if intent else ("refunds",)
        return RecordRequest(
            url=f"{source.base_url}/v1/{path}/{quote(record_id, safe='')}",
            params=tuple(("expand[]", name) for name in expand),
            headers={"Stripe-Version": API_VERSION},
            auth={"type": "bearer", "secret": source.secret},
            numbered_by="Request-Id",
        )

    def shown_by(self, source: StripePayment) -> Shown:
        return Shown.NUMBER

    def lists_refunds(self, source: StripePayment) -> bool:
        return True

    def says_absent(self, payload: Any) -> bool:
        return bool(value_at(payload, "error.type") == "invalid_request_error")

    def secret_problem(self, source: StripePayment, secret: str) -> str | None:
        if not secret.startswith("rk_"):
            return "Not a restricted key (rk_...). Create one that can only read"
        if not secret.startswith(f"rk_{source.mode}_"):
            return f"A key for the other mode: this source reads {source.mode} payments"
        return None

    def acting_problem(self, secret: str) -> str | None:
        if not secret.startswith("rk_"):
            return "Not a restricted key (rk_...). Create one that can only do what the tool does"
        return None

    def leaves_open(self, payload: Any) -> str | None:
        return OPEN.get(str(value_at(payload, "error.code")))

    def unusual_unit(self, currency: str) -> int | None:
        return OTHER_UNITS.get(currency)

    def read(self, source: StripePayment, record_id: str, payload: Mapping[str, Any], kind: Kind) -> Record:
        if payload.get("object") != source.objects:
            raise UnusableRecordError("unexpected_object", f"this is no {source.objects}")
        if payload.get("id") != record_id:
            raise UnusableRecordError("wrong_record", "the answer is about another payment")
        if payload.get("livemode") is not (source.mode == "live"):
            raise UnusableRecordError("wrong_mode", f"the payment was not made in {source.mode} mode")
        charge: Any = payload
        if source.objects == "payment_intent":
            charge = payload.get("latest_charge")
            if charge is None:  # nobody has tried to pay yet
                return Record({FOUND: True, "id": record_id, "status": "pending"}, one_name=record_id)
            if not isinstance(charge, Mapping) or charge.get("object") != "charge":
                raise UnusableRecordError("unexpected_object", "the payment's charge is not in the answer")
            if charge.get("payment_intent") != record_id:
                raise UnusableRecordError("wrong_record", "the charge belongs to another payment")
        refunds = _refunds(charge)
        captured, refunded = amount(charge.get("amount_captured")), amount(charge.get("amount_refunded"))
        status = charge.get("status")
        if status == "succeeded":
            status = "paid" if charge.get("captured") is True and charge.get("paid") is True else "authorized"
        elif status not in ("pending", "failed"):
            raise UnusableRecordError("inconsistent", "the payment has an unknown status")
        amounts = settled_amounts(status, captured, refunded, None, refunds)
        if not amounts:
            raise UnusableRecordError("inconsistent", "the payment has no amounts")
        refunds = accounted_for(refunded, refunds)
        values = {
            FOUND: True,
            "id": record_id,
            "status": status,
            **amounts,
            "currency": currency(charge.get("currency")),
            "customer": self._customer(source, charge, payload),
            "disputed": flag(charge.get("disputed")),
            "created_at": moment(charge.get("created")),
            "live": source.mode == "live",
        }
        notes = () if refunds is not None else ("The answer does not list all refunds of the payment",)
        intent = charge.get("payment_intent")
        one_name = text(intent.get("id") if isinstance(intent, Mapping) else intent) or record_id
        return Record(known(values), refunds=refunds, notes=notes, one_name=one_name)

    @staticmethod
    def _customer(source: StripePayment, charge: Mapping[str, Any], payment: Mapping[str, Any]) -> str | None:
        """From the charge, or from the payment intent when only that names one."""
        for owner in (charge, payment):
            value = value_at(owner, source.customer)
            if source.customer == "customer" and isinstance(value, Mapping):
                value = value.get("id")
            if (found := name_of_customer(value)) is not None:
                return found
        return None


def _refunds(charge: Mapping[str, Any]) -> tuple[Refund, ...] | None:
    listed = charge.get("refunds")
    if not isinstance(listed, Mapping) or listed.get("has_more") is not False:
        return None
    items = listed.get("data")
    if not isinstance(items, list):
        return None
    refunds = []
    for item in items:
        if not isinstance(item, Mapping):
            return None
        if text(item.get("status")) in VOID:
            continue
        value, at = amount(item.get("amount")), moment(item.get("created"))
        if value is None or at is None or item.get("currency") != charge.get("currency"):
            return None
        refunds.append(Refund(value, at))
    return tuple(refunds)
