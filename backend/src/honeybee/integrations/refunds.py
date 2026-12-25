"""Customer refunds, ready made (ADR-0019): a tool, its part of a policy, and examples to try it with.

A person chooses where the records are and a few limits (:class:`RefundSettings`). What comes out is an
ordinary tool definition and an ordinary part of a policy, to be read and changed like any other. Nothing
in this module runs when a refund is decided on.

The policy asks six questions, and no answer stands for another:

=========================  =================================================  ===========  ===========
question                   answered by                                        records say  they do not
                                                                              no           say
=========================  =================================================  ===========  ===========
does the payment exist     the payment is on record and collected             refused      refused
did the customer ask       an open ticket asks for a refund of this payment,  refused      a person, or
                           and its customer is who paid                                    refused
is it eligible             undisputed, recent, in the expected currency       a person     a person
who authorized it          an approver, on the ticket, for this much          refused      a person
may it be made now         within the time that the approval covers           a person *   a person
is enough left             the amount is above zero and still refundable      refused      refused
=========================  =================================================  ===========  ===========

``*``: before that time it is refused; afterwards, a person can renew it.

With payment records only, nobody can say that the customer asked or that anybody authorized it: such a
refund is never made without a person. Every further source answers more of the questions.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from honeybee.records import FOUND, ConfiguredSource, Kind
from honeybee.records.base import MAX_AMOUNT, SecretName
from honeybee.records.intercom import IntercomTicket
from honeybee.records.stripe import API_VERSION, StripePayment

TEMPLATE = "customer-refund"
NOT_YET, HIGH_AMOUNT = f"{TEMPLATE}-not-yet", f"{TEMPLATE}-high-amount"
DAY = 86_400
AMOUNT = "amount"


class StripeRefunds(BaseModel):
    """The gateway makes the refund through Stripe's API, or one like it."""

    model_config = ConfigDict(extra="forbid")

    provider: Literal["stripe"]
    # A restricted key with Charges and Refunds: Write. The key that reads the records must be another.
    secret: SecretName


class OwnService(BaseModel):
    """The gateway makes the refund through a connector of the company's own."""

    model_config = ConfigDict(extra="forbid")

    connector: dict[str, Any]


class RefundSettings(BaseModel):
    """What a company decides about its refunds. Amounts are in the smallest unit of the currency."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(
        default="payments.refund", pattern=r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)*$", max_length=128
    )
    currency: str = Field(pattern=r"^[a-z]{3}$")
    # Above this amount a person looks at the refund in VetoHive, whatever the records say.
    person_above: int = Field(ge=0, le=MAX_AMOUNT)
    people_needed: int = Field(default=1, ge=1, le=3)
    refund_days: int = Field(default=90, ge=1, le=3650)
    # What happens when no record says that the customer asked.
    unasked: Literal["require_approval", "deny"] = "require_approval"
    user_permission: str | None = Field(default=None, min_length=1, max_length=128)  # of the person served
    # None: the gateway only decides, and the agent's own runtime makes the refund.
    execution: StripeRefunds | OwnService | None = None


Sources = Mapping[Kind, ConfiguredSource]


def approves(sources: Sources) -> bool:
    """Whether the support desk keeps the company's approval."""
    ticket = sources.get(Kind.TICKET)
    if ticket is None:
        return False
    if isinstance(ticket.source, IntercomTicket):
        return ticket.source.approval is not None
    return "approval" in ticket.source.fields


def _is(attr: str, value: Any) -> dict[str, Any]:
    return {"attr": attr, "op": "eq", "value": value}


def _to(attr: str, op: str, other: str) -> dict[str, Any]:
    return {"attr": attr, "op": op, "value_from": other}


def _question(refuted: str, unknown: str, *conditions: dict[str, Any]) -> dict[str, Any]:
    return {"conditions": list(conditions), "refuted": refuted, "unknown": unknown}


def workflow(settings: RefundSettings, sources: Sources) -> dict[str, Any]:
    """The six questions, as a policy states them."""
    ask, deny = "require_approval", "deny"
    amount = f"args.{AMOUNT}"
    customer = []
    if Kind.CUSTOMER in sources:
        customer = [
            _to("facts.customer.id", "eq", "facts.payment.customer"),
            _is("facts.customer.status", "active"),
        ]
        if "refunds_allowed" in sources[Kind.CUSTOMER].source.fields:
            customer.append(_is("facts.customer.refunds_allowed", True))
    return {
        "id": TEMPLATE,
        "description": "A refund needs a collected payment, a customer who asked, somebody who authorized "
        "it, and enough left to refund. A payment record alone authorizes nothing.",
        "kind": "refund",
        "tools": [settings.tool],
        "evidence": {
            "payment_exists": _question(
                deny, deny, _is("facts.payment.found", True), _is("facts.payment.status", "paid")
            ),
            "customer_intent": _question(
                deny,
                settings.unasked,
                _is("facts.ticket.found", True),
                _is("facts.ticket.status", "open"),
                _is("facts.ticket.request", "refund"),
                _to("facts.payment.id", "eq", "facts.ticket.payment"),
                _to("facts.payment.customer", "eq", "facts.ticket.customer"),
            ),
            "eligibility": _question(
                ask,
                ask,
                _is("facts.payment.disputed", False),
                _is("facts.payment.currency", settings.currency),
                {
                    "attr": "facts.payment.created_at",
                    "op": "younger_than_days",
                    "value": settings.refund_days,
                },
                *customer,
            ),
            "financial_authorization": _question(
                deny,
                ask,
                _is("facts.ticket.approval", "approved"),
                _to(amount, "lte", "facts.ticket.open_amount"),
            ),
            "execution_timing": _question(
                ask,
                ask,
                _to("request.time", "gte", "facts.ticket.valid_from"),
                _to("request.time", "lte", "facts.ticket.valid_until"),
            ),
            "remaining_amount": _question(
                deny,
                deny,
                {"attr": amount, "op": "gt", "value": 0},
                _to(amount, "lte", "facts.payment.remaining_amount"),
            ),
        },
    }


def rules(settings: RefundSettings) -> list[dict[str, Any]]:
    match = {"tools": [settings.tool]}
    return [
        {
            "id": NOT_YET,
            "description": "The refund is authorized for later",
            "effect": "deny",
            "match": match,
            "conditions": [
                {"attr": "facts.ticket.valid_from", "op": "exists"},
                _to("request.time", "lt", "facts.ticket.valid_from"),
            ],
        },
        {
            "id": HIGH_AMOUNT,
            "description": "A person looks at every refund above this amount",
            "effect": "require_approval",
            "approvers": settings.people_needed,
            "match": match,
            "conditions": [{"attr": f"args.{AMOUNT}", "op": "gt", "value": settings.person_above}],
        },
    ]


def in_policy(document: Mapping[str, Any], settings: RefundSettings, sources: Sources) -> dict[str, Any]:
    """A policy with this workflow, in place of an earlier version of it. Everything else stays."""
    ours = {NOT_YET, HIGH_AMOUNT}
    return {
        **document,
        "rules": [r for r in document.get("rules") or [] if r.get("id") not in ours] + rules(settings),
        "workflows": [w for w in document.get("workflows") or [] if w.get("id") != TEMPLATE]
        + [workflow(settings, sources)],
    }


def _connector(settings: RefundSettings, sources: Sources) -> dict[str, Any]:
    if settings.execution is None:
        return {}
    if isinstance(settings.execution, OwnService):
        return settings.execution.connector
    payment = sources[Kind.PAYMENT].source
    if not isinstance(payment, StripePayment):
        raise ValueError("execution: refunds through Stripe need payment records of Stripe")
    # Stripe refuses parameters it does not know, so the other arguments go along as metadata.
    others = {s.source.id: f"metadata[{s.source.id}]" for k, s in sources.items() if k != Kind.PAYMENT}
    refunds = f"{payment.base_url}/v1/refunds"
    return {
        "type": "http",
        "method": "POST",
        "url": refunds,
        "body": "form",
        "names": {payment.id: payment.objects} | others,
        "constants": {"metadata[honeybee_call]": "{tool_call_id}"},
        "headers": {"Stripe-Version": API_VERSION},
        "auth": {"type": "bearer", "secret": settings.execution.secret},
        "third_party": True,
        "timeout_seconds": 20,
        # What became of a refund whose answer was lost. Not in the list does not mean not made: nothing
        # says how soon a refund appears there, so that is left to a person.
        "outcome_lookup": {
            "url": refunds + "?limit=100&created[gte]={decided_at}",
            "list": "data",
            "more": "has_more",
            "match": {"metadata.honeybee_call": "{tool_call_id}"},
            "field": "status",
            "executed": ["succeeded", "pending", "requires_action"],
            "not_executed": ["failed", "canceled"],
        },
    }


def tool_definition(settings: RefundSettings, sources: Sources, records: Mapping[str, Any]) -> dict[str, Any]:
    """The tool that agents call. ``records``: the sources as they were given."""
    names = {
        s.source.id: {"type": "string", "pattern": f"^{s.adapter.id_pattern(s.source)}$"}
        for s in sources.values()
    }
    payment = sources[Kind.PAYMENT].source.id
    return {
        "name": settings.tool,
        "description": "Refund a payment, in whole or in part. The amount is an integer in the smallest unit "
        "of the payment's currency.",
        "input_schema": {
            "type": "object",
            "properties": names | {AMOUNT: {"type": "integer", "minimum": 1, "maximum": MAX_AMOUNT}},
            "required": [*names, AMOUNT],
            "additionalProperties": False,
        },
        "side_effect": "write",
        "data_classification": "restricted",
        "category": "payments",
        "egress": False,
        "ingests_untrusted": False,
        "required_user_permission": settings.user_permission,
        "resource_template": f"payment:{{{payment}}}",
        "requires_idempotency_key": True,
        # Two refunds of one payment at the same time are one too many, whatever their amounts.
        "identity_arguments": [payment],
        "execution_mode": "authorize_only" if settings.execution is None else "execute",
        "connector": _connector(settings, sources),
        "facts": {"records": dict(records)},
    }


# ------------------------------------------------------------------------------- examples to try
@dataclass(frozen=True, slots=True)
class Example:
    id: str
    title: str
    amount: int
    facts: dict[str, dict[str, Any]] | None  # None: one of the systems does not answer


def examples(settings: RefundSettings, sources: Sources, now: datetime) -> tuple[Example, ...]:
    """What the records could say, with the sources there are, to see what the policy makes of it. The
    first one is a refund with everything in order; every other differs from it in one respect."""
    at = int(now.timestamp())
    usual = max(1, min(settings.person_above, 5_000))
    paid = 2 * usual
    payment = {
        FOUND: True, "id": "payment-1", "status": "paid", "captured_amount": paid, "refunded_amount": 0,
        "remaining_amount": paid, "currency": settings.currency, "customer": "customer-1", "disputed": False,
        "created_at": at - min(settings.refund_days * DAY // 2, 10 * DAY), "live": False,
    }  # fmt: skip
    ticket = {
        FOUND: True, "id": "ticket-1", "status": "open", "customer": "customer-1", "created_at": at - DAY,
        "request": "refund", "payment": "payment-1",
    }  # fmt: skip
    if approves(sources):
        ticket |= {
            "approval": "approved", "approved_amount": usual, "open_amount": usual,
            "currency": settings.currency, "approved_by": "approver-1", "approved_at": at - 3_600,
            "valid_from": at - 3_600, "valid_until": at + DAY,
        }  # fmt: skip
    customer = {FOUND: True, "id": "customer-1", "status": "active", "refunds_allowed": True}
    right: dict[Kind, dict[str, Any]] = {
        Kind.PAYMENT: payment,
        Kind.TICKET: ticket,
        Kind.CUSTOMER: customer,
    }
    configured = {kind: right[kind] for kind in Kind if kind in sources}

    def example(
        name: str, title: str, kind: Kind | None = None, amount: int = usual, **changes: Any
    ) -> Example | None:
        if kind is not None and (kind not in configured or not set(changes) <= set(configured[kind])):
            return None  # nothing here would show it
        records = {k.value: v | (changes if k is kind else {}) for k, v in configured.items()}
        if kind is not None and changes.get(FOUND) is False:
            records[kind.value] = {FOUND: False}
        return Example(name, title, amount, records)

    found = [
        example("in-order", "Everything in order: asked for, authorized, within all limits"),
        example("no-payment", "No such payment", Kind.PAYMENT, found=False),
        example("not-collected", "The payment was never collected", Kind.PAYMENT,
                status="authorized", remaining_amount=0),
        example("refunded", "The payment has been refunded already", Kind.PAYMENT,
                refunded_amount=paid, remaining_amount=0),
        example("disputed", "The customer disputes the payment with their bank", Kind.PAYMENT, disputed=True),
        example("too-old", "The payment is older than your refund period", Kind.PAYMENT,
                created_at=at - (settings.refund_days + 1) * DAY),
        example("other-currency", "A payment in another currency", Kind.PAYMENT,
                currency="eur" if settings.currency != "eur" else "usd"),
        example("no-ticket", "No such ticket", Kind.TICKET, found=False),
        example("other-wish", "The ticket asks for something else", Kind.TICKET, request="other"),
        example("other-payment", "The ticket is about another payment", Kind.TICKET, payment="payment-2"),
        example("other-customer", "The ticket is from somebody who did not pay", Kind.TICKET,
                customer="customer-2"),
        example("closed", "The ticket is closed", Kind.TICKET, status="closed"),
        example("rejected", "Your approver said no", Kind.TICKET, approval="rejected"),
        example("above-approval", "More than was approved", Kind.TICKET, approved_amount=usual - 1,
                open_amount=usual - 1),
        example("used-up", "The approved amount has been refunded already", Kind.TICKET, open_amount=0),
        example("too-early", "Approved for later", Kind.TICKET, valid_from=at + DAY,
                valid_until=at + 2 * DAY),
        example("expired", "The approval has expired", Kind.TICKET, valid_from=at - 9 * DAY,
                valid_until=at - DAY),
        example("blocked", "The customer is blocked in your CRM", Kind.CUSTOMER, status="blocked"),
        example("wrong-record", "The CRM record is another customer's", Kind.CUSTOMER, id="customer-2"),
        Example("unavailable", "One of the systems does not answer", usual, None),
    ]  # fmt: skip
    high = settings.person_above + 1
    covered = {k.value: dict(v) for k, v in configured.items()}  # the records would allow it
    covered["payment"] |= {"captured_amount": high, "remaining_amount": high}
    if approves(sources):
        covered["ticket"] |= {"approved_amount": high, "open_amount": high}
    found.insert(1, Example("high-amount", "An amount above your limit", high, covered))
    if approves(sources):
        asked = (FOUND, "id", "status", "customer", "created_at", "request", "payment")
        unapproved = {name: ticket[name] for name in asked}
        records = {k.value: unapproved if k is Kind.TICKET else v for k, v in configured.items()}
        found.insert(1, Example("unapproved", "Asked for, but nobody has approved it", usual, records))
    return tuple(e for e in found if e is not None)
