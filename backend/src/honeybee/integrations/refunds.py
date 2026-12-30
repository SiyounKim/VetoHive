"""Customer refunds, ready made (ADR-0019, ADR-0026): a tool, its part of a policy, and examples to try it
with.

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
who authorized it          the financial authority, in a signed statement     refused      a person
                           for this payment, this customer and this much
may it be made now         within the time that the authorization covers      a person *   a person
is enough left             the amount is above zero and still refundable      refused      refused
=========================  =================================================  ===========  ===========

``*``: before that time it is refused; afterwards, a person can renew it.

With payment records only, nobody can say that the customer asked or that anybody authorized it: such a
refund is never made without a person. Every further source answers more of the questions, but only the
company's financial authority can say that the money may go (:mod:`honeybee.records.authority`). An approval
that somebody notes on the ticket authorizes nothing: whoever can write tickets could note one.

Whatever the answers, a person looks as soon as more than the company's limit goes back on one payment. What
was refunded before counts, so a refund in parts does not pass below the limit.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from honeybee.gateway.toolschema import TOOL_NAME, USER_PERMISSION
from honeybee.integrations.base import Example, Sources, StartingPoint, Template
from honeybee.records import FOUND, Kind, stated
from honeybee.records.base import MAX_AMOUNT, SecretName
from honeybee.records.stripe import API_VERSION, StripePayment

TEMPLATE = "customer-refund"
NOT_YET, HIGH_AMOUNT = "-not-yet", "-high-amount"  # the rules' ids, after that of their workflow
DAY = 86_400
AMOUNT = "amount"
QUESTIONS = {
    "payment_exists": "Is there such a payment, and was it collected?",
    "customer_intent": "Did the customer who paid ask for this refund?",
    "eligibility": "Is the payment one that you refund?",
    "financial_authorization": "Has your financial authority authorized it, for this much?",
    "execution_timing": "May it be made now?",
    "remaining_amount": "Is enough of the payment left?",
}


class StripeRefunds(BaseModel):
    """The gateway makes the refund through Stripe's API, or one like it."""

    model_config = ConfigDict(extra="forbid", title="Through Stripe")

    provider: Literal["stripe"]
    secret: SecretName = Field(
        title="Name of the credential",
        description="The connector secret with a restricted key that can write Charges and Refunds, and "
        "nothing else. The key that reads the payments must be another one.",
    )


class OwnService(BaseModel):
    """The gateway makes the refund through a connector of the company's own."""

    model_config = ConfigDict(extra="forbid", title="Through a service of your own")

    connector: dict[str, Any] = Field(
        title="Connector", description="As for any other tool: its address, method and sign-in."
    )


class RefundSettings(BaseModel):
    """What a company decides about its refunds. Amounts are in the smallest unit of the currency."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(
        default="payments.refund",
        pattern=TOOL_NAME,
        max_length=128,
        title="Name of the tool",
        description="Agents call it by this name. Small letters, digits and _, with dots between the parts, "
        "such as payments.refund.",
    )
    currency: str = Field(
        pattern=r"^[a-z]{3}$",
        title="Currency",
        description="Such as usd. A person looks at refunds in any other.",
    )
    person_above: int = Field(
        ge=0,
        le=MAX_AMOUNT,
        title="A person looks at refunds above",
        description="In the smallest unit of the currency: 10000 for 100.00. Whatever the records say. What "
        "has gone back on the same payment before counts as well.",
    )
    people_needed: int = Field(
        default=1, ge=1, le=3, title="How many people have to approve those", description="Different ones."
    )
    refund_days: int = Field(
        default=90,
        ge=1,
        le=3650,
        title="Refund period, in days",
        description="A person looks at refunds of older payments.",
    )
    unasked: Literal["require_approval", "deny"] = Field(
        default="require_approval",
        title="When no record says that the customer asked",
        description="require_approval: a person decides. deny: the refund is refused.",
    )
    user_permission: str | None = Field(
        default=None,
        pattern=USER_PERMISSION,
        max_length=128,
        title="Permission that the served user needs",
        description="Such as payments:refund. Empty: agents may ask for refunds on their own.",
    )
    execution: StripeRefunds | OwnService | None = Field(
        default=None,
        title="Who makes the refund",
        description="Empty: the gateway only decides, and your own runtime makes the refund.",
    )


def _is(attr: str, value: Any) -> dict[str, Any]:
    return {"attr": attr, "op": "eq", "value": value}


def _to(attr: str, op: str, other: str) -> dict[str, Any]:
    return {"attr": attr, "op": op, "value_from": other}


def _question(refuted: str, unknown: str, *conditions: dict[str, Any]) -> dict[str, Any]:
    return {"conditions": list(conditions), "refuted": refuted, "unknown": unknown}


def workflow_id(document: Mapping[str, Any], settings: RefundSettings) -> str:
    """The id of the workflow that the policy has for this tool alone, or else a free one. A company with two
    shops has two tools, and setting up the second must not leave the first one without its workflow."""
    there = {w.get("id"): w.get("tools") for w in document.get("workflows") or []}
    ids = [TEMPLATE, *(f"{TEMPLATE}-{n}" for n in range(2, len(there) + 2))]
    own = (i for i in ids if there.get(i) == [settings.tool])
    return next(own, None) or next(i for i in ids if i not in there)


def workflow(own_id: str, settings: RefundSettings, sources: Sources) -> dict[str, Any]:
    """The six questions, as a policy states them."""
    ask, deny = "require_approval", "deny"
    amount = f"args.{AMOUNT}"
    customer = []
    if Kind.CUSTOMER in sources:
        customer = [
            _to("facts.customer.id", "eq", "facts.payment.customer"),
            _is("facts.customer.status", "active"),
        ]
        if "refunds_allowed" in stated(sources)[Kind.CUSTOMER]:
            customer.append(_is("facts.customer.refunds_allowed", True))
    return {
        "id": own_id,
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
                _is("facts.authorization.status", "approved"),
                _is("facts.authorization.operation", "refund"),
                _to("facts.authorization.payment", "eq", "facts.payment.id"),
                _to("facts.authorization.customer", "eq", "facts.payment.customer"),
                _to("facts.authorization.currency", "eq", "facts.payment.currency"),
                _to(amount, "lte", "facts.authorization.open_amount"),
            ),
            "execution_timing": _question(
                ask,
                ask,
                _to("request.time", "gte", "facts.authorization.valid_from"),
                _to("request.time", "lte", "facts.authorization.valid_until"),
            ),
            "remaining_amount": _question(
                deny,
                deny,
                {"attr": amount, "op": "gt", "value": 0},
                _to(amount, "lte", "facts.payment.remaining_amount"),
            ),
        },
    }


def rules(own_id: str, settings: RefundSettings) -> list[dict[str, Any]]:
    match = {"tools": [settings.tool]}
    return [
        {
            "id": own_id + NOT_YET,
            "description": "The refund is authorized for later",
            "effect": "deny",
            "match": match,
            "conditions": [
                {"attr": "facts.authorization.valid_from", "op": "exists"},
                _to("request.time", "lt", "facts.authorization.valid_from"),
            ],
        },
        {
            "id": own_id + HIGH_AMOUNT,
            "description": "A person looks when more than this goes back on one payment, in one refund or in "
            "several",
            "effect": "require_approval",
            "approvers": settings.people_needed,
            "match": match,
            "conditions": [
                {
                    "attr": f"args.{AMOUNT}",
                    "plus": "facts.payment.refunded_amount",
                    "op": "gt",
                    "value": settings.person_above,
                }
            ],
        },
    ]


def in_policy(document: Mapping[str, Any], settings: RefundSettings, sources: Sources) -> dict[str, Any]:
    """A policy with a workflow for this tool, in place of an earlier version of it. Everything else stays."""
    own_id = workflow_id(document, settings)
    return {
        **document,
        "rules": _put(document.get("rules"), rules(own_id, settings)),
        "workflows": _put(document.get("workflows"), [workflow(own_id, settings, sources)]),
    }


def _put(there: Sequence[Any] | None, ours: Sequence[dict[str, Any]]) -> list[Any]:
    """Each of ours in the place of what has its id, or at the end."""
    new = {o["id"]: o for o in ours}
    return [new.pop(t.get("id"), t) for t in there or []] + list(new.values())


def _connector(settings: RefundSettings, sources: Sources) -> dict[str, Any]:
    if settings.execution is None:
        return {}
    if isinstance(settings.execution, OwnService):
        return settings.execution.connector
    payment = sources[Kind.PAYMENT].source
    if not isinstance(payment, StripePayment):
        raise ValueError("execution: refunds through Stripe need payment records of Stripe")
    # Stripe refuses parameters it does not know, so the other arguments go along as metadata.
    names = {s.source.id for s in sources.values()} - {payment.id}
    others = {name: f"metadata[{name}]" for name in sorted(names)}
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
    # The authority is asked by the payment's id as well: what that looks like, the payment provider knows.
    named = sorted(sources.values(), key=lambda s: s.kind is Kind.AUTHORIZATION, reverse=True)
    names = {s.source.id: {"type": "string", "pattern": f"^{s.adapter.id_pattern(s.source)}$"} for s in named}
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
        "duplicate_protection": True,
        # Two refunds of one payment at the same time are one too many, whatever their amounts.
        "identity_arguments": [payment],
        "execution_mode": "authorize_only" if settings.execution is None else "execute",
        "connector": _connector(settings, sources),
        "egress_allowed_domains": [],
        "facts": {"records": dict(records)},
        "privileged": False,
        "memory": {},
    }


# ------------------------------------------------------------------------------- examples to try
def examples(settings: RefundSettings, sources: Sources, now: datetime) -> tuple[Example, ...]:
    """What the records could say, with the sources there are and the fields that they state, to see what
    the policy makes of it. The first one is a refund with everything in order; every other differs from
    it in one respect."""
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
    customer = {FOUND: True, "id": "customer-1", "status": "active", "refunds_allowed": True}
    authorization = {
        FOUND: True, "id": "authorization-1", "operation": "refund", "status": "approved",
        "payment": "payment-1", "customer": "customer-1", "approved_amount": usual, "open_amount": usual,
        "currency": settings.currency, "approved_by": "approver-1", "approved_at": at - 3_600,
        "valid_from": at - 3_600, "valid_until": at + DAY,
    }  # fmt: skip
    right: dict[Kind, dict[str, Any]] = {
        Kind.PAYMENT: payment,
        Kind.TICKET: ticket,
        Kind.CUSTOMER: customer,
        Kind.AUTHORIZATION: authorization,
    }
    configured = {
        kind: {name: value for name, value in right[kind].items() if name in fields}
        for kind, fields in stated(sources).items()
    }
    named = {sources[kind].source.id: right[kind]["id"] for kind in configured if kind != Kind.AUTHORIZATION}

    def example(name: str, title: str, kind: Kind | None = None, **changes: Any) -> Example | None:
        if kind is not None and (kind not in configured or not set(changes) <= set(configured[kind])):
            return None  # nothing here would show it
        records = {k.value: v | (changes if k is kind else {}) for k, v in configured.items()}
        if kind is not None and changes.get(FOUND) is False:
            records[kind.value] = {FOUND: False}
        return Example(name, title, named | {AMOUNT: usual}, records)

    allowed = Kind.AUTHORIZATION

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
        example("unauthorized", "Asked for, but your financial authority has not authorized it", allowed,
                found=False),
        example("rejected", "Your financial authority said no", allowed, status="rejected", open_amount=None),
        example("revoked", "Your financial authority has taken it back", allowed, status="revoked",
                open_amount=None),
        example("above-approval", "More than was authorized", allowed, approved_amount=usual - 1,
                open_amount=usual - 1),
        example("used-up", "The authorized amount has been refunded already", allowed, open_amount=0),
        example("other-authorized-payment", "The authorization is for another payment", allowed,
                payment="payment-2", open_amount=None),
        example("other-authorized-customer", "The authorization is for another customer", allowed,
                customer="customer-2"),
        example("too-early", "Authorized for later", allowed, valid_from=at + DAY, valid_until=at + 2 * DAY),
        example("expired", "The authorization has expired", allowed, valid_from=at - 9 * DAY,
                valid_until=at - DAY),
        example("blocked", "The customer is blocked in your CRM", Kind.CUSTOMER, status="blocked"),
        example("wrong-record", "The CRM record is another customer's", Kind.CUSTOMER, id="customer-2"),
        Example("unavailable", "Your payment provider does not answer", named | {AMOUNT: usual}, None),
    ]  # fmt: skip
    high = settings.person_above + 1

    def covered(refunded: int) -> dict[str, dict[str, Any]]:
        """The records allow ``high`` in all, and this much of it has gone back."""
        amounts = {"captured_amount": high, "refunded_amount": refunded, "remaining_amount": high - refunded,
                   "approved_amount": high, "open_amount": high - refunded}  # fmt: skip
        return {k.value: v | {n: a for n, a in amounts.items() if n in v} for k, v in configured.items()}

    found[1:1] = [
        Example("high-amount", "An amount above your limit", named | {AMOUNT: high}, covered(0)),
        Example("in-parts", "A further part of a refund, which is above your limit in all",
                named | {AMOUNT: usual}, covered(high - usual)),
    ]  # fmt: skip
    away = {
        Kind.TICKET: ("no-support-desk", "Your support desk does not answer"),
        Kind.CUSTOMER: ("no-crm", "Your CRM does not answer"),
        allowed: ("unverified", "Your financial authority does not answer, or its statement does not prove "
                  "itself"),
    }  # fmt: skip
    for kind, (name, title) in away.items():
        if kind in configured:
            without = {k.value: v for k, v in configured.items() if k is not kind}
            found.append(
                Example(name, title, named | {AMOUNT: usual}, without, frozenset({kind.value}))
            )  # fmt: skip
    return tuple(e for e in found if e is not None)


# ------------------------------------------------------------------------------- to begin with
_PAYMENT = {"provider": "stripe", "id": "payment_id", "secret": "stripe-read", "objects": "payment_intent",
            "mode": "test"}  # fmt: skip
_TICKET = {
    "provider": "intercom", "id": "ticket_id", "secret": "intercom-read",
    "request": {"attribute": "Request type", "refund": ["Refund"]}, "payment": "Payment ID",
    "only_people_create": False,
}  # fmt: skip
_AUTHORIZATION = {
    "provider": "authority", "id": "payment_id",
    "url": "https://finance.example.com/v1/refund-authorizations/{id}",
    "auth": {"type": "bearer", "secret": "finance-read"},
    "issuer": "https://finance.example.com", "audience": "honeybee", "keys": [],
}  # fmt: skip
_CUSTOMER = {
    "provider": "json", "id": "customer_id", "url": "https://crm.example.com/v1/customers/{id}",
    "auth": {"type": "bearer", "secret": "crm-read"},
    "fields": {"id": "customer.id", "status": "customer.state"},
    "values": {"status": {"active": ["active"], "blocked": ["blocked"], "closed": ["closed"]}},
    "echo": "nonce",
}  # fmt: skip
_SETTINGS = {"currency": "usd", "person_above": 10_000, "refund_days": 90,
             "execution": {"provider": "stripe", "secret": "stripe-refunds"}}  # fmt: skip

REFUNDS = Template(
    id=TEMPLATE,
    title="Customer refunds",
    description="Refunds of customer payments, decided on what your payment provider, your support desk and "
    "your CRM have on record. A payment record alone never authorizes one.",
    needs=frozenset({Kind.PAYMENT}),
    questions=QUESTIONS,
    settings=RefundSettings,
    starting_points=(
        StartingPoint(
            "payments",
            "Payment records",
            "Refuses refunds of payments that do not exist, were never collected or have too little left. A "
            "person decides on every other.",
            {"payment": _PAYMENT},
            _SETTINGS,
        ),
        StartingPoint(
            "requests",
            "Payment records and support tickets",
            "Also refuses refunds when the ticket says that the customer wants something else, or paid "
            "nothing. A person authorizes every other: an approval that is noted on a ticket counts for "
            "nothing, because whoever can write tickets could note one.",
            {"payment": _PAYMENT, "ticket": _TICKET},
            _SETTINGS,
        ),
        StartingPoint(
            "authorizations",
            "Payment records, support tickets and your financial authority",
            "A refund that your finance has authorized, in a signed statement from a system of its own, is "
            "made without asking again, up to your limit. A person decides whenever something is open.",
            {"payment": _PAYMENT, "ticket": _TICKET, "authorization": _AUTHORIZATION},
            _SETTINGS,
        ),
        StartingPoint(
            "customers",
            "All of these, and your customer records",
            "Also asks a person about refunds for customers who are blocked in your CRM.",
            {"payment": _PAYMENT, "ticket": _TICKET, "authorization": _AUTHORIZATION, "customer": _CUSTOMER},
            _SETTINGS,
        ),
    ),
    tool_definition=tool_definition,
    in_policy=in_policy,
    workflow_id=workflow_id,
    examples=examples,
)
