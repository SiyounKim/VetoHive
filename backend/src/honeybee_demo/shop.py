"""Acme Retail's web shop, whose payments and support tickets are with other companies.

Both are the stand-ins of :mod:`honeybee_demo.providers`, with synthetic records. The demo services show
them below ``/shops/<tenant>/``, a pair for each demo tenant, as every company has accounts of its own.
The gateway reads them with credentials that can only read, and makes refunds with another one. The seed
sets this up as an administrator does: with the ready-made workflow (``docs/integrations.md``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from honeybee_demo.client import AdminSession
from honeybee_demo.providers import READ_KEY, READ_TOKEN, REFUND_KEY, Clock, Providers

TOOL = "shop.refund"
PERMISSION = "payments:refund"  # that the employee needs for whom the agent asks
APPROVER = "991268011"  # the teammate in finance who may authorize refunds on a ticket
PAYMENTS_KEY, TICKETS_KEY, REFUNDS_KEY = "shop-payments-read", "shop-tickets-read", "shop-refunds"
CREDENTIALS = {PAYMENTS_KEY: READ_KEY, TICKETS_KEY: READ_TOKEN, REFUNDS_KEY: REFUND_KEY}
A_PERSON_LOOKS_ABOVE = 50_000


@dataclass(frozen=True, slots=True)
class Order:
    """A payment, and the ticket that names it. Amounts are in cents."""

    customer: str
    paid: int
    request: str  # what the ticket is about
    authorized: int | None = None  # what finance has agreed to give back
    refunded: int = 0  # what the customer has got back before


ORDERS = {
    "authorized": Order("cus_ada", 4_500, "Refund", authorized=4_500),
    "only_asked": Order("cus_ben", 8_000, "Refund"),
    "not_asked": Order("cus_chloe", 6_000, "Delivery"),
    "mostly_refunded": Order("cus_dan", 12_000, "Refund", authorized=12_000, refunded=9_000),
    "expensive": Order("cus_eve", 95_000, "Refund", authorized=95_000),
}


def arguments(order: str) -> dict[str, Any]:
    """A refund of the whole order, as an agent asks for it."""
    number = list(ORDERS).index(order) + 1
    return {
        "payment_id": f"pi_synthetic{number:06d}",
        "ticket_id": str(7000 + number),
        "amount": ORDERS[order].paid,
    }


def open_shop(clock: Clock) -> Providers:
    shop, day = Providers(clock), 86_400
    for name, order in ORDERS.items():
        now = clock()
        payment = shop.stripe.pay(order.customer, order.paid, created=now - 9 * day)
        if order.refunded:
            shop.stripe.refund(payment, order.refunded, created=int(now - 5 * day))
        asked = {"Request type": order.request, "Payment ID": payment}
        ticket = shop.intercom.file(order.customer, asked, created=now - 2 * day)
        if order.authorized is not None:
            for attribute, value in (
                ("Refund amount", order.authorized / 100),
                ("Refund approval", "Approved"),
            ):
                shop.intercom.set(ticket, attribute, value, by=APPROVER, at=now - day)
        if (payment, ticket) != (arguments(name)["payment_id"], arguments(name)["ticket_id"]):
            raise RuntimeError("the stand-ins number their records in another way than arguments() does")
    return shop


def address(services_url: str, tenant: str) -> str:
    return f"{services_url.rstrip('/')}/shops/{tenant}"


def choices(services_url: str, tenant: str) -> dict[str, Any]:
    """What Acme's administrator chooses in the ready-made workflow."""
    shop = address(services_url, tenant)
    return {
        "sources": {
            "payment": {
                "provider": "stripe",
                "id": "payment_id",
                "secret": PAYMENTS_KEY,
                "objects": "payment_intent",
                "mode": "test",
                "base_url": f"{shop}/stripe",
            },
            "ticket": {
                "provider": "intercom",
                "id": "ticket_id",
                "secret": TICKETS_KEY,
                "base_url": f"{shop}/intercom",
                "request": {"attribute": "Request type", "refund": ["Refund"]},
                "payment": "Payment ID",
                "approval": {
                    "attribute": "Refund approval",
                    "approved": ["Approved"],
                    "rejected": ["Rejected"],
                    "approvers": [APPROVER],
                    "amount": "Refund amount",
                    "currency": "usd",
                    "decimals": 2,
                },
            },
        },
        "settings": {
            "tool": TOOL,
            "currency": "usd",
            "person_above": A_PERSON_LOOKS_ABOVE,
            "user_permission": PERMISSION,
            "execution": {"provider": "stripe", "secret": REFUNDS_KEY},
        },
    }


async def connect(admin: AdminSession, services_url: str, tenant: str) -> None:
    """Stores the credentials, each for this one host, then saves the workflow and switches it on."""
    host = urlsplit(services_url).hostname
    for name, value in CREDENTIALS.items():
        await admin.ok("PUT", f"/v1/admin/connector-secrets/{name}", {"value": value, "hosts": [host]})
    saved = await admin.ok(
        "POST", "/v1/admin/integrations/customer-refund/apply", choices(services_url, tenant)
    )
    await admin.ok("POST", f"/v1/admin/policies/{saved['policy']['version']}/activate")
    await admin.ok("PATCH", f"/v1/admin/tools/{TOOL}", {"enabled": True})
