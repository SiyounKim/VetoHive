"""The demo's web shop: stand-ins of its payment provider and support desk below a path of the services."""

from __future__ import annotations

import time
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from honeybee.records import parse_sources
from honeybee_demo import shop
from honeybee_demo.providers import READ_KEY, READ_TOKEN, REFUND_KEY
from honeybee_demo.receipts import ReceiptVerifier
from honeybee_demo.services import MAX_SHOPS, ServicesConfig, create_app

SERVICE, OPERATOR = "service-token-0123456789", "operator-token-0123456789"
STAFF = {"X-Demo-Admin-Token": OPERATOR}


def bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def services() -> Iterator[TestClient]:
    with TestClient(create_app(ServicesConfig(SERVICE, OPERATOR, ReceiptVerifier(keys={})))) as client:
        yield client


def test_every_order_has_the_payment_and_the_ticket_that_its_arguments_name() -> None:
    opened = shop.open_shop(time.time)
    for name, order in shop.ORDERS.items():
        asked = shop.arguments(name)
        ticket = opened.intercom.tickets[asked["ticket_id"]]
        assert opened.stripe.intents[asked["payment_id"]]["amount"] == asked["amount"] == order.paid
        assert opened.stripe.refunded(asked["payment_id"]) == order.refunded
        assert ticket["ticket_attributes"]["Payment ID"] == asked["payment_id"]


def test_the_chosen_sources_are_ones_that_the_gateway_takes() -> None:
    chosen = shop.choices("https://demo-services:8100", "acme-demo")["sources"]
    assert {s.host for s in parse_sources(chosen, frozenset({"demo-services"})).values()} == {"demo-services"}


def test_each_tenant_has_accounts_of_its_own(services: TestClient) -> None:
    order = shop.arguments("authorized")
    form = {"payment_intent": order["payment_id"], "amount": "100", "metadata[honeybee_call]": "x"}
    made = services.post("/shops/acme-one/stripe/v1/refunds", data=form, headers=bearer(REFUND_KEY))
    assert made.status_code == 200
    left = {}
    for tenant in ("acme-one", "acme-two"):
        payment = services.get(
            f"/shops/{tenant}/stripe/v1/payment_intents/{order['payment_id']}?expand[]=latest_charge",
            headers=bearer(READ_KEY),
        )
        left[tenant] = payment.json()["latest_charge"]["amount_refunded"]
    assert left == {"acme-one": 100, "acme-two": 0}
    refunds = services.get("/admin/state", headers=STAFF).json()["shop_refunds"]
    assert refunds == {"acme-one": [{"payment_id": order["payment_id"], "amount": 100}], "acme-two": []}


def test_only_the_right_key_opens_a_provider(services: TestClient) -> None:
    ticket = f"/shops/acme/intercom/tickets/{shop.arguments('authorized')['ticket_id']}"
    assert services.get(ticket).status_code == 401
    assert services.get(ticket, headers=bearer(SERVICE)).status_code == 401  # nor does the gateway's own
    assert services.get(ticket, headers=bearer(READ_TOKEN)).status_code == 200
    refused = services.post("/shops/acme/stripe/v1/refunds", data={"amount": "1"}, headers=bearer(READ_KEY))
    assert refused.status_code == 403
    assert services.get("/shops/acme/paypal/v1/x", headers=bearer(READ_KEY)).status_code == 422
    assert services.get("/shops/ACME/stripe/v1/x", headers=bearer(READ_KEY)).status_code == 422


def test_staff_can_let_a_provider_fail_and_work_again(services: TestClient) -> None:
    ticket = f"/shops/acme/intercom/tickets/{shop.arguments('authorized')['ticket_id']}"
    fault = "/admin/shops/acme/intercom"
    assert services.put(fault, json={"status": 503}).status_code in (401, 403)
    for status, answer in ((503, 503), (None, 200)):
        assert services.put(fault, json={"status": status}, headers=STAFF).status_code == 200
        assert services.get(ticket, headers=bearer(READ_TOKEN)).status_code == answer


def test_the_number_of_shops_is_limited(services: TestClient) -> None:
    for number in range(MAX_SHOPS):
        services.get(f"/shops/s{number}/stripe/v1/refunds")
    assert services.get("/shops/one-more/stripe/v1/refunds").status_code == 503
    assert services.post("/admin/reset", headers=STAFF).status_code == 200
    assert services.get("/shops/one-more/stripe/v1/refunds").status_code == 401
