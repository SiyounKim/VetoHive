"""The demo's web shop: stand-ins of its payment provider and support desk below a path of the services, and
Acme's finance system, which is a service of its own."""

from __future__ import annotations

import time
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient

from honeybee.records import Asked, Kind, UnverifiedRecordError, parse_sources
from honeybee_demo import finance, shop
from honeybee_demo.authority import READ_AUTHORIZATIONS, Signer
from honeybee_demo.providers import READ_KEY, READ_TOKEN, REFUND_KEY
from honeybee_demo.receipts import ReceiptVerifier
from honeybee_demo.services import MAX_SHOPS, ServicesConfig, create_app

SERVICE, OPERATOR = "service-token-0123456789", "operator-token-0123456789"
STAFF = {"X-Demo-Admin-Token": OPERATOR}
SIGNER = Signer("https://finance.acme-retail.example", "acme-finance-1", b"synthetic key of Acme's finance.")
FINANCE = shop.Finance("https://demo-finance:8200", SIGNER.issuer, SIGNER.public())


def bearer(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def services() -> Iterator[TestClient]:
    with TestClient(create_app(ServicesConfig(SERVICE, OPERATOR, ReceiptVerifier(keys={})))) as client:
        yield client


@pytest.fixture
def books() -> Iterator[TestClient]:
    with TestClient(finance.create_app(finance.FinanceConfig(SIGNER, OPERATOR))) as client:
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
    chosen = shop.choices("https://demo-services:8100", "acme-demo", FINANCE)["sources"]
    hosts = frozenset({"demo-services", "demo-finance"})
    assert {kind.value: s.host for kind, s in parse_sources(chosen, hosts).items()} == {
        "payment": "demo-services",
        "ticket": "demo-services",
        "authorization": "demo-finance",
    }


def _asks(books: TestClient, tenant: str, order: str, nonce: str) -> dict[str, Any]:
    """What the gateway of ``tenant`` gets to know about an order when it asks Acme's finance."""
    chosen = shop.choices("https://demo-services:8100", tenant, FINANCE)["sources"]
    source = parse_sources(chosen, frozenset({"demo-services", "demo-finance"}))[Kind.AUTHORIZATION]
    payment = shop.arguments(order)["payment_id"]
    answer = books.get(
        f"/shops/{tenant}/v1/refund-authorizations/{payment}",
        headers=bearer(READ_AUTHORIZATIONS) | {"Honeybee-Nonce": nonce},
    )
    assert answer.status_code == 200, answer.text
    claims, _ = source.adapter.opened(source.source, answer.json(), Asked(nonce, int(time.time())))
    return dict(source.adapter.read(source.source, payment, claims, Kind.AUTHORIZATION).values)


def test_finance_signs_what_it_has_decided_for_each_gateway_alone(books: TestClient) -> None:
    said = {name: _asks(books, "acme-one", name, "n" * 32) for name in shop.ORDERS}
    assert {name for name, values in said.items() if values["found"]} == {
        name for name, order in shop.ORDERS.items() if order.authorized is not None
    }
    agreed = said["authorized"]
    assert (agreed["status"], agreed["approved_amount"], agreed["customer"]) == ("approved", 4_500, "cus_ada")
    # What is signed for one gateway proves nothing to another one.
    path = f"/shops/acme-two/v1/refund-authorizations/{shop.arguments('authorized')['payment_id']}"
    other = books.get(path, headers=bearer(READ_AUTHORIZATIONS) | {"Honeybee-Nonce": "n" * 32}).json()
    chosen = shop.choices("https://demo-services:8100", "acme-one", FINANCE)["sources"]
    ours = parse_sources(chosen, frozenset({"demo-services", "demo-finance"}))[Kind.AUTHORIZATION]
    with pytest.raises(UnverifiedRecordError, match="for another gateway"):
        ours.adapter.opened(ours.source, other, Asked("n" * 32, int(time.time())))


def test_finance_takes_a_decision_back_and_only_its_own_people_do(books: TestClient) -> None:
    payment = shop.arguments("taken_back")["payment_id"]
    path = f"/admin/shops/acme/authorizations/{payment}"
    assert books.put(path, json={"status": "revoked"}).status_code == 401
    assert books.put(path, json={"status": "revoked"}, headers=bearer(READ_AUTHORIZATIONS)).status_code == 401
    assert _asks(books, "acme", "taken_back", "a" * 32)["status"] == "approved"
    assert books.put(path, json={"status": "revoked"}, headers=STAFF).status_code == 200
    assert _asks(books, "acme", "taken_back", "b" * 32)["status"] == "revoked"
    nothing = "/admin/shops/acme/authorizations/pi_unknown"
    assert books.put(nothing, json={"status": "revoked"}, headers=STAFF).status_code == 404


def test_finance_can_fail_and_work_again(books: TestClient) -> None:
    path = f"/shops/acme/v1/refund-authorizations/{shop.arguments('authorized')['payment_id']}"
    asked = bearer(READ_AUTHORIZATIONS) | {"Honeybee-Nonce": "n" * 32}
    for status, answer in ((503, 503), (None, 200)):
        assert books.put("/admin/shops/acme", json={"status": status}, headers=STAFF).status_code == 200
        assert books.get(path, headers=asked).status_code == answer
    assert books.get(path).status_code == 401
    assert books.get(path, headers=bearer(READ_KEY)).status_code == 401
    for number in range(MAX_SHOPS - 1):
        books.get(f"/shops/s{number}/v1/refund-authorizations/x")
    assert books.get("/shops/one-more/v1/refund-authorizations/x").status_code == 503


def test_the_demos_other_services_do_not_have_finances_key(services: TestClient) -> None:
    payment = shop.arguments("authorized")["payment_id"]
    path = f"/shops/acme/finance/v1/refund-authorizations/{payment}"
    assert services.get(path, headers=bearer(READ_AUTHORIZATIONS)).status_code == 422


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
