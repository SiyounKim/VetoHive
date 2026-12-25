"""The stand-ins for a payment provider and a support desk: their objects have the form that the published
descriptions state, and they keep the limits that Honeybee's own tests rely on."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

import httpx
import pytest

from honeybee.records import intercom, stripe
from honeybee_demo.providers import (
    BOT,
    CUSTOMER,
    INTERCOM_HOST,
    INTERCOM_VERSION,
    READ_KEY,
    READ_TOKEN,
    REFUND_KEY,
    STRIPE_HOST,
    STRIPE_VERSION,
    WRITE_TOKEN,
    Providers,
)
from tests.unit.records.samples import OFFICIAL, fits

NOW = 1_797_000_000.0
STRIPE, INTERCOM = f"https://{STRIPE_HOST}", f"https://{INTERCOM_HOST}"


@pytest.fixture
def providers() -> Providers:
    return Providers(lambda: NOW)


def ask(providers: Providers, method: str, url: str, token: str, **kw: Any) -> httpx.Response:
    headers = {"Authorization": f"Bearer {token}"} | kw.pop("headers", {})
    with httpx.Client(transport=httpx.MockTransport(providers)) as client:
        return client.request(method, url, headers=headers, **kw)


def refund(
    providers: Providers, key: str = REFUND_KEY, once: str | None = None, **form: str
) -> httpx.Response:
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if once is not None:
        headers["Idempotency-Key"] = once
    return ask(providers, "POST", f"{STRIPE}/v1/refunds", key, content=urlencode(form), headers=headers)


def test_they_stand_for_the_versions_that_the_adapters_were_written_for() -> None:
    assert (stripe.HOST, stripe.API_VERSION) == (STRIPE_HOST, STRIPE_VERSION)
    assert (intercom.HOSTS[0], intercom.API_VERSION) == (INTERCOM_HOST, INTERCOM_VERSION)


def test_every_object_has_the_form_that_the_provider_describes(providers: Providers) -> None:
    paid = providers.stripe.pay("cus_1", 5_000)
    providers.stripe.pay(None, 700, status="pending")
    providers.stripe.refund(paid, 100)
    for path, name in ((f"charges/ch_{paid[3:]}?expand[]=refunds", "charge"),
                       (f"payment_intents/{paid}", "payment_intent"),
                       (f"payment_intents/{paid}?expand[]=latest_charge&expand[]=latest_charge.refunds",
                        "payment_intent")):  # fmt: skip
        answer = ask(providers, "GET", f"{STRIPE}/v1/{path}", READ_KEY)
        assert answer.status_code == 200
        assert fits("stripe", name, answer.json())
        assert answer.headers["date"] == "Fri, 11 Dec 2026 14:40:00 GMT"
    [listed] = ask(providers, "GET", f"{STRIPE}/v1/refunds", READ_KEY).json()["data"]
    assert fits("stripe", "refund", listed)
    assert fits("stripe", "refund", refund(providers, payment_intent=paid, amount="50").json())
    missing = ask(providers, "GET", f"{STRIPE}/v1/charges/ch_none", READ_KEY)
    assert missing.status_code == 404
    assert fits("stripe", "error", missing.json())

    ticket = providers.intercom.file("c-1", {"Request type": "Refund"})
    providers.intercom.set(ticket, "Refund approval", "Approved", by="991268011")
    providers.intercom.set(ticket, "Request type", "Refund", by=BOT, app="synthetic-app")
    providers.intercom.comment(ticket, "Thank you", by=CUSTOMER)
    providers.intercom.move(ticket, "in_progress", by="991268011")
    shown = ask(providers, "GET", f"{INTERCOM}/tickets/{ticket}", READ_TOKEN).json()
    assert fits("intercom", "ticket", shown)
    official = OFFICIAL["intercom"]["examples"]["put"]["200"]["ticket_parts"]["ticket_parts"][1]
    ours = shown["ticket_parts"]["ticket_parts"][0]
    assert set(official) <= set(ours), "an entry of the history has the fields of the official example"
    assert set(official["updated_attribute_data"]) == set(ours["updated_attribute_data"])
    none = ask(providers, "GET", f"{INTERCOM}/tickets/9", READ_TOKEN)
    assert (none.status_code, none.json()["type"]) == (404, "error.list")


def test_a_key_does_only_what_it_may(providers: Providers) -> None:
    paid = providers.stripe.pay("cus_1", 5_000)
    assert refund(providers, READ_KEY, payment_intent=paid).status_code == 403
    assert refund(providers, "rk_test_other", payment_intent=paid).status_code == 401
    assert providers.stripe.refunds == []
    ticket = providers.intercom.file("c-1", {})
    url = f"{INTERCOM}/tickets/{ticket}"
    assert ask(providers, "PUT", url, READ_TOKEN, json={}).status_code == 401
    assert ask(providers, "GET", url, "other").status_code == 401
    changed = {"ticket_attributes": {"Refund approval": "Approved"}, "admin_id": 991268011}
    parts = ask(providers, "PUT", url, WRITE_TOKEN, json=changed).json()["ticket_parts"]["ticket_parts"]
    assert parts[0]["author"]["type"] == "admin", "that is why no agent may have such a token"


def test_a_refund_keeps_the_limits(providers: Providers) -> None:
    paid = providers.stripe.pay("cus_1", 5_000)
    assert refund(providers, payment_intent=paid, amount="6000").status_code == 400
    assert refund(providers, payment_intent=paid, amount="1000").json()["amount"] == 1_000
    assert refund(providers, payment_intent=paid, amount="4001").status_code == 400
    assert refund(providers, charge=f"ch_{paid[3:]}").json()["amount"] == 4_000, "the rest, by default"
    again = refund(providers, payment_intent=paid, amount="1")
    assert again.json()["error"]["code"] == "charge_already_refunded"
    assert providers.stripe.refunded(paid) == 5_000
    held = providers.stripe.pay("cus_1", 900, captured=False)
    assert refund(providers, payment_intent=held).status_code == 400
    assert refund(providers, payment_intent="pi_none").status_code == 404
    for wrong in ({"amount": "-5"}, {"amount": "1.5"}, {"ticket_id": "7"}):
        other = providers.stripe.pay("cus_1", 900)
        assert refund(providers, payment_intent=other, **wrong).status_code == 400
    known = OFFICIAL["stripe"]["operations"]["POST /v1/refunds"]["body"]["fields"]
    assert {"charge", "payment_intent", "amount", "metadata", "reason"} <= set(known)


def test_an_idempotency_key_is_good_for_one_operation(providers: Providers) -> None:
    paid = providers.stripe.pay("cus_1", 5_000)
    first = refund(providers, once="k-1", payment_intent=paid, amount="1000")
    second = refund(providers, once="k-1", payment_intent=paid, amount="1000")
    assert (second.json(), second.headers["idempotent-replayed"]) == (first.json(), "true")
    other = refund(providers, once="k-1", payment_intent=paid, amount="2000")
    assert other.json()["error"]["type"] == "idempotency_error"
    assert providers.stripe.refunded(paid) == 1_000


def test_the_list_of_refunds(providers: Providers) -> None:
    paid, other = providers.stripe.pay("cus_1", 5_000), providers.stripe.pay("cus_2", 5_000)
    for _ in range(12):
        providers.stripe.refund(paid, 10)
    providers.stripe.refund(other, 10)

    def listed(**query: Any) -> dict[str, Any]:
        found: dict[str, Any] = ask(providers, "GET", f"{STRIPE}/v1/refunds", READ_KEY, params=query).json()
        return found

    assert (len(listed()["data"]), listed()["has_more"]) == (10, True)
    assert len(listed(limit=100)["data"]) == 13
    assert len(listed(limit=100, payment_intent=other)["data"]) == 1
    assert listed(**{"created[gte]": int(NOW) + 1})["data"] == []
    charge = ask(providers, "GET", f"{STRIPE}/v1/charges/ch_{paid[3:]}?expand[]=refunds", READ_KEY).json()
    assert (len(charge["refunds"]["data"]), charge["refunds"]["has_more"]) == (10, True)


def test_what_can_go_wrong_with_a_provider(providers: Providers) -> None:
    paid = providers.stripe.pay("cus_1", 5_000)
    url = f"{STRIPE}/v1/payment_intents/{paid}"
    providers.stripe.fault.age_seconds = 900
    assert ask(providers, "GET", url, READ_KEY).headers["age"] == "900"
    providers.stripe.fault.status = 503
    assert ask(providers, "GET", url, READ_KEY).status_code == 503
    providers.stripe.fault.status = None
    providers.stripe.fault.lose_answers = True
    with pytest.raises(httpx.ReadTimeout):
        refund(providers, payment_intent=paid, amount="100")
    assert providers.stripe.refunded(paid) == 100, "it was carried out"
    providers.stripe.fault.unreachable = True
    with pytest.raises(httpx.ReadTimeout):
        refund(providers, payment_intent=paid, amount="100")
    assert providers.stripe.refunded(paid) == 100
    assert ask(providers, "GET", "https://other.example/x", READ_KEY).status_code == 404
    below = f"http://services.internal/intercom/tickets/{providers.intercom.file('c-1', {})}"
    assert ask(providers, "GET", below, READ_TOKEN).status_code == 200
