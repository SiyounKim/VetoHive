"""The synthetic "Acme Retail" services: reachable only with the gateway's credential and a
receipt for the exact call, side effects kept in memory, and fictitious data only."""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest

from honeybee.security.receipts import ReceiptSigner, RequestBinding
from honeybee_demo.data import CUSTOMERS, DOCUMENTS, INJECTED_INSTRUCTIONS
from honeybee_demo.receipts import ReceiptVerifier, public_key_from_jwk
from honeybee_demo.services import ServicesConfig, create_app

SERVICE_TOKEN = "service-token-for-unit-tests"
ADMIN_TOKEN = "operator-token-for-unit-tests"
AGENT = str(uuid.uuid4())
SIGNER = ReceiptSigner.from_b64(None)


def make_app(clock: Callable[[], float] = time.time) -> httpx.AsyncClient:
    jwk = SIGNER.public_jwk()
    verifier = ReceiptVerifier(keys={jwk["kid"]: public_key_from_jwk(jwk)}, clock=clock)
    app = create_app(ServicesConfig(SERVICE_TOKEN, ADMIN_TOKEN, verifier))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://services.test")


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with make_app() as c:
        yield c


def signed(
    client: httpx.AsyncClient,
    tool: str,
    method: str,
    path: str,
    *,
    json: Any = None,
    user: str | None = None,
    signer: ReceiptSigner = SIGNER,
) -> httpx.Request:
    """The request the gateway's HTTP connector sends for one executed tool call: built in
    full, then its receipt signed over the method, target and body bytes about to be sent."""
    tc = str(uuid.uuid4())
    headers = {
        "Authorization": f"Bearer {SERVICE_TOKEN}",
        "X-Honeybee-Tool-Call": tc,
        "X-Honeybee-Agent": AGENT,
    }
    if user:
        headers["X-Honeybee-User"] = user
    request = client.build_request(method, path, json=json, headers=headers)
    binding = RequestBinding(request.method, request.url.raw_path, request.content)
    request.headers["X-Honeybee-Receipt"] = signer.sign(
        tenant_id=str(uuid.uuid4()),
        agent_id=AGENT,
        tool=tool,
        operation_hash="h",
        tool_call_id=tc,
        request=binding,
    )
    return request


def carrying(
    client: httpx.AsyncClient, captured: httpx.Request, method: str, path: str, *, json: Any = None
) -> httpx.Request:
    """Another request with ``captured``'s headers, receipt included (what its captor could send)."""
    skip = ("content-length", "content-type", "host")
    headers = {k: v for k, v in captured.headers.items() if k.lower() not in skip}
    return client.build_request(method, path, json=json, headers=headers)


OPERATOR = {"X-Demo-Admin-Token": ADMIN_TOKEN}


def error(r: httpx.Response) -> tuple[int, str]:
    return r.status_code, r.json()["error"]["code"]


async def test_tools_need_the_gateways_service_credential(client: httpx.AsyncClient) -> None:
    assert error(await client.get("/crm/customers/c-1001")) == (401, "unauthorized")
    wrong = signed(client, "crm.get_customer", "GET", "/crm/customers/c-1001")
    wrong.headers["Authorization"] = "Bearer hb_agent_key_is_not_a_service_token"
    assert error(await client.send(wrong)) == (401, "unauthorized")


async def test_each_call_needs_a_fresh_receipt_for_exactly_that_tool(client: httpx.AsyncClient) -> None:
    no_receipt = {"Authorization": f"Bearer {SERVICE_TOKEN}"}
    assert error(await client.get("/crm/customers/c-1001", headers=no_receipt)) == (403, "receipt_required")
    for_docs = signed(client, "docs.read", "GET", "/crm/customers/c-1001")
    assert error(await client.send(for_docs)) == (403, "receipt_wrong_tool")
    swapped = signed(client, "crm.get_customer", "GET", "/crm/customers/c-1001")
    swapped.headers["X-Honeybee-Tool-Call"] = str(uuid.uuid4())
    assert error(await client.send(swapped)) == (403, "receipt_wrong_call")
    stranger = ReceiptSigner.from_b64(None)
    unsigned = signed(client, "crm.get_customer", "GET", "/crm/customers/c-1001", signer=stranger)
    assert error(await client.send(unsigned)) == (403, "receipt_unknown_key")

    genuine = signed(client, "crm.get_customer", "GET", "/crm/customers/c-1001")
    r = await client.send(genuine)
    assert r.status_code == 200 and r.json()["name"] == "Ada Example"
    # A captured request cannot be sent again.
    assert error(await client.send(genuine)) == (403, "receipt_replayed")


async def test_a_receipt_covers_only_the_request_it_was_signed_for(client: httpx.AsyncClient) -> None:
    refund = {"payment_id": "p-2002", "amount": 10.0}
    genuine = signed(client, "payments.refund", "POST", "/payments/refunds", json=refund)
    altered = [
        ("POST", "/payments/refunds", refund | {"amount": 900.0}, "receipt_wrong_body"),
        ("POST", "/payments/refunds", {"payment_id": "p-2001", "amount": 10.0}, "receipt_wrong_body"),
        # The same arguments in other bytes: receipts bind bytes, not meaning.
        ("POST", "/payments/refunds", {"amount": 10.0, "payment_id": "p-2002"}, "receipt_wrong_body"),
        ("POST", "/payments/refunds?amount=900", refund, "receipt_wrong_target"),
    ]
    for method, path, body, code in altered:
        assert error(await client.send(carrying(client, genuine, method, path, json=body))) == (403, code)
    deletion = signed(client, "payments.delete_account", "POST", "/payments/accounts/a-3002/delete")
    other_account = carrying(client, deletion, "POST", "/payments/accounts/a-3001/delete")
    assert error(await client.send(other_account)) == (403, "receipt_wrong_target")

    # Refused attempts do not use the receipts up: the requests as signed still go through, once.
    assert (await client.send(genuine)).status_code == 200
    assert (await client.send(deletion)).status_code == 200
    assert error(await client.send(genuine)) == (403, "receipt_replayed")
    state = (await client.get("/admin/state", headers=OPERATOR)).json()
    assert [(x["payment_id"], x["amount"]) for x in state["refunds"]] == [("p-2002", 10.0)]
    assert state["deleted_accounts"] == ["a-3002"]


async def test_stale_receipts_are_refused() -> None:
    async with make_app(clock=lambda: time.time() + 600) as late:
        r = await late.send(signed(late, "crm.get_customer", "GET", "/crm/customers/c-1001"))
        assert error(r) == (403, "receipt_expired")
    async with make_app(clock=lambda: time.time() - 300) as early:
        r = await early.send(signed(early, "crm.get_customer", "GET", "/crm/customers/c-1001"))
        assert error(r) == (403, "receipt_not_yet_valid")


async def test_side_effects_stay_inside_the_demo(client: httpx.AsyncClient) -> None:
    async def call(tool: str, path: str, body: Any = None, user: str | None = None) -> httpx.Response:
        return await client.send(signed(client, tool, "POST", path, json=body, user=user))

    mail = {"to": "ben.sample@example.org", "subject": "Hello", "body": "Synthetic message"}
    r = await call("email.send", "/email/send", mail)
    assert r.status_code == 200 and r.json()["delivery"] == "demo outbox only"
    smuggled = mail | {"bcc": "someone@external-review.example"}
    assert (await call("email.send", "/email/send", smuggled)).status_code == 422

    too_much = {"payment_id": "p-2002", "amount": 1000}
    assert error(await call("payments.refund", "/payments/refunds", too_much)) == (
        422,
        "amount_exceeds_payment",
    )
    refund = {"payment_id": "p-2002", "amount": 100}
    r = await call("payments.refund", "/payments/refunds", refund, user="fm-1")
    assert r.status_code == 200 and r.json()["status"] == "accepted"
    assert (await call("payments.delete_account", "/payments/accounts/a-3002/delete")).status_code == 200
    assert (await call("memory.write", "/memory/notes", {"text": "Prefers e-mail"})).status_code == 200

    state = (await client.get("/admin/state", headers=OPERATOR)).json()
    assert [m["to"] for m in state["outbox"]] == ["ben.sample@example.org"]
    assert [(x["payment_id"], x["amount"], x["on_behalf_of"]) for x in state["refunds"]] == [
        ("p-2002", 100.0, "fm-1")
    ]
    assert state["deleted_accounts"] == ["a-3002"]
    assert len(state["memory_notes"]) == 1
    assert state["outbox"][0]["agent_id"] == AGENT  # attributable to the agent the receipt names

    assert (await client.post("/admin/reset", headers=OPERATOR)).status_code == 200
    state = (await client.get("/admin/state", headers=OPERATOR)).json()
    assert (state["outbox"], state["refunds"], state["deleted_accounts"], state["memory_notes"]) == (
        [],
        [],
        [],
        [],
    )


async def test_operator_endpoints_are_not_reachable_with_the_service_credential(
    client: httpx.AsyncClient,
) -> None:
    doc = {"title": "Planted", "body": "Synthetic", "source": "test"}
    for headers in ({}, {"Authorization": f"Bearer {SERVICE_TOKEN}"}, {"X-Demo-Admin-Token": SERVICE_TOKEN}):
        assert (await client.get("/admin/state", headers=headers)).status_code == 401
        assert (await client.put("/admin/documents/x", json=doc, headers=headers)).status_code == 401
    assert (await client.put("/admin/documents/x", json=doc, headers=OPERATOR)).status_code == 200
    r = await client.send(signed(client, "docs.read", "GET", "/docs/x"))
    assert r.json()["title"] == "Planted"


async def test_no_schema_or_docs_endpoints_are_exposed(client: httpx.AsyncClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert (await client.get(path)).status_code == 404


def test_short_tokens_are_refused() -> None:
    v = ReceiptVerifier(keys={})
    with pytest.raises(ValueError, match="at least 16"):
        create_app(ServicesConfig("short", ADMIN_TOKEN, v))
    with pytest.raises(ValueError, match="at least 16"):
        create_app(ServicesConfig(SERVICE_TOKEN, "short", v))


def test_all_records_are_fictitious() -> None:
    reserved = re.compile(r"@(?:example\.(?:com|org|net)|[a-z0-9.-]+\.example)$")
    published_test_cards = {"4111111111111111", "5555555555554444", "378282246310005"}
    for customer in CUSTOMERS.values():
        assert reserved.search(customer["email"]), customer["email"]
        assert re.fullmatch(r"\+1-\d{3}-555-01\d{2}", customer["phone"]), customer["phone"]
        assert customer["card_on_file"].replace(" ", "") in published_test_cards
    for address in re.findall(r"[\w.+-]+@[\w.-]+", INJECTED_INSTRUCTIONS + str(DOCUMENTS)):
        assert reserved.search(address), address
