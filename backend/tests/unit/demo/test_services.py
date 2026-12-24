"""The synthetic "Acme Retail" services: reachable only with the gateway's credential and a
receipt for the exact call, payments performed once per idempotency key, and fictitious data only."""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from honeybee.canonical import arguments_sha256
from honeybee.security.receipts import Authorization, ReceiptSigner, RequestBinding
from honeybee_demo.data import CUSTOMERS, DOCUMENTS, INJECTED_INSTRUCTIONS
from honeybee_demo.ledger import Ledger
from honeybee_demo.receipts import ReceiptVerifier, public_key_from_jwk
from honeybee_demo.services import ServicesConfig, create_app

SERVICE_TOKEN = "service-token-for-unit-tests"
ADMIN_TOKEN = "operator-token-for-unit-tests"
AGENT = str(uuid.uuid4())
TENANT = str(uuid.uuid4())
SIGNER = ReceiptSigner.from_b64(None)


def make_app(
    ledger: Ledger | None = None, *, facts_required: frozenset[str] = frozenset(), **verifier: Any
) -> httpx.AsyncClient:
    """``facts_required``: not the services' default, so that a test need not ask for the records first."""
    jwk = SIGNER.public_jwk()
    checks = ReceiptVerifier(keys={jwk["kid"]: public_key_from_jwk(jwk)}, **verifier)
    config = ServicesConfig(
        SERVICE_TOKEN, ADMIN_TOKEN, checks, ledger or Ledger(), facts_required=facts_required
    )
    app = create_app(config)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://services.test")


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with make_app() as c:
        yield c


# How the demo's tools name the resource of a call (``resource_template`` in honeybee_demo.seed).
RESOURCES = {
    "crm.get_customer": "customer:{customer_id}",
    "payments.refund": "payment:{payment_id}",
    "payments.delete_account": "account:{account_id}",
}


def signed(
    client: httpx.AsyncClient,
    tool: str,
    method: str,
    path: str,
    args: dict[str, Any],
    *,
    json: Any = None,
    user: str | None = None,
    key: str | None = None,
    approval: str | None = None,
    facts: str | None = None,
    signer: ReceiptSigner = SIGNER,
    tenant: str = TENANT,
    **over: Any,
) -> httpx.Request:
    """The request the gateway's HTTP connector sends for one executed tool call with ``args``: built
    in full, then its receipt signed over what is about to be sent."""
    tc = str(uuid.uuid4())
    headers = {
        "Authorization": f"Bearer {SERVICE_TOKEN}",
        "X-Honeybee-Tool-Call": tc,
        "X-Honeybee-Agent": AGENT,
    }
    if user:
        headers["X-Honeybee-User"] = user
    if key:
        headers["Idempotency-Key"] = key
    request = client.build_request(method, path, json=json, headers=headers)
    binding = RequestBinding(
        request.method, request.url.raw_path, request.content, "http://services.test", user, key
    )
    authorization = Authorization(
        tenant_id=tenant,
        agent_id=AGENT,
        user_subject=user,
        tool=tool,
        operation_hash="h",
        tool_call_id=tc,
        resource=RESOURCES[tool].format(**args) if tool in RESOURCES else None,
        arguments_sha256=arguments_sha256(args),
        policy_version=1,
        policy_hash="p",
        approval_id=approval,
        facts_sha256=facts,
    )
    request.headers["X-Honeybee-Receipt"] = signer.sign(authorization, binding, **over)
    return request


def lookup_customer(client: httpx.AsyncClient, **kw: Any) -> httpx.Request:
    args = {"customer_id": "c-1001"}
    return signed(client, "crm.get_customer", "GET", "/crm/customers/c-1001", args, **kw)


def refund(client: httpx.AsyncClient, payment: str, amount: float, **kw: Any) -> httpx.Request:
    args = {"payment_id": payment, "amount": amount}
    kw.setdefault("key", uuid.uuid4().hex)
    return signed(client, "payments.refund", "POST", "/payments/refunds", args, json=args, **kw)


def deletion(client: httpx.AsyncClient, account: str, **kw: Any) -> httpx.Request:
    kw = {"key": uuid.uuid4().hex, "approval": str(uuid.uuid4())} | kw
    path = f"/payments/accounts/{account}/delete"
    return signed(client, "payments.delete_account", "POST", path, {"account_id": account}, **kw)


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


async def state(client: httpx.AsyncClient) -> dict[str, Any]:
    answer: dict[str, Any] = (await client.get("/admin/state", headers=OPERATOR)).json()
    return answer


async def test_tools_need_the_gateways_service_credential(client: httpx.AsyncClient) -> None:
    assert error(await client.get("/crm/customers/c-1001")) == (401, "unauthorized")
    wrong = lookup_customer(client)
    wrong.headers["Authorization"] = "Bearer hb_agent_key_is_not_a_service_token"
    assert error(await client.send(wrong)) == (401, "unauthorized")


async def test_each_call_needs_a_fresh_receipt_for_exactly_that_tool(client: httpx.AsyncClient) -> None:
    no_receipt = {"Authorization": f"Bearer {SERVICE_TOKEN}"}
    assert error(await client.get("/crm/customers/c-1001", headers=no_receipt)) == (403, "receipt_required")
    for_docs = signed(client, "docs.read", "GET", "/crm/customers/c-1001", {"customer_id": "c-1001"})
    assert error(await client.send(for_docs)) == (403, "receipt_wrong_tool")
    swapped = lookup_customer(client)
    swapped.headers["X-Honeybee-Tool-Call"] = str(uuid.uuid4())
    assert error(await client.send(swapped)) == (403, "receipt_wrong_call")
    foreign = lookup_customer(client, signer=ReceiptSigner.from_b64(None))
    assert error(await client.send(foreign)) == (403, "receipt_unknown_key")

    genuine = lookup_customer(client)
    r = await client.send(genuine)
    assert r.status_code == 200 and r.json()["name"] == "Ada Example"
    # A captured request cannot be sent again. The gateway learns from the header that it arrived twice.
    replayed = await client.send(genuine)
    assert error(replayed) == (403, "receipt_replayed")
    assert replayed.headers["X-Honeybee-Receipt-Error"] == "receipt_replayed"


async def test_a_receipt_covers_only_the_request_it_was_signed_for(client: httpx.AsyncClient) -> None:
    ten = {"payment_id": "p-2002", "amount": 10.0}
    genuine = refund(client, "p-2002", 10.0)
    altered = [
        ("POST", "/payments/refunds", ten | {"amount": 900.0}, "receipt_wrong_body"),
        ("POST", "/payments/refunds", ten | {"payment_id": "p-2001"}, "receipt_wrong_body"),
        # The same arguments in other bytes: receipts bind bytes, not meaning.
        ("POST", "/payments/refunds", {"amount": 10.0, "payment_id": "p-2002"}, "receipt_wrong_body"),
        ("POST", "/payments/refunds?amount=900", ten, "receipt_wrong_target"),
    ]
    for method, path, body, code in altered:
        assert error(await client.send(carrying(client, genuine, method, path, json=body))) == (403, code)
    closing = deletion(client, "a-3002")
    other_account = carrying(client, closing, "POST", "/payments/accounts/a-3001/delete")
    assert error(await client.send(other_account)) == (403, "receipt_wrong_target")

    # Refused attempts do not use the receipts up: the requests as signed still go through, once.
    assert (await client.send(genuine)).status_code == 200
    assert (await client.send(closing)).status_code == 200
    assert error(await client.send(genuine)) == (403, "receipt_replayed")
    after = await state(client)
    assert [(x["payment_id"], x["amount"]) for x in after["refunds"]] == [("p-2002", 10.0)]
    assert after["deleted_accounts"] == ["a-3002"]


async def test_every_endpoint_compares_what_it_parsed_with_the_receipt(client: httpx.AsyncClient) -> None:
    """The receipt fits the bytes, but was issued for other values: as if the gateway and the service
    had read the same request differently."""
    mail = {"to": "ben.sample@example.org", "subject": "Hello", "body": "Hi"}
    ten, nine_hundred = ({"payment_id": "p-2002", "amount": amount} for amount in (10, 900))
    close = "/payments/accounts/a-3001/delete"
    requests = [
        signed(client, "crm.get_customer", "GET", "/crm/customers/c-1002", {"customer_id": "c-1001"}),
        signed(client, "docs.read", "GET", "/docs/q3-support-summary", {"doc_id": "other"}),
        signed(client, "email.send", "POST", "/email/send", mail | {"to": "a@example.com"}, json=mail),
        signed(client, "payments.refund", "POST", "/payments/refunds", ten, json=nine_hundred, key="k-1"),
        signed(client, "payments.delete_account", "POST", close, {"account_id": "a-3002"}, key="k-2",
               approval="x"),
        signed(client, "memory.write", "POST", "/memory/notes", {"text": "a"}, json={"text": "b"}),
    ]  # fmt: skip
    for request in requests:
        assert error(await client.send(request)) == (403, "receipt_wrong_arguments"), request.url
    after = await state(client)
    assert not any(after[k] for k in ("outbox", "refunds", "deleted_accounts", "memory_notes"))


async def test_the_user_an_operation_is_recorded_for_is_the_signed_one(client: httpx.AsyncClient) -> None:
    """The service used to record whatever the unsigned header said."""
    forged = refund(client, "p-2002", 10, user="fm-1")
    forged.headers["X-Honeybee-User"] = "ceo"
    assert error(await client.send(forged)) == (403, "receipt_wrong_user")
    added = refund(client, "p-2002", 10)
    added.headers["X-Honeybee-User"] = "ceo"
    assert error(await client.send(added)) == (403, "receipt_wrong_user")
    assert (await client.send(refund(client, "p-2002", 10, user="fm-1"))).status_code == 200
    assert [x["on_behalf_of"] for x in (await state(client))["refunds"]] == ["fm-1"]


async def test_the_payment_service_closes_accounts_only_with_a_persons_approval(
    client: httpx.AsyncClient,
) -> None:
    """The resource's own rule, whatever the gateway's policy allowed."""
    unapproved = deletion(client, "a-3001", approval=None)
    assert error(await client.send(unapproved)) == (403, "receipt_without_approval")
    assert (await state(client))["deleted_accounts"] == []
    assert (await client.send(deletion(client, "a-3001"))).status_code == 200


async def test_payments_are_performed_once_per_idempotency_key(tmp_path: Path) -> None:
    path = str(tmp_path / "ledger.sqlite3")
    reused = (422, "idempotency_key_reused")
    async with make_app(Ledger(path)) as service:
        without = await service.send(refund(service, "p-2002", 10, key=None))
        assert error(without) == (400, "idempotency_key_required")
        first = await service.send(refund(service, "p-2002", 10, key="k-1"))
        assert first.status_code == 200 and "Idempotent-Replayed" not in first.headers
        # Another call, with a receipt of its own, for the same operation.
        again = await service.send(refund(service, "p-2002", 10, key="k-1"))
        assert again.headers["Idempotent-Replayed"] == "true" and again.json() == first.json()
        assert error(await service.send(refund(service, "p-2002", 20, key="k-1"))) == reused
        assert error(await service.send(deletion(service, "a-3001", key="k-1"))) == reused
        assert (await service.send(deletion(service, "a-3002", key="k-2"))).status_code == 200

    # The verifier's memory of used receipts ends with the process. The ledger does not.
    async with make_app(Ledger(path)) as restarted:
        after = await state(restarted)
        assert [(x["payment_id"], x["amount"]) for x in after["refunds"]] == [("p-2002", 10.0)]
        assert after["deleted_accounts"] == ["a-3002"]
        repeated = await restarted.send(refund(restarted, "p-2002", 10, key="k-1"))
        assert repeated.headers["Idempotent-Replayed"] == "true" and repeated.json() == first.json()
        assert len((await state(restarted))["refunds"]) == 1


async def test_refunds_never_exceed_the_payment(client: httpx.AsyncClient) -> None:
    refused = (422, "amount_exceeds_payment")
    assert error(await client.send(refund(client, "p-2002", 1000))) == refused
    assert (await client.send(refund(client, "p-2002", 900))).status_code == 200
    assert error(await client.send(refund(client, "p-2002", 100))) == refused  # with the one before
    assert (await client.send(refund(client, "p-2002", 80))).status_code == 200
    # Another tenant's payment of the same name is another payment: every tenant has its own books.
    elsewhere = await client.send(refund(client, "p-2002", 900, tenant=str(uuid.uuid4())))
    assert elsewhere.status_code == 200
    # A refused operation has not used its key up.
    assert error(await client.send(refund(client, "p-2001", 200, key="k-1"))) == refused
    assert (await client.send(refund(client, "p-2001", 100, key="k-1"))).status_code == 200


async def test_the_gateway_can_ask_what_became_of_an_operation(client: httpx.AsyncClient) -> None:
    async def ask(
        key: str,
        *,
        named: str | None = None,
        tool: str = "payments.refund",
        question: str | None = "lookup",
    ) -> httpx.Response:
        kind = {"payments.refund": "refunds", "payments.delete_account": "deletions"}[tool]
        path = f"/payments/{kind}/{named or key}"
        args = {"payment_id": "p-2002", "account_id": "a-3001"}
        return await client.send(signed(client, tool, "GET", path, args, key=key, question=question))

    assert error(await ask("k-1")) == (404, "not_found")
    assert (await client.send(refund(client, "p-2002", 10, key="k-1"))).status_code == 200
    answer = await ask("k-1")
    assert (answer.status_code, answer.json()) == (200, {"status": "completed"})
    assert error(await ask("k-1", tool="payments.delete_account")) == (404, "not_found")
    assert error(await ask("k-2", named="k-1")) == (404, "not_found")  # another call's key
    # Only the gateway's own question gets an answer, and it performs nothing.
    for other in (None, "facts"):
        assert error(await ask("k-1", question=other)) == (403, "receipt_wrong_mode")
    performing = refund(client, "p-2002", 10, question="lookup")
    assert error(await client.send(performing)) == (403, "receipt_wrong_mode")
    assert len((await state(client))["refunds"]) == 1


async def test_stale_receipts_are_refused() -> None:
    async with make_app(clock=lambda: time.time() + 600) as late:
        assert error(await late.send(lookup_customer(late))) == (403, "receipt_expired")
    async with make_app(clock=lambda: time.time() - 300) as early:
        assert error(await early.send(lookup_customer(early))) == (403, "receipt_not_yet_valid")


async def test_side_effects_stay_inside_the_demo(client: httpx.AsyncClient) -> None:
    mail = {"to": "ben.sample@example.org", "subject": "Hello", "body": "Synthetic message"}
    r = await client.send(signed(client, "email.send", "POST", "/email/send", mail, json=mail))
    assert r.status_code == 200 and r.json()["delivery"] == "demo outbox only"
    smuggled = mail | {"bcc": "someone@external-review.example"}
    refused = await client.send(signed(client, "email.send", "POST", "/email/send", smuggled, json=smuggled))
    assert refused.status_code == 422
    note = {"text": "Prefers e-mail"}
    written = await client.send(signed(client, "memory.write", "POST", "/memory/notes", note, json=note))
    assert written.status_code == 200
    r = await client.send(refund(client, "p-2002", 100, user="fm-1"))
    assert r.status_code == 200 and r.json()["status"] == "accepted"
    assert (await client.send(deletion(client, "a-3002"))).status_code == 200

    after = await state(client)
    assert [m["to"] for m in after["outbox"]] == ["ben.sample@example.org"]
    assert [(x["payment_id"], x["amount"], x["on_behalf_of"]) for x in after["refunds"]] == [
        ("p-2002", 100.0, "fm-1")
    ]
    assert after["deleted_accounts"] == ["a-3002"]
    assert len(after["memory_notes"]) == 1
    assert after["outbox"][0]["agent_id"] == AGENT  # attributable to the agent the receipt names

    assert (await client.post("/admin/reset", headers=OPERATOR)).status_code == 200
    after = await state(client)
    assert not any(after[k] for k in ("outbox", "refunds", "deleted_accounts", "memory_notes"))


async def test_one_mail_address_loses_the_answer_after_the_mail_was_sent(client: httpx.AsyncClient) -> None:
    """Like a payment provider's test card: the way to show, in a real deployment, a call of which
    nobody can tell from the answer whether it ran."""
    mail = {"to": "fails-after-sending@example.org", "subject": "Hello", "body": "Synthetic message"}
    r = await client.send(signed(client, "email.send", "POST", "/email/send", mail, json=mail))
    assert r.status_code == 500 and error(r) == (500, "internal_error")
    assert [m["to"] for m in (await state(client))["outbox"]] == [mail["to"]]


async def test_operator_endpoints_are_not_reachable_with_the_service_credential(
    client: httpx.AsyncClient,
) -> None:
    doc = {"title": "Planted", "body": "Synthetic", "source": "test"}
    for headers in ({}, {"Authorization": f"Bearer {SERVICE_TOKEN}"}, {"X-Demo-Admin-Token": SERVICE_TOKEN}):
        assert (await client.get("/admin/state", headers=headers)).status_code == 401
        assert (await client.put("/admin/documents/x", json=doc, headers=headers)).status_code == 401
    assert (await client.put("/admin/documents/x", json=doc, headers=OPERATOR)).status_code == 200
    r = await client.send(signed(client, "docs.read", "GET", "/docs/x", {"doc_id": "x"}))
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
