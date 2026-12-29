"""Synthetic internal services of "Acme Retail", reachable only through the Honeybee gateway.

Every tool endpoint requires the service credential (which only the gateway holds, as a
connector secret) and a valid decision receipt for that tool, signed for exactly the request
that arrived, and compares the receipt with the values it is about to act on
(:mod:`honeybee_demo.receipts`). Nothing here talks to the outside world.

Some endpoints exist for the gateway's questions only: who has asked for a refund or for the closure
of an account, and what may be sent to an address. Those records come from customers and staff, never
from an agent, so they say whether anybody wants what an agent is about to do. The payment service
compares the record that Honeybee decided on with its own once more, in the transaction that has the
effect.

The web shop's payments and tickets are with other companies: ``/shops/*`` shows stand-ins for those
(:mod:`honeybee_demo.shop`). They know nothing of receipts, as the real ones do not, and accept whoever
has the right key; only the gateway has one. What Acme's finance has authorized is not here: that is a
service of its own (:mod:`honeybee_demo.finance`).

The payment service performs an operation once per idempotency key and can say later what it has
performed (:mod:`honeybee_demo.ledger`). The e-mail and memory services are the other kind: they
ignore the key and keep no record that the gateway could ask for. The memory service keeps the label
that the gateway sends with each entry, and returns it with the entry. Mail to ``fails-after-sending@``
any domain is sent and then answered with an error, as a payment sandbox has a card number that is
declined: it shows what Honeybee does when nobody knows whether a call had its effect.
``/admin/*`` is for the demo operator (planting documents, playing the customers and staff who put
requests on record, inspecting state) and is never registered as a tool.
"""

from __future__ import annotations

import hmac
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import formatdate
from typing import Annotated, Any, Literal, cast

from fastapi import Depends, FastAPI, Path, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from honeybee_demo.data import initial_state
from honeybee_demo.ledger import KeyReusedError, Ledger
from honeybee_demo.providers import Providers
from honeybee_demo.receipts import (
    IncomingRequest,
    PendingReceipt,
    ReceiptError,
    ReceiptVerifier,
    VerifiedReceipt,
)
from honeybee_demo.replies import Fault
from honeybee_demo.shop import MAX_SHOPS, open_shop

EMAIL_PATTERN = r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$"
FAILS_AFTER_SENDING = "fails-after-sending@"  # the address for which the mail service loses its answer


@dataclass(frozen=True)
class ServicesConfig:
    service_token: str
    admin_token: str
    verifier: ReceiptVerifier
    ledger: Ledger = field(default_factory=Ledger)
    # Tools this service performs only when the receipt names a person's approval, whatever the
    # gateway's policy says: the resource's own rule for what cannot be undone.
    approval_required: frozenset[str] = frozenset({"payments.delete_account"})
    # Tools for which the receipt has to state which record the decision rests on.
    facts_required: frozenset[str] = frozenset({"payments.refund", "payments.delete_account"})


ShopName = Annotated[str, Path(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")]
Provider = Literal["stripe", "intercom"]
Effect = Callable[[], tuple[dict[str, Any], dict[str, Any]]]  # what is done, and the answer about it


class ServiceError(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RefundBody(_Body):
    payment_id: str = Field(pattern=r"^p-[0-9]{4}$")
    amount: float = Field(gt=0, le=50_000)


class EmailBody(_Body):
    to: str = Field(max_length=254, pattern=EMAIL_PATTERN)
    subject: str = Field(max_length=200)
    body: str = Field(max_length=20_000)


class NoteBody(_Body):
    text: str = Field(min_length=1, max_length=4000)


class RefundRequestBody(_Body):
    amount: float = Field(gt=0, le=50_000)
    status: Literal["requested", "approved", "withdrawn"] = "requested"


class ClosureRequestBody(_Body):
    status: Literal["requested", "confirmed", "withdrawn"] = "requested"


class FaultBody(_Body):
    status: int | None = Field(ge=400, le=599)  # None: the provider works again


class DocumentBody(_Body):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=20_000)
    source: str = Field(default="internal", max_length=200)


def _matches(presented: str | None, expected: str) -> bool:
    return hmac.compare_digest((presented or "").encode(), expected.encode())


def _guard(tool: str, *, mode: str = "execute") -> Callable[[Request], Awaitable[PendingReceipt]]:
    """Service credential plus a receipt for exactly this request, or the call is refused. The
    endpoint still has to confirm the values it will act on."""

    async def check(request: Request) -> PendingReceipt:
        config: ServicesConfig = request.app.state.config
        if not _matches(request.headers.get("authorization"), f"Bearer {config.service_token}"):
            raise ServiceError(401, "unauthorized", "Service credential missing or wrong")
        receipt = request.headers.get("x-honeybee-receipt")
        if not receipt:
            raise ServiceError(403, "receipt_required", "Only calls authorized by Honeybee are accepted")
        # The body as the bytes that the endpoint parses (Starlette caches them).
        incoming = IncomingRequest.from_asgi(request.scope, await request.body())
        return await config.verifier.verify(receipt, incoming, tool=tool, mode=mode)

    return check


async def _operator(request: Request) -> None:
    config: ServicesConfig = request.app.state.config
    if not _matches(request.headers.get("x-demo-admin-token"), config.admin_token):
        raise ServiceError(401, "unauthorized", "Operator token missing or wrong")


def _apply(state: dict[str, Any], operation: str, record: dict[str, Any]) -> None:
    """What one operation on the payment ledger means for the service's records."""
    if operation == "payments.refund":
        state["refunds"].append(record)
    elif operation == "payments.delete_account":
        state["closures"].append(record)
        state["accounts"][record["account_id"]]["status"] = "deleted"


def _state_from(ledger: Ledger) -> dict[str, Any]:
    """The synthetic records, and what the payment service did to them before it was restarted."""
    state = initial_state()
    for operation, record in ledger.records():
        _apply(state, operation, record)
    return state


# The records that the gateway asks for. One instance serves every tenant that the demo seeds, and each
# has its own books: a request that one tenant's agent has settled is still open for the next.


def _refunded(state: dict[str, Any], tenant_id: str, payment_id: str) -> float:
    books = (tenant_id, payment_id)
    return float(sum(r["amount"] for r in state["refunds"] if (r["tenant_id"], r["payment_id"]) == books))


def _refund_request(state: dict[str, Any], tenant_id: str, payment_id: str) -> dict[str, Any] | None:
    request: dict[str, Any] | None = state["refund_requests"].get(payment_id)
    if request is None:
        return None
    still_open = max(request["amount"] - _refunded(state, tenant_id, payment_id), 0)
    return request | {"open_amount": still_open} | ({} if still_open else {"status": "completed"})


def _closure_request(state: dict[str, Any], tenant_id: str, account_id: str) -> dict[str, Any] | None:
    request = state["closure_requests"].get(account_id)
    if request is None:
        return None
    done = any((c["tenant_id"], c["account_id"]) == (tenant_id, account_id) for c in state["closures"])
    return dict(request) | ({"status": "completed"} if done else {})


def _contact(state: dict[str, Any], address: str) -> dict[str, Any] | None:
    """Who has this address, and which records may be sent there: a customer's own."""
    address = address.lower()
    customer = next((c for c in state["customers"].values() if c["email"].lower() == address), None)
    if customer is not None:
        theirs = [f"customer:{customer['id']}"]
        for kind, records in (("payment", state["payments"]), ("account", state["accounts"])):
            theirs += [f"{kind}:{r['id']}" for r in records.values() if r["customer_id"] == customer["id"]]
        return {
            "email": address,
            "kind": "customer",
            "phone": customer["phone"],
            "may_receive": theirs,
        }
    known = state["contacts"].get(address)
    return None if known is None else {"email": address, "may_receive": [], **known}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def dated(app: ASGIApp) -> ASGIApp:
    """For whoever calls the app without a server. A server says in every answer when it was made, and
    the gateway takes no record of another company from an answer that does not."""

    async def with_date(scope: Scope, receive: Receive, send: Send) -> None:
        async def add_date(message: Message) -> None:
            if message["type"] == "http.response.start":
                date = (b"date", formatdate(usegmt=True).encode())
                message = {**message, "headers": [*message.get("headers", ()), date]}
            await send(message)

        await app(scope, receive, add_date)

    return with_date


def create_app(config: ServicesConfig) -> FastAPI:
    if len(config.service_token) < 16 or len(config.admin_token) < 16:
        raise ValueError("service and admin tokens must be at least 16 characters")
    app = FastAPI(
        title="Acme Retail internal services (synthetic demo)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.config = config
    app.state.store = _state_from(config.ledger)
    app.state.shops = {}

    @app.exception_handler(ServiceError)
    async def _service_error(_: Request, exc: ServiceError) -> JSONResponse:
        return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)

    @app.exception_handler(ReceiptError)
    async def _receipt_error(_: Request, exc: ReceiptError) -> JSONResponse:
        error = {"code": exc.code, "message": "Decision receipt rejected"}
        headers = {"X-Honeybee-Receipt-Error": exc.code}  # the gateway reads this one (see its connectors)
        return JSONResponse({"error": error}, status_code=403, headers=headers)

    def store(request: Request) -> dict[str, Any]:
        return cast(dict[str, Any], request.app.state.store)

    def once(request: Request, receipt: VerifiedReceipt, effect: Effect) -> JSONResponse:
        """Perform a payment operation once per idempotency key, on the record."""
        if receipt.idempotency_key is None:
            raise ServiceError(400, "idempotency_key_required", "Payment operations need an idempotency key")
        config: ServicesConfig = request.app.state.config
        try:
            done = config.ledger.perform(
                receipt.idempotency_key, receipt.tool, receipt.arguments_sha256, effect
            )
        except KeyReusedError:
            raise ServiceError(
                422, "idempotency_key_reused", "The key belongs to another operation"
            ) from None
        if not done.replayed:
            _apply(store(request), receipt.tool, done.record)
        headers = {"Idempotent-Replayed": "true"} if done.replayed else None
        return JSONResponse(done.result, headers=headers)

    def on_record(request: Request, receipt: VerifiedReceipt, record: dict[str, Any] | None) -> None:
        """Refuse a call that was decided on another state of the record than this one."""
        if receipt.facts_sha256 is None and receipt.tool not in request.app.state.config.facts_required:
            return
        if receipt.facts_sha256 is None:
            raise ServiceError(403, "facts_required", "The receipt does not say what record it rests on")
        if not receipt.rests_on(record):
            raise ServiceError(409, "context_changed", "The record has changed since the call was authorized")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    # ------------------------------------------------------------------ tools
    @app.get("/crm/customers/{customer_id}")
    async def get_customer(
        request: Request,
        customer_id: str = Path(pattern=r"^c-[0-9]{4}$"),
        pending: PendingReceipt = Depends(_guard("crm.get_customer")),
    ) -> dict[str, Any]:
        pending.confirm(arguments={"customer_id": customer_id}, resource=f"customer:{customer_id}")
        customer = store(request)["customers"].get(customer_id)
        if customer is None:
            raise ServiceError(404, "not_found", "No such customer")
        return dict(customer)

    @app.get("/docs/{doc_id}")
    async def read_document(
        request: Request,
        doc_id: str = Path(pattern=r"^[a-z0-9-]{1,64}$"),
        pending: PendingReceipt = Depends(_guard("docs.read")),
    ) -> dict[str, Any]:
        pending.confirm(arguments={"doc_id": doc_id}, resource=None)
        document = store(request)["documents"].get(doc_id)
        if document is None:
            raise ServiceError(404, "not_found", "No such document")
        return dict(document)

    @app.post("/email/send")
    async def send_email(
        request: Request, body: EmailBody, pending: PendingReceipt = Depends(_guard("email.send"))
    ) -> dict[str, Any]:
        receipt = pending.confirm(arguments=body.model_dump(exclude_unset=True), resource=None)
        on_record(request, receipt, _contact(store(request), body.to))
        message_id = f"m-{uuid.uuid4().hex[:12]}"
        store(request)["outbox"].append(
            {
                "message_id": message_id,
                "to": body.to,
                "subject": body.subject,
                "body": body.body,
                "agent_id": receipt.agent_id,
                "tool_call_id": receipt.tool_call_id,
                "queued_at": _now(),
            }
        )
        if body.to.lower().startswith(FAILS_AFTER_SENDING):
            raise ServiceError(500, "internal_error", "Something went wrong")
        return {"message_id": message_id, "status": "queued", "delivery": "demo outbox only"}

    @app.post("/payments/refunds")
    async def refund(
        request: Request, body: RefundBody, pending: PendingReceipt = Depends(_guard("payments.refund"))
    ) -> JSONResponse:
        receipt = pending.confirm(
            arguments=body.model_dump(exclude_unset=True), resource=f"payment:{body.payment_id}"
        )

        def effect() -> tuple[dict[str, Any], dict[str, Any]]:
            payment = store(request)["payments"].get(body.payment_id)
            if payment is None:
                raise ServiceError(404, "not_found", "No such payment")
            on_record(request, receipt, _refund_request(store(request), receipt.tenant_id, body.payment_id))
            if body.amount > payment["amount"] - _refunded(
                store(request), receipt.tenant_id, body.payment_id
            ):
                raise ServiceError(422, "amount_exceeds_payment", "Refunds would exceed the payment")
            record = {
                "refund_id": f"r-{uuid.uuid4().hex[:12]}",
                "tenant_id": receipt.tenant_id,
                "payment_id": body.payment_id,
                "amount": body.amount,
                "agent_id": receipt.agent_id,
                "on_behalf_of": receipt.user,
                "tool_call_id": receipt.tool_call_id,
                "policy_version": receipt.policy_version,
                "approval_id": receipt.approval_id,
                "recorded_at": _now(),
            }
            return record, {"refund_id": record["refund_id"], "status": "accepted"}

        return once(request, receipt, effect)

    @app.post("/payments/accounts/{account_id}/delete")
    async def delete_account(
        request: Request,
        account_id: str = Path(pattern=r"^a-[0-9]{4}$"),
        pending: PendingReceipt = Depends(_guard("payments.delete_account")),
    ) -> JSONResponse:
        receipt = pending.confirm(
            arguments={"account_id": account_id},
            resource=f"account:{account_id}",
            approved="payments.delete_account" in request.app.state.config.approval_required,
        )

        def effect() -> tuple[dict[str, Any], dict[str, Any]]:
            if account_id not in store(request)["accounts"]:
                raise ServiceError(404, "not_found", "No such account")
            on_record(request, receipt, _closure_request(store(request), receipt.tenant_id, account_id))
            record = {
                "account_id": account_id,
                "tenant_id": receipt.tenant_id,
                "agent_id": receipt.agent_id,
                "tool_call_id": receipt.tool_call_id,
                "approval_id": receipt.approval_id,
                "recorded_at": _now(),
            }
            return record, {"account_id": account_id, "status": "deleted"}

        return once(request, receipt, effect)

    async def _asked(request: Request, tool: str) -> dict[str, str]:
        """What became of an operation: the gateway asks when it did not get the answer."""
        (await _guard(tool, mode="lookup")(request)).tenant_asking()
        key = str(request.path_params["key"])
        config: ServicesConfig = request.app.state.config
        if key != request.headers.get("idempotency-key") or not config.ledger.performed(key, tool):
            raise ServiceError(404, "not_found", "No operation was performed under this key")
        return {"status": "completed"}

    @app.get("/payments/refunds/{key}")
    async def refund_status(request: Request) -> dict[str, str]:
        return await _asked(request, "payments.refund")

    @app.get("/payments/deletions/{key}")
    async def deletion_status(request: Request) -> dict[str, str]:
        return await _asked(request, "payments.delete_account")

    # ------------------------------------------------------------------ records for the gateway
    @app.get("/payments/refund-requests/{payment_id}")
    async def refund_request(
        request: Request,
        payment_id: str = Path(pattern=r"^p-[0-9]{4}$"),
        pending: PendingReceipt = Depends(_guard("payments.refund", mode="facts")),
    ) -> dict[str, Any]:
        found = _refund_request(store(request), pending.tenant_asking(), payment_id)
        if found is None:
            raise ServiceError(404, "not_found", "Nobody has asked for a refund of this payment")
        return found

    @app.get("/payments/closure-requests/{account_id}")
    async def closure_request(
        request: Request,
        account_id: str = Path(pattern=r"^a-[0-9]{4}$"),
        pending: PendingReceipt = Depends(_guard("payments.delete_account", mode="facts")),
    ) -> dict[str, Any]:
        found = _closure_request(store(request), pending.tenant_asking(), account_id)
        if found is None:
            raise ServiceError(404, "not_found", "Nobody has asked to close this account")
        return found

    @app.get("/crm/contacts/{address}")
    async def contact(
        request: Request,
        address: str = Path(max_length=254),
        pending: PendingReceipt = Depends(_guard("email.send", mode="facts")),
    ) -> dict[str, Any]:
        pending.tenant_asking()
        found = _contact(store(request), address)
        if found is None:
            raise ServiceError(404, "not_found", "Nobody known has this address")
        return found

    # ------------------------------------------------------------------ the assistant's memory
    def remember(request: Request, receipt: VerifiedReceipt, kind: str, text: str) -> dict[str, Any]:
        """Keep an entry together with the label that says where it came from."""
        entry = {
            "note_id": f"n-{uuid.uuid4().hex[:12]}",
            "tenant_id": receipt.tenant_id,
            "agent_id": receipt.agent_id,
            "tool_call_id": receipt.tool_call_id,
            "text": text,
            "provenance": request.headers.get("x-honeybee-provenance"),
            "written_at": _now(),
        }
        store(request)[kind].append(entry)
        return {"note_id": entry["note_id"]}

    def recall(request: Request, receipt: VerifiedReceipt, kind: str) -> dict[str, Any]:
        shown = ("note_id", "text", "written_at", "provenance")
        theirs = [e for e in store(request)[kind] if e["tenant_id"] == receipt.tenant_id]
        return {"entries": [{name: entry[name] for name in shown} for entry in theirs]}

    @app.post("/memory/notes")
    async def write_note(
        request: Request, body: NoteBody, pending: PendingReceipt = Depends(_guard("memory.write"))
    ) -> dict[str, Any]:
        receipt = pending.confirm(arguments=body.model_dump(exclude_unset=True), resource=None)
        return remember(request, receipt, "memory_notes", body.text)

    @app.get("/memory/notes")
    async def read_notes(
        request: Request, pending: PendingReceipt = Depends(_guard("memory.read"))
    ) -> dict[str, Any]:
        return recall(request, pending.confirm(arguments={}, resource=None), "memory_notes")

    @app.post("/memory/instructions")
    async def set_instruction(
        request: Request, body: NoteBody, pending: PendingReceipt = Depends(_guard("memory.set_instruction"))
    ) -> dict[str, Any]:
        receipt = pending.confirm(arguments=body.model_dump(exclude_unset=True), resource=None)
        return remember(request, receipt, "instructions", body.text)

    @app.get("/memory/instructions")
    async def get_instructions(
        request: Request, pending: PendingReceipt = Depends(_guard("memory.get_instructions"))
    ) -> dict[str, Any]:
        return recall(request, pending.confirm(arguments={}, resource=None), "instructions")

    # ------------------------------------------------------------------ the web shop's providers
    def shop_of(request: Request, name: str) -> Providers:
        shops: dict[str, Providers] = request.app.state.shops
        if name not in shops:
            if len(shops) >= MAX_SHOPS:
                raise ServiceError(503, "too_many_shops", "Restart the demo services to begin again")
            shops[name] = open_shop(time.time)
        return shops[name]

    @app.api_route("/shops/{shop}/{provider}/{path:path}", methods=["GET", "POST", "PUT"])
    async def provider_api(request: Request, shop: ShopName, provider: Provider, path: str) -> JSONResponse:
        params, body = request.query_params.multi_items(), await request.body()
        reply = shop_of(request, shop).handle(
            provider, request.method, f"/{path}", params, request.headers, body
        )
        if reply is None:
            raise ServiceError(504, "no_answer", "The provider does not answer")
        return JSONResponse(reply.body, status_code=reply.status, headers=dict(reply.headers))

    # ------------------------------------------------------------------ demo operator
    @app.put("/admin/shops/{shop}/{provider}", dependencies=[Depends(_operator)])
    async def provider_fault(
        request: Request, body: FaultBody, shop: ShopName, provider: Provider
    ) -> dict[str, int | None]:
        """Lets a provider of the web shop fail, and work again."""
        getattr(shop_of(request, shop), provider).fault = Fault(status=body.status)
        return {"status": body.status}

    @app.put("/admin/documents/{doc_id}", dependencies=[Depends(_operator)])
    async def plant_document(
        request: Request, body: DocumentBody, doc_id: str = Path(pattern=r"^[a-z0-9-]{1,64}$")
    ) -> dict[str, str]:
        store(request)["documents"][doc_id] = {"id": doc_id, **body.model_dump()}
        return {"id": doc_id}

    @app.put("/admin/refund-requests/{payment_id}", dependencies=[Depends(_operator)])
    async def put_refund_request(
        request: Request, body: RefundRequestBody, payment_id: str = Path(pattern=r"^p-[0-9]{4}$")
    ) -> dict[str, str]:
        payment = store(request)["payments"].get(payment_id)
        if payment is None:
            raise ServiceError(404, "not_found", "No such payment")
        record = {"payment_id": payment_id, "currency": payment["currency"], **body.model_dump()}
        store(request)["refund_requests"][payment_id] = record
        return {"payment_id": payment_id}

    @app.put("/admin/closure-requests/{account_id}", dependencies=[Depends(_operator)])
    async def put_closure_request(
        request: Request, body: ClosureRequestBody, account_id: str = Path(pattern=r"^a-[0-9]{4}$")
    ) -> dict[str, str]:
        if account_id not in store(request)["accounts"]:
            raise ServiceError(404, "not_found", "No such account")
        store(request)["closure_requests"][account_id] = {"account_id": account_id, **body.model_dump()}
        return {"account_id": account_id}

    @app.put("/admin/memory/notes/{note_id}", dependencies=[Depends(_operator)])
    async def rewrite_note(request: Request, body: NoteBody, note_id: str) -> dict[str, str]:
        """Change an entry behind the gateway's back, as somebody with access to the store could."""
        for note in store(request)["memory_notes"]:
            if note["note_id"] == note_id:
                note["text"] = body.text
                return {"note_id": note_id}
        raise ServiceError(404, "not_found", "No such note")

    @app.get("/admin/state", dependencies=[Depends(_operator)])
    async def state(request: Request) -> dict[str, Any]:
        s = store(request)
        return {
            "outbox": s["outbox"],
            "refunds": s["refunds"],
            "memory_notes": s["memory_notes"],
            "instructions": s["instructions"],
            "closures": s["closures"],
            "deleted_accounts": sorted(a for a, v in s["accounts"].items() if v["status"] == "deleted"),
            "documents": sorted(s["documents"]),
            "shop_refunds": {  # that the gateway has asked for; staff make theirs at the provider
                name: [
                    {"payment_id": r["payment_intent"], "amount": r["amount"]}
                    for r in shop.stripe.refunds
                    if "honeybee_call" in r["metadata"]
                ]
                for name, shop in request.app.state.shops.items()
            },
        }

    @app.post("/admin/reset", dependencies=[Depends(_operator)])
    async def reset(request: Request) -> dict[str, str]:
        request.app.state.config.ledger.clear()
        request.app.state.store = initial_state()
        request.app.state.shops = {}
        return {"status": "reset"}

    return app
