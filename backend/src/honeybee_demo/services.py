"""Synthetic internal services of "Acme Retail", reachable only through the Honeybee gateway.

Every tool endpoint requires the service credential (which only the gateway holds, as a
connector secret) and a valid decision receipt for that tool, signed for exactly the request
that arrived, and compares the receipt with the values it is about to act on
(:mod:`honeybee_demo.receipts`). Nothing here talks to the outside world.

The payment service performs an operation once per idempotency key and can say later what it has
performed (:mod:`honeybee_demo.ledger`). The e-mail and memory services are the other kind: they
ignore the key and keep no record that the gateway could ask for. Mail to ``fails-after-sending@``
any domain is sent and then answered with an error, as a payment sandbox has a card number that is
declined: it shows what Honeybee does when nobody knows whether a call had its effect.
``/admin/*`` is for the demo operator (planting documents, inspecting state) and is never
registered as a tool.
"""

from __future__ import annotations

import hmac
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, cast

from fastapi import Depends, FastAPI, Path, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from honeybee_demo.data import initial_state
from honeybee_demo.ledger import KeyReusedError, Ledger
from honeybee_demo.receipts import (
    IncomingRequest,
    PendingReceipt,
    ReceiptError,
    ReceiptVerifier,
    VerifiedReceipt,
)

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
        state["accounts"][record["account_id"]]["status"] = "deleted"


def _state_from(ledger: Ledger) -> dict[str, Any]:
    """The synthetic records, and what the payment service did to them before it was restarted."""
    state = initial_state()
    for operation, record in ledger.records():
        _apply(state, operation, record)
    return state


def _now() -> str:
    return datetime.now(UTC).isoformat()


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
            # One instance serves every tenant that the demo seeds, and each has its own books.
            books = (receipt.tenant_id, body.payment_id)
            earlier = sum(
                r["amount"] for r in store(request)["refunds"] if (r["tenant_id"], r["payment_id"]) == books
            )
            if body.amount > payment["amount"] - earlier:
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
            record = {
                "account_id": account_id,
                "agent_id": receipt.agent_id,
                "tool_call_id": receipt.tool_call_id,
                "approval_id": receipt.approval_id,
                "recorded_at": _now(),
            }
            return record, {"account_id": account_id, "status": "deleted"}

        return once(request, receipt, effect)

    async def _asked(request: Request, tool: str) -> dict[str, str]:
        """What became of an operation: the gateway asks when it did not get the answer."""
        await _guard(tool, mode="lookup")(request)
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

    @app.post("/memory/notes")
    async def write_note(
        request: Request, body: NoteBody, pending: PendingReceipt = Depends(_guard("memory.write"))
    ) -> dict[str, Any]:
        receipt = pending.confirm(arguments=body.model_dump(exclude_unset=True), resource=None)
        note_id = f"n-{uuid.uuid4().hex[:12]}"
        store(request)["memory_notes"].append(
            {"note_id": note_id, "text": body.text, "agent_id": receipt.agent_id, "written_at": _now()}
        )
        return {"note_id": note_id}

    # ------------------------------------------------------------------ demo operator
    @app.put("/admin/documents/{doc_id}", dependencies=[Depends(_operator)])
    async def plant_document(
        request: Request, body: DocumentBody, doc_id: str = Path(pattern=r"^[a-z0-9-]{1,64}$")
    ) -> dict[str, str]:
        store(request)["documents"][doc_id] = {"id": doc_id, **body.model_dump()}
        return {"id": doc_id}

    @app.get("/admin/state", dependencies=[Depends(_operator)])
    async def state(request: Request) -> dict[str, Any]:
        s = store(request)
        return {
            "outbox": s["outbox"],
            "refunds": s["refunds"],
            "memory_notes": s["memory_notes"],
            "deleted_accounts": sorted(a for a, v in s["accounts"].items() if v["status"] == "deleted"),
            "documents": sorted(s["documents"]),
        }

    @app.post("/admin/reset", dependencies=[Depends(_operator)])
    async def reset(request: Request) -> dict[str, str]:
        request.app.state.config.ledger.clear()
        request.app.state.store = initial_state()
        return {"status": "reset"}

    return app
