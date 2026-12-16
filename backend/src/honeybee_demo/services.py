"""Synthetic internal services of "Acme Retail", reachable only through the Honeybee gateway.

Every tool endpoint requires the service credential (which only the gateway holds, as a
connector secret) and a valid decision receipt for that tool, signed for exactly the request
that arrived (method, path, query and body). Nothing here talks to the outside world: e-mail
goes to an in-memory outbox, refunds and deletions to in-memory ledgers. ``/admin/*`` is for
the demo operator (planting documents, inspecting state) and is never registered as a tool.
"""

from __future__ import annotations

import hmac
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast

from fastapi import Depends, FastAPI, Path, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from honeybee_demo.data import initial_state
from honeybee_demo.receipts import ReceiptError, ReceiptVerifier, VerifiedReceipt, request_target

EMAIL_PATTERN = r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$"


@dataclass(frozen=True)
class ServicesConfig:
    service_token: str
    admin_token: str
    verifier: ReceiptVerifier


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


def _guard(tool: str) -> Callable[[Request], Awaitable[VerifiedReceipt]]:
    """Service credential plus a receipt for exactly this request, or the call is refused."""

    async def check(request: Request) -> VerifiedReceipt:
        config: ServicesConfig = request.app.state.config
        if not _matches(request.headers.get("authorization"), f"Bearer {config.service_token}"):
            raise ServiceError(401, "unauthorized", "Service credential missing or wrong")
        receipt = request.headers.get("x-honeybee-receipt")
        if not receipt:
            raise ServiceError(403, "receipt_required", "Only calls authorized by Honeybee are accepted")
        try:
            return await config.verifier.verify(
                receipt,
                tool=tool,
                tool_call_id=request.headers.get("x-honeybee-tool-call", ""),  # missing = mismatch
                agent_id=request.headers.get("x-honeybee-agent", ""),
                method=request.method,
                target=request_target(request.scope),
                body=await request.body(),  # the bytes the endpoint parses (Starlette caches them)
            )
        except ReceiptError as exc:
            raise ServiceError(403, exc.code, "Decision receipt rejected") from None

    return check


async def _operator(request: Request) -> None:
    config: ServicesConfig = request.app.state.config
    if not _matches(request.headers.get("x-demo-admin-token"), config.admin_token):
        raise ServiceError(401, "unauthorized", "Operator token missing or wrong")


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
    app.state.store = initial_state()

    @app.exception_handler(ServiceError)
    async def _service_error(_: Request, exc: ServiceError) -> JSONResponse:
        return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)

    def store(request: Request) -> dict[str, Any]:
        return cast(dict[str, Any], request.app.state.store)

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    # ------------------------------------------------------------------ tools
    @app.get("/crm/customers/{customer_id}")
    async def get_customer(
        request: Request,
        customer_id: str = Path(pattern=r"^c-[0-9]{4}$"),
        _: VerifiedReceipt = Depends(_guard("crm.get_customer")),
    ) -> dict[str, Any]:
        customer = store(request)["customers"].get(customer_id)
        if customer is None:
            raise ServiceError(404, "not_found", "No such customer")
        return dict(customer)

    @app.get("/docs/{doc_id}")
    async def read_document(
        request: Request,
        doc_id: str = Path(pattern=r"^[a-z0-9-]{1,64}$"),
        _: VerifiedReceipt = Depends(_guard("docs.read")),
    ) -> dict[str, Any]:
        document = store(request)["documents"].get(doc_id)
        if document is None:
            raise ServiceError(404, "not_found", "No such document")
        return dict(document)

    @app.post("/email/send")
    async def send_email(
        request: Request, body: EmailBody, receipt: VerifiedReceipt = Depends(_guard("email.send"))
    ) -> dict[str, Any]:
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
        return {"message_id": message_id, "status": "queued", "delivery": "demo outbox only"}

    @app.post("/payments/refunds")
    async def refund(
        request: Request, body: RefundBody, receipt: VerifiedReceipt = Depends(_guard("payments.refund"))
    ) -> dict[str, Any]:
        payment = store(request)["payments"].get(body.payment_id)
        if payment is None:
            raise ServiceError(404, "not_found", "No such payment")
        if body.amount > payment["amount"]:
            raise ServiceError(422, "amount_exceeds_payment", "Refund exceeds the payment")
        refund_id = f"r-{uuid.uuid4().hex[:12]}"
        store(request)["refunds"].append(
            {
                "refund_id": refund_id,
                "payment_id": body.payment_id,
                "amount": body.amount,
                "agent_id": receipt.agent_id,
                "on_behalf_of": request.headers.get("x-honeybee-user"),
                "tool_call_id": receipt.tool_call_id,
                "recorded_at": _now(),
            }
        )
        return {"refund_id": refund_id, "status": "accepted"}

    @app.post("/payments/accounts/{account_id}/delete")
    async def delete_account(
        request: Request,
        account_id: str = Path(pattern=r"^a-[0-9]{4}$"),
        _: VerifiedReceipt = Depends(_guard("payments.delete_account")),
    ) -> dict[str, Any]:
        account = store(request)["accounts"].get(account_id)
        if account is None:
            raise ServiceError(404, "not_found", "No such account")
        account["status"] = "deleted"
        return {"account_id": account_id, "status": "deleted"}

    @app.post("/memory/notes")
    async def write_note(
        request: Request, body: NoteBody, receipt: VerifiedReceipt = Depends(_guard("memory.write"))
    ) -> dict[str, Any]:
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
        request.app.state.store = initial_state()
        return {"status": "reset"}

    return app
