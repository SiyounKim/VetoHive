"""Acme's finance system, as a service of its own (``python -m honeybee_demo finance``).

It has the key that signs what finance decides, and nothing else of the demo has it: neither the support
desk and the payments (:mod:`honeybee_demo.services`) nor the gateway. For each demo tenant it holds
finance's decisions about the orders of the web shop (:mod:`honeybee_demo.shop`), each for the gateway of
that tenant only (``aud``).

``/admin/*`` is for the demo operator, who plays finance: it takes a decision back, or lets the service fail.
"""

from __future__ import annotations

import hmac
import time
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Path, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from honeybee_demo.authority import STATEMENT_PATH, AuthorityLike, Signer
from honeybee_demo.replies import Fault
from honeybee_demo.shop import MAX_SHOPS, audience_of, open_books


@dataclass(frozen=True)
class FinanceConfig:
    signer: Signer
    admin_token: str


ShopName = Annotated[str, Path(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")]


class FaultBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: int | None = Field(ge=400, le=599)  # None: it works again


class DecisionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["approved", "pending", "rejected", "revoked"]


async def _operator(request: Request) -> None:
    config: FinanceConfig = request.app.state.config
    given = request.headers.get("x-demo-admin-token") or ""
    if not hmac.compare_digest(given.encode(), config.admin_token.encode()):
        raise HTTPException(401, "Operator token missing or wrong")


def create_app(config: FinanceConfig) -> FastAPI:
    app = FastAPI(title="Acme finance (synthetic)", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.config = config
    app.state.books = {}

    def books_of(request: Request, shop: str) -> AuthorityLike:
        books: dict[str, AuthorityLike] = request.app.state.books
        if shop not in books:
            if len(books) >= MAX_SHOPS:
                raise HTTPException(503, "Restart the demo services to begin again")
            books[shop] = open_books(time.time, config.signer)
            books[shop].audience = audience_of(shop)
        return books[shop]

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/shops/{shop}" + STATEMENT_PATH + "{payment}")
    async def statement(request: Request, shop: ShopName, payment: str) -> JSONResponse:
        books = books_of(request, shop)
        if books.fault.status is not None:
            return JSONResponse({"text": "synthetic outage"}, books.fault.status)
        reply = books.handle("GET", STATEMENT_PATH + payment, (), dict(request.headers), b"")
        return JSONResponse(reply.body, reply.status, dict(reply.headers))

    @app.put("/admin/shops/{shop}", dependencies=[Depends(_operator)])
    async def fault(request: Request, body: FaultBody, shop: ShopName) -> dict[str, int | None]:
        books_of(request, shop).fault = Fault(status=body.status)
        return {"status": body.status}

    @app.put("/admin/shops/{shop}/authorizations/{payment}", dependencies=[Depends(_operator)])
    async def decide(request: Request, body: DecisionBody, shop: ShopName, payment: str) -> dict[str, Any]:
        books = books_of(request, shop)
        if payment not in books.authorizations:
            raise HTTPException(404, "Finance has decided nothing about this payment")
        books.decide(payment, body.status)
        return {"payment": payment, "status": body.status}

    return app
