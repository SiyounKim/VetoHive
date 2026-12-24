"""Uniform error envelope: ``{"error": {"code", "message", "request_id"}}``.

Validation errors report locations and error types but never echo submitted values (they may
contain secrets or personal data).
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from honeybee.db.session import DatabaseUnavailableError

log = logging.getLogger("honeybee.api")

# Unexpected failures may happen after a decision was recorded, so clients are pointed at the log
# instead of blindly retrying a possibly executed operation.
INTERNAL_ERROR_MESSAGE = "Internal error. Check the tool-call log before retrying."
# A tool call answered this way was not sent (honeybee.gateway.service handles every later failure).
UNAVAILABLE_MESSAGE = (
    "Temporarily unavailable. Try again shortly, and a tool call with the same idempotency key. "
    "Check whether a change was saved before you repeat it."
)


class ApiError(Exception):
    def __init__(
        self, status: int, code: str, message: str, *, headers: dict[str, str] | None = None, **extra: Any
    ):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}
        self.extra = extra


def _request_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", ""))


def error_body(request: Request, code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "request_id": _request_id(request), **extra}}


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(
            error_body(request, exc.code, exc.message, **exc.extra),
            status_code=exc.status,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        details = [
            {"loc": [str(p) for p in err.get("loc", ())][:8], "type": err.get("type", "invalid")}
            for err in exc.errors()[:20]
        ]
        return JSONResponse(
            error_body(request, "validation_error", "Request validation failed", details=details),
            status_code=422,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed", 401: "unauthorized", 403: "forbidden"}.get(
            exc.status_code, "http_error"
        )
        message = exc.detail if isinstance(exc.detail, str) else "Request failed"
        return JSONResponse(error_body(request, code, message), status_code=exc.status_code)

    @app.exception_handler(DatabaseUnavailableError)
    async def _database(request: Request, exc: DatabaseUnavailableError) -> JSONResponse:
        log.error("the database cannot be used (request %s): %s", _request_id(request), exc)
        return JSONResponse(
            error_body(request, "temporarily_unavailable", UNAVAILABLE_MESSAGE),
            status_code=503,
            headers={"Retry-After": "5"},
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error (request %s)", _request_id(request))
        return JSONResponse(
            error_body(request, "internal_error", INTERNAL_ERROR_MESSAGE),
            status_code=500,
        )
