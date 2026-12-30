"""FastAPI application factory.

``api_surface`` selects what one process serves: the agent-facing gateway, the administrative
API used by the dashboard, or both (local development). Running them as separate processes on
separate networks keeps agents from reaching administrative endpoints at all.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import re
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from fastapi.telemetry import TelemetryConfig
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from honeybee import __version__
from honeybee.api import (
    admin,
    auth,
    gateway,
    identity,
    incidents,
    integrations,
    llm,
    mcp,
    ops,
    replay,
    shadow,
    sso,
    webhooks,
)
from honeybee.api.errors import INTERNAL_ERROR_MESSAGE, error_body, install_error_handlers, log
from honeybee.config import Settings, get_settings
from honeybee.db.schema import REVISION, current_revision, schema_state
from honeybee.gateway.service import GatewayService
from honeybee.llm.proxy import LLMProxyService
from honeybee.logs import request_id_var
from honeybee.plugins import enabled_modules
from honeybee.services import Services
from honeybee.telemetry import TelemetryMiddleware

# FastAPI's built-in OpenTelemetry support stays off even if a global provider is configured
# (for example by an auto-instrumentation agent): it records raw paths, query strings, server
# addresses and exception messages, and it trusts incoming trace context. Honeybee's own
# instrumentation (honeybee.telemetry) records route templates and identifiers only.
_FASTAPI_TELEMETRY_OFF: TelemetryConfig = {
    "tracing": False,
    "metrics": False,
    "logs": False,
    "operation_spans": False,
    "auto_configure": False,
}

_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")

_SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"cache-control", b"no-store"),
]
_API_CSP = (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'")


class RequestContextMiddleware:
    """Request id, security headers and a request body size cap for every HTTP request.

    The body cap applies to declared and streamed (chunked) bodies alike, so no handler can be
    made to buffer an unbounded request.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_body_bytes: int,
        hsts: bool,
        docs_paths: frozenset[str],
        path_limits: dict[str, int] | None = None,
    ):
        self.app = app
        self.max_body = max_body_bytes
        self.hsts = hsts
        self.docs_paths = docs_paths
        # Larger caps for specific endpoints (prompts, past cases); every other path gets max_body.
        self.path_limits = dict(path_limits or {})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or [])
        inbound = headers.get(b"x-request-id", b"").decode("latin-1")
        request_id = inbound if _REQUEST_ID_RE.fullmatch(inbound) else uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        token = request_id_var.set(request_id)  # log records written while handling it carry it
        try:
            await self._handle(scope, receive, send, headers, request_id)
        finally:
            request_id_var.reset(token)

    async def _handle(
        self, scope: Scope, receive: Receive, send: Send, headers: dict[bytes, bytes], request_id: str
    ) -> None:
        started = time.perf_counter()
        max_body = self.path_limits.get(scope.get("path", ""), self.max_body)

        declared = headers.get(b"content-length", b"")
        if declared.isdigit() and int(declared) > max_body:
            body = error_body_raw(request_id, "payload_too_large", f"Request body exceeds {max_body} bytes")
            await _send_json(send, 413, body, request_id, self._extra_headers(scope))
            return

        received = 0
        exceeded = False
        replaced = False
        response_started = False
        extra = self._extra_headers(scope)

        async def limited_receive() -> Message:
            # Past the cap the handler sees a disconnect (it stops reading), and whatever it
            # answers is replaced by a 413 below: the cap holds for every endpoint.
            nonlocal received, exceeded
            if exceeded:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > max_body:
                    exceeded = True
                    return {"type": "http.disconnect"}
            return message

        async def send_with_headers(message: Message) -> None:
            nonlocal replaced, response_started
            if message["type"] == "http.response.start":
                response_started = True
            if exceeded:
                if message["type"] == "http.response.start" and not replaced:
                    replaced = True
                    body = error_body_raw(
                        request_id, "payload_too_large", f"Request body exceeds {max_body} bytes"
                    )
                    await _send_json(send, 413, body, request_id, extra)
                return
            if message["type"] == "http.response.start":
                raw = list(message.get("headers") or [])
                present = {k.lower() for k, _ in raw}
                raw.append((b"x-request-id", request_id.encode()))
                raw.append(
                    (b"server-timing", f"app;dur={(time.perf_counter() - started) * 1000:.1f}".encode())
                )
                raw.extend((k, v) for k, v in extra if k not in present)
                message["headers"] = raw
            await send(message)

        try:
            await self.app(scope, limited_receive, send_with_headers)
        except Exception:
            if response_started:
                raise  # too late for an error response; the server drops the connection
            # Answered here rather than by Starlette's outermost error middleware so that error
            # responses carry the same security headers and request id as every other response.
            log.exception("unhandled error (request %s)", request_id)
            body = error_body_raw(request_id, "internal_error", INTERNAL_ERROR_MESSAGE)
            await _send_json(send, 500, body, request_id, extra)

    def _extra_headers(self, scope: Scope) -> list[tuple[bytes, bytes]]:
        extra = list(_SECURITY_HEADERS)
        if scope.get("path") not in self.docs_paths:
            extra.append(_API_CSP)
        if self.hsts:
            extra.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
        return extra


def error_body_raw(request_id: str, code: str, message: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "request_id": request_id}}


async def _send_json(
    send: Send, status: int, body: dict[str, Any], request_id: str, extra: list[tuple[bytes, bytes]]
) -> None:
    payload = json.dumps(body).encode()
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(payload)).encode()),
        (b"x-request-id", request_id.encode()),
        (b"connection", b"close"),
        *extra,
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": payload})


def create_app(settings: Settings | None = None, services: Services | None = None) -> FastAPI:
    """Build the ASGI app. Pass ``services`` to inject test doubles (clock, connectors, DB)."""
    if settings is None:
        settings = services.settings if services is not None else get_settings()
    production = settings.env == "production"
    owns_services = services is None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if getattr(app.state, "services", None) is None:
            _attach(app, Services.from_settings(settings))
        svc: Services = app.state.services
        workers = (
            svc.outbox,  # redelivers events a consumer missed (RR-11)
            svc.open_calls,  # settles calls whose outcome is not known (RR-25)
            svc.webhooks,  # sends the notifications that are waiting (RR-12)
            svc.maintenance,  # exports when the last backup was made (RR-33)
        )
        if settings.background_tasks_enabled:
            for worker in workers:
                if worker is not None:
                    worker.start()
        try:
            yield
        finally:
            for worker in workers:  # stopped even when the caller owns the services
                if worker is not None:
                    await worker.aclose()
            if owns_services:
                await svc.aclose()

    docs = not production
    app = FastAPI(
        telemetry=_FASTAPI_TELEMETRY_OFF,
        title="Honeybee Security API",
        version=__version__,
        summary="Zero-trust security gateway and control plane for AI agents",
        lifespan=lifespan,
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    app.state.services = None
    if services is not None:
        _attach(app, services)

    install_error_handlers(app)
    surface = settings.api_surface
    if surface in ("all", "gateway"):
        app.include_router(gateway.router)
        app.include_router(llm.router)
        app.include_router(mcp.router)
    if surface in ("all", "admin"):
        app.include_router(auth.router)
        app.include_router(sso.auth_router)
        app.include_router(admin.router)
        app.include_router(identity.router)
        app.include_router(sso.admin_router)
        app.include_router(ops.router)
        app.include_router(incidents.router)
        app.include_router(webhooks.router)
        app.include_router(integrations.router)
        app.include_router(replay.router)
        app.include_router(shadow.router)
        for module in enabled_modules(settings):
            app.include_router(module.router)

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    not_ready_because: set[str] = set()  # what the log has been told, until this process is ready again

    @app.get("/readyz", include_in_schema=False)
    async def readyz(request: Request) -> JSONResponse:
        svc: Services = request.app.state.services
        checks: dict[str, str] = {}
        why = ""
        try:
            async with svc.db.system_tx() as tx:
                revision = await current_revision(tx)
            checks["database"] = "ok"
            checks["schema"] = schema_state(revision)
            # "ahead" is where going back to this version leaves the database, and it can work with it.
            if checks["schema"] in ("behind", "incompatible"):
                why = f"the database has schema {revision}, and this version was written for {REVISION}"
        except Exception as exc:  # noqa: BLE001 - readiness reports, it does not raise
            checks["database"] = "unavailable"
            why = f"the database cannot be used: {exc}"
        if svc.redis is not None:
            try:
                await svc.redis.ping()
                checks["redis"] = "ok"
            except Exception:  # noqa: BLE001
                checks["redis"] = "degraded"  # rate limiting falls back to per-process buckets
        ready = not why
        if ready:
            not_ready_because.clear()
        elif why not in not_ready_because:  # whoever asked is told no more than the state
            not_ready_because.add(why)
            log.error("not ready: %s", why)
        return JSONResponse(
            {"status": "ready" if ready else "not_ready", "checks": checks}, status_code=200 if ready else 503
        )

    @app.get("/metrics", include_in_schema=False)
    async def metrics(request: Request) -> Response:
        svc: Services = request.app.state.services
        token = settings.metrics_token.get_secret_value() if settings.metrics_token else None
        if not settings.metrics_enabled or (token is None and production):
            return JSONResponse(error_body(request, "not_found", "Not found"), status_code=404)
        if token is not None:
            supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            if not hmac.compare_digest(supplied.encode(), token.encode()):
                return JSONResponse(
                    error_body(request, "unauthorized", "Metrics token required"), status_code=401
                )
        return Response(generate_latest(svc.metrics.registry), media_type=CONTENT_TYPE_LATEST)

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
            allow_headers=[
                "Content-Type",
                "X-CSRF-Token",
                "Authorization",
                "X-Honeybee-User-Context",
                "X-Request-ID",
                "Mcp-Session-Id",
                "Mcp-Protocol-Version",
            ],
            expose_headers=["X-Request-ID", "Mcp-Session-Id"],
            max_age=600,
        )
    app.add_middleware(
        RequestContextMiddleware,
        max_body_bytes=settings.max_request_bytes,
        hsts=settings.cookie_secure,
        docs_paths=frozenset({"/docs", "/docs/oauth2-redirect"}),
        path_limits={
            "/v1/llm/chat": settings.llm_max_request_bytes,
            replay.PATH: replay.MAX_BODY_BYTES,
        },
    )
    # Outermost: its server span and HTTP metrics cover everything below, including the
    # responses RequestContextMiddleware writes itself (413, 500).
    app.add_middleware(
        TelemetryMiddleware,
        services=lambda: app.state.services,
        trust_incoming_context=settings.otel_trust_incoming_context,
        access_log_enabled=settings.access_log,
    )
    return app


def _attach(app: FastAPI, services: Services) -> None:
    app.state.services = services
    app.state.gateway = GatewayService(services)
    app.state.shadow_evaluation = asyncio.Lock()
    app.state.llm_proxy = LLMProxyService(services, app.state.gateway)
