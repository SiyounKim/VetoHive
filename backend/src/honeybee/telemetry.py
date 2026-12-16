"""Tracing and HTTP instrumentation.

What a span may carry is restricted, because traces leave the gateway (to a collector, then a
tracing backend with its own access control and retention):

* identifiers (request, tenant, agent, tool call), the registered tool name, decisions, reason
  codes, risk level and score, finding categories and counts, route templates, status codes,
  durations and exception *types*;
* never arguments, outputs, prompts, completions, headers, raw paths, query strings, client
  addresses, user identities or exception messages (they can quote request content).

Incoming W3C trace context (``traceparent``) is ignored unless
``otel_trust_incoming_context`` is set: callers are untrusted agents, and honouring their
context would let them force sampling (cost) or splice their own spans into Honeybee traces.

Tracing is off unless ``otel_endpoint`` is set and the SDK is installed (the ``otel`` extra).
The tracer provider is owned by the service container, not installed globally, so libraries
that auto-instrument through the global provider (HTTP clients, database drivers) export
nothing: no upstream URL, SQL statement or LLM payload reaches a span by that route either.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.trace import NoOpTracer, Span, SpanKind, Status, StatusCode, Tracer
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from opentelemetry.util.types import Attributes
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from honeybee import __version__
from honeybee.metrics import Metrics

if TYPE_CHECKING:
    from honeybee.config import Settings
    from honeybee.services import Services

log = logging.getLogger("honeybee.telemetry")
access_log = logging.getLogger("honeybee.access")

_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_PROPAGATOR = TraceContextTextMapPropagator()
_TRACE_HEADERS = (b"traceparent", b"tracestate")
# Probes and scrapes: counted in metrics, never traced (a span every few seconds per replica,
# nothing to learn from it), and not written to the access log unless they fail.
_QUIET_ROUTES = frozenset({"/healthz", "/readyz", "/metrics"})
_UNTRACED = NoOpTracer()
UNMATCHED = "unmatched"


def build_tracer(settings: Settings) -> tuple[Tracer, Callable[[], None] | None]:
    """The tracer for this process and the function that flushes and stops it (or None)."""
    if not settings.otel_endpoint:
        return NoOpTracer(), None
    try:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
        from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased
    except ImportError:
        log.warning(
            "otel_endpoint is set but the OpenTelemetry SDK is not installed "
            "(install honeybee-security[otel]); tracing is disabled"
        )
        return NoOpTracer(), None
    resource = Resource.create(
        {
            "service.name": f"honeybee-{settings.api_surface}",
            "service.version": __version__,
            "deployment.environment.name": settings.env,
        }
    )
    provider = TracerProvider(
        resource=resource, sampler=ParentBased(TraceIdRatioBased(settings.otel_sample_ratio))
    )
    endpoint = settings.otel_endpoint.rstrip("/") + "/v1/traces"
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint, timeout=5)))
    return provider.get_tracer("honeybee", __version__), provider.shutdown


@contextmanager
def span(
    tracer: Tracer,
    name: str,
    attributes: Attributes = None,
    *,
    kind: SpanKind = SpanKind.INTERNAL,
    context: Context | None = None,
) -> Iterator[Span]:
    """A child span that records only the exception type on failure, never its message."""
    with tracer.start_as_current_span(
        name,
        context=context,
        kind=kind,
        attributes=attributes,
        record_exception=False,
        set_status_on_exception=False,
    ) as current:
        try:
            yield current
        except BaseException as exc:
            mark_error(current, type(exc).__qualname__)
            raise


def mark_error(current: Span, error_type: str) -> None:
    """Flag a span as failed with a type name from a fixed vocabulary (no message)."""
    current.set_attribute("error.type", error_type)
    current.set_status(Status(StatusCode.ERROR))


@contextmanager
def phase(tracer: Tracer, metrics: Metrics, pipeline: str, name: str) -> Iterator[Span]:
    """One pipeline phase: a ``<pipeline>.<name>`` span and a ``honeybee_phase_seconds`` sample."""
    started = time.perf_counter()
    try:
        with span(tracer, f"{pipeline}.{name}") as current:
            yield current
    finally:
        metrics.phase_latency.labels(pipeline, name).observe(time.perf_counter() - started)


def route_template(scope: Scope) -> str:
    """The matched route's path template (``/v1/admin/agents/{agent_id}``), never the raw path."""
    route = scope.get("route")
    path = getattr(route, "path", None)
    return path if isinstance(path, str) and path.startswith("/") else UNMATCHED


def _incoming_context(scope: Scope) -> Context:
    carrier = {
        key.decode("latin-1"): value.decode("latin-1")
        for key, value in scope.get("headers") or ()
        if key in _TRACE_HEADERS
    }
    return _PROPAGATOR.extract(carrier, context=Context())


class TelemetryMiddleware:
    """Server span, HTTP metrics and the access log for every HTTP request (outermost layer).

    Labels and attributes use the route template, the method (or ``OTHER``) and the status code,
    so arbitrary paths sent by a client collapse into ``unmatched`` instead of new series.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        services: Callable[[], Services | None],
        trust_incoming_context: bool,
        access_log_enabled: bool,
    ):
        self.app = app
        self.services = services
        self.trust_incoming = trust_incoming_context
        self.access_log = access_log_enabled

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        services = self.services() if scope["type"] == "http" else None
        if services is None:
            await self.app(scope, receive, send)
            return
        metrics = services.metrics
        method = scope.get("method", "")
        method = method if method in _METHODS else "OTHER"
        # An empty context makes this span a root: neither a caller's traceparent nor whatever
        # is current in this task can parent it unless the operator opted in.
        parent = _incoming_context(scope) if self.trust_incoming else Context()
        status = 0
        started = time.perf_counter()

        async def send_wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        tracer = _UNTRACED if scope.get("path") in _QUIET_ROUTES else services.tracer
        metrics.http_in_flight.inc()
        with span(
            tracer,
            method,
            {"http.request.method": method, "url.scheme": scope.get("scheme", "http")},
            kind=SpanKind.SERVER,
            context=parent,
        ) as current:
            try:
                await self.app(scope, receive, send_wrapper)
            except BaseException:
                status = status or 500
                raise
            finally:
                elapsed = time.perf_counter() - started
                metrics.http_in_flight.dec()
                route = route_template(scope)
                status_label = str(status) if status else "unknown"
                metrics.http_requests.labels(route, method, status_label).inc()
                metrics.http_latency.labels(route, method).observe(elapsed)
                request_id = (scope.get("state") or {}).get("request_id")
                _finish_server_span(current, method, route, status, request_id)
                if self.access_log and (route not in _QUIET_ROUTES or status >= 400 or not status):
                    _log_access(method, route, status_label, elapsed, request_id)


def _finish_server_span(current: Span, method: str, route: str, status: int, request_id: Any) -> None:
    if not current.is_recording():
        return
    if route != UNMATCHED:
        current.update_name(f"{method} {route}")
        current.set_attribute("http.route", route)
    if status:
        current.set_attribute("http.response.status_code", status)
    if not status or status >= 500:
        current.set_status(Status(StatusCode.ERROR))
    if isinstance(request_id, str):
        current.set_attribute("honeybee.request_id", request_id)


def _log_access(method: str, route: str, status: str, elapsed: float, request_id: Any) -> None:
    duration_ms = round(elapsed * 1000, 1)
    access_log.info(
        "%s %s %s %.1fms",
        method,
        route,
        status,
        duration_ms,
        extra={
            "request_id": request_id if isinstance(request_id, str) else None,
            "fields": {"method": method, "route": route, "status": status, "duration_ms": duration_ms},
        },
    )


def current_trace_ids() -> tuple[str, str] | None:
    """(trace_id, span_id) of the current span as hex, for log correlation."""
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return None
    return format(ctx.trace_id, "032x"), format(ctx.span_id, "016x")
