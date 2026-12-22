"""Observability (M10): what spans, metrics and access logs may carry.

A canary string is put everywhere an agent controls content: tool arguments, the tool output
(echoed by the connector), an unknown tool name, invalid arguments, an LLM prompt and its
completion, a raw path, a query string and a header. No span name, attribute, event or status,
no metric label and no access-log record may contain it (T71). Span and metric structure is
checked too: route templates, the phase tree, decisions and reason codes.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind
from pydantic import SecretStr

from honeybee import __version__
from honeybee.app import create_app
from honeybee.services import Services
from tests.integration.conftest import Session, call, create_agent, standard_setup
from tests.integration.test_llm_proxy import ScriptedLLM, chat
from tests.integration.test_llm_proxy import setup as llm_setup

pytestmark = pytest.mark.db

CANARY = "zqcanary7"  # appears in no identifier, code, template or route
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
PARENT_ID = "00f067aa0ba902b7"
PHASES = ["rate_limit", "load", "inspect", "decide", "execute", "settle", "record"]
KEYS = "/v1/gateway/receipt-keys"  # public and unauthenticated, like a probe, but traced


@pytest.fixture
def exporter(services: Services) -> InMemorySpanExporter:
    """Record every span of this test's service container in memory."""
    memory = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(memory))
    services.tracer = provider.get_tracer("test")
    return memory


@pytest.fixture
def llm(services: Services) -> ScriptedLLM:
    scripted = ScriptedLLM()
    services.llm.register("mock", scripted)
    return scripted


def strings_in(span: ReadableSpan) -> Iterator[str]:
    """Every piece of text a span exports."""
    yield span.name
    if span.status.description:
        yield span.status.description
    for collection in (span.attributes, span.resource.attributes):
        for key, value in (collection or {}).items():
            yield key
            yield from (str(v) for v in value) if isinstance(value, tuple | list) else (str(value),)
    for event in span.events:
        yield event.name
        for key, value in (event.attributes or {}).items():
            yield f"{key}={value}"


def by_name(spans: tuple[ReadableSpan, ...], name: str) -> list[ReadableSpan]:
    return [s for s in spans if s.name == name]


def sample(services: Services, name: str, labels: dict[str, str] | None = None) -> float:
    return services.metrics.registry.get_sample_value(name, labels or {}) or 0.0


def label_values(services: Services) -> list[str]:
    return [
        value
        for family in services.metrics.registry.collect()
        for s in family.samples
        for value in s.labels.values()
    ]


async def test_spans_carry_identifiers_and_decisions_never_content(
    client: httpx.AsyncClient,
    services: Services,
    admin: Session,
    exporter: InMemorySpanExporter,
    llm: ScriptedLLM,
    caplog: pytest.LogCaptureFixture,
) -> None:
    agent = await llm_setup(admin)  # standard tools, LLM policy, an agent that may call the proxy
    caplog.set_level(logging.INFO, logger="honeybee.access")
    llm.replies = [f"The answer is {CANARY}."]
    exporter.clear()

    # Executed: the arguments go to the connector, which echoes them back as the tool output.
    sent = await call(
        client,
        agent,
        "email.send",
        {"to": "ops@acme.example", "subject": f"re {CANARY}", "body": f"token {CANARY}"},
    )
    assert sent.status_code == 200, sent.text
    assert CANARY in sent.text  # the agent does get its output back
    unknown = await call(client, agent, f"{CANARY}.tool", {"q": CANARY})
    assert unknown.status_code == 403, unknown.text
    invalid = await call(client, agent, "crm.get_customer", {"customer_id": CANARY})
    assert invalid.status_code == 403, invalid.text
    completion = await chat(client, agent, f"Summarise {CANARY} for me")
    assert completion.status_code == 200, completion.text
    missing = await client.get(f"/{CANARY}/x?secret={CANARY}", headers={"User-Agent": CANARY})
    assert missing.status_code == 404

    spans = exporter.get_finished_spans()
    assert spans
    for span in spans:
        for text in strings_in(span):
            assert CANARY not in text, (span.name, text)
    for value in label_values(services):
        assert CANARY not in value
    for record in caplog.records:
        assert CANARY not in record.getMessage()

    # Structure: server span > gateway.tool_call > one span per phase.
    server = [s for s in by_name(spans, "POST /v1/gateway/tool-calls") if s.kind == SpanKind.SERVER]
    assert len(server) == 3
    tool_calls = by_name(spans, "gateway.tool_call")
    assert len(tool_calls) == 3
    executed = next(s for s in tool_calls if s.attributes["honeybee.decision"] == "allow")
    assert executed.parent is not None
    assert executed.parent.span_id in {s.context.span_id for s in server}
    assert executed.attributes["honeybee.tool.name"] == "email.send"
    assert executed.attributes["honeybee.tool.side_effect"] == "write"
    assert executed.attributes["honeybee.agent.id"] == agent.id
    assert executed.attributes["honeybee.gateway.status"] == 200
    assert executed.attributes["honeybee.tool_call.status"] == "executed"  # final, not "executing"
    children = [s for s in spans if s.parent is not None and s.parent.span_id == executed.context.span_id]
    assert [s.name for s in sorted(children, key=lambda s: s.start_time or 0)] == [
        f"tool_call.{p}" for p in PHASES
    ]
    unknown_span = next(s for s in tool_calls if "unknown_tool" in s.attributes["honeybee.decision.reasons"])
    assert "honeybee.tool.name" not in unknown_span.attributes  # the made-up name stays out
    assert unknown_span.attributes["honeybee.decision"] == "deny"
    assert not by_name(spans, "tool_call.execute")[1:]  # only the allowed call reached a resource

    llm_span = by_name(spans, "llm.chat")[0]
    assert llm_span.attributes["honeybee.llm.provider"] == "mock"
    assert llm_span.attributes["honeybee.decision"] == "allow"
    assert {s.name for s in spans if s.parent and s.parent.span_id == llm_span.context.span_id} == {
        f"llm.{p}" for p in ("rate_limit", "load", "inspect", "decide", "provider", "record")
    }

    unmatched = [s for s in spans if s.kind == SpanKind.SERVER and s.name == "GET"]
    assert len(unmatched) == 1
    assert "http.route" not in unmatched[0].attributes
    assert unmatched[0].attributes["http.response.status_code"] == 404
    assert not any(k.startswith(("url.path", "url.query", "client.", "user_agent")) for s in spans
                   for k in s.attributes)  # fmt: skip

    access = [r.getMessage() for r in caplog.records if r.name == "honeybee.access"]
    assert any(m.startswith("POST /v1/gateway/tool-calls 200 ") for m in access)
    assert any(m.startswith("GET unmatched 404 ") for m in access)


async def test_probes_and_scrapes_are_counted_but_not_traced(
    client: httpx.AsyncClient, services: Services, exporter: InMemorySpanExporter
) -> None:
    for path in ("/healthz", "/readyz", "/metrics", "/healthz"):
        assert (await client.get(path)).status_code == 200, path
    assert exporter.get_finished_spans() == ()
    assert (
        sample(
            services, "honeybee_http_requests_total", {"route": "/healthz", "method": "GET", "status": "200"}
        )
        == 2
    )
    assert (await client.get("/v1/no-such-route")).status_code == 404
    assert [s.name for s in exporter.get_finished_spans()] == ["GET"]  # everything else still is


async def test_metrics_answer_only_to_the_token_and_production_requires_one(services: Services) -> None:
    """The counters aggregate across tenants, so /metrics is operator-only (T73)."""
    token = "m3tr1cs-" + "t" * 24

    async def status(settings_update: dict[str, Any], authorization: str | None = None) -> int:
        app = create_app(services.settings.model_copy(update=settings_update), services)
        headers = {"Authorization": authorization} if authorization is not None else {}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as c:
            resp = await c.get("/metrics", headers=headers)
            if resp.status_code == 200:
                assert "honeybee_build_info" in resp.text
            return resp.status_code

    guarded = {"metrics_token": SecretStr(token)}
    assert await status(guarded) == 401
    assert await status(guarded, f"Bearer {token[:-1]}") == 401
    assert await status(guarded, f"Bearer {token}x") == 401
    assert await status(guarded, token) == 200  # the "Bearer " prefix is optional
    assert await status(guarded, f"Bearer {token}") == 200
    # Production never serves the counters unauthenticated: no token configured, no endpoint.
    assert await status({"env": "production"}) == 404
    assert await status({"env": "production", **guarded}) == 401
    assert await status({"env": "production", **guarded}, f"Bearer {token}") == 200
    assert await status({"metrics_enabled": False, **guarded}, f"Bearer {token}") == 404


async def test_incoming_trace_context_is_ignored_unless_trusted(
    client: httpx.AsyncClient, services: Services, exporter: InMemorySpanExporter
) -> None:
    # Untrusted (default): a caller can neither join our trace nor switch sampling off ("-00").
    for flags in ("01", "00"):
        exporter.clear()
        resp = await client.get(KEYS, headers={"traceparent": f"00-{TRACE_ID}-{PARENT_ID}-{flags}"})
        assert resp.status_code == 200
        (server,) = exporter.get_finished_spans()
        assert server.name == f"GET {KEYS}"
        assert server.parent is None
        assert format(server.context.trace_id, "032x") != TRACE_ID

    trusting = create_app(
        services.settings.model_copy(update={"otel_trust_incoming_context": True}), services
    )
    transport = httpx.ASGITransport(app=trusting)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        exporter.clear()
        await c.get(KEYS, headers={"traceparent": f"00-{TRACE_ID}-{PARENT_ID}-01"})
        (server,) = exporter.get_finished_spans()
        assert format(server.context.trace_id, "032x") == TRACE_ID
        assert server.parent is not None
        assert server.parent.is_remote
        assert format(server.parent.span_id, "016x") == PARENT_ID


async def test_metrics_use_route_templates_and_bounded_labels(
    client: httpx.AsyncClient, services: Services, admin: Session
) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    allowed = await call(client, agent, "crm.get_customer", {"customer_id": "c-1"})
    assert allowed.status_code == 200, allowed.text
    denied = await call(client, agent, "payments.refund", {"payment_id": "p-1", "amount": 5})
    assert denied.status_code == 403, denied.text
    assert (await admin.get(f"/v1/admin/agents/{agent.id}")).status_code == 200
    assert (await client.get("/no/such/path?token=abc")).status_code == 404
    assert (await client.request("BREW", "/healthz")).status_code == 405

    gateway = {"route": "/v1/gateway/tool-calls", "method": "POST"}
    assert sample(services, "honeybee_http_requests_total", {**gateway, "status": "200"}) == 1
    assert sample(services, "honeybee_http_requests_total", {**gateway, "status": "403"}) == 1
    assert sample(services, "honeybee_http_request_duration_seconds_count", gateway) == 2
    agent_route = {"route": "/v1/admin/agents/{agent_id}", "method": "GET", "status": "200"}
    assert sample(services, "honeybee_http_requests_total", agent_route) == 1
    unmatched = {"route": "unmatched", "method": "GET", "status": "404"}
    assert sample(services, "honeybee_http_requests_total", unmatched) == 1
    other = {"route": "/healthz", "method": "OTHER", "status": "405"}
    assert sample(services, "honeybee_http_requests_total", other) == 1
    assert sample(services, "honeybee_http_requests_in_flight") == 0
    values = label_values(services)
    assert agent.id not in " ".join(values)  # identifiers never become labels
    assert not any("/no/such" in v or "token=" in v for v in values)  # no raw paths or queries

    phases = {
        phase: sample(services, "honeybee_phase_seconds_count", {"pipeline": "tool_call", "phase": phase})
        for phase in PHASES
    }
    assert phases == {
        "rate_limit": 2,
        "load": 2,
        "inspect": 2,
        "decide": 2,
        "execute": 1,
        "settle": 1,
        "record": 1,
    }
    reasons = "honeybee_decision_reasons_total"
    assert sample(services, reasons, {"decision": "deny", "reason": "no_capability"}) == 1
    assert sample(services, reasons, {"decision": "allow", "reason": "allowed"}) == 1
    assert sample(services, "honeybee_build_info", {"version": __version__, "surface": "all"}) == 1

    exposition = (await client.get("/metrics")).text
    for line in (
        'honeybee_db_pool_connections{state="in_use"}',
        'honeybee_db_pool_connections{state="idle"}',
        "honeybee_db_pool_max_connections",
        "process_cpu_seconds_total",
        "python_info",
    ):
        assert line in exposition, line


async def test_series_the_alert_rules_watch_exist_from_startup(client: httpx.AsyncClient) -> None:
    # Nothing has happened yet: the first critical event or failure must already be an increase.
    exposition = (await client.get("/metrics")).text
    for line in (
        'honeybee_security_events_total{category="honeytoken_use",severity="critical"} 0.0',
        'honeybee_security_events_total{category="decoy_interaction",severity="critical"} 0.0',
        'honeybee_detector_errors_total{detector="dlp"} 0.0',
        'honeybee_detector_errors_total{detector="prompt_injection_rules"} 0.0',
        'honeybee_event_consumer_failures_total{consumer="response"} 0.0',
        'honeybee_event_consumer_failures_total{consumer="webhooks"} 0.0',
        'honeybee_upstream_refusals_total{status="401"} 0.0',
        'honeybee_upstream_refusals_total{status="403"} 0.0',
        'honeybee_tool_output_withheld_total{reason="unreadable"} 0.0',
        'honeybee_tool_output_withheld_total{reason="inspection_failed"} 0.0',
    ):
        assert line in exposition, line


async def test_security_events_and_consumer_failures_are_counted(
    client: httpx.AsyncClient, services: Services, admin: Session
) -> None:
    async def broken(events: list[Any]) -> None:
        raise RuntimeError("consumer down")

    services.bus.subscribe("broken", broken)
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    before = sum(
        s.value
        for family in services.metrics.registry.collect()
        if family.name == "honeybee_security_events"
        for s in family.samples
        if s.name.endswith("_total")
    )
    denied = await call(client, agent, "payments.refund", {"payment_id": "p-1", "amount": 5})
    assert denied.status_code == 403
    after = sum(
        s.value
        for family in services.metrics.registry.collect()
        if family.name == "honeybee_security_events"
        for s in family.samples
        if s.name.endswith("_total")
    )
    assert after > before
    assert sample(services, "honeybee_event_consumer_failures_total", {"consumer": "broken"}) >= 1
    # The other consumers still ran: the denial reached the response engine and webhooks.
    assert sample(services, "honeybee_event_consumer_failures_total", {"consumer": "response"}) == 0
