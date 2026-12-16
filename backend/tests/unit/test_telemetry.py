"""Tracing setup and span hygiene (M10): off by default, exception messages never exported."""

from __future__ import annotations

import pytest
from opentelemetry.sdk.trace import Tracer as SdkTracer
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import NoOpTracer, StatusCode
from pydantic import ValidationError

from honeybee.config import Settings
from honeybee.metrics import Metrics
from honeybee.telemetry import UNMATCHED, build_tracer, phase, route_template, span


def test_tracing_is_off_without_an_endpoint() -> None:
    tracer, shutdown = build_tracer(Settings(env="test"))
    assert isinstance(tracer, NoOpTracer)
    assert shutdown is None


def test_tracing_with_an_endpoint_uses_a_private_provider() -> None:
    from opentelemetry import trace

    global_provider = trace.get_tracer_provider()
    tracer, shutdown = build_tracer(Settings(env="test", otel_endpoint="http://collector.invalid:4318"))
    try:
        assert isinstance(tracer, SdkTracer)
        assert tracer.resource.attributes["service.name"] == "honeybee-all"
        assert trace.get_tracer_provider() is global_provider  # nothing installed globally
    finally:
        assert shutdown is not None
        shutdown()  # no span was started, so nothing is exported


def test_settings_validate_the_observability_options() -> None:
    assert Settings(env="test", log_level="debug").log_level == "DEBUG"
    assert Settings(env="test").otel_trust_incoming_context is False
    # An empty value (HONEYBEE_OTEL_ENDPOINT= in a Compose file) means tracing off, not an error.
    assert Settings(env="test", otel_endpoint="").otel_endpoint is None
    assert build_tracer(Settings(env="test", otel_endpoint=""))[1] is None
    with pytest.raises(ValidationError):
        Settings(env="test", otel_endpoint="collector:4318")
    with pytest.raises(ValidationError):
        Settings(env="test", otel_sample_ratio=1.5)
    with pytest.raises(ValidationError):
        Settings(env="test", log_format="xml")


def test_empty_environment_variables_keep_the_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    # What `HONEYBEE_X: ${X:-}` in a Compose file produces when X is not set.
    for name in ("OTEL_ENDPOINT", "CONNECTOR_PRIVATE_HOSTS", "LOG_LEVEL", "METRICS_TOKEN"):
        monkeypatch.setenv(f"HONEYBEE_{name}", "")
    monkeypatch.setenv("HONEYBEE_WEBHOOK_PRIVATE_HOSTS", '["siem.internal"]')
    settings = Settings(env="test")
    assert settings.otel_endpoint is None and settings.metrics_token is None
    assert settings.connector_private_hosts == [] and settings.log_level == "INFO"
    assert settings.webhook_private_hosts == ["siem.internal"]


@pytest.fixture
def exporter() -> InMemorySpanExporter:
    return InMemorySpanExporter()


@pytest.fixture
def tracer(exporter: InMemorySpanExporter) -> SdkTracer:
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    tracer = provider.get_tracer("test")
    assert isinstance(tracer, SdkTracer)
    return tracer


def test_failed_spans_keep_the_exception_type_not_its_message(
    tracer: SdkTracer, exporter: InMemorySpanExporter
) -> None:
    with pytest.raises(ValueError, match="secret"), span(tracer, "work"):
        raise ValueError("argument was secret-value-123")
    (finished,) = exporter.get_finished_spans()
    assert finished.status.status_code is StatusCode.ERROR
    assert not finished.status.description
    assert finished.attributes == {"error.type": "ValueError"}
    assert finished.events == ()  # no recorded exception event (message, stack trace)


def test_phase_times_the_block_even_when_it_fails(tracer: SdkTracer, exporter: InMemorySpanExporter) -> None:
    metrics = Metrics()
    with phase(tracer, metrics, "tool_call", "decide"):
        pass
    with pytest.raises(RuntimeError), phase(tracer, metrics, "tool_call", "decide"):
        raise RuntimeError("boom")
    labels = {"pipeline": "tool_call", "phase": "decide"}
    assert metrics.registry.get_sample_value("honeybee_phase_seconds_count", labels) == 2
    assert [s.name for s in exporter.get_finished_spans()] == ["tool_call.decide"] * 2


def test_route_template_never_falls_back_to_the_raw_path() -> None:
    class Route:
        path = "/v1/admin/agents/{agent_id}"

    assert route_template({"route": Route(), "path": "/v1/admin/agents/42"}) == Route.path
    assert route_template({"path": "/anything/secret?x=1"}) == UNMATCHED
    assert route_template({"route": object()}) == UNMATCHED
