"""Structured logs (M10): one JSON object per line, request and trace ids, escaped content."""

from __future__ import annotations

import json
import logging
import subprocess
import sys

from opentelemetry.sdk.trace import TracerProvider

from honeybee.logs import ContextFilter, JsonFormatter, request_id_var

RLO = chr(0x202E)  # right-to-left override: reorders what a terminal shows


def render(record: logging.LogRecord) -> str:
    ContextFilter().filter(record)
    return JsonFormatter().format(record)


def make_record(message: str, *args: object, **extra: object) -> logging.LogRecord:
    record = logging.LogRecord("honeybee.test", logging.WARNING, __file__, 1, message, args, None)
    for key, value in extra.items():
        setattr(record, key, value)
    return record


def test_json_lines_carry_the_request_id_and_escape_content() -> None:
    token = request_id_var.set("req-12345678")
    try:
        line = render(make_record("agent said %s", f"line1\nfake: entry {RLO}gnp.exe"))
    finally:
        request_id_var.reset(token)
    assert "\n" not in line and RLO not in line  # one physical line, no raw controls
    entry = json.loads(line)
    assert entry["message"] == f"agent said line1\nfake: entry {RLO}gnp.exe"
    assert entry["request_id"] == "req-12345678"
    assert entry["level"] == "warning"
    assert entry["logger"] == "honeybee.test"
    assert "trace_id" not in entry  # no span is active


def test_json_lines_carry_the_current_trace() -> None:
    tracer = TracerProvider().get_tracer("test")
    with tracer.start_as_current_span("work") as span:
        entry = json.loads(render(make_record("inside a span")))
    context = span.get_span_context()
    assert entry["trace_id"] == format(context.trace_id, "032x")
    assert entry["span_id"] == format(context.span_id, "016x")


def test_extra_fields_cannot_overwrite_core_keys() -> None:
    record = make_record("GET /x 200", fields={"route": "/x", "message": "forged", "level": "debug"})
    entry = json.loads(render(record))
    assert entry["route"] == "/x"
    assert entry["message"] == "GET /x 200"
    assert entry["level"] == "warning"


def test_exceptions_are_included() -> None:
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        record = make_record("failed")
        record.exc_info = sys.exc_info()
    entry = json.loads(render(record))
    assert "RuntimeError: boom" in entry["exception"]


def test_logging_config_drives_the_server_loggers() -> None:
    """Applied in a fresh interpreter: dictConfig changes process-wide logging state."""
    script = (
        "import logging, logging.config\n"
        "from honeybee.logs import logging_config, request_id_var\n"
        "logging.config.dictConfig(logging_config('json', 'INFO'))\n"
        "request_id_var.set('req-abcdefgh')\n"
        "logging.getLogger('honeybee.access').info('POST /v1/gateway/tool-calls 200 3.0ms')\n"
        "logging.getLogger('uvicorn.error').info('Started server process')\n"
        "logging.getLogger('uvicorn.access').info('127.0.0.1 - \"GET /?token=x HTTP/1.1\" 200')\n"
        "logging.getLogger('honeybee.test').debug('below the level')\n"
    )
    out = subprocess.run(  # noqa: S603 - fixed arguments, the test's own interpreter
        [sys.executable, "-c", script], capture_output=True, text=True, check=True, timeout=60
    ).stdout
    entries = [json.loads(line) for line in out.splitlines()]
    assert [e["logger"] for e in entries] == ["honeybee.access", "uvicorn.error"]
    assert all(e["request_id"] == "req-abcdefgh" for e in entries)
    assert "token" not in out  # uvicorn's own access log (raw path and query) stays off
