"""The performance harness: requests, agent partitioning, the HTTP client, accounting, summaries."""

from __future__ import annotations

import asyncio
import json
import os

import pytest

from honeybee_eval import perf

KEYS = [f"key-{i}" for i in range(12)]


def _body(request: bytes) -> dict[str, object]:
    head, _, payload = request.partition(b"\r\n\r\n")
    length = next(
        int(line.split(b":")[1]) for line in head.split(b"\r\n") if line.startswith(b"Content-Length")
    )
    assert length == len(payload)
    return dict(json.loads(payload))


def test_requests_are_complete_http_messages() -> None:
    get = perf.http_request(8000, "GET", "/healthz")
    assert get == b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:8000\r\n\r\n"
    post = perf.tool_call(8000, "k", "docs.read", {"doc_id": "d"}, "s-1")
    assert post.startswith(b"POST /v1/gateway/tool-calls HTTP/1.1\r\n")
    assert b"Authorization: Bearer k\r\n" in post
    assert _body(post) == {"tool": "docs.read", "arguments": {"doc_id": "d"}, "session_id": "s-1"}


def test_requests_are_labelled_by_the_tool_they_call() -> None:
    assert perf.request_label(perf.http_request(8000, "GET", "/healthz")) == "GET /healthz"
    assert (
        perf.request_label(perf.tool_call(8000, "k", "email.send", {"to": "a@example.com"}, "s"))
        == "email.send"
    )


def test_allowed_workload_keeps_mail_out_of_the_reading_session() -> None:
    sequences = perf.allowed_sequences(8000, KEYS)
    for n, (read, lookup, mail) in enumerate(sequences):
        assert _body(read)["session_id"] == _body(lookup)["session_id"] == f"read-{n}"
        mailed = _body(mail)
        assert mailed["session_id"] == f"mail-{n}"
        to = str(mailed["arguments"]["to"])  # type: ignore[index]
        assert to.rsplit("@", 1)[1] in {"example.com", "example.org", "example.net"}  # customer domains


def test_workers_never_share_an_agent_and_cover_every_request() -> None:
    sequences = perf.allowed_sequences(8000, KEYS)
    plans = [perf.worker_requests(sequences, w, 4) for w in range(4)]
    seen = [r for plan in plans for r in plan]
    assert sorted(seen) == sorted(r for seq in sequences for r in seq)
    owners: dict[bytes, int] = {}
    for w, plan in enumerate(plans):
        for request in plan:
            auth = request.split(b"Authorization: ", 1)[1].split(b"\r\n", 1)[0]
            assert owners.setdefault(auth, w) == w
    # One agent's whole sequence after another, so that every prefix keeps the workload's mix.
    tools = [str(_body(r)["tool"]) for r in plans[0]]
    assert tools == ["docs.read", "crm.get_customer", "email.send"] * 3
    single = perf.worker_requests(sequences, 0, 1)  # one connection walks every agent
    assert [str(_body(r)["tool"]) for r in single[:6]] == ["docs.read", "crm.get_customer", "email.send"] * 2


async def test_client_reads_answers_and_reconnects_after_connection_close() -> None:
    answers = [
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok",
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 4\r\nconnection: close\r\n\r\nnope",
        b"HTTP/1.1 204 No Content\r\n\r\n",
    ]
    connections = 0

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        while answers:
            if not await reader.readuntil(b"\r\n\r\n"):
                break
            answer = answers.pop(0)
            writer.write(answer)
            await writer.drain()
            if b"connection: close" in answer:
                break
        writer.close()

    server = await asyncio.start_server(handle, perf.HOST, 0)
    port = server.sockets[0].getsockname()[1]
    try:
        conn = perf.Connection(port)
        request = perf.http_request(port, "GET", "/")
        assert await conn.send(request) == (200, b"ok")
        assert await conn.send(request) == (403, b"nope")
        assert conn.writer is None  # closed as the server asked
        assert await conn.send(request) == (204, b"")
        assert connections == 2
        await conn.close()
    finally:
        server.close()
        await server.wait_closed()


def test_cpu_readers() -> None:
    own, reaped = perf.process_cpu(os.getpid())
    assert own > 0 and reaped >= 0
    busy, total = perf.machine_cpu()
    assert 0 < busy <= total
    assert perf.postgres_cpu() >= 0


def _window(workload: str, statuses: dict[str, int], executed: int, latencies: list[float]) -> perf.Window:
    return perf.Window(
        workload=workload,
        concurrency=4,
        elapsed_s=2.0,
        completed=sum(statuses.values()),
        statuses=statuses,
        executed=executed,
        quarantined=0,
        errors=0,
        latencies_ms=latencies,
        cpu_s={"server": 1.0, "postgres": 0.5, "load_generator": 0.1},
    )


def test_window_summary() -> None:
    window = _window("allowed", {"200": 100}, 100, [float(i) for i in range(1, 101)])
    window.sent = {"docs.read": 34, "crm.get_customer": 33, "email.send": 33}
    w = window.summary()
    assert w["requests_by_tool"] == {"docs.read": 34, "crm.get_customer": 33, "email.send": 33}
    assert w["requests_per_second"] == 50.0
    assert w["as_expected"] is True
    assert w["latency_ms"]["p50"] == pytest.approx(50.5)
    assert w["latency_ms"]["max"] == 100.0
    assert w["cpu_seconds_per_1k_requests"] == {"server": 10.0, "postgres": 5.0, "load_generator": 1.0}
    # An allowed call that answered 200 without executing is not what the workload expects.
    assert _window("allowed", {"200": 100}, 99, [1.0] * 100).summary()["as_expected"] is False
    assert _window("denied", {"403": 9, "500": 1}, 0, [1.0] * 10).summary()["as_expected"] is False


def test_summary_takes_medians_and_prices_cpu_time() -> None:
    windows = [
        _window("allowed", {"200": 100}, 100, [1.0] * 100).summary(),
        _window("allowed", {"200": 200}, 200, [1.0] * 200).summary(),
        _window("allowed", {"200": 300}, 300, [1.0] * 300).summary(),
    ]
    s = perf.summarize(windows, usd_per_vcpu_hour=3.6)
    assert s["requests_per_second"] == {"median": 100.0, "min": 50.0, "max": 150.0}
    # 1.5 CPU seconds over 200 requests -> 7.5 s per 1k; at $3.60/vCPU-hour -> $0.0075 per 1k.
    assert s["gateway_cpu_seconds_per_1k"]["median"] == 7.5
    assert s["usd_per_1k_requests"]["median"] == pytest.approx(0.0075)
    assert s["all_as_expected"] is True
