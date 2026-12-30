"""Latency at every level of integration: no refund is asked for twice, and each window is what it says."""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from honeybee.config import Settings
from honeybee_eval import perf, perf_refunds
from honeybee_eval.perf_refunds import AMOUNTS, PER_AGENT, SERVED, STEPS, WARM_UP, Served, Step
from honeybee_eval.refund_shop import LEVELS, PERSON_ABOVE
from tests.unit.evaluation.test_perf import _body, _key
from tests.unit.evaluation.test_perf_configurations import _header, _window

ALL = ("amount", "customer_id", "payment_id", "ticket_id")


def _server(port: int = 1000, *, takes: Sequence[str] = ALL, agents: int = 4) -> perf.ServerProcess:
    refunds = {
        workload: [
            [f"{workload}-key-{a}", [[f"pi_{n}{a}{r}", f"7{n}{a}{r}", f"cus_{n}{a}{r}"] for r in range(3)]]
            for a in range(agents)
        ]
        for n, workload in enumerate(AMOUNTS)
    }
    own = {"pid": os.getpid(), "event_loop": "asyncio", "http_protocol": "h11", "db_pool": [1, 1]}
    return perf.ServerProcess(None, {"port": port, "refunds": refunds, "takes": list(takes)} | own)


def test_every_request_is_a_refund_of_its_own() -> None:
    sent = [r for workload in AMOUNTS for one in perf_refunds.prepared(_server(), workload) for r in one]
    assert len(sent) == 2 * 4 * 3
    for name in ("payment_id", "ticket_id", "customer_id"):
        assert len({_body(r)["arguments"][name] for r in sent}) == len(sent)  # type: ignore[index]
    assert len({_body(r)["session_id"] for r in sent}) == len(sent)
    assert len({_header(r, "Idempotency-Key") for r in sent}) == len(sent)
    assert [perf.numbered(r) for r in sent] == sent  # nothing in them is replaced when they are sent


def test_a_level_is_sent_the_arguments_that_its_tool_takes() -> None:
    first = next(perf_refunds.prepared(_server(takes=("amount", "payment_id")), "held"))[0]
    assert _body(first)["arguments"] == {"amount": AMOUNTS["held"], "payment_id": "pi_000"}
    assert _key(first) == "held-key-0"


def test_no_agent_has_more_requests_open_than_it_may() -> None:
    assert Settings.model_fields["max_pending_approvals_per_agent"].default >= PER_AGENT


def test_the_two_kinds_of_refunds_are_on_either_side_of_the_limit() -> None:
    assert AMOUNTS["in_order"] < PERSON_ABOVE < AMOUNTS["held"]
    held = {found.key: found.status("held") for found in SERVED}
    made = [found.key for found in SERVED if found.status("in_order") == 200]
    assert set(held.values()) == {202}  # the same answer everywhere
    assert made == ["authorizations", "complete", "complete+100ms", "complete+250ms"]
    assert [found.level for found in SERVED[: len(LEVELS)]] == [found.key for found in LEVELS]


def test_one_connection_is_measured_for_longer_where_answers_take_longer() -> None:
    alone, together = Step("held", 1, 20.0, 60), Step("held", 16, 10.0, 64)
    assert [found.seconds(alone) for found in SERVED] == [20.0] * len(LEVELS) + [40.0, 70.0]
    assert {found.seconds(together) for found in SERVED} == {10.0}


def test_there_are_enough_refunds_for_every_window() -> None:
    needed = perf_refunds.agents_needed(STEPS, 3)
    assert needed["held"] == 3 * sum(s.agents for s in STEPS if s.workload == "held") + WARM_UP.agents
    assert needed["in_order"] == 3 * sum(s.agents for s in STEPS if s.workload == "in_order")
    for step in STEPS:
        assert step.agents >= step.connections  # each connection has agents of its own


async def test_a_window_never_sends_a_request_twice() -> None:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while await reader.readline():
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\n{}")
        writer.close()

    server = await asyncio.start_server(handle, perf.HOST, 0)
    port = server.sockets[0].getsockname()[1]
    target = perf.Target(port, os.getpid(), [[perf.http_request(port, "GET", "/healthz")] * 3])
    with pytest.raises(RuntimeError, match="has sent all of its 3 requests"):
        await perf.run_window([target], "floor", 1, 5.0, 202, once=True)
    server.close()


async def test_every_window_has_refunds_that_no_window_before_has_sent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    served = (Served("defaults"), Served("complete"), Served("complete", 100))
    ports = {"refunds-defaults": 1001, "refunds-complete": 1002, "refunds-complete+100ms": 1003}
    launched: dict[str, Sequence[str]] = {}
    windows: list[tuple[int, str, int, int | None, float, list[bytes]]] = []
    stopped: list[int] = []
    left = {1001: [], 1002: [0.004, 0.006, 0.005], 1003: [0.104]}  # what each server writes when it ends
    noted: dict[int, Path] = {}

    def launch(module: str, name: str, given: Sequence[str], work_dir: Path) -> perf.ServerProcess:
        assert module == perf_refunds.__name__
        launched[name] = given
        noted[ports[name]] = Path(given[given.index("--moments") + 1])
        return _server(ports[name], agents=100)

    def stop(server: perf.ServerProcess) -> None:
        stopped.append(server.port)
        now = time.perf_counter()
        warm_up = [(0.0, 9.9)]  # a refund that arrived in no window counts in none
        arrived = [(at, ago) for at, ago in zip(made[server.port], left[server.port], strict=False)]
        assert now >= max((at for at, _ in arrived), default=0.0)
        noted[server.port].write_text(json.dumps(warm_up + arrived))

    made: dict[int, list[float]] = {1001: [], 1002: [], 1003: []}

    async def run_window(
        targets: Sequence[perf.Target], workload: str, connections: int, seconds: float,
        status: int | None, *, once: bool,
    ) -> perf.Window:  # fmt: skip
        assert once
        sent = [request for one in targets[0].sequences for request in one]
        windows.append((targets[0].port, workload, connections, status, seconds, sent))
        if workload == "in_order":
            made[targets[0].port] += [time.perf_counter()] * 2
        return _window("refund", status or 0, [10.0 * (targets[0].port - 1000)] * 4, expected=status)

    monkeypatch.setattr("honeybee_eval.world.reset_database", lambda: None)
    monkeypatch.setattr(perf, "launch", launch)
    monkeypatch.setattr(perf, "stop_server", stop)
    monkeypatch.setattr(perf, "run_window", run_window)
    steps = (Step("held", 4, 1.0, 5), Step("in_order", 1, 1.0, 2))
    result: dict[str, Any] = await perf_refunds.run(
        served=served, steps=steps, repetitions=2, usd_per_vcpu_hour=0.04, work_dir=tmp_path,
        progress=lambda _: None,
    )  # fmt: skip

    assert stopped == [1001, 1002, 1003]
    assert launched["refunds-complete+100ms"][:4] == ["--level", "complete", "--delay-ms", "100"]
    assert launched["refunds-defaults"][6:] == ["--held", str(2 * 5 + WARM_UP.agents), "--in-order", "4"]
    for port in (1001, 1002, 1003):
        requests = [r for p, *_, sent in windows if p == port for r in sent]
        assert len(set(requests)) == len(requests)
    measured = windows[3:]  # after one warm-up each
    assert [port for port, *_ in measured[::3]] == [1001, 1002, 1003, 1001]  # who goes first
    assert {w[1:5] for w in measured if w[0] == 1001} == {("held", 4, 202, 1.0), ("in_order", 1, 202, 1.0)}
    assert {w[1:5] for w in measured if w[0] == 1002} == {("held", 4, 202, 1.0), ("in_order", 1, 200, 1.0)}
    assert {w[1:5] for w in measured if w[0] == 1003} == {("held", 4, 202, 1.0), ("in_order", 1, 200, 2.0)}
    found = result["served"]["complete"]["steps"]["held@4"]
    assert found["latency_ms"] == {"requests": 8, "p50": 20.0, "p95": 20.0, "p99": 20.0}
    assert found["change_percent"]["latency_ms_p50"]["median"] == 100.0
    assert found["last_look_ms"] is None  # nothing was refunded
    assert result["served"]["defaults"]["steps"]["held@4"]["change_percent"] is None
    looks = {key: entry["steps"]["in_order@1"]["last_look_ms"] for key, entry in result["served"].items()}
    assert looks == {
        "defaults": None,
        "complete": {"refunds": 3, "p50": 5.0, "p95": 5.9, "p99": 5.98, "longest": 6.0},
        "complete+100ms": {"refunds": 1, "p50": 104.0, "p95": 104.0, "p99": 104.0, "longest": 104.0},
    }
