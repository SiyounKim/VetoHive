"""All configurations side by side: refunds that never repeat, alternating windows, paired changes."""

from __future__ import annotations

import os
import uuid
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from honeybee.config import Settings
from honeybee.security.delegation import verify_user_context_token
from honeybee_eval import perf, perf_configurations
from honeybee_eval.perf_configurations import Step
from tests.unit.evaluation.test_perf import _body, _key

SECRET = "a-delegation-secret-for-tests-only-0123456789"
AGENTS = [(f"key-{n}", str(uuid.uuid4())) for n in range(4)]


def _header(request: bytes, name: str) -> str:
    return request.split(name.encode() + b": ", 1)[1].split(b"\r\n", 1)[0].decode()


def test_every_refund_is_another_operation_with_a_key_of_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    """The same amount of the same payment again within the hour would wait for a person."""
    monkeypatch.setattr(perf, "_refunds", Counter())
    [first], [second], *_ = perf.refund_sequences(8000, AGENTS, SECRET)
    sent = [perf.numbered(request) for _ in range(315) for request in (first, second)]
    assert {len(request) for request in sent} == {len(first)} == {len(second)}
    assert len({_header(request, "Idempotency-Key") for request in sent}) == 630
    arguments: list[Any] = [_body(request)["arguments"] for request in sent]
    assert len({(a["payment_id"], a["amount"]) for a in arguments}) == 630
    for payment in ("p-9000", "p-9001"):
        amounts = [a["amount"] for a in arguments if a["payment_id"] == payment]
        assert len(amounts) == 315 and min(amounts) > 0 and sum(amounts) <= perf.REFUND_LIMIT


def test_the_next_window_does_not_begin_again_with_the_first_cent(monkeypatch: pytest.MonkeyPatch) -> None:
    """The user signs in anew for every window, so its requests are other ones for the same payments."""
    monkeypatch.setattr(perf, "_refunds", Counter())

    def amounts(port: int, secret: str) -> list[Any]:
        [request], *_ = perf.refund_sequences(port, AGENTS, secret)
        sent: list[Any] = [_body(perf.numbered(request)) for _ in range(3)]
        return [found["arguments"]["amount"] for found in sent]

    assert amounts(8000, SECRET) == [0.01, 0.02, 0.03]
    assert amounts(8000, SECRET[::-1]) == [0.04, 0.05, 0.06]
    assert amounts(8001, SECRET) == [0.01, 0.02, 0.03]  # another gateway has books of its own


def test_no_agent_reaches_the_limit_of_open_requests_for_approval() -> None:
    """``strict`` holds every refund. The machine of the published run made 1,907 of them."""
    allowed = Settings.model_fields["max_pending_approvals_per_agent"].default
    assert perf_configurations.SERVERS.refund_agents * allowed > 2 * 1907


def test_no_two_connections_refund_the_same_payment() -> None:
    """The record says how much of the approved amount is open: another refund would change it meanwhile."""
    sequences = perf.refund_sequences(8000, AGENTS, SECRET)
    plans = [perf.worker_requests(sequences, w, 2) for w in range(2)]
    first, second = ({str(_body(r)["arguments"]["payment_id"]) for r in plan} for plan in plans)  # type: ignore[index]
    assert first == {"p-9000", "p-9002"} and second == {"p-9001", "p-9003"}


def test_a_refund_is_made_for_a_user_who_has_signed_in_with_this_agent() -> None:
    for (key, agent_id), [request] in zip(
        AGENTS, perf.refund_sequences(8000, AGENTS, SECRET), strict=True
    ):  # each agent
        assert _key(request) == key
        token = _header(request, "X-Honeybee-User-Context")
        user = verify_user_context_token(token, secret=SECRET, agent_id=uuid.UUID(agent_id))
        assert user.roles == {"finance_manager"}


def test_finance_has_approved_a_refund_of_each_payment() -> None:
    store: dict[str, Any] = {"payments": {}, "refund_requests": {}}
    perf.approve_refunds(store, 3)
    assert list(store["payments"]) == list(store["refund_requests"]) == ["p-9000", "p-9001", "p-9002"]
    assert {(r["status"], r["amount"]) for r in store["refund_requests"].values()} == {("approved", 500.0)}


def test_every_configuration_goes_first_equally_often() -> None:
    names = ["a", "b", "c"]
    orders = [perf_configurations.order(names, turn) for turn in range(6)]
    assert [o[0] for o in orders] == ["a", "b", "c"] * 2
    assert all(sorted(o) == names for o in orders)


def _window(workload: str, status: int, latencies: list[float], expected: int | None = None) -> perf.Window:
    return perf.Window(
        workload=workload, concurrency=1, elapsed_s=2.0, completed=len(latencies),
        statuses={str(status): len(latencies)}, executed=len(latencies) if status == 200 else 0,
        quarantined=0, errors=0, latencies_ms=latencies, status=expected,
        cpu_s={"server": 1.0, "postgres": 0.5, "load_generator": 0.1},
    )  # fmt: skip


def test_percentiles_are_those_of_all_repetitions_together() -> None:
    slow, fast = [100.0] * 10, [float(n) for n in range(1, 91)]
    found = perf_configurations.pooled([_window("allowed", 200, fast), _window("allowed", 200, slow)])
    assert found["requests"] == 100
    assert found["p50"] == pytest.approx(50.5) and found["p95"] == found["p99"] == 100.0
    assert perf_configurations.pooled([]) == {"requests": 0}


def test_a_held_refund_is_what_the_strict_profile_should_answer() -> None:
    assert _window("refund", 202, [1.0], expected=202).summary()["as_expected"] is True
    assert _window("refund", 202, [1.0]).summary()["as_expected"] is False
    assert _window("refund", 200, [1.0], expected=202).summary()["as_expected"] is False
    window = _window("refund", 200, [1.0])
    window.executed = 0  # answered, but not executed
    assert window.summary()["as_expected"] is False


async def test_windows_alternate_and_changes_are_paired(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ports = {"m9": 1001, "strict": 1002}
    speed = {1001: 10.0, 1002: 12.0}
    seen: list[tuple[int, str, int, int | None]] = []
    stopped: list[int] = []

    def start(arch_key: str, plan: perf.Plan, work_dir: Path) -> perf.ServerProcess:
        info = {"pid": os.getpid(), "port": ports[arch_key], "allowed": ["k1", "k2"], "denied": ["k3"],
                "refund": AGENTS, "delegation_secret": SECRET, "event_loop": "asyncio",
                "http_protocol": "h11", "db_pool": [1, 1]}  # fmt: skip
        return perf.ServerProcess(None, info)

    async def run_window(
        targets: Sequence[perf.Target], workload: str, connections: int, seconds: float, status: int | None
    ) -> perf.Window:
        port = targets[0].port
        seen.append((port, workload, connections, status))
        slower = 2.0 if len(seen) > 6 else 1.0  # the machine halves its speed between the repetitions
        return _window(workload, status or 200, [speed[port] * slower] * 4, expected=status)

    monkeypatch.setattr("honeybee_eval.world.reset_database", lambda: None)
    monkeypatch.setattr(perf, "start_server", start)
    monkeypatch.setattr(perf, "stop_server", lambda s: stopped.append(s.port))
    monkeypatch.setattr(perf, "run_window", run_window)
    steps = (Step("allowed", 4, 1.0), Step("refund", 1, 1.0))
    result = await perf_configurations.run(
        configurations=["m9", "strict"], steps=steps, repetitions=2, scaling=False,
        usd_per_vcpu_hour=0.04, work_dir=tmp_path, progress=lambda _: None,
    )  # fmt: skip

    assert stopped == [1001, 1002]
    measured = seen[2:]  # after one warm-up each
    assert [port for port, *_ in measured[::2]] == [1001, 1002, 1001, 1002]
    for one, other in zip(measured[::2], measured[1::2], strict=True):
        assert {one[0], other[0]} == {1001, 1002} and one[1:3] == other[1:3]  # the same step, back to back
    assert {(port, status) for port, workload, _, status in measured if workload == "refund"} == {
        (1001, None), (1002, 202),
    }  # fmt: skip
    strict = result["configurations"]["strict"]["steps"]
    assert strict["allowed@4"]["change_percent"]["latency_ms_p50"]["per_repetition"] == [20.0, 20.0]
    assert result["configurations"]["m9"]["steps"]["allowed@4"]["change_percent"] is None
    assert strict["refund@1"]["summary"]["all_as_expected"] is True
    assert result["reference"] == "m9" and result["scaling"] is None
