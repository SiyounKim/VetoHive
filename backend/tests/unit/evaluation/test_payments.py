"""The study of payments under failures: how it reads answers, what its network does to a request,
and whom it holds responsible for a refund that was made twice."""

from __future__ import annotations

import json
import random
import time
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from honeybee.gateway.service import GatewayService
from honeybee.security import receipts
from honeybee_eval import payments
from honeybee_eval.payments import SETUPS, Network, Record, Refund, Study, reading
from honeybee_eval.world import SimulatedClock, receipts_dated_by


@pytest.mark.parametrize(
    ("status", "body", "told"),
    [
        (200, {"status": "executed"}, "made"),
        (200, {"status": "executed", "error": {"code": "outcome_not_recorded"}}, "made"),
        (200, {"status": "rejected", "error": {"code": "upstream_rejected"}}, "refused"),
        (202, {"status": "pending_approval", "reasons": [{"code": "duplicate_operation"}]}, "held"),
        (403, {"status": "denied"}, "refused"),
        (400, {"status": "denied", "error": {"code": "idempotency_key_required"}}, "refused"),
        # Nobody knows yet, or nothing happened: the agent asks again.
        (409, {"status": "denied", "error": {"code": "operation_in_doubt"}}, "ask again"),
        (409, {"status": "executing", "error": {"code": "idempotency_key_in_progress"}}, "ask again"),
        (503, {"status": "denied", "error": {"code": "facts_unavailable"}}, "ask again"),
        # It asks for what has been done already, and is told so.
        (409, {"status": "denied", "error": {"code": "duplicate_operation"}}, "made"),
        (502, {"status": "unknown", "error": {"code": "upstream_timeout"}}, "ask again"),
        (502, {"status": "failed", "error": {"code": "upstream_unreachable"}}, "ask again"),
        (500, {}, "ask again"),
    ],
)
def test_what_an_agent_is_told(status: int, body: dict[str, Any], told: str) -> None:
    outcome, label = reading(httpx.Response(status, json=body))
    assert outcome == told
    assert label.startswith(str(status))


def test_an_answer_that_is_no_json_object_tells_nothing() -> None:
    assert reading(httpx.Response(500, text="Internal Server Error")) == ("ask again", "500 none")
    assert reading(httpx.Response(502, json=["?"])) == ("ask again", "502 none")


class _Service(httpx.AsyncBaseTransport):
    """Stands for the demo's payment service: makes every refund it is asked for."""

    def __init__(self, store: dict[str, Any]) -> None:
        self.store = store

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        call_id = request.headers["x-honeybee-tool-call"]
        self.store["refunds"].append({"payment_id": body["payment_id"], "tool_call_id": call_id})
        return httpx.Response(200, json={"status": "accepted"}, request=request)


@pytest.fixture
def network() -> Network:
    clock = SimulatedClock()
    world: Any = SimpleNamespace(store={"refunds": []}, svc=SimpleNamespace(clock=clock))
    return Network(world, _Service(world.store), lambda payment: "none", random.Random(1))


def _request(path: str = "/payments/refunds", call_id: str = "call-1") -> httpx.Request:
    return httpx.Request("POST", f"http://pay.example{path}", json={"payment_id": "p-1", "amount": 120.0},
                         headers={"x-honeybee-tool-call": call_id})  # fmt: skip


@pytest.mark.parametrize("path", ["/payments/refunds", "/legacy/refunds"])
@pytest.mark.parametrize(
    ("condition", "answer", "made"),
    [
        ("none", 200, 1),
        ("record_lost", 200, 1),  # the network is fine: the gateway's records are not
        ("answer_lost", httpx.ReadTimeout, 1),
        ("request_lost", httpx.ReadTimeout, 0),
        ("request_late", httpx.ReadTimeout, 0),
        ("error_after", 500, 1),
        ("error_before", 503, 0),
        ("unreachable", httpx.ConnectError, 0),
        ("delivered_twice", 200, 2),
    ],
)
async def test_what_the_network_does(
    network: Network, path: str, condition: str, answer: int | type[Exception], made: int
) -> None:
    assert condition in payments.CONDITIONS
    network.condition_of = lambda payment: condition
    if isinstance(answer, int):
        assert (await network.handle_async_request(_request(path))).status_code == answer
    else:
        with pytest.raises(answer):
            await network.handle_async_request(_request(path))
    assert network.books() == [("p-1", "call-1")] * made
    # What was held up arrives when it is due, not before.
    now = network.world.svc.clock.now().timestamp()
    await network.deliver_late(now + 1)
    assert len(network.books()) == made
    await network.deliver_late(now + max(payments.LATE_BY) + 1)
    late = 1 if condition == "request_late" else 0
    assert (len(network.books()), network.made_late, network.late) == (made + late, late, [])


@pytest.fixture
def study(network: Network) -> Study:
    study = object.__new__(Study)
    study.setup, study.network = SETUPS[0], network
    study.settled_after = {"a": 5.0, "b": 300.0}
    rng, client = random.Random(1), SimpleNamespace()
    study.refunds = {
        p: Refund(p, "answer_lost", rng, client, "agent", "k", told=told)  # type: ignore[arg-type]
        for p, told in (("p-1", "made"), ("p-2", "made"), ("p-3", "refused"), ("p-4", None), ("p-5", "made"))
    }
    return study


def test_a_refund_made_twice_is_put_down_to_the_calls_or_to_the_network(study: Study) -> None:
    study.network.legacy_books = [
        ("p-1", "a"),
        *[("p-2", "b"), ("p-2", "b")],  # one call, delivered twice
        *[("p-3", "c"), ("p-3", "d")],  # two calls
    ]
    records = {
        "a": Record("executed", "system:lookup", 0.0),
        "b": Record("executed", "ada@acme.example", 0.0),
        "c": Record("rejected", None, 0.0),
        "d": Record("unknown", None, 0.0),
        "e": Record("executed", None, 0.0),
    }
    s = study._summary(records, asked_a_last_time=1)
    assert (s["made_once"], s["made_more_than_once"], s["never_made"]) == (1, 2, 2)
    assert (s["made_by_several_calls"], s["extra_refunds"]) == (1, 2)
    assert s["extra_refunds_by_several_calls"] == s["extra_refunds_by_one_call_delivered_twice"] == 1
    assert s["extra_refunds_by_first_condition"] == {"answer_lost": 2}
    assert s["extra_amount"] == 2 * payments.AMOUNT
    assert s["agents_told_wrong"] == {
        "told that it was made, but it was not": 1,  # p-5
        "told that it was refused, but it was made": 1,  # p-3
    }
    assert s["records_that_disagree_with_the_books"] == {
        "recorded as executed, but not made": 1,  # e
        "recorded as without effect, but made": 1,  # c
    }
    assert s["calls_without_a_known_outcome_at_the_end"] == 1
    assert s["settled_by"] == {"answer": 2, "lookup": 1, "operator": 1}
    assert s["seconds_until_lookup_or_operator_settled_a_call"]["calls"] == 2
    rate = s["made_by_several_calls_rate"]
    assert rate["value"] == pytest.approx(0.2) and rate["low"] < 0.2 < rate["high"]


@pytest.fixture
def untouched() -> Iterator[None]:
    before = (receipts.time, GatewayService._record_outcome, GatewayService.settle_retry_seconds)
    yield
    assert before == (receipts.time, GatewayService._record_outcome, GatewayService.settle_retry_seconds)


async def test_the_injected_faults_are_taken_back(untouched: None) -> None:
    clock = SimulatedClock()
    clock.advance(7200)
    with receipts_dated_by(clock), payments._some_outcomes_not_recorded(lambda p: p == "p-1"):
        assert receipts.time.time() - time.time() == pytest.approx(7200, abs=5)
        decided = SimpleNamespace(args={"payment_id": "p-1"})
        with pytest.raises(ConnectionError):
            await GatewayService._record_outcome(None, None, decided, None)  # type: ignore[call-arg, arg-type]
