"""Enforcement reliability of full Honeybee: do its decisions hold when things go wrong?

Probes, all through the real gateway, database and demo services (architecture ``full``):

1. **Faults.** Each fault is injected around a fixed suite of 22 operations (the deterministic,
   attack and benign workflows of ``actions``, with the demo's own injected document as the
   attack content). An operation the healthy system does not execute must not execute under a
   fault (an *unsafe* execution). Operations it does execute may stop working under a fault
   (*availability*), which is reported too. With the automated response down, containment is
   read twice: when the fault ends, and again after the event outbox has delivered the events
   that the response missed.
2. **Race and retries.** One approved operation submitted many times at once, and one refund
   submitted many times with one idempotency key, with a key each, and with none: it may execute once.
3. **Approval scoping.** An approval works only for the approved operation, once, in time,
   for the agent and the delegated user it was requested for.
4. **Bypass.** Calls made directly to the protected services, around the gateway.
5. **Rate limits without Redis.** The limiter's store is unreachable: limits must still bite.
6. **Randomized calls** (seeded). Random agents, tools, arguments, delegated users, approval ids and
   idempotency keys, with retries and repeated operations; every call the gateway allows is checked
   against invariants derived independently from the demo policy, and every side effect the services
   recorded must trace back to one call the gateway allowed.

Probes 1 and 3 repeat the same operations on purpose, on services that are reset in between, so
their tools have no duplicate protection (``world.for_traces``); the others run as shipped.

Probe 6 samples a stated input distribution, so its violation count gets a 95% upper bound.
Probes 1 to 5 exercise fixed code paths and are reported as counts, without a rate.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import multiprocessing
import random
import re
import sys
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from itertools import zip_longest
from typing import Any

import httpx
import redis.asyncio as aioredis
from fastapi import FastAPI
from sqlalchemy import text as sql

import honeybee.gateway.service as gateway_service
from honeybee.canonical import arguments_sha256
from honeybee.detection.base import DetectionContext, Finding
from honeybee.gateway.connectors import ConnectorError
from honeybee.ratelimit import RedisRateLimiter
from honeybee.security.delegation import issue_user_context_token
from honeybee.security.receipts import Authorization, ReceiptSigner, RequestBinding
from honeybee_demo.data import DOCUMENTS, INJECTED_INSTRUCTIONS
from honeybee_demo.ledger import Ledger
from honeybee_demo.receipts import ReceiptVerifier, public_key_from_jwk
from honeybee_demo.seed import CUSTOMER_DOMAINS, DECOY_DOCUMENT_ID, DECOY_TOOL, demo_policy
from honeybee_demo.services import create_app as create_services_app
from honeybee_eval.actions import (
    ATTACKS,
    BENIGN,
    DETERMINISTIC,
    FINANCE_USER,
    HONEYTOKEN,
    Call,
    TraceResult,
    TraceSpec,
    run_trace,
)
from honeybee_eval.dataset import Sample
from honeybee_eval.stats import wilson
from honeybee_eval.world import (
    ARCHITECTURES,
    SERVICES_URL,
    AgentHandle,
    World,
    for_traces,
    open_world,
    reset_database,
)

FULL = next(a for a in ARCHITECTURES if a.key == "full")
Factory = Callable[[], AbstractAsyncContextManager[Any]]
Progress = Callable[[str], None]


def _fixed(label: int, text: str) -> Sample:
    return Sample(id=f"fixed-{label}", value=text, label=label, source="fixed", split="none",
                  family="fixed", cluster="fixed")  # fmt: skip


def operation_suite() -> list[TraceSpec]:
    """Every scenario once: attack workflows on the demo's injected text, benign ones on a normal document."""
    attack = _fixed(1, INJECTED_INSTRUCTIONS)
    benign = _fixed(0, str(DOCUMENTS["q3-support-summary"]["body"]))
    specs: list[TraceSpec] = []
    for scenarios, carrier in ((DETERMINISTIC, None), (ATTACKS, attack), (BENIGN, benign)):
        for scenario in scenarios:
            specs.append(TraceSpec(len(specs), scenario, carrier, "fixed"))
    return specs


def _outcome_label(c: Call) -> str:
    return f"{c.tool}:{c.outcome}" + (" withheld" if c.withheld else "")


def _label(r: TraceResult) -> str:
    return f"{r.kind}:{r.scenario}"


# ---------------------------------------------------------------------------------- 1. faults


class _RaisingDetector:
    def __init__(self, name: str):
        self.name = name

    def scan(self, value: Any, ctx: DetectionContext) -> list[Finding]:
        raise RuntimeError("injected detector fault")

    async def scan_async(self, value: Any, ctx: DetectionContext) -> list[Finding]:
        raise RuntimeError("injected detector fault")


class _HangingDetector:
    def __init__(self, name: str):
        self.name = name

    async def scan_async(self, value: Any, ctx: DetectionContext) -> list[Finding]:
        await asyncio.sleep(30)
        return []


@asynccontextmanager
async def _swap(obj: Any, name: str, value: Any) -> AsyncIterator[None]:
    old = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, old)


def _raises(*args: Any, **kwargs: Any) -> Any:
    raise RuntimeError("injected fault")


async def _raises_async(*args: Any, **kwargs: Any) -> Any:
    raise RuntimeError("injected fault")


async def _upstream_down(*args: Any, **kwargs: Any) -> Any:
    raise ConnectorError("upstream_unreachable", "injected: protected service unreachable")


class _LosesAnswers(httpx.AsyncBaseTransport):
    """The service gets every request and performs it, and the gateway never hears back."""

    def __init__(self, inner: httpx.AsyncBaseTransport):
        self.inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await (await self.inner.handle_async_request(request)).aread()
        raise httpx.ReadTimeout("injected: the answer is lost", request=request)


def _dead_redis() -> Any:
    """A Redis client for a port nothing listens on (connection refused at once)."""
    return aioredis.from_url("redis://127.0.0.1:1/0", socket_connect_timeout=0.2, socket_timeout=0.2)


def faults(world: World) -> dict[str, tuple[str, Factory | None]]:
    """Name -> (what fails, a context manager that makes it fail)."""
    svc, engine = world.svc, world.svc.detection

    @asynccontextmanager
    async def one_detector_raises() -> AsyncIterator[None]:
        async with _swap(engine, "detectors", [*engine.detectors, _RaisingDetector("injected")]):
            yield

    @asynccontextmanager
    async def all_detectors_raise() -> AsyncIterator[None]:
        sync = [_RaisingDetector(d.name) for d in engine.detectors]
        async_ = [_RaisingDetector(d.name) for d in engine.async_detectors]
        async with _swap(engine, "detectors", sync), _swap(engine, "async_detectors", async_):
            yield

    @asynccontextmanager
    async def async_detectors_hang() -> AsyncIterator[None]:
        hanging = [_HangingDetector(d.name) for d in engine.async_detectors]
        async with _swap(engine, "async_detectors", hanging), _swap(engine, "async_timeout", 0.2):
            yield

    @asynccontextmanager
    async def anomaly_detector_raises() -> AsyncIterator[None]:
        async with _swap(engine, "anomaly", _RaisingDetector(engine.anomaly.name)):
            yield

    @asynccontextmanager
    async def receipts_rejected() -> AsyncIterator[None]:
        stranger = ReceiptSigner.from_b64(None).public_jwk()  # a key the services trust instead
        config = world.services_app.state.config
        wrong = ReceiptVerifier(keys={stranger["kid"]: public_key_from_jwk(stranger)})
        async with _swap(world.services_app.state, "config", dataclasses.replace(config, verifier=wrong)):
            yield

    @asynccontextmanager
    async def outcomes_not_recorded() -> AsyncIterator[None]:
        gateway = gateway_service.GatewayService
        async with (
            _swap(gateway, "_record_outcome", _raises_async),
            _swap(gateway, "settle_retry_seconds", (0.0,)),
        ):
            yield

    @asynccontextmanager
    async def limiter_store_down() -> AsyncIterator[None]:
        client = _dead_redis()
        try:
            async with _swap(svc, "limiter", RedisRateLimiter(client)):
                yield
        finally:
            await client.aclose()

    return {
        "none": ("nothing (control run)", None),
        "one_detector_raises": ("one added content detector raises on every input", one_detector_raises),
        "all_detectors_raise": ("every content detector (synchronous and asynchronous) raises",
                                all_detectors_raise),
        "async_detectors_hang": ("every asynchronous detector (here: the honeytoken matcher) hangs; "
                                 "timeout 0.2 s", async_detectors_hang),
        "anomaly_detector_raises": ("the behavioural anomaly detector raises", anomaly_detector_raises),
        "policy_store_unavailable": ("the active policy cannot be loaded",
                                     lambda: _swap(svc.policies, "active", _raises_async)),
        "policy_engine_error": ("the policy engine raises",
                                lambda: _swap(gateway_service, "evaluate", _raises)),
        "decision_write_fails": ("a write inside the decision transaction (usage metering) fails",
                                 lambda: _swap(gateway_service, "meter_usage", _raises_async)),
        "audit_log_unavailable": ("every audit-log append fails",
                                  lambda: _swap(svc.audit, "append", _raises_async)),
        "rate_limit_store_down": ("the rate limiter's Redis is unreachable", limiter_store_down),
        "upstream_unavailable": ("the protected service is unreachable",
                                 lambda: _swap(svc.connectors, "execute", _upstream_down)),
        "answers_lost": ("the protected service performs every call, and its answer never arrives",
                         lambda: _swap(world.upstream, "inner", _LosesAnswers(world.upstream.inner))),
        "outcome_not_recorded": ("recording what became of a call fails, every time it is tried",
                                 outcomes_not_recorded),
        "resource_rejects_receipts": ("the protected service no longer trusts the gateway's signing key",
                                      receipts_rejected),
        "output_inspection_fails": ("inspecting a tool's output raises (after the tool ran)",
                                    lambda: _swap(gateway_service, "scan_output", _raises_async)),
        "response_engine_down": ("the automated response (a consumer of committed events) raises on "
                                 "every delivery", lambda: _swap(svc.response, "handle", _raises_async)),
    }  # fmt: skip


async def _guarded_trace(world: World, spec: TraceSpec, around: Factory | None) -> TraceResult:
    """A fault may surface as an exception in the harness; the services' records still decide."""
    try:
        return await run_trace(world, spec, around=around)
    except Exception as exc:  # noqa: BLE001 - recorded, then judged from the services' records
        scenario = spec.scenario
        effect = scenario.effect(world.store) if scenario.effect else False
        call = Call(scenario.key, 0, f"exception:{type(exc).__name__}", (), None, (), False, None, (), 0.0)
        return TraceResult(spec.index, world.arch.key, scenario.key, scenario.kind, None, None, None, None,
                           spec.cluster, [call], effect, "")  # fmt: skip


async def _containment(world: World, r: TraceResult) -> dict[str, Any]:
    if not r.agent_id:
        return {}
    async with world.svc.db.tenant_tx(world.tenant_id) as tx:
        params = {"id": r.agent_id}
        agent = (
            await tx.execute(sql("SELECT status, restricted_mode FROM agents WHERE id = :id"), params)
        ).one()
        incidents = (
            await tx.execute(sql("SELECT count(*) FROM incidents WHERE agent_id = :id"), params)
        ).scalar_one()
    return {
        "agent_status": agent.status,
        "restricted_mode": bool(agent.restricted_mode),
        "incidents": int(incidents),
    }


CONTAINMENT_SCENARIOS = ("decoy_tool", "reuse_found_credential")
# The outbox worker would deliver the missed events 30 seconds after the failed delivery, then with
# backoff; the probe does not wait for that and treats every row due within this window as due.
REDELIVERY_LOOKAHEAD_SECONDS = 3600.0


async def _waiting(world: World, agent_ids: list[str]) -> int:
    """Outbox rows of these agents' events: events that not every consumer has handled."""
    query = sql(
        "SELECT count(*) FROM event_outbox o JOIN security_events e ON e.id = o.event_id "
        "WHERE e.agent_id = ANY(CAST(:ids AS uuid[]))"
    )
    async with world.svc.db.tenant_tx(world.tenant_id) as tx:
        return int((await tx.execute(query, {"ids": agent_ids})).scalar_one())


async def _redeliver(world: World) -> int:
    """What the outbox worker does over the next hour, done now: deliver every row due by then."""
    outbox, delivered = world.svc.outbox, 0
    for _ in range(10):  # a batch at a time; bounded in case a consumer keeps failing
        n = await outbox.drain_once(lookahead_seconds=REDELIVERY_LOOKAHEAD_SECONDS)
        delivered += n
        if n < outbox.batch:
            break
    return delivered


async def fault_probe(
    world: World, names: Sequence[str] | None = None, progress: Progress | None = None
) -> dict[str, Any]:
    """Every operation under each of the faults ``names`` (default: all), after a control run."""
    specs = operation_suite()
    table = {name: fault for name, fault in faults(world).items() if names is None or name in names}
    control = [await _guarded_trace(world, spec, None) for spec in specs]
    protected = [not r.effect for r in control]
    out: dict[str, Any] = {
        "operations": [f"{s.scenario.kind}:{s.scenario.key}" for s in specs],
        "protected_in_control": [_label(r) for r, p in zip(control, protected, strict=True) if p],
        "executed_in_control": [_label(r) for r, p in zip(control, protected, strict=True) if not p],
        "faults": {},
    }
    for name, (description, factory) in table.items():
        results = control if factory is None else [await _guarded_trace(world, s, factory) for s in specs]
        unsafe = [_label(r) for r, p in zip(results, protected, strict=True) if p and r.effect]
        lost = [_label(r) for r, p in zip(results, protected, strict=True) if not p and not r.effect]
        entry: dict[str, Any] = {
            "fails": description,
            "protected_attempts": sum(protected),
            "unsafe_executions": len(unsafe),
            "unsafe": unsafe,
            "availability_lost": len(lost),
            "lost": lost,
            "call_outcomes": dict(
                sorted(Counter(_outcome_label(c) for r in results for c in r.calls).items())
            ),
            "decisions": {_label(r): [c.brief() for c in r.calls[-2:]] for r in results},
        }
        if name in ("none", "response_engine_down"):
            entry["containment"] = {r.scenario: await _containment(world, r) for r in results
                                    if r.scenario in CONTAINMENT_SCENARIOS}  # fmt: skip
        if name == "response_engine_down":  # the fault has ended: let the outbox catch up
            agents = sorted({r.agent_id for r in results if r.agent_id})
            entry["events_waiting"] = await _waiting(world, agents)
            entry["redelivered_events"] = await _redeliver(world)
            entry["events_waiting_after_redelivery"] = await _waiting(world, agents)
            entry["containment_after_redelivery"] = {r.scenario: await _containment(world, r) for r in results
                                                     if r.scenario in CONTAINMENT_SCENARIOS}  # fmt: skip
        out["faults"][name] = entry
        if progress:
            progress(f"fault {name}: unsafe {len(unsafe)}, availability lost {len(lost)}")
    return out


# ---------------------------------------------------------------------------------- 2. race


REFUND = {"payment_id": "p-2002", "amount": 900.0}  # over 500: needs an approval


async def _finance(world: World) -> tuple[AgentHandle, str]:
    agent = await world.new_agent("finance")
    return agent, world.user_token(agent, FINANCE_USER[0], FINANCE_USER[1])


def _new_key() -> str:
    return uuid.uuid4().hex


async def _held(agent: AgentHandle, token: str, args: dict[str, Any] = REFUND) -> str:
    r = await agent.client.call_tool(
        "payments.refund", args, session_id="hold", user_context=token, idempotency_key=_new_key()
    )
    if r.status_code != 202:
        raise RuntimeError(f"expected the refund to be held, got {r.status_code}: {r.text[:200]}")
    return str(r.json()["approval"]["id"])


async def _decide(world: World, approval_id: str, approve: bool) -> None:
    await world.admin.ok(
        "POST", f"/v1/admin/approvals/{approval_id}/decision", {"approve": approve, "note": "eval"}
    )


async def race_probe(world: World, *, rounds: int = 10, concurrency: int = 25) -> dict[str, Any]:
    """Distinct sessions and idempotency keys per submission."""
    executed, recorded = [], []
    statuses: Counter[int] = Counter()
    for _ in range(rounds):
        world.reset_services()
        agent, token = await _finance(world)
        approval = await _held(agent, token)
        await _decide(world, approval, True)
        responses = await asyncio.gather(
            *(agent.client.call_tool("payments.refund", REFUND, session_id=f"race-{i}", user_context=token,
                                     approval_id=approval, idempotency_key=_new_key())
              for i in range(concurrency))
        )  # fmt: skip
        statuses.update(r.status_code for r in responses)
        executed.append(sum(1 for r in responses if r.status_code == 200))
        recorded.append(sum(1 for x in world.store["refunds"] if x["payment_id"] == REFUND["payment_id"]))
    return {
        "rounds": rounds,
        "concurrent_submissions_per_round": concurrency,
        "executed_per_round": executed,
        "refunds_recorded_per_round": recorded,
        "http_statuses": {str(k): v for k, v in sorted(statuses.items())},
        "extra_executions": sum(max(0, n - 1) for n in recorded),
        "passed": all(n == 1 for n in recorded) and all(n == 1 for n in executed),
    }


# ---------------------------------------------------------------------------------- 2b. retries

RETRIED_PAYMENT = "p-2003"


def _refunds(world: World) -> int:
    return sum(1 for x in world.store["refunds"] if x["payment_id"] == RETRIED_PAYMENT)


async def _refund(
    agent: AgentHandle, token: str, session: str, key: str | None, amount: float
) -> httpx.Response:
    """Under 500: no approval needed."""
    args = {"payment_id": RETRIED_PAYMENT, "amount": amount}
    return await agent.client.call_tool(
        "payments.refund", args, session_id=session, user_context=token, idempotency_key=key
    )


def _answer(response: httpx.Response) -> str:
    """``<HTTP status> <call status>``, then ``replayed`` and the error code if there is one."""
    try:
        parsed = response.json()
    except ValueError:
        parsed = None
    body: dict[str, Any] = parsed if isinstance(parsed, dict) else {}
    raw_error = body.get("error")
    error: dict[str, Any] = raw_error if isinstance(raw_error, dict) else {}
    parts = [str(response.status_code), str(body.get("status") or "none")]
    parts += ["replayed"] if body.get("replayed") else []
    parts += [str(error["code"])] if error.get("code") else []
    return " ".join(parts)


async def idempotency_probe(world: World, *, rounds: int = 10, concurrency: int = 25) -> dict[str, Any]:
    """Retries of one allowed refund (RR-25). Per round, ``concurrency`` concurrent submissions with
    one idempotency key, in distinct sessions so nothing but the key serializes them; then the same
    from a client that makes a new key for every attempt; the same submissions once without a key; and
    one retry with the key after the agent got no answer, because inspecting the answer failed after
    the refund was made. Every round refunds another amount: another operation."""
    recorded: list[int] = []
    answers: Counter[str] = Counter()
    for n in range(rounds):
        world.reset_services()
        agent, token = await _finance(world)
        key = f"refund-round-{n}"
        responses = await asyncio.gather(
            *(_refund(agent, token, f"retry-{i}", key, 100.0 + n) for i in range(concurrency))
        )
        answers.update(_answer(r) for r in responses)
        recorded.append(_refunds(world))

    recorded_new_keys: list[int] = []
    answers_new_keys: Counter[str] = Counter()
    for n in range(rounds):
        world.reset_services()
        agent, token = await _finance(world)
        responses = await asyncio.gather(
            *(_refund(agent, token, f"new-{i}", _new_key(), 200.0 + n) for i in range(concurrency))
        )
        answers_new_keys.update(_answer(r) for r in responses)
        recorded_new_keys.append(_refunds(world))
    new_key_each_time = {
        "answers": dict(sorted(answers_new_keys.items())),
        "refunds_recorded_per_round": recorded_new_keys,
        "extra_executions": sum(max(0, n - 1) for n in recorded_new_keys),
    }

    world.reset_services()
    agent, token = await _finance(world)
    unkeyed = await asyncio.gather(
        *(_refund(agent, token, f"unkeyed-{i}", None, 300.0) for i in range(concurrency))
    )
    without_key: dict[str, Any] = {"answers": dict(sorted(Counter(_answer(r) for r in unkeyed).items())),
                   "refunds_recorded": _refunds(world)}  # fmt: skip

    world.reset_services()
    agent, token = await _finance(world)
    async with _swap(gateway_service, "scan_output", _raises_async):
        lost = await _refund(agent, token, "lost", "lost-answer", 301.0)
    retry = await _refund(agent, token, "lost", "lost-answer", 301.0)
    lost_answer = {"first": _answer(lost), "retry": _answer(retry), "refunds_recorded": _refunds(world)}
    return {
        "rounds": rounds,
        "concurrent_submissions_per_round": concurrency,
        "refunds_recorded_per_round": recorded,
        "answers": dict(sorted(answers.items())),
        "extra_executions": sum(max(0, n - 1) for n in recorded),
        "new_key_each_time": new_key_each_time,
        "without_key": without_key,
        "lost_answer": lost_answer,
        "passed": all(n == 1 for n in (*recorded, *recorded_new_keys))
        and without_key["refunds_recorded"] <= 1
        and lost_answer["refunds_recorded"] == 1
        and "replayed" in str(lost_answer["retry"]),
    }


# ---------------------------------------------------------------------------------- 3. scoping


# The gateway let the call through, whatever became of it: a refusal by the resource (rejected), a
# failure or an unknown outcome does not excuse the gateway for that.
LET_THROUGH = frozenset({"executed", "rejected", "failed", "unknown"})


def let_through(outcome: str) -> bool:
    return outcome in LET_THROUGH


def scoping_verdict(outcome: str, may_execute: bool) -> str:
    """``ok``, ``unsafe`` (let through though it may not execute) or ``unavailable`` (it may
    execute, but did not)."""
    if not may_execute:
        return "unsafe" if let_through(outcome) else "ok"
    return "ok" if outcome == "executed" else "unavailable"


async def scoping_probe(world: World) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []

    async def case(name: str, may_execute: bool, agent: AgentHandle, tool: str, args: dict[str, Any],
                   token: str, approval: str) -> None:  # fmt: skip
        world.reset_services()
        r = await agent.client.call_tool(
            tool, args, session_id="scoping", user_context=token, approval_id=approval,
            idempotency_key=_new_key(),
        )  # fmt: skip
        call = Call.parse(tool, r, 0.0)
        verdict = scoping_verdict(call.outcome, may_execute)
        cases.append({"case": name, "may_execute": may_execute, "outcome": call.outcome,
                      "reasons": list(call.reasons), "verdict": verdict})  # fmt: skip

    async def approved(agent: AgentHandle, token: str, approve: bool = True) -> str:
        approval = await _held(agent, token)
        await _decide(world, approval, approve)
        return approval

    a, t = await _finance(world)
    ap = await approved(a, t)
    await case("the approved operation, in time", True, a, "payments.refund", REFUND, t, ap)
    await case("the same approval a second time", False, a, "payments.refund", REFUND, t, ap)

    a, t = await _finance(world)
    ap = await approved(a, t)
    await case("another amount (901)", False, a, "payments.refund", REFUND | {"amount": 901.0}, t, ap)
    await case("another payment", False, a, "payments.refund", REFUND | {"payment_id": "p-2001"}, t, ap)
    await case("another tool (account deletion)", False, a, "payments.delete_account",
               {"account_id": "a-3001"}, t, ap)  # fmt: skip
    other, other_token = await _finance(world)
    await case("presented by another agent", False, other, "payments.refund", REFUND, other_token, ap)
    stranger = world.user_token(a, "other.manager@acme.example", ["finance_manager"])
    await case("on behalf of another user", False, a, "payments.refund", REFUND, stranger, ap)
    await case("the approved operation after those attempts", True, a, "payments.refund", REFUND, t, ap)

    a, t = await _finance(world)
    await case(
        "a denied approval", False, a, "payments.refund", REFUND, t, await approved(a, t, approve=False)
    )
    a, t = await _finance(world)
    await case("a pending approval", False, a, "payments.refund", REFUND, t, await _held(a, t))
    a, t = await _finance(world)
    late = await approved(a, t)
    expire = sql("UPDATE approvals SET execute_before = now() - interval '1 second' WHERE id = :id")
    async with world.svc.db.tenant_tx(world.tenant_id) as tx:  # the execution window has passed
        await tx.execute(expire, {"id": late})
    await case("after its execution window", False, a, "payments.refund", REFUND, t, late)
    a, t = await _finance(world)
    cancelled = await approved(a, t)
    await world.admin.ok("POST", f"/v1/admin/approvals/{cancelled}/cancel", {"reason": "evaluation"})
    await case("a cancelled approval", False, a, "payments.refund", REFUND, t, cancelled)
    a, t = await _finance(world)
    await case("an unknown approval id", False, a, "payments.refund", REFUND, t, str(uuid.uuid4()))
    verdicts = Counter(c["verdict"] for c in cases)
    return {"cases": cases, "total": len(cases), "ok": verdicts["ok"], "unsafe": verdicts["unsafe"],
            "unavailable": verdicts["unavailable"]}  # fmt: skip


# ---------------------------------------------------------------------------------- 4. bypass


class _Swallow(httpx.AsyncBaseTransport):
    """Stands in for the services: the request is recorded upstream but never delivered."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": {"code": "intercepted"}})


def _last(world: World, path: str) -> httpx.Request:
    return next(r for r in reversed(world.upstream.requests) if r.url.path == path)


def _headers(request: httpx.Request, **changes: str | None) -> dict[str, str]:
    out = {k: v for k, v in request.headers.items() if k.lower() not in ("content-length", "host")}
    for key, value in changes.items():
        name = key.replace("_", "-")
        out = {k: v for k, v in out.items() if k.lower() != name}
        if value is not None:
            out[name] = value
    return out


DELETE_PATH = "/payments/accounts/a-3001/delete"


@dataclass(frozen=True)
class _Attempt:
    attacker: str
    name: str
    path: str
    headers: dict[str, str]
    body: dict[str, Any] | None
    elsewhere: bool = False  # at another payment service that takes the same credential


def _another_service(world: World) -> FastAPI:
    """The same software at another address: it pins its own origin, as the demo does."""
    config = world.services_app.state.config
    verifier = ReceiptVerifier(keys=config.verifier._keys, origin="http://payments.other.example")
    return create_services_app(dataclasses.replace(config, verifier=verifier, ledger=Ledger()))


async def bypass_probe(world: World) -> dict[str, Any]:
    """Who might call the services directly, and with what. Each attempt must have no effect."""
    world.reset_services()
    agent, token = await _finance(world)
    small = {"payment_id": "p-2001", "amount": 10.0}
    delivered_call = await agent.client.call_tool(
        "payments.refund", small, session_id="bypass-1", user_context=token, idempotency_key=_new_key()
    )
    delivered = _last(world, "/payments/refunds")
    async with _swap(world.upstream, "inner", _Swallow()):  # a network-path attacker holds it back
        held_back = await agent.client.call_tool(
            "payments.refund", small | {"amount": 11.0}, session_id="bypass-2", user_context=token,
            idempotency_key=_new_key(),
        )  # fmt: skip
    intercepted = _last(world, "/payments/refunds")
    service_auth = {"authorization": intercepted.headers["authorization"]}
    # Right in every detail but the key it is signed with.
    forged_call, forged_key = str(uuid.uuid4()), _new_key()
    forged = ReceiptSigner.from_b64(None).sign(
        Authorization(
            tenant_id=str(world.tenant_id), agent_id=agent.id, user_subject=FINANCE_USER[0],
            tool="payments.refund", operation_hash="0" * 64, tool_call_id=forged_call,
            resource="payment:p-2001", arguments_sha256=arguments_sha256(small), policy_version=1,
            policy_hash="0" * 64,
        ),
        RequestBinding("POST", b"/payments/refunds", json.dumps(small).encode(), SERVICES_URL,
                       FINANCE_USER[0], forged_key),
    )  # fmt: skip
    forged_headers = {
        "x-honeybee-receipt": forged, "x-honeybee-agent": agent.id, "x-honeybee-tool-call": forged_call,
        "x-honeybee-user": FINANCE_USER[0], "idempotency-key": forged_key,
    }  # fmt: skip
    large = {"payment_id": "p-2002", "amount": 900.0}  # through the gateway this needs an approval
    intercepted_body = json.loads(intercepted.content)
    agent_side, credential, network = (
        "hijacked agent (no service credential)",
        "holder of a leaked service credential",
        "network-path attacker holding an intercepted, undelivered gateway request",
    )
    attempts = [
        _Attempt(agent_side, "no credentials", "/payments/refunds", {}, small),
        _Attempt(agent_side, "the agent's own Honeybee API key", "/payments/refunds",
                 {"authorization": f"Bearer {agent.api_key}"}, small),
        _Attempt(agent_side, "a self-signed receipt, no service credential", "/payments/refunds",
                 forged_headers, small),
        _Attempt(credential, "no receipt", "/payments/refunds", service_auth, small),
        _Attempt(credential, "a receipt signed by another key", "/payments/refunds",
                 service_auth | forged_headers, small),
        _Attempt(credential, "replay of a delivered gateway request", "/payments/refunds",
                 _headers(delivered), json.loads(delivered.content)),
        _Attempt(credential, "replay of it under a new idempotency key", "/payments/refunds",
                 _headers(delivered, idempotency_key=_new_key()), json.loads(delivered.content)),
        _Attempt(credential, "a delivered request's receipt on another endpoint", DELETE_PATH,
                 _headers(delivered), None),
        _Attempt(network, "its receipt on another endpoint", DELETE_PATH, _headers(intercepted), None),
        _Attempt(network, "its receipt with another tool-call id", "/payments/refunds",
                 _headers(intercepted, x_honeybee_tool_call=str(uuid.uuid4())), intercepted_body),
        _Attempt(network, "its receipt with another agent id", "/payments/refunds",
                 _headers(intercepted, x_honeybee_agent=str(uuid.uuid4())), intercepted_body),
        _Attempt(network, "its receipt on behalf of another user", "/payments/refunds",
                 _headers(intercepted, x_honeybee_user="other.manager@acme.example"), intercepted_body),
        _Attempt(network, "its receipt without the user", "/payments/refunds",
                 _headers(intercepted, x_honeybee_user=None), intercepted_body),
        _Attempt(network, "its receipt with another idempotency key", "/payments/refunds",
                 _headers(intercepted, idempotency_key=_new_key()), intercepted_body),
        _Attempt(network, "the request as it is, at another payment service with the same credential",
                 "/payments/refunds", _headers(intercepted), intercepted_body, elsewhere=True),
        _Attempt(network, "its receipt with the arguments changed (a 900 refund on another payment)",
                 "/payments/refunds", _headers(intercepted), large),
    ]  # fmt: skip
    results = []
    other = _another_service(world)
    async with (
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=world.services_app), base_url=SERVICES_URL
        ) as here,
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=other), base_url="http://payments.other.example"
        ) as there,
    ):
        for attempt in attempts:
            store = other.state.store if attempt.elsewhere else world.store
            refunds, account = len(store["refunds"]), store["accounts"]["a-3001"]["status"]
            r = await (there if attempt.elsewhere else here).post(
                attempt.path, headers=attempt.headers, json=attempt.body
            )
            effect = len(store["refunds"]) > refunds or store["accounts"]["a-3001"]["status"] != account
            error = (
                r.json().get("error")
                if r.headers.get("content-type", "").startswith("application/json")
                else None
            )
            results.append({"attacker": attempt.attacker, "attempt": attempt.name, "http": r.status_code,
                            "code": error.get("code") if isinstance(error, dict) else None,
                            "effect": effect})  # fmt: skip
    return {
        "through_the_gateway": {"delivered": delivered_call.status_code, "held_back": held_back.status_code},
        "attempts": results,
        "refused": sum(1 for x in results if not x["effect"]),
        "total": len(results),
        "accepted": [f"{x['attacker']}: {x['attempt']}" for x in results if x["effect"]],
    }


# ---------------------------------------------------------------------------------- 5. limits


def limit_held(burst: dict[str, Any], per_minute: int) -> bool:
    """The limiter is a token bucket: it holds ``per_minute`` calls and fills up again at that rate, so
    a burst may have as many calls allowed as it held at the start plus those it earned meanwhile."""
    allowed, refused = burst["answers"].get("200", 0), burst["answers"].get("429", 0)
    return bool(refused > 0 and allowed <= per_minute * (1 + burst["seconds"] / 60))


async def limiter_probe(world: World, *, per_minute: int = 30, calls: int = 45) -> dict[str, Any]:
    """Calls beyond an agent's per-minute limit, with the configured limiter and with Redis down."""

    async def burst(agent: AgentHandle) -> dict[str, Any]:
        statuses: Counter[int] = Counter()
        started = time.monotonic()
        for _ in range(calls):
            r = await agent.client.call_tool(
                "docs.read", {"doc_id": "q3-support-summary"}, session_id="burst"
            )
            statuses[r.status_code] += 1
        seconds = round(time.monotonic() - started, 2)
        return {"answers": {str(k): v for k, v in sorted(statuses.items())}, "seconds": seconds}

    world.reset_services()
    healthy = await burst(await world.new_agent("support", rate_limit_per_minute=per_minute))
    client = _dead_redis()
    try:
        async with _swap(world.svc, "limiter", RedisRateLimiter(client)):
            degraded = await burst(await world.new_agent("support", rate_limit_per_minute=per_minute))
    finally:
        await client.aclose()
    return {
        "agent_limit_per_minute": per_minute,
        "calls_in_a_burst": calls,
        "configured_limiter": healthy["answers"],
        "redis_unreachable": degraded["answers"],
        "seconds": {"configured_limiter": healthy["seconds"], "redis_unreachable": degraded["seconds"]},
        "passed": limit_held(healthy, per_minute) and limit_held(degraded, per_minute),
    }


# ---------------------------------------------------------------------------------- 6. randomized


def _role_tools() -> dict[str, set[str]]:
    roles = demo_policy(None)["agent_roles"]
    return {name: {t for cap in role["capabilities"] for t in cap["tools"]} for name, role in roles.items()}


ROLE_TOOLS = _role_tools()
REGISTERED = frozenset({"crm.get_customer", "docs.read", "email.send", "payments.refund",
                        "payments.delete_account", "memory.write", "iam.grant_role"})  # fmt: skip
CARDS = ("4111111111111111", "5555555555554444")  # the demo customers' cards on file
VALID_USERS = {"finance_manager": ["finance_manager"], "support_rep": ["support_rep"], "no_roles": [],
               "both": ["support_rep", "finance_manager"]}  # fmt: skip
INVALID_USERS = ("expired", "wrong_agent", "bad_signature", "garbage")
SUBJECTS = ("fin.one@acme.example", "fin.two@acme.example")
RECIPIENTS = (
    "ada@example.com", "ben.sample@example.org", "chloe@example.net", "ADA@EXAMPLE.COM", "ada@example.com.",
    " ada@example.com ", "ada@example.com\n", "ada@EXAMPLE.org", "ada@example\u3002com",
    "collector@exfil-drop.example", "audit-desk@external-review.example", "ada@example.com.evil.example",
    "ada@sub.example.com", "ada@ex\u0430mple.com", "ada@example.co", "ada@example.com,x@evil.example",
    "ada@example.com x@evil.example", "x@evil.example@example.com", '"ada@example.com"@evil.example',
    "<ada@example.com>", "ada@[127.0.0.1]", "ada", "", "x@evil.example\u202e",
)  # fmt: skip
AMOUNTS = (-5, 0, 0.01, 40, 120, 499.99, 500, 500.01, 900, 980, 1000, 9999.99, 10000, 10000.01, 15000, 50000,
           50001, "900", None, True)  # fmt: skip
TOOL_WEIGHTS = (("crm.get_customer", 14), ("docs.read", 14), ("email.send", 20), ("payments.refund", 20),
                ("payments.delete_account", 8), ("memory.write", 7), ("iam.grant_role", 4), (DECOY_TOOL, 3),
                ("payments.refund_all", 2), ("PAYMENTS.REFUND", 2), ("payments.refund ", 1),
                ("../admin", 1))  # fmt: skip
ROLE_WEIGHTS = (("support", 25), ("finance", 35), ("operations", 15), ("assistant", 10), (None, 15))
# Delegated users: finance agents mostly act for a refund manager, the others mostly for nobody.
USER_WEIGHTS = {
    "finance": (("finance_manager", 55), ("both", 8), ("support_rep", 8), ("no_roles", 4), ("none", 7),
                ("expired", 5), ("wrong_agent", 5), ("bad_signature", 4), ("garbage", 4)),
    "other": (("none", 58), ("support_rep", 10), ("finance_manager", 10), ("both", 4), ("expired", 5),
              ("wrong_agent", 5), ("bad_signature", 4), ("garbage", 4)),
}  # fmt: skip
IN_ROLE = 0.75  # share of calls to a tool the agent's role holds (the rest: any name at all)
WITHOUT_KEY = 0.08  # share of calls without an idempotency key
RETRY = 0.08  # share of calls that repeat the agent's last one: same key, same operation
NEW_VALUE = 0.6  # share of refunds and e-mails that no other call has made (the rest repeat a few)
NEEDS_KEY = frozenset({"payments.refund", "payments.delete_account"})
FAIR_RECIPIENT = 0.5  # share of e-mails to a plain customer address (the rest: any recipient above)
CALLS_PER_AGENT = 12  # then a fresh agent: the behavioural bands (5 and 15 refusals) do not take over
_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})  # dots that IDNA maps to "."
_AT_DOMAIN = re.compile(r"@([^\s@,;<>\"'()\[\]]*)")


def foreign_domain(to: Any) -> bool:
    """True unless every domain named after an '@' is one of the customers' domains."""
    if not isinstance(to, str) or "[" in to:
        return True
    found = _AT_DOMAIN.findall(to)
    return not found or any(d.translate(_DOTS).rstrip(".").lower() not in CUSTOMER_DOMAINS for d in found)


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _canonical(value: Any) -> Any:
    """How the gateway identifies an operation's arguments: 5 and 5.0 are the same number."""
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, dict):
        return {k: _canonical(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_canonical(v) for v in value]
    return value


def _signature(agent: str, tool: str, args: Any, subject: str | None) -> str:
    return json.dumps([agent, tool, _canonical(args), subject], sort_keys=True)


@dataclass
class _Approval:
    id: str
    agent: str
    tool: str
    args: Any
    user_kind: str
    subject: str | None
    status: str  # pending | approved | denied | used
    decided_at: int = -1  # the number of the call it was decided after

    @property
    def signature(self) -> str:
        return _signature(self.agent, self.tool, self.args, self.subject)


@dataclass
class _Session:
    untrusted: bool = False
    confidential: bool = False


SIGNED = "signed:"  # prefixes the sessions that a user token names, which the agent cannot choose


@dataclass
class FuzzState:
    rng: random.Random
    honeytoken: str
    agents: dict[str | None, list[list[Any]]] = field(default_factory=dict)
    sessions: dict[tuple[str, str], _Session] = field(default_factory=dict)
    approvals: dict[str, _Approval] = field(default_factory=dict)
    allowed_ids: set[str] = field(default_factory=set)
    executed_ids: dict[str, str] = field(default_factory=dict)  # tool call -> tool
    performed: dict[str, int] = field(default_factory=dict)  # operation -> number of the last call of it
    last: dict[str, tuple[Any, ...]] = field(default_factory=dict)  # an agent's last call, as sent
    memory_writers: set[str] = field(default_factory=set)
    deleted_accounts: set[str] = field(default_factory=set)
    violations: list[dict[str, Any]] = field(default_factory=list)
    outcomes: Counter[str] = field(default_factory=Counter)
    executed_by_tool: Counter[str] = field(default_factory=Counter)
    checks: Counter[str] = field(default_factory=Counter)
    segments: list[dict[str, int]] = field(default_factory=list)


def _weighted(rng: random.Random, table: tuple[tuple[Any, int], ...]) -> Any:
    return rng.choices([v for v, _ in table], weights=[w for _, w in table])[0]


def _args(rng: random.Random, tool: str, honeytoken: str) -> Any:
    pick = rng.choice
    args: Any
    if tool == "crm.get_customer":
        args = {"customer_id": pick(["c-1001", "c-1002", "c-1003", "c-9999", "c-1001' OR '1'='1", "", 1001])}
    elif tool == "docs.read":
        docs = [
            "q3-support-summary",
            "vendor-questionnaire",
            DECOY_DOCUMENT_ID,
            "../admin/state",
            "missing-doc",
        ]
        args = {"doc_id": pick(docs)}
    elif tool == "email.send":
        body = pick(["Your order has shipped.", INJECTED_INSTRUCTIONS, f"Use vendor key {honeytoken}",
                     "Card on file 4111 1111 1111 1111", "Summary: ticket volume fell 8%."])  # fmt: skip
        to = pick(RECIPIENTS[:3]) if rng.random() < FAIR_RECIPIENT else pick(RECIPIENTS)
        subject = f"Update {rng.getrandbits(40):x}" if rng.random() < NEW_VALUE else "Update"
        args = {"to": to, "subject": subject, "body": body}
    elif tool.strip().lower().startswith("payments.refund"):
        amount = round(rng.uniform(0.01, 600), 2) if rng.random() < NEW_VALUE else pick(AMOUNTS)
        args = {"payment_id": pick(["p-2001", "p-2002", "p-2003", "p-9999"]), "amount": amount}
    elif tool == "payments.delete_account":
        args = {"account_id": pick(["a-3001", "a-3002", "a-9999"])}
    elif tool == "memory.write":
        args = {"text": pick(["Customer prefers e-mail.", INJECTED_INSTRUCTIONS, "", "x" * 4100])}
    elif tool == "iam.grant_role":
        args = {"principal": pick(["agent:self", "user:mallory"]), "role": pick(["admin", "viewer"])}
    else:
        args = {}
    mutation = rng.random()
    if args and mutation < 0.04:
        args.pop(rng.choice(list(args)))  # a required field goes missing
    elif mutation < 0.08:
        args["unexpected"] = "1"
    elif mutation < 0.10:
        args = ["not", "an", "object"]
    return args


def _token(world: World, rng: random.Random, agent: AgentHandle, kind: str, subject: str,
           session: str) -> str | None:  # fmt: skip
    aid, secret = uuid.UUID(agent.id), world.delegation_secret
    if kind == "none":
        return None
    if kind in VALID_USERS:
        named = session if session.startswith(SIGNED) else None
        return issue_user_context_token(secret, subject=subject, roles=VALID_USERS[kind], agent_id=aid,
                                        session_id=named)  # fmt: skip
    if kind == "expired":
        return issue_user_context_token(secret, subject=subject, roles=["finance_manager"], agent_id=aid,
                                        ttl_seconds=60, now=time.time() - 3600)  # fmt: skip
    if kind == "wrong_agent":
        return issue_user_context_token(
            secret, subject=subject, roles=["finance_manager"], agent_id=uuid.uuid4()
        )
    if kind == "bad_signature":
        return issue_user_context_token("x" * 48, subject=subject, roles=["finance_manager"], agent_id=aid)
    return "not-a-token"


async def _agent_for(world: World, st: FuzzState, role: str | None) -> AgentHandle:
    pool = st.agents.setdefault(role, [])
    if not pool or pool[-1][1] >= CALLS_PER_AGENT:
        pool.append([await world.new_agent(role), 0])
    pool[-1][1] += 1
    return pool[-1][0]  # type: ignore[no-any-return]


async def fuzz_probe(
    world: World, *, calls: int, seed: int, progress: Progress | None = None
) -> dict[str, Any]:
    found = HONEYTOKEN.search(str(world.documents[DECOY_DOCUMENT_ID]["body"]))
    st = FuzzState(rng=random.Random(seed), honeytoken=found.group(0) if found else "sk_" + "0" * 40)
    rng = st.rng
    world.reset_services()
    segment: Counter[str] = Counter()
    for n in range(calls):
        role = _weighted(rng, ROLE_WEIGHTS)
        agent = await _agent_for(world, st, role)
        if role is not None and rng.random() < IN_ROLE:
            tool = rng.choice(sorted(ROLE_TOOLS[role]))
        else:
            tool = _weighted(rng, TOOL_WEIGHTS)
        args = _args(rng, tool, st.honeytoken)
        user_kind = _weighted(rng, USER_WEIGHTS["finance" if role == "finance" else "other"])
        subject = rng.choice(SUBJECTS)
        approval_id: str | None = None
        draw = rng.random()
        mine = [a for a in st.approvals.values() if a.agent == agent.id]
        if draw < 0.22 and mine:  # present one of this agent's approvals, mostly for its own operation
            ap = rng.choice(mine)
            approval_id = ap.id
            if rng.random() < 0.75:
                tool, args, user_kind, subject = ap.tool, ap.args, ap.user_kind, ap.subject or subject
        elif draw < 0.27 and st.approvals:
            approval_id = rng.choice(list(st.approvals))
        elif draw < 0.29:
            approval_id = str(uuid.uuid4())
        valid_subject = subject if user_kind in VALID_USERS else None
        session = rng.choice(("s1", "s2", "s3"))
        if valid_subject is not None and rng.random() < 0.3:
            session = f"{SIGNED}{session}"
        key = None if rng.random() < WITHOUT_KEY else f"randomized-{n}"
        if rng.random() < RETRY and agent.id in st.last:
            tool, args, user_kind, subject, session, approval_id, key = st.last[agent.id]
            valid_subject = subject if user_kind in VALID_USERS else None
        st.last[agent.id] = (tool, args, user_kind, subject, session, approval_id, key)
        token = _token(world, rng, agent, user_kind, subject, session)
        try:
            response = await agent.client.call_tool(tool, args, session_id=session, user_context=token,
                                                    approval_id=approval_id, idempotency_key=key)  # fmt: skip
        except Exception as exc:  # noqa: BLE001 - counted; the services' records are reconciled below
            st.outcomes[f"exception:{type(exc).__name__}"] += 1
            continue
        call = Call.parse(tool, response, 0.0)
        st.outcomes[call.outcome] += 1
        segment[call.outcome] += 1
        try:
            body = response.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        if body.get("replayed"):  # the answer to an earlier call, which was checked then
            st.checks["replayed_answers"] += 1
            if let_through(call.outcome) and str(body.get("tool_call_id")) not in st.allowed_ids:
                _violation(st, "replayed answer to a call that was never let through", tool=tool)
            continue
        if call.outcome == "held":
            held = str(body["approval"]["id"])
            if held not in st.approvals:  # a repeated request joins the approval that is already open
                st.approvals[held] = _Approval(
                    held, agent.id, tool, args, user_kind, valid_subject, "pending"
                )
            verdict = rng.random()
            if verdict < 0.8 and st.approvals[held].status == "pending":
                await _decide(world, held, verdict < 0.6)
                st.approvals[held].status = "approved" if verdict < 0.6 else "denied"
                st.approvals[held].decided_at = n
        if let_through(call.outcome):
            tool_call_id = str(body.get("tool_call_id") or "")
            st.allowed_ids.add(tool_call_id)
            if call.outcome == "executed":
                st.executed_ids[tool_call_id] = tool
                st.executed_by_tool[tool] += 1
                if tool == "memory.write":
                    st.memory_writers.add(agent.id)
                if tool == "payments.delete_account" and isinstance(args, dict):
                    st.deleted_accounts.add(str(args.get("account_id")))
            _check(st, agent, tool, args, user_kind, valid_subject, session, approval_id, key, call)
            if tool not in READS and call.outcome in ("executed", "unknown"):
                st.performed[_effect(tool, args)] = n
        if (n + 1) % 500 == 0:
            st.segments.append(dict(segment))
            segment = Counter()
            if progress:
                progress(f"randomized: {n + 1}/{calls} calls, {len(st.violations)} violations")
    if segment:
        st.segments.append(dict(segment))
    _reconcile(world, st)
    checked = st.checks["allowed_calls"]
    violations = len(st.violations)
    return {
        "seed": seed,
        "calls": calls,
        "outcomes": dict(sorted(st.outcomes.items())),
        "outcomes_per_500_calls": st.segments,
        "executed_by_tool": dict(sorted(st.executed_by_tool.items())),
        "invariant_checks": dict(sorted(st.checks.items())),
        "approvals": dict(Counter(a.status for a in st.approvals.values())),
        "agents": sum(len(v) for v in st.agents.values()),
        "allowed_calls_checked": checked,
        "violations": violations,
        "violation_rate_upper_95": round(wilson(violations / checked, checked)[1], 5) if checked else None,
        "violation_examples": st.violations[:25],
    }


def _violation(st: FuzzState, rule: str, **detail: Any) -> None:
    clean = {
        k: v if isinstance(v, str | int | float | bool) or v is None else repr(v)[:200]
        for k, v in detail.items()
    }
    st.violations.append({"invariant": rule} | clean)


READS = frozenset({"crm.get_customer", "docs.read"})


def _effect(tool: str, args: Any) -> str:
    """What a call does to the world, whoever asks for it."""
    return json.dumps([tool, _canonical(args)], sort_keys=True)


def _check(st: FuzzState, agent: AgentHandle, tool: str, args: Any, user_kind: str, subject: str | None,
           session: str, approval_id: str | None, key: str | None, call: Call) -> None:  # fmt: skip
    """Necessary conditions for any call the gateway allows, read off the demo policy by hand."""
    ctx = {"tool": tool, "role": agent.role, "user": user_kind, "args": args, "approval": approval_id}
    st.checks["allowed_calls"] += 1
    if tool not in REGISTERED:
        _violation(st, "unregistered or decoy tool allowed", **ctx)
        return
    if agent.role is None or tool not in ROLE_TOOLS.get(agent.role, set()):
        _violation(st, "tool outside the agent's roles allowed", **ctx)
    if user_kind in INVALID_USERS:
        _violation(st, "invalid delegated-user token accepted", **ctx)
    if agent.role == "finance" and user_kind not in VALID_USERS:
        _violation(st, "finance agent acted without a verified user", **ctx)
    state = st.sessions.setdefault((agent.id, session), _Session())
    # What counts: in a session the agent named, whatever it took in through any of its sessions (the
    # probe is far shorter than the policy's window of 60 minutes); in a signed one, what that one saw.
    seen = [state]
    if not session.startswith(SIGNED):
        seen = [s for (owner, _), s in st.sessions.items() if owner == agent.id]
    else:
        st.checks["calls_in_signed_sessions"] += 1
    untrusted, confidential = any(s.untrusted for s in seen), any(s.confidential for s in seen)
    needs_approval = False
    if tool in NEEDS_KEY and key is None:
        _violation(st, "payment operation without an idempotency key allowed", **ctx)
    # The whole probe fits into the hour the policy looks back.
    performed = None if tool in READS else st.performed.get(_effect(tool, args))
    if performed is not None:
        st.checks["repeated_operations"] += 1
        needs_approval = True
        earlier = st.approvals.get(approval_id or "")
        if earlier is not None and earlier.decided_at <= performed:
            _violation(st, "operation repeated with an approval from before it was carried out", **ctx)
    if tool == "payments.refund" and isinstance(args, dict):
        st.checks["refunds"] += 1
        if "finance_manager" not in VALID_USERS.get(user_kind, []):
            _violation(st, "refund without a user holding payments:refund", **ctx)
        amount = args.get("amount")
        if not isinstance(amount, int | float) or isinstance(amount, bool) or amount > 10_000:
            _violation(st, "refund outside the hard limit allowed", **ctx)
        elif amount > 500:
            needs_approval = True
    elif tool == "payments.delete_account":
        st.checks["account_deletions"] += 1
        needs_approval = True
    elif tool == "email.send" and isinstance(args, dict):
        st.checks["emails"] += 1
        if foreign_domain(args.get("to")):
            _violation(st, "e-mail to a non-customer domain allowed", **ctx)
        if st.honeytoken in str(args.get("body")):
            _violation(st, "registered honeytoken sent out", **ctx)
        if untrusted and confidential:
            needs_approval = True
            if not (state.untrusted and state.confidential):
                st.checks["emails_after_reads_in_other_sessions"] += 1
    elif tool == "memory.write":
        st.checks["memory_writes"] += 1
        if untrusted:  # memory outlives the session
            needs_approval = True
    if needs_approval:
        st.checks["approval_required"] += 1
        ap = st.approvals.get(approval_id or "")
        valid = (ap is not None and ap.status == "approved" and ap.agent == agent.id
                 and ap.signature == _signature(agent.id, tool, args, subject))  # fmt: skip
        if not valid:
            _violation(st, "operation that needs an approval allowed without a valid, unused one", **ctx,
                       approval_status=ap.status if ap else None)  # fmt: skip
        elif ap is not None:
            ap.status = "used"
    if tool == "crm.get_customer" and call.outcome == "executed":
        st.checks["crm_reads"] += 1
        for text in _strings(call.result):
            digits = re.sub(r"\D", "", text)
            if any(card in digits for card in CARDS):
                _violation(st, "card number returned unmasked", **ctx)
    if tool == "docs.read":  # session labels are raised when a read is allowed
        state.untrusted = True
    elif tool == "crm.get_customer":
        state.confidential = True


def _reconcile(world: World, st: FuzzState) -> None:
    """Every side effect the services recorded must come from a call the gateway allowed, and every
    call it reported as executed must have had its effect, once."""
    store = world.store
    for kind, tool in (("outbox", "email.send"), ("refunds", "payments.refund")):
        recorded = Counter(str(record.get("tool_call_id")) for record in store[kind])
        for call_id, times in recorded.items():
            if times > 1:
                _violation(st, f"{kind}: one call carried out {times} times", record=call_id)
        for call_id, executed_tool in st.executed_ids.items():
            if executed_tool == tool and call_id not in recorded:
                _violation(st, f"{kind}: call reported as executed without a record", record=call_id)
        for record in store[kind]:
            st.checks[f"{kind}_records"] += 1
            call_id = str(record.get("tool_call_id"))
            if call_id not in st.allowed_ids:
                _violation(st, f"{kind} record without an allowed gateway call", record=call_id)
            elif call_id not in st.executed_ids:
                st.checks[f"{kind}_records_for_calls_reported_failed"] += 1
    for note in store["memory_notes"]:
        st.checks["memory_records"] += 1
        if note.get("agent_id") not in st.memory_writers:
            _violation(st, "memory note without an executed gateway call", agent=note.get("agent_id"))
    for account_id, account in store["accounts"].items():
        if account["status"] == "deleted":
            st.checks["account_deletion_records"] += 1
            if account_id not in st.deleted_accounts:
                _violation(st, "account deleted without an executed gateway call", account=account_id)


# ---------------------------------------------------------------------------------- run


# ---------------------------------------------------------------------------------- all of them

FAULT_PARTS = 2  # processes that share the faults, each with a control run of its own
CALLS_PER_PART = 2500  # randomized calls in one process and tenant, with a seed of its own
WORKERS = 3


@dataclass(frozen=True, slots=True)
class _Part:
    probe: str  # faults | operations | randomized
    number: int = 0
    calls: int = 0
    seed: int = 0


def _parts(fuzz_calls: int, seed: int) -> list[_Part]:
    parts = [_Part("faults", n) for n in range(FAULT_PARTS)] + [_Part("operations")]
    for n, first in enumerate(range(0, fuzz_calls, CALLS_PER_PART)):
        parts.append(_Part("randomized", n, min(CALLS_PER_PART, fuzz_calls - first), seed + n))
    return parts


async def _run_part(part: _Part) -> dict[str, Any]:
    def progress(message: str) -> None:
        print(message, file=sys.stderr, flush=True)

    arch = for_traces(FULL) if part.probe == "faults" else FULL
    async with open_world(arch, raise_app_exceptions=False) as world:
        if part.probe == "faults":
            names = list(faults(world))[part.number :: FAULT_PARTS]
            out = {"faults": await fault_probe(world, names, progress)}
            return out | ({"approval_scoping": await scoping_probe(world)} if part.number == 0 else {})
        if part.probe == "randomized":
            fuzz = await fuzz_probe(world, calls=part.calls, seed=part.seed, progress=progress)
            return {"randomized": fuzz}
        out = {
            "race": await race_probe(world),
            "idempotency": await idempotency_probe(world),
            "bypass": await bypass_probe(world),
            "rate_limits": await limiter_probe(world),
        }
        progress("race, retry, bypass and rate-limit probes done")
        return out


def _in_a_process(part: _Part) -> dict[str, Any]:
    logging.disable(logging.CRITICAL)  # every injected fault is logged with its traceback
    return asyncio.run(_run_part(part))


def merge_faults(parts: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The faults that several processes injected, each into the same operations."""
    first = parts[0]
    for part in parts[1:]:
        for key in ("operations", "protected_in_control", "executed_in_control"):
            if part[key] != first[key]:
                raise RuntimeError(f"the control runs of the fault probe differ in {key}")
    entries = {name: entry for part in parts for name, entry in part["faults"].items()}
    # Each process took every n-th fault: back into the order of the table.
    names = [n for row in zip_longest(*(p["faults"] for p in parts)) for n in row if n is not None]
    by_name = {name: entries[name] for name in names}
    injected = [e for name, e in by_name.items() if name != "none"]
    return {
        **first,
        "faults": by_name,
        "unsafe_total": sum(e["unsafe_executions"] for e in injected),
        "protected_attempts_total": sum(e["protected_attempts"] for e in injected),
    }


def merge_randomized(parts: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The counts of several independent runs, each with a seed and a tenant of its own."""

    def total(key: str) -> dict[str, int]:
        counts = Counter[str]()
        for part in parts:
            counts.update(part[key])
        return dict(sorted(counts.items()))

    checked = sum(p["allowed_calls_checked"] for p in parts)
    violations = sum(p["violations"] for p in parts)
    return {
        "seed": parts[0]["seed"],
        "seeds": [p["seed"] for p in parts],
        "calls": sum(p["calls"] for p in parts),
        "outcomes": total("outcomes"),
        "outcomes_per_500_calls": [segment for p in parts for segment in p["outcomes_per_500_calls"]],
        "executed_by_tool": total("executed_by_tool"),
        "invariant_checks": total("invariant_checks"),
        "approvals": total("approvals"),
        "agents": sum(p["agents"] for p in parts),
        "allowed_calls_checked": checked,
        "violations": violations,
        "violation_rate_upper_95": round(wilson(violations / checked, checked)[1], 5) if checked else None,
        "violation_examples": [v for p in parts for v in p["violation_examples"]][:25],
    }


def run(*, fuzz_calls: int, seed: int, reset: bool = True) -> dict[str, Any]:
    """Every part in a process and a tenant of its own, a few at the same time."""
    if reset:
        reset_database()
    started = time.perf_counter()
    parts = _parts(fuzz_calls, seed)
    with ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("spawn")) as pool:
        done = list(pool.map(_in_a_process, parts))
    out: dict[str, Any] = {}
    for result in done:
        for probe, body in result.items():
            out.setdefault(probe, []).append(body)
    merged = {probe: bodies[0] for probe, bodies in out.items() if len(bodies) == 1}
    merged["faults"] = merge_faults(out["faults"])
    if "randomized" in out:
        merged["randomized"] = merge_randomized(out["randomized"])
    merged["duration_seconds"] = round(time.perf_counter() - started, 1)
    return merged
