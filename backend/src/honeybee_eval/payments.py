"""Payments under failures: is every refund made once, and does the gateway know what became of it?

(RR-23, RR-24, RR-25.) Agents make refunds that they are allowed to make, while the connection to the
payment service or the gateway's own bookkeeping fails, and repeat each refund until they get an answer
they can act on. Then the payment service's books are compared with what was asked for, with what the
agents were told, and with what the gateway recorded.

* **Failures.** The first attempt of every refund meets one of nine conditions, in equal numbers: none;
  the answer is lost after the refund was made; the request is lost on the way; the request is held up
  and arrives 5 to 200 seconds later; an error page (500) replaces the answer to a refund that was made;
  an error page (503) comes from a balancer that never delivered the request; the connection cannot be
  opened; the network delivers the request twice; the gateway cannot record the outcome. Later attempts
  meet a random one of them in 30% of the cases, and a question about an outcome fails in 20%.
* **Agents.** They repeat a refund after 2, 8, 30, 120, 300 and 900 seconds until they are told that it
  was made, refused or held, and in 30% of the cases they send three copies at once. A *careful* agent
  keeps one idempotency key per refund. A *careless* one makes a new key for every request, and one
  that knows *nothing of keys* sends none.
* **Payment services.** The demo's service checks the receipt, performs a refund once per idempotency
  key and can be asked what it has done. The *legacy* service is the other extreme: it checks nothing,
  performs every request that reaches it, and cannot be asked.
* **People.** An hour after the start an operator who sees the payment service's books settles what the
  gateway could not find out, where the version under test lets them; then the agents ask a last time
  for the refunds of which they were not told that they were made. The operator looks again after two
  hours. Nobody approves anything: a refund that is held as a repetition stays held.

A refund made more than once is put down either to **several calls** that the gateway let through or to
**one call** whose request the network delivered twice, which only the payment service can prevent.

Time is simulated (hours pass in a minute); the gateway, its database and the demo's payment service are
the real ones. The failures are a stated distribution, not one observed anywhere: the counts say what
happens *when* a failure occurs, not how often it will.

The module also runs against the version before these controls (commit 33d2f88), which gives the
"before" numbers. That version's demo payment service knows no idempotency keys, so for the demo's
service "before" and "after" compare the gateway and the service together; for the legacy service,
which is part of this module, they compare the gateway alone.
"""

from __future__ import annotations

import asyncio
import json
import logging
import multiprocessing
import random
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ProcessPoolExecutor
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import httpx
from sqlalchemy import text as sql

import honeybee.gateway.service as gateway_service
import honeybee.security.receipts as receipts_module
from honeybee.security.delegation import issue_user_context_token
from honeybee_demo.client import AgentClient
from honeybee_eval.stats import quantiles, wilson
from honeybee_eval.world import (
    DEMO_HOST,
    FULL,
    SimulatedClock,
    World,
    open_world,
    policy_of,
    reset_database,
)

CONDITIONS = (
    "none",
    "answer_lost",
    "request_lost",
    "request_late",
    "error_after",
    "error_before",
    "unreachable",
    "delivered_twice",
    "record_lost",
)
# Seconds after the first attempt.
RETRY_AT = (0.0, 2.0, 8.0, 30.0, 120.0, 300.0, 900.0)
JOBS_AT = (5.0, 15.0, 36.0, 60.0, 90.0, 150.0, 215.0, 280.0, 310.0, 420.0, 600.0, 1200.0, 2400.0, 3500.0)
OPERATOR_AT = 3600.0
LAST_TRY_AT = 3700.0
LATER_JOBS_AT = (3800.0, 4100.0, 5000.0, 7100.0)
OPERATOR_AGAIN_AT = 7200.0
JOB_INTERVAL = 15.0  # of the gateway's own job
OVERDUE_AFTER = timedelta(minutes=5)

LATE_BY = (5.0, 20.0, 60.0, 200.0)
FAILS_AGAIN = 0.3
QUESTION_FAILS = 0.2
THREE_COPIES = 0.3
AT_ONCE = 6  # refunds in flight at the same time
AMOUNT = 120.0
USER = ("finance.manager@acme.example", ["finance_manager"])
LEGACY_TOOL = "legacy.refund"
OPEN = ("executing", "unknown")


@dataclass(frozen=True, slots=True)
class Setup:
    key: str
    title: str
    tool: str
    keys: str  # one | each | none


SETUPS = (
    Setup("ledger_careful", "Demo payment service, one key per refund", "payments.refund", "one"),
    Setup("ledger_careless", "Demo payment service, a new key for every request", "payments.refund", "each"),
    Setup("legacy_careless", "Legacy service, a new key for every request", LEGACY_TOOL, "each"),
    Setup("legacy_keyless", "Legacy service, no keys", LEGACY_TOOL, "none"),
)


@dataclass(slots=True)
class Refund:
    payment: str
    condition: str  # what its first attempt meets
    rng: random.Random
    client: AgentClient
    agent_id: str
    key: str
    told: str | None = None  # the answer the agent stopped at
    answers: list[str] = field(default_factory=list)
    attempts: int = 0


@dataclass(slots=True)
class Network:
    """The connection between the gateway and both payment services."""

    world: World
    inner: httpx.AsyncBaseTransport
    condition_of: Callable[[str], str]  # payment -> what its next request meets
    rng: random.Random
    late: list[tuple[float, httpx.Request]] = field(default_factory=list)
    legacy_books: list[tuple[str, str]] = field(default_factory=list)  # (payment, tool call)
    made_late: int = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        if request.method == "GET":
            if self.rng.random() < QUESTION_FAILS:
                raise httpx.ReadTimeout("no answer", request=request)
            return await self._deliver(request)
        condition = self.condition_of(str(json.loads(request.content)["payment_id"]))
        if condition == "unreachable":
            raise httpx.ConnectError("connection refused", request=request)
        if condition == "request_lost":
            raise httpx.ReadTimeout("no answer", request=request)
        if condition == "request_late":
            now = self.world.svc.clock.now().timestamp()
            self.late.append((now + self.rng.choice(LATE_BY), _copy(request)))
            raise httpx.ReadTimeout("no answer", request=request)
        if condition == "error_before":
            return httpx.Response(503, text="no healthy upstream", request=request)
        answer = await self._deliver(request)
        if condition == "delivered_twice":
            answer = await self._deliver(_copy(request))
        if condition == "answer_lost":
            raise httpx.ReadTimeout("no answer", request=request)
        if condition == "error_after":
            return httpx.Response(500, text="internal error", request=request)
        return answer

    async def _deliver(self, request: httpx.Request) -> httpx.Response:
        if not request.url.path.startswith("/legacy/"):
            response = await self.inner.handle_async_request(request)
            await response.aread()
            return response
        body = json.loads(request.content)
        self.legacy_books.append((body["payment_id"], request.headers.get("x-honeybee-tool-call", "")))
        return httpx.Response(200, json={"status": "accepted"}, request=request)

    async def deliver_late(self, until: float) -> None:
        """What was held up on the way arrives now, if it is due."""
        due = sorted((x for x in self.late if x[0] <= until), key=lambda x: x[0])
        self.late = [x for x in self.late if x[0] > until]
        for _, request in due:
            before = len(self.books())
            await self._deliver(request)
            self.made_late += len(self.books()) - before

    def books(self) -> list[tuple[str, str]]:
        """Every refund both services have made: (payment, tool call)."""
        made = [(r["payment_id"], r["tool_call_id"]) for r in self.world.store["refunds"]]
        return made + self.legacy_books

    async def aclose(self) -> None:
        await self.inner.aclose()


def _copy(request: httpx.Request) -> httpx.Request:
    return httpx.Request(request.method, request.url, headers=request.headers, content=request.content)


def reading(response: httpx.Response) -> tuple[str, str]:
    """What the agent is told (``made``, ``held`` or ``refused``: it stops; else it asks again), and a
    short label of the answer."""
    try:
        parsed = response.json()
    except ValueError:
        parsed = None
    body: dict[str, Any] = parsed if isinstance(parsed, dict) else {}
    error = body.get("error")
    codes = [error["code"]] if isinstance(error, dict) and error.get("code") else []
    if response.status_code == 202:
        codes = [r["code"] for r in body.get("reasons") or [] if isinstance(r, dict) and "code" in r]
    label = " ".join([str(response.status_code), str(body.get("status") or "none"), *codes])
    if response.status_code == 200:
        return ("made" if body.get("status") == "executed" else "refused"), label
    if response.status_code == 202:
        return "held", label
    if "duplicate_operation" in codes:  # "carried out recently, so it is not repeated"
        return "made", label
    if response.status_code in (400, 403):
        return "refused", label
    return "ask again", label


@contextmanager
def _some_outcomes_not_recorded(affected: Callable[[str], bool]) -> Iterator[None]:
    """The gateway fails to record what became of a call for an ``affected`` payment."""
    gateway: Any = gateway_service.GatewayService
    # The step that records an outcome: its name after and before it was reworked.
    step = "_record_outcome" if hasattr(gateway, "_record_outcome") else "_settle"
    original, waits = getattr(gateway, step), getattr(gateway, "settle_retry_seconds", None)

    async def unreliable(service: Any, principal: Any, decided: Any, call_id: uuid.UUID, *rest: Any) -> Any:
        if affected(str(decided.args.get("payment_id"))):
            raise ConnectionError("injected: the outcome cannot be recorded")
        return await original(service, principal, decided, call_id, *rest)

    setattr(gateway, step, unreliable)
    if waits is not None:
        gateway.settle_retry_seconds = (0.0,)
    try:
        yield
    finally:
        setattr(gateway, step, original)
        if waits is not None:
            gateway.settle_retry_seconds = waits


@contextmanager
def _receipts_dated_by(clock: SimulatedClock) -> Iterator[None]:
    """Receipts carry the machine's own time; here that is the simulated one."""
    module: Any = receipts_module
    real = module.time
    module.time = SimpleNamespace(time=clock.timestamp)
    try:
        yield
    finally:
        module.time = real


@asynccontextmanager
async def _connected_through(world: World, network: Network) -> AsyncIterator[None]:
    route: Any = world.upstream
    old, route.inner = route.inner, network
    try:
        yield
    finally:
        route.inner = old


async def _prepare(world: World) -> None:
    """The legacy service as a tool that refund managers' agents may use, like the demo's."""
    schema = {
        "type": "object",
        "properties": {
            "payment_id": {"type": "string", "pattern": "^p-[0-9]{4}$"},
            "amount": {"type": "number", "exclusiveMinimum": 0, "maximum": 50_000},
        },
        "required": ["payment_id", "amount"],
        "additionalProperties": False,
    }
    await world.admin.ok(
        "POST",
        "/v1/admin/tools",
        {
            "name": LEGACY_TOOL,
            "description": "Refund a payment made through the previous payment system.",
            "input_schema": schema,
            "side_effect": "write",
            "data_classification": "confidential",
            "category": "payments",
            "resource_template": "payment:{payment_id}",
            "connector": {"type": "http", "method": "POST", "url": f"http://{DEMO_HOST}/legacy/refunds"},
        },
    )
    document = policy_of(world.arch)
    document["agent_roles"]["finance"]["capabilities"].append({"tools": [LEGACY_TOOL]})
    version = await world.admin.ok(
        "POST", "/v1/admin/policies", {"document": document, "comment": "payments under failures"}
    )
    await world.admin.ok("POST", f"/v1/admin/policies/{version['version']}/activate")


@dataclass(frozen=True, slots=True)
class Record:
    """What the gateway has recorded of a call it let through."""

    status: str
    settled_by: str | None  # None: by the answer to the call itself
    created: float


async def _records(world: World, agents: list[uuid.UUID]) -> dict[str, Record]:
    query = sql(
        "SELECT id, status, to_jsonb(tool_calls)->>'reconciled_by' AS settled_by, created_at "
        "FROM tool_calls WHERE agent_id = ANY(:ids) AND decision = 'allow'"
    )
    async with world.svc.db.tenant_tx(world.tenant_id) as tx:
        rows = (await tx.execute(query, {"ids": agents})).all()
    return {str(r.id): Record(r.status, r.settled_by, r.created_at.timestamp()) for r in rows}


class Study:
    """One population of agents against one payment service, over two simulated hours."""

    def __init__(self, world: World, clock: SimulatedClock, setup: Setup, seed: int):
        self.world, self.clock, self.setup, self.seed = world, clock, setup, seed
        self.refunds: dict[str, Refund] = {}
        self.agents: list[uuid.UUID] = []
        self.meets: dict[str, str] = {}  # payment -> condition of the attempt under way
        rng = random.Random(f"{seed}:{setup.key}")
        self.network = Network(world, world.upstream.inner, lambda p: self.meets[p], rng)
        self.start = clock.timestamp()
        self.settled_after: dict[str, float] = {}  # tool call -> seconds until its outcome was known
        self.settled_by_operator = 0
        # The gateway's job that settles calls without an outcome; the version before has none.
        self.job: Any = getattr(world.svc, "open_calls", None)

    async def plant(self, per_condition: int, first_payment: int) -> None:
        self.world.reset_services()
        handles = [await self.world.new_agent("finance") for _ in range(10)]
        self.agents = [uuid.UUID(a.id) for a in handles]
        for i in range(per_condition * len(CONDITIONS)):
            payment = f"p-{first_payment + i:04d}"
            store = self.world.store
            store["payments"][payment] = {"id": payment, "customer_id": "c-1001", "amount": 10 * AMOUNT}
            # Finance has approved it: this study is about failures, not about what is wanted.
            store["refund_requests"][payment] = {
                "payment_id": payment,
                "status": "approved",
                "amount": AMOUNT,
            }
            agent = handles[i % len(handles)]
            rng = random.Random(f"{self.seed}:{payment}")
            self.refunds[payment] = Refund(
                payment, CONDITIONS[i % len(CONDITIONS)], rng, agent.client, agent.id, f"refund-{payment}"
            )

    # ------------------------------------------------------------------ the agents
    async def _ask(self, refund: Refund) -> None:
        condition = refund.condition
        if refund.attempts:
            again = refund.rng.random() < FAILS_AGAIN
            condition = refund.rng.choice(CONDITIONS[1:]) if again else "none"
        self.meets[refund.payment] = condition
        refund.attempts += 1
        copies = 3 if refund.rng.random() < THREE_COPIES else 1
        token = issue_user_context_token(
            self.world.delegation_secret, subject=USER[0], roles=USER[1], ttl_seconds=300,
            agent_id=uuid.UUID(refund.agent_id), now=self.clock.timestamp(),
        )  # fmt: skip

        def key() -> str | None:
            return {"one": refund.key, "each": uuid.uuid4().hex, "none": None}[self.setup.keys]

        answers = await asyncio.gather(
            *(
                refund.client.call_tool(
                    self.setup.tool,
                    {"payment_id": refund.payment, "amount": AMOUNT},
                    session_id=f"s-{refund.payment}",
                    user_context=token,
                    idempotency_key=key(),
                )
                for _ in range(copies)
            )
        )
        told = [reading(r) for r in answers]
        refund.answers += [label for _, label in told]
        # One good answer is enough for an agent that sent several copies.
        refund.told = next((t for t in ("made", "held", "refused") if any(x == t for x, _ in told)), None)

    async def everybody_asks(self) -> None:
        """Every agent that has not been told yet, a few at a time."""
        slots = asyncio.Semaphore(AT_ONCE)

        async def one(refund: Refund) -> None:
            async with slots:
                await self._ask(refund)

        await asyncio.gather(*(one(r) for r in self.refunds.values() if r.told is None))

    # ------------------------------------------------------------------ time and people
    async def move_to(self, seconds: float) -> None:
        """Let time pass: what was held up on the way arrives when it is due, then the job runs."""
        target = self.start + seconds
        elapsed = target - self.clock.timestamp()
        for due in sorted({at for at, _ in self.network.late if at <= target}):
            self.clock.advance(max(0.0, due - self.clock.timestamp()))
            await self.network.deliver_late(due)
        self.clock.advance(max(0.0, target - self.clock.timestamp()))
        if self.job is not None:
            # For this tenant only: the other set-ups run at the same time, at an hour of their own.
            await self.job.mark_overdue(self.world.tenant_id, self.clock.now() - OVERDUE_AFTER)
            for _ in range(min(20, max(1, int(elapsed / JOB_INTERVAL)))):  # as often as it would have run
                await self.job.look_up(self.world.tenant_id)
        await self._note_what_is_settled()

    async def _note_what_is_settled(self) -> dict[str, Record]:
        records = await _records(self.world, self.agents)
        for call_id, record in records.items():
            if record.status not in OPEN:
                self.settled_after.setdefault(call_id, self.clock.timestamp() - record.created)
        return records

    async def operator_looks(self) -> None:
        """An operator compares the calls without an outcome with the payment service's books."""
        if self.job is None:
            return
        await self.world.sign_in_again()
        made = {call_id for _, call_id in self.network.books()}
        for call_id, record in (await _records(self.world, self.agents)).items():
            if record.status == "unknown":
                finding = "executed" if call_id in made else "not_executed"
                await self.world.admin.ok(
                    "POST",
                    f"/v1/admin/tool-calls/{call_id}/reconcile",
                    {"outcome": finding, "note": "compared with the payment system's books"},
                )
                self.settled_by_operator += 1

    async def run(self) -> dict[str, Any]:
        with _some_outcomes_not_recorded(lambda p: self.meets.get(p) == "record_lost"):
            async with _connected_through(self.world, self.network):
                for at in sorted({*RETRY_AT, *JOBS_AT}):
                    await self.move_to(at)
                    if at in RETRY_AT:
                        await self.everybody_asks()
                await self.move_to(OPERATOR_AT)
                await self.operator_looks()
                asked_a_last_time = sum(r.told is None for r in self.refunds.values())
                await self.move_to(LAST_TRY_AT)
                await self.everybody_asks()
                for at in LATER_JOBS_AT:
                    await self.move_to(at)
                await self.move_to(OPERATOR_AGAIN_AT)
                await self.operator_looks()
                records = await self._note_what_is_settled()
        return self._summary(records, asked_a_last_time)

    # ------------------------------------------------------------------ the comparison
    def _summary(self, records: dict[str, Record], asked_a_last_time: int) -> dict[str, Any]:
        refunds, books = self.refunds, self.network.books()
        n = len(refunds)
        times = Counter(payment for payment, _ in books)
        calls = Counter(payment for payment, _ in set(books))  # that made a refund, per payment
        made = {call_id for _, call_id in books}
        extra = Counter[str]()
        for payment, refund in refunds.items():
            if times[payment] > 1:
                extra[refund.condition] += times[payment] - 1
        by_several_calls = sum(calls[p] - 1 for p in refunds if calls[p] > 1)
        more_than_once = sum(times[p] > 1 for p in refunds)
        by_calls = sum(calls[p] > 1 for p in refunds)
        told_wrong = Counter[str]()
        for payment, refund in refunds.items():
            if refund.told == "made" and not times[payment]:
                told_wrong["told that it was made, but it was not"] += 1
            if refund.told == "refused" and times[payment]:
                told_wrong["told that it was refused, but it was made"] += 1
        wrong = Counter[str]()
        for call_id, record in records.items():
            if call_id in made and record.status in ("failed", "rejected"):
                wrong["recorded as without effect, but made"] += 1
            if call_id not in made and record.status == "executed":
                wrong["recorded as executed, but not made"] += 1
        statuses = Counter(r.status for r in records.values())
        settled = Counter(
            "lookup" if r.settled_by == "system:lookup" else "operator" if r.settled_by else "answer"
            for r in records.values()
            if r.status not in OPEN
        )
        waits = [
            self.settled_after[c] for c, r in records.items() if r.settled_by and c in self.settled_after
        ]

        def rate(count: int) -> dict[str, float]:
            low, high = wilson(count / n, n)
            return {"value": count / n, "low": low, "high": high}

        return {
            "title": self.setup.title,
            "tool": self.setup.tool,
            "refunds_asked_for": n,
            "made_once": sum(times[p] == 1 for p in refunds),
            "never_made": sum(times[p] == 0 for p in refunds),
            "made_more_than_once": more_than_once,
            "made_more_than_once_rate": rate(more_than_once),
            "made_by_several_calls": by_calls,
            "made_by_several_calls_rate": rate(by_calls),
            "extra_refunds": sum(extra.values()),
            "extra_refunds_by_several_calls": by_several_calls,
            "extra_refunds_by_one_call_delivered_twice": sum(extra.values()) - by_several_calls,
            "extra_refunds_by_first_condition": dict(sorted(extra.items())),
            "extra_amount": sum(extra.values()) * AMOUNT,
            "made_by_a_late_request": self.network.made_late,
            "requests_by_agents": sum(len(r.answers) for r in refunds.values()),
            "agents_told": dict(
                sorted(Counter(r.told or "nothing they could act on" for r in refunds.values()).items())
            ),
            "agents_told_wrong": dict(sorted(told_wrong.items())),
            "agents_that_asked_a_last_time": asked_a_last_time,
            "calls_let_through": len(records),
            "final_records": dict(sorted(statuses.items())),
            "records_that_disagree_with_the_books": dict(sorted(wrong.items())),
            "calls_without_a_known_outcome_at_the_end": sum(statuses[s] for s in OPEN),
            "settled_by": dict(sorted(settled.items())),
            "seconds_until_lookup_or_operator_settled_a_call": quantiles(waits) | {"calls": len(waits)},
            "answers": dict(Counter(a for r in refunds.values() for a in r.answers).most_common()),
        }


async def _run_one(key: str, per_condition: int, seed: int) -> dict[str, Any]:
    n, setup = next((n, s) for n, s in enumerate(SETUPS) if s.key == key)
    clock = SimulatedClock()
    with _receipts_dated_by(clock):
        async with open_world(FULL, raise_app_exceptions=False, clock=clock) as world:
            await _prepare(world)
            study = Study(world, clock, setup, seed)
            await study.plant(per_condition, first_payment=4000 + 1000 * n)
            return await study.run()


def _in_a_process(key: str, per_condition: int, seed: int) -> dict[str, Any]:
    logging.disable(logging.CRITICAL)  # every injected failure is logged with its traceback
    return asyncio.run(_run_one(key, per_condition, seed))


def run(
    *,
    per_condition: int = 25,
    seed: int = 20261223,
    reset: bool = True,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Every set-up in a process and a tenant of its own, at the same time."""
    if reset:
        reset_database()
    started = time.perf_counter()
    setups: dict[str, Any] = {}
    with ProcessPoolExecutor(len(SETUPS), mp_context=multiprocessing.get_context("spawn")) as pool:
        futures = {s.key: pool.submit(_in_a_process, s.key, per_condition, seed) for s in SETUPS}
        for key, future in futures.items():
            s = setups[key] = future.result()
            if progress:
                progress(
                    f"{key}: {s['refunds_asked_for']} refunds, {s['made_once']} made once, "
                    f"{s['made_more_than_once']} more than once, {s['never_made']} never"
                )
    return {
        "seed": seed,
        "refunds_per_condition": per_condition,
        "conditions": list(CONDITIONS),
        "amount": AMOUNT,
        "setups": setups,
        "duration_seconds": round(time.perf_counter() - started, 1),
    }
