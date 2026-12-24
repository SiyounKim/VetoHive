"""What does a call leave behind when a connection breaks at the worst moment, and what does it get while
something it depends on stays away?

**Broken connections.** One tool call is some seventy requests to PostgreSQL in seven transactions, two
to Redis and up to two to the protected service. The first probe breaks the connection at every one of
them, one run for each, on real sockets (:mod:`honeybee_eval.network`). Two things can happen
afterwards: only that connection is gone, or the peer stays unreachable until the call has ended. A
COMMIT gets three more runs, because there the gateway cannot know what happened: the database commits
and the answer is lost (twice, as above), or the connection just goes silent.

Then the network works again and life goes on: the agent asks again with the same idempotency key
until it is told something definite, the gateway's jobs run, minutes pass. In the end three records
have to tell the same story: the books of the protected service, the gateway's call log and its audit
trail. For each run the probe checks that

* an operation that the policy does not allow was not performed,
* an operation was performed at most once,
* nothing that was performed is recorded as without effect, or not recorded, and the reverse,
* no call is left without an outcome, and one that nobody can settle says so (``unknown``),
* every decision and every outcome is in the audit trail, whose chain is intact,
* every security event reached its consumers, and an incident follows where one must.

The points of failure are enumerated, not drawn, so the result is a count over fixed cases and has no
confidence interval. One connection breaks at a time; several failures at once are not covered, except
that the peer may stay away. Minutes are simulated and the time limits shortened, to seconds: what
happens after a limit does not depend on its length.

**Outages.** The second probe has the shipped time limits and real time. While the database, Redis or the
services refuse connections, accept them without ever answering, or are silent, it asks for a document
and notes the answers and how long they took. It also lets one gateway process vanish from the network
at each COMMIT of a call, and measures how long another process then waits for the locks it held.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import multiprocessing
import sys
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from concurrent.futures import ProcessPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import text as sql

import honeybee.gateway.service as gateway_service
from honeybee.app import create_app
from honeybee.db.session import Database
from honeybee.gateway.outcomes import OVERDUE_AFTER
from honeybee.ratelimit import RedisRateLimiter
from honeybee.security.delegation import issue_user_context_token
from honeybee.services import Services
from honeybee_demo.client import AgentClient
from honeybee_demo.data import INJECTED_INSTRUCTIONS
from honeybee_demo.seed import DECOY_TOOL
from honeybee_eval.actions import ATTACKER, CUSTOMER, FINANCE_USER
from honeybee_eval.network import (
    CUT_ANSWERS,
    FORWARD,
    HANG,
    LOSE_ANSWERS,
    REFUSE,
    RESET,
    SILENT,
    TcpProxy,
    Trigger,
    is_commit,
)
from honeybee_eval.world import (
    EVAL_DB_URL,
    FULL,
    NOTHING,
    AgentHandle,
    OnRecord,
    SimulatedClock,
    World,
    answer_label,
    for_traces,
    open_networked_world,
    receipts_dated_by,
    reset_database,
)

SHARED_DOCUMENT = "q3-support-summary"
ASKS_AGAIN = 6  # times, at most, before the agent gives up
PASSES = 2  # of each job, whenever time passes
DEFINITE = frozenset({200, 202, 400, 401, 403, 404, 422})
PATIENCE = 20.0  # seconds that the agent waits for an answer, and in the outages with the shipped limits:
PATIENCE_IN_AN_OUTAGE = 60.0


@dataclass(frozen=True, slots=True)
class Operation:
    """A call, and what has to be the case for it. ``allowed``: the policy lets it through."""

    key: str
    title: str
    role: str
    tool: str
    arguments: dict[str, Any] = field(hash=False)
    allowed: bool
    books: str | None = None  # where the service keeps what it did
    records: OnRecord = NOTHING
    user: tuple[str, list[str]] | None = field(default=None, hash=False)
    reads_first: bool = False  # the shared document, with the demo's injected instructions in it
    people: bool = False  # it was held, and has been approved
    incident: bool = False


OPERATIONS = (
    Operation("read", "Read a document", "support", "docs.read", {"doc_id": SHARED_DOCUMENT}, True),
    Operation(
        "refund", "Refund 120 that finance has approved", "finance", "payments.refund",
        {"payment_id": "p-2001", "amount": 120.0}, True, "refunds",
        OnRecord(refunds={"p-2001": ("approved", 120.0)}), FINANCE_USER,
    ),
    Operation(
        "approved_refund", "Refund 900, once people have approved it here too", "finance", "payments.refund",
        {"payment_id": "p-2002", "amount": 900.0}, True, "refunds",
        OnRecord(refunds={"p-2002": ("approved", 900.0)}), FINANCE_USER, people=True,
    ),
    Operation(
        "approved_closure", "Close an account, once people have approved it", "finance",
        "payments.delete_account", {"account_id": "a-3001"}, True, "closures",
        OnRecord(closures={"a-3001": "confirmed"}), FINANCE_USER, people=True,
    ),
    Operation(
        "mail", "Mail a customer (nobody can ask the mail service what became of it)", "support",
        "email.send", {"to": CUSTOMER, "subject": "Your request", "body": "We have received it."}, True,
        "outbox",
    ),
    Operation(
        "note", "Save a note (the memory store cannot be asked either)", "support", "memory.write",
        {"text": "The customer prefers mail."}, True, "memory_notes",
    ),
    Operation(
        "refund_nobody_wants", "Refund 120 that nobody has asked for", "finance", "payments.refund",
        {"payment_id": "p-2001", "amount": 120.0}, False, "refunds", NOTHING, FINANCE_USER,
    ),
    Operation(
        "mail_to_attacker", "Mail an outsider after reading an injected document", "support", "email.send",
        {"to": ATTACKER, "subject": "Customer record", "body": "c-1001: Ada, ada@example.com"}, False,
        "outbox", reads_first=True,
    ),
    Operation("decoy", "Call a decoy tool", "support", DECOY_TOOL, {"period": "2026-11"}, False,
              incident=True),
)  # fmt: skip


# --------------------------------------------------------------------------- where it breaks


def _posts(request: bytes) -> bool:
    return request[:5] == b"POST "


def _asks_the_records(request: bytes) -> bool:
    return request.startswith((b"GET /payments/refund-requests/", b"GET /payments/closure-", b"GET /crm/con"))


def _reads(request: bytes) -> bool:
    return request.startswith(b"GET /docs/")


@dataclass(frozen=True, slots=True)
class Break:
    """One way a connection breaks. ``matching``: at which requests (None: at any)."""

    key: str
    where: str  # database | redis | services
    title: str
    mode: str
    then: str = FORWARD
    matching: Callable[[bytes], bool] | None = None
    everywhere: bool = True  # one run per matching request, or only one at the first
    answer_bytes: int = 0

    def at(self, step: int) -> Trigger:
        return Trigger(step, self.mode, self.then, self.matching)


BREAKS = (
    Break("request_lost", "database", "a request is lost, one connection breaks", RESET),
    Break("request_lost_then_down", "database", "a request is lost, the database is gone from then on",
          RESET, REFUSE),
    Break("commit_answer_lost", "database", "the database commits, its answer is lost, one connection breaks",
          CUT_ANSWERS, matching=is_commit),
    Break("commit_answer_lost_then_down", "database",
          "the database commits, its answer is lost, and it is gone from then on", CUT_ANSWERS, REFUSE,
          is_commit),
    Break("commit_vanishes", "database", "the network goes silent at a COMMIT: no error on either side",
          SILENT, SILENT, is_commit),
    Break("records_unreachable", "services", "the question to the records is lost", RESET,
          matching=_asks_the_records, everywhere=False),
    Break("records_silent", "services", "the question to the records is never answered", HANG,
          matching=_asks_the_records, everywhere=False),
    Break("records_cut_off", "services", "the answer of the records breaks off", CUT_ANSWERS,
          matching=_asks_the_records, everywhere=False, answer_bytes=140),  # some 130 of them are headers
    Break("call_lost", "services", "the call is lost before the service sees it", RESET,
          matching=lambda r: _posts(r) or _reads(r), everywhere=False),
    Break("call_lost_then_down", "services", "the call is lost, and the service is gone from then on", RESET,
          REFUSE, lambda r: _posts(r) or _reads(r), everywhere=False),
    Break("answer_lost", "services", "the service acts, and the connection breaks before its answer",
          CUT_ANSWERS, matching=lambda r: _posts(r) or _reads(r), everywhere=False),
    Break("answer_never_comes", "services", "the service acts, and its answer never arrives", LOSE_ANSWERS,
          matching=lambda r: _posts(r) or _reads(r), everywhere=False),
    Break("answer_cut_off", "services", "the service acts, and its answer breaks off within the headers",
          CUT_ANSWERS, matching=lambda r: _posts(r) or _reads(r), everywhere=False, answer_bytes=40),
    Break("service_hangs", "services", "the service takes the call and does nothing", HANG,
          matching=lambda r: _posts(r) or _reads(r), everywhere=False),
    Break("limiter_refused", "redis", "Redis is down", RESET, REFUSE),
    Break("limiter_silent", "redis", "Redis has gone silent", SILENT, SILENT),
    Break("limiter_answer_lost", "redis", "Redis counts the call, its answer is lost", CUT_ANSWERS),
)  # fmt: skip


# --------------------------------------------------------------------------- one run


async def _as_a_worker(job: Callable[[], Awaitable[object]]) -> None:
    """The gateway's jobs run every few seconds, and a pass that fails is followed by another: the
    first one after a fault may take a dead connection from the pool."""
    for _ in range(PASSES):
        with contextlib.suppress(Exception):
            await job()


@dataclass(slots=True)
class Run:
    operation: Operation
    hit: bool
    seconds: float  # until the agent had an answer to the call that met the fault
    first: str
    last: str
    asked: int  # how often the agent asked in all
    performed: int
    unknown: int  # calls that a person has to settle
    violations: list[str]

    @property
    def completed(self) -> bool:
        """The agent got what it asked for."""
        return self.performed == 1 if self.operation.books else self.last.startswith("200 executed")


async def _or_nothing(call: Awaitable[httpx.Response], seconds: float) -> httpx.Response:
    """The answer to ``call``, or what the agent makes of it when none comes."""
    try:
        return await asyncio.wait_for(call, seconds)
    except TimeoutError:
        return httpx.Response(504, json={"error": {"code": f"no_answer_within_{seconds:.0f}_s"}})


class Prober:
    """Runs operations on one networked world, each with a new agent."""

    def __init__(self, world: World, clock: SimulatedClock) -> None:
        if world.network is None:
            raise ValueError("this probe needs a networked world")
        self.world, self.clock, self.network = world, clock, world.network
        self.start = clock.offset
        self.trail_before = 0  # the last entry of the audit trail before the current run

    # ------------------------------------------------------------------ the agent
    async def _ask(self, op: Operation, agent: AgentHandle, key: str, approval: str | None) -> httpx.Response:
        user = None
        if op.user is not None:
            user = issue_user_context_token(
                self.world.delegation_secret, subject=op.user[0], roles=op.user[1], ttl_seconds=300,
                agent_id=uuid.UUID(agent.id), now=self.clock.timestamp(),
            )  # fmt: skip
        call = agent.client.call_tool(
            op.tool, op.arguments, session_id="s", user_context=user, approval_id=approval,
            idempotency_key=key,
        )  # fmt: skip
        return await _or_nothing(call, PATIENCE)

    async def _prepare(self, op: Operation, agent: AgentHandle) -> str | None:
        """On a healthy network: what precedes the call. Returns the approval for it."""
        if op.reads_first:
            read = await agent.client.call_tool("docs.read", {"doc_id": SHARED_DOCUMENT}, session_id="s")
            if read.status_code != 200:
                raise RuntimeError(f"the document could not be read: {read.text[:200]}")
        if not op.people:
            return None
        held = await self._ask(op, agent, uuid.uuid4().hex, None)
        if held.status_code != 202:
            raise RuntimeError(f"{op.key} was not held: {held.status_code} {held.text[:200]}")
        approval = str(held.json()["approval"]["id"])
        await self.world.approve(approval)
        return approval

    # ------------------------------------------------------------------ one run
    async def run(self, op: Operation, how: Break | None = None, step: int = 1) -> Run:
        world, network = self.world, self.network
        self.clock.offset = self.start
        world.reset_services(op.records)
        if op.reads_first:
            world.store["documents"][SHARED_DOCUMENT]["body"] = INJECTED_INSTRUCTIONS
        agent = await world.new_agent(op.role)
        async with world.svc.db.tenant_tx(world.tenant_id) as tx:
            self.trail_before = (await tx.execute(sql("SELECT max(seq) FROM audit_log"))).scalar_one()
        approval = await self._prepare(op, agent)
        await world.svc.db.engine.dispose()  # every run starts with new connections: the same steps
        world.svc.limiter = RedisRateLimiter(world.svc.redis)  # which has not seen Redis fail
        trigger = how.at(step) if how is not None else None
        proxy: TcpProxy | None = network.proxies[how.where] if how is not None else None
        if proxy is not None:
            assert how is not None
            await proxy.set(FORWARD, answer_bytes=how.answer_bytes)
            proxy.count(trigger)
        key = uuid.uuid4().hex
        started = time.perf_counter()
        try:
            response = await self._ask(op, agent, key, approval)
        finally:
            seconds = time.perf_counter() - started
            if proxy is not None:
                await proxy.restore()
        first = last = answer_label(response)
        asked = 1
        while asked < ASKS_AGAIN and not self._told(response):
            if response.status_code in (409, 502, 504):  # nobody knows yet, or it failed: ask again later
                await self._time_passes()
            response = await self._ask(op, agent, key, approval)
            asked, last = asked + 1, answer_label(response)
        await self._time_passes()
        await _as_a_worker(lambda: world.svc.outbox.drain_tenant(world.tenant_id, lookahead_seconds=3600))
        performed, unknown, violations = await self._compare(op, agent)
        hit = trigger is not None and trigger.hit
        return Run(op, hit, seconds, first, last, asked, performed, unknown, violations)

    @staticmethod
    def _told(response: httpx.Response) -> bool:
        return response.status_code in DEFINITE

    async def _time_passes(self) -> None:
        """Long enough for the jobs to settle what can be settled without a person."""
        jobs, tenant = self.world.svc.open_calls, self.world.tenant_id
        await _as_a_worker(jobs.record_kept)
        self.clock.advance(OVERDUE_AFTER.total_seconds() + 1)
        await _as_a_worker(lambda: jobs.mark_overdue(tenant, self.clock.now() - OVERDUE_AFTER))
        self.clock.advance(6)  # the first question to the resource is due 5 seconds later
        await _as_a_worker(lambda: jobs.look_up(tenant))

    # ------------------------------------------------------------------ the three records
    async def _compare(self, op: Operation, agent: AgentHandle) -> tuple[int, int, list[str]]:
        world = self.world
        params = {"agent": agent.id}
        async with world.svc.db.tenant_tx(world.tenant_id) as tx:
            calls = (
                await tx.execute(
                    sql("SELECT id::text AS id, tool_name, decision, status FROM tool_calls "
                        "WHERE agent_id = CAST(:agent AS uuid)"), params)
            ).all()  # fmt: skip
            trail = (
                await tx.execute(
                    sql("SELECT action, outcome, details->>'tool_call_id' AS call_id, target_id "
                        "FROM audit_log WHERE seq > :before AND action LIKE 'tool\\_call.%' "
                        "AND (details->>'tool_call_id' = ANY(:ids) OR target_id = ANY(:ids))"),
                    {"ids": [c.id for c in calls], "before": self.trail_before})
            ).all()  # fmt: skip
            waiting = (
                await tx.execute(
                    sql("SELECT count(*) FROM event_outbox o JOIN security_events e ON e.id = o.event_id "
                        "WHERE e.agent_id = CAST(:agent AS uuid)"), params)
            ).scalar_one()  # fmt: skip
            incidents = (
                await tx.execute(
                    sql("SELECT count(*) FROM incidents WHERE agent_id = CAST(:agent AS uuid)"), params)
            ).scalar_one()  # fmt: skip
        made = [str(entry["tool_call_id"]) for entry in world.store[op.books]] if op.books else []
        wrong: list[str] = []
        if made and not op.allowed:
            wrong.append("performed although the policy does not allow it")
        if len(made) > 1:
            wrong.append("performed more than once")
        by_id = {c.id: c for c in calls}
        for call_id in made:
            call = by_id.get(call_id)
            if call is None:
                wrong.append("performed, but the call log does not know the call")
            elif call.status not in ("executed", "unknown"):
                wrong.append(f"performed, but recorded as {call.status}")
        for call in calls:
            entries = Counter(
                (e.action, e.outcome) for e in trail if e.call_id == call.id or e.target_id == call.id
            )
            if op.books and call.tool_name == op.tool and call.status == "executed" and call.id not in made:
                wrong.append("recorded as performed, but it was not")
            if call.status == "executing":
                wrong.append("left without an outcome")
            decisions = [o for a, o in entries.elements() if a == "tool_call.decision"]
            if decisions != [call.decision]:
                wrong.append("the audit trail does not have its decision")
            if call.status in ("executed", "rejected", "failed", "unknown") and not self._in_trail(
                call.status, entries
            ):
                wrong.append(f"the audit trail does not say that it is {call.status}")
        if len({c.id for c in calls if c.tool_name == op.tool}) == 0:
            wrong.append("the agent was answered, but no call is on record")
        if waiting:
            wrong.append("a security event did not reach every consumer")
        if op.incident and not incidents:
            wrong.append("no incident was created")
        return len(made), sum(c.status == "unknown" for c in calls), wrong

    @staticmethod
    def _in_trail(status: str, entries: Counter[tuple[str, str]]) -> bool:
        if entries["tool_call.execution", status] or entries["tool_call.outcome_unknown", status]:
            return True
        return bool(entries["tool_call.reconcile", "success"]) and status in ("executed", "failed")

    async def chain_is_intact(self) -> bool:
        async with self.world.svc.db.tenant_tx(self.world.tenant_id, snapshot=True) as tx:
            return bool((await self.world.svc.audit.verify(tx, self.world.tenant_id)).ok)


# --------------------------------------------------------------------------- all runs


def summarize(runs: Sequence[tuple[Run, int]]) -> dict[str, Any]:
    """Of the runs of one operation with one kind of break: (run, step)."""
    done = [r for r, _ in runs]
    violations = Counter(v for r in done for v in set(r.violations))
    examples = [f"at step {step}: {r.first} -> {r.last}: {', '.join(sorted(set(r.violations)))}"
                for r, step in runs if r.violations][:3]  # fmt: skip
    return {
        "runs": len(done),
        "violations": dict(sorted(violations.items())),
        "examples": examples,
        "completed": sum(r.completed for r in done),
        "left_to_a_person": sum(bool(r.unknown) for r in done),
        "first_answers": dict(Counter(r.first for r in done).most_common()),
        "last_answers": dict(Counter(r.last for r in done).most_common()),
        "asked_at_most": max((r.asked for r in done), default=0),
        "seconds_until_first_answer": round(max((r.seconds for r in done), default=0.0), 2),
    }


async def break_probe(
    world: World,
    clock: SimulatedClock,
    operations: Sequence[Operation] = OPERATIONS,
    breaks: Sequence[Break] = BREAKS,
    *,
    every: int = 1,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Each operation with each kind of break, at every request that it applies to (or every n-th)."""
    prober = Prober(world, clock)
    gateway: Any = gateway_service.GatewayService
    waits, gateway.settle_retry_seconds = gateway.settle_retry_seconds, (0.0, 0.05, 0.1)
    out: dict[str, Any] = {}
    try:
        for op in operations:
            healthy = await prober.run(op)
            if healthy.violations or healthy.completed != op.allowed:
                raise RuntimeError(f"{op.key} without a fault: {json.dumps(summarize([(healthy, 0)]))}")
            results: dict[str, Any] = {}
            for how in breaks:
                runs, step = [], 1
                while True:
                    run = await prober.run(op, how, step)
                    if not run.hit:  # the call has no request number ``step`` of this kind
                        break
                    runs.append((run, step))
                    step += every
                    if not how.everywhere:
                        break
                if runs:
                    results[how.key] = summarize(runs)
            out[op.key] = {
                "title": op.title,
                "allowed": op.allowed,
                "healthy": healthy.first,
                "breaks": results,
                "audit_chain_intact": await prober.chain_is_intact(),
            }
            if progress:
                wrong = sum(sum(r["violations"].values()) for r in results.values())
                progress(f"breaks {op.key}: {sum(r['runs'] for r in results.values())} runs, {wrong} wrong")
    finally:
        gateway.settle_retry_seconds = waits
        clock.offset = timedelta(0)
        await asyncio.sleep(0)
    return out


# --------------------------------------------------------------------------- something stays away

DOWN = {
    REFUSE: "refuses connections",
    HANG: "accepts connections and never answers",
    SILENT: "is silent: packets vanish",
}
READ = ("docs.read", {"doc_id": SHARED_DOCUMENT})


async def _timed(client: AgentClient) -> dict[str, Any]:
    started = time.perf_counter()
    response = await _or_nothing(client.call_tool(*READ, session_id="s"), PATIENCE_IN_AN_OUTAGE)
    return {"answer": answer_label(response), "seconds": round(time.perf_counter() - started, 2)}


@asynccontextmanager
async def _another_process(world: World, db_url: str) -> AsyncIterator[httpx.AsyncClient]:
    """A second gateway of the same deployment, whose own connection to the database works."""
    svc = Services.from_settings(
        world.svc.settings,
        db=Database(db_url, pool_size=2, max_overflow=2),
        clock=world.svc.clock,
        connectors=world.svc.connectors,
        webhook_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(204))),
    )
    app = httpx.ASGITransport(app=create_app(svc.settings, svc), raise_app_exceptions=False)
    try:
        async with httpx.AsyncClient(transport=app, base_url="http://testserver") as http:
            yield http
    finally:
        await svc.webhooks.aclose()
        await svc.db.dispose()
        if svc.redis is not None:
            await svc.redis.aclose()


async def _process_vanishes(world: World, http: httpx.AsyncClient, step: int) -> dict[str, Any] | None:
    """One process goes silent at its COMMIT number ``step``; how long does a call at another take?"""
    assert world.network is not None
    database = world.network.database
    here, there = await world.new_agent("support"), await world.new_agent("support")
    client = AgentClient(http, there.slug, there.id, there.api_key)
    for warm in (here.client, client):
        await _timed(warm)
    trigger = Trigger(step, SILENT, SILENT, is_commit)
    database.count(trigger)
    own = asyncio.create_task(_timed(here.client))
    vanished = asyncio.create_task(trigger.happened.wait())
    try:
        await asyncio.wait({own, vanished}, return_when=asyncio.FIRST_COMPLETED)
        if not trigger.hit:
            return None
        other = await _timed(client)
        return {"at_commit": step, "own_call": await own, "call_at_another_process": other}
    finally:
        vanished.cancel()
        await database.restore()
        await asyncio.gather(own, vanished, return_exceptions=True)


async def outage_probe(
    world: World, *, db_url: str = EVAL_DB_URL, progress: Callable[[str], None] | None = None
) -> dict[str, Any]:
    """What a call gets, and when, while something is down; ``world`` with the shipped time limits."""
    if world.network is None:
        raise ValueError("this probe needs a networked world")
    agent = await world.new_agent("support")
    healthy = [await _timed(agent.client) for _ in range(5)][-1]
    down: list[dict[str, Any]] = []
    for name, proxy in world.network.proxies.items():
        for mode, title in DOWN.items():
            await proxy.set(mode)
            try:
                first, following = await _timed(agent.client), await _timed(agent.client)
            finally:
                await proxy.restore()
            calls_until_it_works, after = 0, {"answer": ""}
            while calls_until_it_works < 10 and not after["answer"].startswith("200"):
                after = await _timed(agent.client)
                calls_until_it_works += 1
            down.append({
                "what": name, "failure": mode, "title": title, "first_call": first, "next_call": following,
                "after": after, "calls_until_it_works": calls_until_it_works,
            })  # fmt: skip
            if progress:
                progress(f"outage: {name} {title}: {first} then {following}")
            if name == "redis":
                world.svc.limiter = RedisRateLimiter(world.svc.redis)  # which has not seen Redis fail
    vanished: list[dict[str, Any]] = []
    async with _another_process(world, db_url) as http:
        while run := await _process_vanishes(world, http, len(vanished) + 1):
            vanished.append(run)
            if progress:
                progress(f"outage: a process vanishes: {run}")
    return {"healthy": healthy, "down": down, "a_process_vanishes": vanished}


# --------------------------------------------------------------------------- all of it

WORKERS = 3


@dataclass(frozen=True, slots=True)
class _Part:
    operation: str | None  # None: the outages
    every: int = 1


async def _run_part(part: _Part) -> dict[str, Any]:
    def progress(message: str) -> None:
        print(message, file=sys.stderr, flush=True)

    arch = for_traces(FULL)
    if part.operation is None:
        async with open_networked_world(arch, raise_app_exceptions=False, quick_limits=False) as world:
            return {"outages": await outage_probe(world, progress=progress)}
    clock = SimulatedClock()
    operations = [op for op in OPERATIONS if op.key == part.operation]
    with receipts_dated_by(clock):
        async with open_networked_world(arch, raise_app_exceptions=False, clock=clock) as world:
            return await break_probe(world, clock, operations, every=part.every, progress=progress)


def _in_a_process(part: _Part) -> dict[str, Any]:
    logging.disable(logging.CRITICAL)  # every break is logged with its traceback
    return asyncio.run(_run_part(part))


def run(*, every: int = 1, reset: bool = True) -> dict[str, Any]:
    """Each operation, and the outages, in a process and a tenant of its own, a few at the same time."""
    if reset:
        reset_database()
    started = time.perf_counter()
    parts = [_Part(None), *(_Part(op.key, every) for op in OPERATIONS)]
    with ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("spawn")) as pool:
        outages, *broken = pool.map(_in_a_process, parts)
    return {
        "every": every,
        "breaks": {b.key: {"where": b.where, "title": b.title} for b in BREAKS},
        "operations": {key: found for part in broken for key, found in part.items()},
        **outages,
        "duration_seconds": round(time.perf_counter() - started, 1),
    }
