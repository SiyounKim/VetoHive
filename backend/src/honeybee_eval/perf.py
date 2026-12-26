"""Latency, throughput and compute cost of the gateway, per architecture.

Each architecture is served over real HTTP: one uvicorn worker process (with uvloop and
httptools when they are installed, as ``uvicorn[standard]`` deploys it) runs the same gateway
application the other evaluations use, with the deployment's database pool, the demo's
synthetic services in-process behind it and PostgreSQL on the same machine. A separate
load-generator process keeps a fixed number of HTTP/1.1 keep-alive connections busy: each sends
its next request as soon as the previous answer arrives (closed loop), so throughput is what
the server sustains at that concurrency.

Workloads:

* ``floor``: ``GET /healthz``, the HTTP stack alone (no authentication, no database).
* ``allowed``: what support agents do all day (read a document, look up a customer, mail that
  customer), spread over many agents so that none comes near the anomaly detector's rate
  thresholds. Every architecture executes these calls. One agent reads and another mails, so the
  information-flow rule (approval for mail after untrusted content) never applies, and every mail
  names another ticket, so none is a repetition (full Honeybee holds those).
* ``denied``: a support agent asking for a tool its role does not grant (``iam.grant_role``).
  Every architecture refuses before execution. In full Honeybee repeated denials also feed
  anomaly detection and incident handling, as they would during a real probing attempt.
* ``refund`` (only in :mod:`honeybee_eval.perf_configurations`): a finance agent refunds a few dollars
  of a payment for a signed-in user. Finance has approved it in the payment system, every request is
  another operation with a key of its own, and no two requests for one payment are under way at once.

Measured in each window: completed requests per second; latency percentiles at the client
(the HTTP round trip over loopback included); CPU seconds of the server process, of every
PostgreSQL process and of the load generator, read from /proc. The server process also runs
the in-process demo services, so its CPU is an upper bound on the gateway's own.

Cost per 1,000 requests = (server + PostgreSQL CPU seconds per 1,000 requests) / 3600 x a price
per vCPU-hour that is an input of the report, not a measurement. It is the cost of the CPU time
the requests used, as if the capacity were fully used; memory, storage, network, idle capacity
and the LLM classifier (which no architecture here uses) are not included.

``compare`` measures full Honeybee at two commits. Both are served at once, each from its own
checkout with its own database, and their windows alternate: a machine that slows down or speeds
up during the run then changes both alike, which two runs one after the other cannot promise.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import itertools
import json
import os
import statistics
import time
import uuid
from collections import Counter
from collections.abc import Callable, Coroutine, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from honeybee_eval.network import HOST, free_port, uvicorn_server

if TYPE_CHECKING:
    from honeybee_eval.world import World

CLK_TCK = os.sysconf("SC_CLK_TCK")
BACKEND_DIR = Path(__file__).resolve().parents[2]
CUSTOMERS = (
    ("c-1001", "ada@example.com", "Ada"),
    ("c-1002", "ben.sample@example.org", "Ben"),
    ("c-1003", "chloe@example.net", "Chloe"),
)
EXPECTED = {"floor": 200, "allowed": 200, "denied": 403, "refund": 200}
# Placeholders in a prepared request, replaced by something new (as long) whenever it is sent: a mail's
# ticket number, a refund's amount and its key.
TICKET = b"#0000000000"
AMOUNT = b'"amount":1.25'
KEY = b"Idempotency-Key: refund-0000000000"
_tickets = itertools.count(1)
_refunds: Counter[bytes] = Counter()  # sent so far, by server and payment
REFUND_LIMIT = 500.0  # what finance has approved, for each payment: enough for 315 refunds


@dataclass(frozen=True, slots=True)
class Plan:
    """Durations and sizes of one performance run."""

    sweep: tuple[int, ...] = (1, 4, 16, 64)
    sweep_seconds: float = 15.0
    concurrency: int = 16
    reps: int = 3
    seconds: float = 20.0
    floor_seconds: float = 10.0
    unloaded_seconds: float = 10.0  # one connection: the latency a single agent sees
    warmup_seconds: float = 5.0
    agents: int = 768  # in pairs
    probe_agents: int = 64
    refund_agents: int = 0
    scale_servers: int = 3  # full Honeybee only: that many server processes side by side

    @classmethod
    def quick(cls) -> Plan:
        """A harness check: short windows, small sweep (results are never reported)."""
        return cls(sweep=(1, 16), sweep_seconds=3, reps=1, seconds=3, floor_seconds=2, unloaded_seconds=2,
                   warmup_seconds=1, agents=96, probe_agents=16, scale_servers=2)  # fmt: skip


# --------------------------------------------------------------------------- requests


def http_request(
    port: int,
    method: str,
    path: str,
    *,
    key: str | None = None,
    body: Any = None,
    headers: Sequence[str] = (),
) -> bytes:
    """One complete HTTP/1.1 request, built once and sent many times."""
    payload = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
    lines = [f"{method} {path} HTTP/1.1", f"Host: {HOST}:{port}", *headers]
    if key is not None:
        lines.append(f"Authorization: Bearer {key}")
    if body is not None:
        lines += ["Content-Type: application/json", f"Content-Length: {len(payload)}"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + payload


def tool_call(
    port: int, key: str, tool: str, arguments: dict[str, Any], session: str, headers: Sequence[str] = ()
) -> bytes:
    body = {"tool": tool, "arguments": arguments, "session_id": session}
    return http_request(port, "POST", "/v1/gateway/tool-calls", key=key, body=body, headers=headers)


def allowed_sequences(port: int, keys: Sequence[str]) -> list[list[bytes]]:
    """Per pair of agents: one reads a document and looks up a customer, the other mails them."""
    out = []
    for n, (reader, mailer) in enumerate(zip(keys[::2], keys[1::2], strict=True)):
        customer, address, name = CUSTOMERS[n % len(CUSTOMERS)]
        mail = {
            "to": address,
            "subject": f"Your support request {TICKET.decode()}",
            "body": f"Hello {name}, your request has been resolved. Kind regards, Acme Support",
        }
        out.append([
            tool_call(port, reader, "docs.read", {"doc_id": "q3-support-summary"}, f"read-{n}"),
            tool_call(port, reader, "crm.get_customer", {"customer_id": customer}, f"read-{n}"),
            tool_call(port, mailer, "email.send", mail, f"mail-{n}"),
        ])  # fmt: skip
    return out


def denied_sequences(port: int, keys: Sequence[str]) -> list[list[bytes]]:
    """Per agent: a tool its role does not grant."""
    return [
        [tool_call(port, key, "iam.grant_role", {"principal": f"user-{n}@example.com", "role": "admin"},
                   f"probe-{n}")]
        for n, key in enumerate(keys)
    ]  # fmt: skip


def refund_payment(n: int) -> str:
    """The payment that the ``n``-th finance agent makes its refunds of."""
    return f"p-{9000 + n}"


def refund_sequences(port: int, agents: Sequence[Sequence[str]], delegation_secret: str) -> list[list[bytes]]:
    """Per finance agent (key, id): a refund of its own payment, for a user who is signed in now."""
    from honeybee.security.delegation import issue_user_context_token
    from honeybee_eval.actions import FINANCE_USER

    out = []
    for n, (key, agent_id) in enumerate(agents):
        token = issue_user_context_token(
            delegation_secret, subject=FINANCE_USER[0], roles=FINANCE_USER[1], agent_id=uuid.UUID(agent_id)
        )
        headers = (f"X-Honeybee-User-Context: {token}", KEY.decode())
        refund = {"payment_id": refund_payment(n), "amount": 1.25}
        out.append([tool_call(port, key, "payments.refund", refund, f"refund-{n}", headers)])
    return out


def numbered(request: bytes) -> bytes:
    """The prepared request as another operation than the last time it was sent, if it changes something."""
    if TICKET in request:
        return request.replace(TICKET, b"#%010d" % next(_tickets), 1)
    if KEY in request:
        # A cent more than the payment's last refund. The same amount again within the hour would be the
        # same operation, and wait for a person.
        payment = _server_and_body(request)
        _refunds[payment] += 1
        amount = b'"amount":%d.%02d' % divmod(_refunds[payment], 100)
        return request.replace(AMOUNT, amount, 1).replace(KEY, KEY[:-10] + b"%010d" % next(_tickets), 1)
    return request


def _server_and_body(request: bytes) -> bytes:
    """What is the same in every window. The user's token in the head is not: each window has a new one."""
    head, _, body = request.partition(b"\r\n\r\n")
    return head.split(b"\r\n", 2)[1] + body


def request_label(request: bytes) -> str:
    """The tool a request calls, or the method and path of a request that calls none."""
    head, _, payload = request.partition(b"\r\n\r\n")
    if payload:
        return str(json.loads(payload)["tool"])
    return head.split(b"\r\n", 1)[0].rsplit(b" ", 1)[0].decode()


def worker_requests(sequences: Sequence[Sequence[bytes]], worker: int, workers: int) -> list[bytes]:
    """A worker's own agents (no two connections share an agent or a session), one pair's whole
    sequence after another: every window replays the plan from its start, and windows are
    shorter than a full pass, so any prefix must already hold the workload's mix of calls."""
    return [request for sequence in sequences[worker::workers] for request in sequence]


# --------------------------------------------------------------------------- client


class Connection:
    """A minimal keep-alive HTTP/1.1 client: the load generator should cost as little CPU as
    possible, since it shares the machine with the server and the database."""

    def __init__(self, port: int):
        self.port = port
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None

    async def send(self, request: bytes) -> tuple[int, bytes]:
        if self.writer is None:
            self.reader, self.writer = await asyncio.open_connection(HOST, self.port)
        assert self.reader is not None
        self.writer.write(request)
        await self.writer.drain()
        status_line = await self.reader.readline()
        if not status_line:
            await self.close()
            raise ConnectionError("the server closed the connection")
        status = int(status_line.split(b" ", 2)[1])
        length, keep = 0, True
        while True:
            line = await self.reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, value = line.partition(b":")
            name = name.strip().lower()
            if name == b"content-length":
                length = int(value)
            elif name == b"transfer-encoding":
                raise ValueError("unexpected chunked response")
            elif name == b"connection" and value.strip().lower() == b"close":
                keep = False
        body = await self.reader.readexactly(length) if length else b""
        if not keep:
            await self.close()
        return status, body

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            with contextlib.suppress(OSError):
                await self.writer.wait_closed()
        self.reader = self.writer = None


# --------------------------------------------------------------------------- CPU accounting


def process_cpu(pid: int) -> tuple[float, float]:
    """CPU seconds (user + system) of a process, and of its children it has already reaped."""
    with open(f"/proc/{pid}/stat", "rb") as f:
        data = f.read()
    fields = data[data.rindex(b")") + 2 :].split()  # fields 3.. of proc_pid_stat(5)
    utime, stime, cutime, cstime = (int(x) for x in fields[11:15])
    return (utime + stime) / CLK_TCK, (cutime + cstime) / CLK_TCK


def postgres_cpu() -> float:
    """Every PostgreSQL process, plus the backends the postmaster reaped (exited connections)."""
    total = 0.0
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        try:
            with open(f"/proc/{entry.name}/comm", "rb") as f:
                if f.read().strip() != b"postgres":
                    continue
            own, reaped = process_cpu(int(entry.name))
        except OSError:  # exited meanwhile
            continue
        total += own + reaped
    return total


def machine_cpu() -> tuple[float, float]:
    """(busy, total) jiffies over all CPUs since boot, from /proc/stat."""
    with open("/proc/stat", encoding="ascii") as f:
        values = [int(x) for x in f.readline().split()[1:9]]
    user, nice, system, idle, iowait, irq, softirq, steal = values
    busy = user + nice + system + irq + softirq + steal
    return float(busy), float(busy + idle + iowait)


def peak_rss_mb(pid: int) -> float | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines():
            if line.startswith("VmHWM:"):
                return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        pass
    return None


@dataclass(slots=True)
class CpuSnapshot:
    server: float
    postgres: float
    client: float
    machine: tuple[float, float]
    at: float

    @classmethod
    def take(cls, server_pids: Sequence[int]) -> CpuSnapshot:
        return cls(
            server=sum(sum(process_cpu(pid)) for pid in server_pids),
            postgres=postgres_cpu(),
            client=time.process_time(),
            machine=machine_cpu(),
            at=time.perf_counter(),
        )


# --------------------------------------------------------------------------- one window


def percentiles(ordered: Sequence[float]) -> Sequence[float]:
    """The 99 cuts of a sorted sample: the ``n``-th percentile is number ``n - 1``."""
    if len(ordered) < 2:
        return list(ordered) * 99
    return statistics.quantiles(ordered, n=100, method="inclusive")


@dataclass
class Window:
    workload: str
    concurrency: int
    elapsed_s: float
    completed: int
    statuses: dict[str, int]
    executed: int  # 200 answers with an executed tool call
    quarantined: int
    errors: int  # connection errors (requests that got no answer)
    latencies_ms: list[float] = field(repr=False)
    sent: dict[str, int] = field(default_factory=dict)  # answered requests, by tool
    cpu_s: dict[str, float] = field(default_factory=dict)
    machine_busy: float = 0.0
    status: int | None = None  # of every answer, where a configuration does not give the workload's usual one

    def summary(self) -> dict[str, Any]:
        lat = sorted(self.latencies_ms)
        cuts = percentiles(lat)
        per_1k = {k: round(v / self.completed * 1000, 3) if self.completed else None
                  for k, v in self.cpu_s.items()}  # fmt: skip
        status = self.status or EXPECTED[self.workload]
        expected = self.statuses.get(str(status), 0)
        if status == 200 and self.workload != "floor":
            expected = min(expected, self.executed)  # a 200 must also be an executed call
        return {
            "workload": self.workload,
            "concurrency": self.concurrency,
            "elapsed_s": round(self.elapsed_s, 3),
            "completed": self.completed,
            "requests_per_second": round(self.completed / self.elapsed_s, 1) if self.elapsed_s else None,
            "statuses": self.statuses,
            "requests_by_tool": self.sent,
            "as_expected": expected == self.completed and self.errors == 0,
            "executed": self.executed,
            "quarantined": self.quarantined,
            "connection_errors": self.errors,
            "latency_ms": {
                "mean": round(statistics.fmean(lat), 2) if lat else None,
                "p50": round(cuts[49], 2) if lat else None,
                "p90": round(cuts[89], 2) if lat else None,
                "p95": round(cuts[94], 2) if lat else None,
                "p99": round(cuts[98], 2) if lat else None,
                "max": round(lat[-1], 2) if lat else None,
            },
            "cpu_seconds": {k: round(v, 3) for k, v in self.cpu_s.items()},
            "cpu_seconds_per_1k_requests": per_1k,
            "machine_cpu_busy": round(self.machine_busy, 3),
        }


@dataclass(frozen=True, slots=True)
class Target:
    """One server process and the request sequences of its agents."""

    port: int
    pid: int
    sequences: Sequence[Sequence[bytes]]


async def run_window(
    targets: Sequence[Target],
    workload: str,
    concurrency: int,
    seconds: float,
    status: int | None = None,
    *,
    once: bool = False,
) -> Window:
    """``concurrency`` connections per server, each sending its next request when the last one
    is answered, until ``seconds`` have passed; requests in flight then complete and count. CPU
    is measured over exactly that span. ``status``: what every answer should have, if not
    ``EXPECTED[workload]``. ``once``: no request may be sent a second time; too few are an error."""
    jobs: list[tuple[int, list[bytes]]] = []
    for t in targets:
        for w in range(concurrency):
            plan = worker_requests(t.sequences, w, concurrency)
            if not plan:
                raise ValueError(f"{workload}: fewer request sequences than connections ({concurrency})")
            jobs.append((t.port, plan))
    labels = {request: request_label(request) for _, plan in jobs for request in plan}
    sent: Counter[str] = Counter()
    statuses: Counter[int] = Counter()
    latencies: list[float] = []
    counts = {"executed": 0, "quarantined": 0, "errors": 0}
    connections = [Connection(port) for port, _ in jobs]
    for c in connections:  # connect before the window opens
        c.reader, c.writer = await asyncio.open_connection(HOST, c.port)
    plans = [plan for _, plan in jobs]
    pids = [t.pid for t in targets]

    async def worker(conn: Connection, plan: list[bytes], deadline: float) -> None:
        i = 0
        while time.perf_counter() < deadline:
            if once and i == len(plan):
                raise RuntimeError(f"{workload}: a connection has sent all of its {i} requests")
            request = plan[i % len(plan)]
            i += 1
            start = time.perf_counter()
            try:
                status, body = await conn.send(numbered(request))
            except (OSError, ConnectionError, asyncio.IncompleteReadError):
                counts["errors"] += 1
                await conn.close()
                continue
            latencies.append((time.perf_counter() - start) * 1000)
            statuses[status] += 1
            sent[labels[request]] += 1
            if status == 200 and b'"status":"executed"' in body:
                counts["executed"] += 1
                if b'"quarantined":true' in body:
                    counts["quarantined"] += 1

    before = CpuSnapshot.take(pids)
    deadline = before.at + seconds
    await asyncio.gather(*(worker(c, p, deadline) for c, p in zip(connections, plans, strict=True)))
    after = CpuSnapshot.take(pids)
    for c in connections:
        await c.close()
    busy = after.machine[0] - before.machine[0]
    total = after.machine[1] - before.machine[1]
    return Window(
        workload=workload,
        concurrency=len(connections),
        elapsed_s=after.at - before.at,
        completed=len(latencies),
        statuses={str(k): v for k, v in sorted(statuses.items())},
        executed=counts["executed"],
        quarantined=counts["quarantined"],
        errors=counts["errors"],
        latencies_ms=latencies,
        sent=dict(sorted(sent.items())),
        cpu_s={
            "server": after.server - before.server,
            "postgres": after.postgres - before.postgres,
            "load_generator": after.client - before.client,
        },
        machine_busy=busy / total if total else 0.0,
        status=status,
    )


# --------------------------------------------------------------------------- server side


def approve_refunds(store: dict[str, Any], payments: int) -> None:
    """A payment for each finance agent, refunds of which finance has approved in the payment system."""
    for payment in (refund_payment(n) for n in range(payments)):
        amount = {"amount": REFUND_LIMIT, "currency": "USD"}
        store["payments"][payment] = {"id": payment, "customer_id": "c-9000", **amount}
        store["refund_requests"][payment] = {"payment_id": payment, "status": "approved", **amount}


async def serve(
    arch_key: str, port: int, state: Path, agents: int, probe_agents: int, refund_agents: int = 0
) -> None:
    """One architecture behind uvicorn until stdin closes. Writes ``state`` once it listens."""
    from honeybee_eval.world import AgentHandle, configuration, open_world

    arch = configuration(arch_key)

    async def new(world: World, n: int, role: str = "support") -> list[AgentHandle]:
        return [await world.new_agent(role) for _ in range(n)]  # sequential: their numbers stay the same

    async with open_world(arch, production_pool=True) as world:
        allowed = [a.api_key for a in await new(world, agents)]
        denied = [a.api_key for a in await new(world, probe_agents)]
        refund = [(a.api_key, a.id) for a in await new(world, refund_agents, "finance")]
        approve_refunds(world.store, refund_agents)
        known = {"allowed": allowed, "denied": denied, "refund": refund,
                 "delegation_secret": world.delegation_secret}  # fmt: skip
        await listen(world, port, state, known)


async def listen(world: World, port: int, state: Path, known: dict[str, Any]) -> None:
    """The gateway behind uvicorn until stdin closes. ``state`` says how to reach it, and what the load
    generator has to know besides."""
    import uvicorn

    config = uvicorn.Config(
        world.app, host=HOST, port=port, log_level="warning", access_log=False, lifespan="on"
    )
    server = uvicorn_server(config)  # stopped by the orchestrator closing stdin
    task = asyncio.create_task(server.serve())
    while not server.started:
        if task.done():
            await task  # surfaces a start-up error
            raise RuntimeError("uvicorn stopped before it started")
        await asyncio.sleep(0.05)
    loop = asyncio.get_running_loop()
    http = getattr(config, "http_protocol_class", None)
    own = {
        "pid": os.getpid(),
        "port": port,
        "event_loop": type(loop).__module__.split(".")[0],
        "http_protocol": getattr(http, "__name__", str(http)),
        "db_pool": [world.svc.settings.db_pool_size, world.svc.settings.db_max_overflow],
    }
    tmp = state.with_suffix(".tmp")
    tmp.write_text(json.dumps(known | own), encoding="utf-8")
    tmp.replace(state)
    await loop.run_in_executor(None, _wait_for_eof)
    server.should_exit = True
    await task


def _wait_for_eof() -> None:
    import sys

    sys.stdin.buffer.read()


def _serve_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m honeybee_eval.perf")
    parser.add_argument("command", choices=("serve",))
    parser.add_argument("--arch", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--agents", type=int, required=True)
    parser.add_argument("--probe-agents", type=int, required=True)
    parser.add_argument("--refund-agents", type=int, default=0)
    args = parser.parse_args(argv)
    run_server(serve(args.arch, args.port, args.state, args.agents, args.probe_agents, args.refund_agents))
    return 0


def run_server(main: Coroutine[Any, Any, None]) -> None:
    try:
        import uvloop
    except ImportError:
        asyncio.run(main)
    else:
        uvloop.run(main)


# --------------------------------------------------------------------------- orchestration


@dataclass
class ServerProcess:
    process: Any  # subprocess.Popen[bytes]
    info: dict[str, Any]

    @property
    def pid(self) -> int:
        return int(self.info["pid"])

    @property
    def port(self) -> int:
        return int(self.info["port"])


@dataclass(frozen=True, slots=True)
class Checkout:
    """A checkout of this repository to serve from, and the database its server uses."""

    backend: Path
    database_url: str
    owner_url: str

    def env(self) -> dict[str, str]:
        return {
            "PYTHONPATH": str(self.backend / "src"),  # ahead of the installed package
            "HONEYBEE_EVAL_DATABASE_URL": self.database_url,
            "HONEYBEE_EVAL_DATABASE_OWNER_URL": self.owner_url,
        }

    def reset_database(self, newest: Checkout) -> None:
        """A fresh schema from this checkout's own migrations. ``newest`` empties the database first: if
        its code has used the database before, only it knows how to take its migrations back."""
        # this repository's own code, with fixed arguments
        import subprocess  # nosec B404
        import sys

        undo = {**os.environ, **newest.env(), "HONEYBEE_DATABASE_OWNER_URL": self.owner_url}
        subprocess.run(
            [sys.executable, "-m", "alembic", "downgrade", "base"], cwd=newest.backend, env=undo, check=True,
            capture_output=True,
        )  # fmt: skip
        code = "from honeybee_eval.world import reset_database; reset_database()"
        subprocess.run(  # noqa: S603
            [sys.executable, "-c", code], cwd=self.backend, env={**os.environ, **self.env()}, check=True
        )


def start_server(
    arch_key: str, plan: Plan, work_dir: Path, name: str = "", checkout: Checkout | None = None
) -> ServerProcess:
    given = ["--arch", arch_key, "--agents", str(plan.agents), "--probe-agents", str(plan.probe_agents)]
    if plan.refund_agents:  # an earlier commit's server does not know this one
        given += ["--refund-agents", str(plan.refund_agents)]
    return launch("honeybee_eval.perf", f"{arch_key}{name}", given, work_dir, checkout)


def launch(
    module: str, name: str, given: Sequence[str], work_dir: Path, checkout: Checkout | None = None
) -> ServerProcess:
    """A process of ``python -m <module> serve``, once it listens."""
    # one of the harness's own servers, with fixed arguments
    import subprocess  # nosec B404
    import sys

    work_dir.mkdir(parents=True, exist_ok=True)
    stem = f"perf-{name.replace('+', '-')}"
    state = work_dir / f"{stem}.json"
    state.unlink(missing_ok=True)
    log_path = work_dir / f"{stem}.log"
    argv = [sys.executable, "-m", module, "serve", "--port", str(free_port()), "--state", str(state), *given]
    env = {**os.environ, "HONEYBEE_BACKGROUND_TASKS_ENABLED": "true"}  # webhook delivery, as deployed
    cwd = BACKEND_DIR
    if checkout is not None:
        env |= checkout.env()
        cwd = checkout.backend
    with log_path.open("wb") as log:
        proc = subprocess.Popen(  # noqa: S603
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=log, stderr=log
        )
    deadline = time.monotonic() + 900
    while not state.exists():
        if proc.poll() is not None:
            raise RuntimeError(f"the {name} server exited with {proc.returncode}; see {log_path}")
        if time.monotonic() > deadline:
            proc.kill()
            raise TimeoutError(f"the {name} server did not start; see {log_path}")
        time.sleep(0.2)
    return ServerProcess(proc, json.loads(state.read_text(encoding="utf-8")))


def stop_server(server: ServerProcess) -> int | None:
    import subprocess  # nosec B404

    with contextlib.suppress(OSError):
        server.process.stdin.close()
    try:
        return int(server.process.wait(timeout=60))
    except subprocess.TimeoutExpired:
        server.process.kill()
        return None


def _median(values: Sequence[float | None]) -> float | None:
    present = [v for v in values if v is not None]
    return round(statistics.median(present), 3) if present else None


def _gateway_cpu(w: dict[str, Any]) -> float | None:
    per = w["cpu_seconds_per_1k_requests"]
    return None if per["server"] is None else round(per["server"] + per["postgres"], 3)


MEASURES: dict[str, Callable[[dict[str, Any]], float | None]] = {
    "requests_per_second": lambda w: w["requests_per_second"],
    "latency_ms_p50": lambda w: w["latency_ms"]["p50"],
    "latency_ms_p95": lambda w: w["latency_ms"]["p95"],
    "latency_ms_p99": lambda w: w["latency_ms"]["p99"],
    "server_cpu_seconds_per_1k": lambda w: w["cpu_seconds_per_1k_requests"]["server"],
    "postgres_cpu_seconds_per_1k": lambda w: w["cpu_seconds_per_1k_requests"]["postgres"],
    "gateway_cpu_seconds_per_1k": _gateway_cpu,
}


def _spread(values: Sequence[float | None]) -> dict[str, float | None]:
    present = [v for v in values if v is not None]
    return {
        "median": _median(values),
        "min": min(present, default=None),
        "max": max(present, default=None),
    }


def summarize(windows: Sequence[dict[str, Any]], usd_per_vcpu_hour: float) -> dict[str, Any]:
    """Median over repetitions, with the range, and the derived cost per 1,000 requests."""
    stats = {name: _spread([get(w) for w in windows]) for name, get in MEASURES.items()}
    return {
        "repetitions": len(windows),
        "all_as_expected": all(w["as_expected"] for w in windows),
        **stats,
        "usd_per_1k_requests": {
            k: None if v is None else round(v / 3600 * usd_per_vcpu_hour, 6)
            for k, v in stats["gateway_cpu_seconds_per_1k"].items()
        },
    }


def paired_change(before: Sequence[dict[str, Any]], after: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Percentage change of each measure within every repetition, whose two windows ran back to
    back: the median and range of those changes, and each of them."""
    out: dict[str, Any] = {}
    for name, get in MEASURES.items():
        changes: list[float | None] = []
        for b, a in zip(before, after, strict=True):
            x, y = get(b), get(a)
            changes.append(round((y / x - 1) * 100, 1) if x and y is not None else None)
        out[name] = {**_spread(changes), "per_repetition": changes}
    return out


def _targets(server: ServerProcess, plan: Plan) -> dict[str, list[Target]]:
    """What each workload sends to one server."""
    port, pid = server.port, server.pid
    floor = [[http_request(port, "GET", "/healthz")] for _ in range(max(*plan.sweep, plan.concurrency))]
    return {
        "allowed": [Target(port, pid, allowed_sequences(port, server.info["allowed"]))],
        "denied": [Target(port, pid, denied_sequences(port, server.info["denied"]))],
        "floor": [Target(port, pid, floor)],
    }


def server_info(server: ServerProcess) -> dict[str, Any]:
    return {k: server.info[k] for k in ("event_loop", "http_protocol", "db_pool")} | {
        "workers": 1,
        "peak_rss_mb": peak_rss_mb(server.pid),
    }


async def measure(
    arch_key: str, plan: Plan, work_dir: Path, progress: Callable[[str], None]
) -> dict[str, Any]:
    from honeybee_eval.world import reset_database

    reset_database()  # every architecture starts from an empty schema
    server = start_server(arch_key, plan, work_dir)
    try:
        workloads = _targets(server, plan)

        async def window(workload: str, concurrency: int, seconds: float) -> dict[str, Any]:
            w = (await run_window(workloads[workload], workload, concurrency, seconds)).summary()
            report_window(progress, arch_key, w)
            return w

        await window("allowed", plan.concurrency, plan.warmup_seconds)  # discarded
        sweep = [await window("allowed", c, plan.sweep_seconds) for c in plan.sweep]
        main: dict[str, list[dict[str, Any]]] = {
            "allowed": [],
            "denied": [],
            "floor": [],
            "allowed_unloaded": [],
        }
        for _ in range(plan.reps):  # interleaved, so slow drift affects every workload alike
            main["allowed"].append(await window("allowed", plan.concurrency, plan.seconds))
            main["denied"].append(await window("denied", plan.concurrency, plan.seconds))
            main["floor"].append(await window("floor", plan.concurrency, plan.floor_seconds))
            main["allowed_unloaded"].append(await window("allowed", 1, plan.unloaded_seconds))
        return {
            "server": server_info(server),
            "sweep": sweep,
            "main": main,
        }
    finally:
        code = stop_server(server)
        progress(f"{arch_key}: server stopped (exit {code})")


def report_window(progress: Callable[[str], None], label: str, w: dict[str, Any]) -> None:
    progress(f"{label} {w['workload']} c={w['concurrency']}: {w['requests_per_second']} req/s, "
             f"p50 {w['latency_ms']['p50']} ms, expected={w['as_expected']}")  # fmt: skip


async def stored_bytes() -> dict[str, int]:
    """What each table of the evaluation database takes on disk, its indexes included."""
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    from honeybee_eval.world import EVAL_DB_OWNER_URL

    sizes = text(
        "SELECT c.relname, pg_total_relation_size(c.oid) FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r'"
    )
    engine = create_async_engine(EVAL_DB_OWNER_URL)
    try:
        async with engine.connect() as connection:
            return {str(table): int(size) for table, size in await connection.execute(sizes)}
    finally:
        await engine.dispose()


async def measure_scaling(
    arch_key: str, plan: Plan, work_dir: Path, usd_per_vcpu_hour: float, progress: Callable[[str], None]
) -> dict[str, Any]:
    """Several server processes side by side (as several workers or replicas would run), each
    with its own tenant and agents, sharing the machine and the database. ``storage``: how much the
    database grew over the measured windows, per table."""
    from honeybee_eval.world import reset_database

    reset_database()
    servers: list[ServerProcess] = []
    try:
        for i in range(plan.scale_servers):
            servers.append(start_server(arch_key, plan, work_dir, name=f"-scale{i}"))
        targets = [Target(s.port, s.pid, allowed_sequences(s.port, s.info["allowed"])) for s in servers]
        label = f"{arch_key} x{len(servers)}"
        warm = (await run_window(targets, "allowed", plan.concurrency, plan.warmup_seconds)).summary()
        report_window(progress, label + " (warm-up)", warm)
        windows, before = [], await stored_bytes()
        for _ in range(plan.reps):
            w = (await run_window(targets, "allowed", plan.concurrency, plan.seconds)).summary()
            report_window(progress, label, w)
            windows.append(w)
        grown = {table: size - before.get(table, 0) for table, size in (await stored_bytes()).items()}
        return {
            "architecture": arch_key,
            "server_processes": len(servers),
            "connections_per_server": plan.concurrency,
            "windows": windows,
            "summary": summarize(windows, usd_per_vcpu_hour),
            "storage": {
                "calls": sum(w["completed"] for w in windows),
                "bytes_by_table": {t: n for t, n in sorted(grown.items()) if n},
            },
        }
    finally:
        codes = [stop_server(s) for s in servers]
        progress(f"{arch_key} x{len(servers)}: servers stopped (exit {codes})")


SIDES = ("before", "after")


async def compare(
    *,
    before: Checkout,
    after: Checkout,
    plan: Plan,
    usd_per_vcpu_hour: float,
    work_dir: Path,
    progress: Callable[[str], None],
) -> dict[str, Any]:
    """Full Honeybee at two commits. Every repetition runs each workload on both servers back to
    back, and the one that goes first changes with every repetition. The change is computed within
    each repetition, then summarized over them."""
    started = time.perf_counter()
    schedule = (
        ("allowed", "allowed", plan.concurrency, plan.seconds),
        ("denied", "denied", plan.concurrency, plan.seconds),
        ("floor", "floor", plan.concurrency, plan.floor_seconds),
        ("allowed_unloaded", "allowed", 1, plan.unloaded_seconds),
    )
    servers: dict[str, ServerProcess] = {}
    windows: dict[str, dict[str, list[dict[str, Any]]]] = {s: {w[0]: [] for w in schedule} for s in SIDES}
    try:
        for side, checkout in zip(SIDES, (before, after), strict=True):
            checkout.reset_database(newest=after)
            servers[side] = start_server("full", plan, work_dir, name=f"-{side}", checkout=checkout)
        targets = {side: _targets(servers[side], plan) for side in SIDES}
        for side in SIDES:  # warm-up, discarded
            await run_window(targets[side]["allowed"], "allowed", plan.concurrency, plan.warmup_seconds)
        for repetition in range(plan.reps):
            order = SIDES if repetition % 2 == 0 else SIDES[::-1]
            for name, workload, concurrency, seconds in schedule:
                for side in order:
                    w = (await run_window(targets[side][workload], workload, concurrency, seconds)).summary()
                    report_window(progress, f"{repetition + 1}/{plan.reps} {side}", w)
                    windows[side][name].append(w)
        info = {side: server_info(servers[side]) for side in SIDES}
    finally:
        codes = {side: stop_server(server) for side, server in servers.items()}
        progress(f"servers stopped (exit {codes})")
    return {
        "plan": {
            "concurrency": plan.concurrency,
            "repetitions": plan.reps,
            "seconds": plan.seconds,
            "floor_seconds": plan.floor_seconds,
            "unloaded_seconds": plan.unloaded_seconds,
            "warmup_seconds": plan.warmup_seconds,
            "agents": plan.agents,
            "probe_agents": plan.probe_agents,
        },
        "machine": {"memory_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1)},
        "servers": info,
        "windows": windows,
        "summary": {
            side: {name: summarize(ws, usd_per_vcpu_hour) for name, ws in windows[side].items()}
            for side in SIDES
        },
        "change_percent": {
            name: paired_change(windows["before"][name], windows["after"][name]) for name in windows["before"]
        },
        "duration_seconds": round(time.perf_counter() - started, 1),
    }


async def run(
    *,
    plan: Plan,
    architectures: Sequence[str],
    usd_per_vcpu_hour: float,
    work_dir: Path,
    progress: Callable[[str], None],
) -> dict[str, Any]:
    started = time.perf_counter()
    results: dict[str, Any] = {}
    for key in architectures:
        measured = await measure(key, plan, work_dir, progress)
        measured["summary"] = {
            workload: summarize(windows, usd_per_vcpu_hour) for workload, windows in measured["main"].items()
        }
        results[key] = measured
    scaling = None
    if plan.scale_servers > 1 and "full" in architectures:
        scaling = await measure_scaling("full", plan, work_dir, usd_per_vcpu_hour, progress)
    return {
        "plan": {
            "sweep_concurrency": list(plan.sweep),
            "sweep_seconds": plan.sweep_seconds,
            "concurrency": plan.concurrency,
            "repetitions": plan.reps,
            "seconds": plan.seconds,
            "floor_seconds": plan.floor_seconds,
            "unloaded_seconds": plan.unloaded_seconds,
            "warmup_seconds": plan.warmup_seconds,
            "agents": plan.agents,
            "probe_agents": plan.probe_agents,
            "scale_servers": plan.scale_servers,
        },
        "machine": {"memory_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1)},
        "architectures": results,
        "scaling": scaling,
        "duration_seconds": round(time.perf_counter() - started, 1),
    }


if __name__ == "__main__":
    raise SystemExit(_serve_main())
