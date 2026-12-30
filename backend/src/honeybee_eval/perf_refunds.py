"""How long a refund takes at every level of integration (``python -m honeybee_eval perf-refunds``).

Before it decides, the gateway reads no record, or one to four, each at another company. Here equal
refunds go to a gateway at every level (:mod:`honeybee_eval.refund_shop`) over real HTTP. As in
:mod:`honeybee_eval.perf_configurations`, every level is served at the same time by a process of its own, only
one of them has work at any moment, and the one that goes first changes from step to step. A change
against the default settings is computed within each repetition.

Every request is a refund of its own: another payment, another ticket, another customer, another session, and
no agent asks for more than 20, as many as may wait for people. Two kinds of refunds:

* ``held``: above the limit for a person's look. Every level answers alike that somebody has to decide, so
  the difference between two levels is what reading and checking the records costs.
* ``in_order``: below the limit, with everything on record. Without the financial authority somebody has to
  decide on these too. With it the gateway makes the refund, and the time includes the payment provider's
  answer to it.

The stand-ins of the payment provider, the support desk, the financial authority and the CRM answer at once,
in the gateway's own process. So none of the time is a network's, and their computing time, with the
authority's signature, counts as the gateway's. Real ones are as far away as the internet makes them. The
complete policy is therefore served twice more, with every answer of another company held back by a fixed time
(``DELAYS_MS``). The gateway reads the records at the same time: all of them should cost one wait, reading
them again another, and the refund a third.

The stand-ins also note how long it takes from the gateway's last look at a payment and its authorization to
the arrival of the refund. What changes in between is seen by nobody (ADR-0027).
"""

from __future__ import annotations

import argparse
import json
import os
import time
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from honeybee_eval import perf
from honeybee_eval.perf_configurations import order, pooled
from honeybee_eval.refund_shop import COMPLETE, LEVELS, TOOL, Company, level, open_shop

AMOUNTS = {"held": 123_450, "in_order": 12_345}  # cents, on either side of the limit
PER_AGENT = 20
DELAYS_MS = (100, 250)
REFERENCE = LEVELS[0].key
EXECUTED_FROM = "authorizations"  # the first level at which a refund in order needs no person


@dataclass(frozen=True, slots=True)
class Served:
    level: str
    delay_ms: int = 0  # of every answer of another company

    @property
    def key(self) -> str:
        return f"{self.level}+{self.delay_ms}ms" if self.delay_ms else self.level

    def status(self, workload: str) -> int:
        """What every request has to be answered with."""
        keys = [found.key for found in LEVELS]
        makes_it = keys.index(self.level) >= keys.index(EXECUTED_FROM)
        return 200 if workload == "in_order" and makes_it else 202

    def seconds(self, step: Step) -> float:
        """How long to measure. One connection has one request under way at a time: where every answer takes
        longer, it needs more time for enough of them."""
        return step.seconds * (1 + self.delay_ms / 100) if step.connections == 1 else step.seconds


SERVED = (*(Served(found.key) for found in LEVELS), *(Served(COMPLETE.key, ms) for ms in DELAYS_MS))


@dataclass(frozen=True, slots=True)
class Step:
    workload: str
    connections: int
    seconds: float
    agents: int  # of 20 refunds each: more than fit into the time

    @property
    def key(self) -> str:
        return f"{self.workload}@{self.connections}"


STEPS = (
    Step("held", 1, 20.0, 60),
    Step("held", 16, 10.0, 64),
    Step("in_order", 1, 20.0, 60),
    Step("in_order", 16, 10.0, 64),
)
WARM_UP = Step("held", 16, 4.0, 32)


# ------------------------------------------------------------------------------- the server
def on_record(company: Company, cents: int) -> list[str]:
    """A refund with everything in order: the names of its payment, its ticket and its customer."""
    customer = company.customer()
    payment = company.pay(customer, cents)
    ticket = company.ticket(customer, payment=payment, wants=payment)
    company.approve(ticket, payment, cents)
    return [payment, ticket, customer]


async def serve(
    served: Served, port: int, state: Path, moments: list[tuple[float, float]], agents: dict[str, int]
) -> None:
    """The gateway at one level until stdin closes. ``agents``: how many ask for each kind of refund.
    ``moments`` gets how long ago the last look at each payment was when its refund came."""
    async with open_shop(level(served.level), production_pool=True) as shop:
        company = shop.company
        company.providers.requests = deque(maxlen=1)  # type: ignore[assignment]  # nobody reads them here
        known = {
            workload: [
                [(await shop.new_agent()).api_key, [on_record(company, cents) for _ in range(PER_AGENT)]]
                for _ in range(agents[workload])
            ]
            for workload, cents in AMOUNTS.items()
        }
        company.hosts.seconds = served.delay_ms / 1000
        company.hosts.moments = moments
        await perf.listen(shop.world, port, state, {"refunds": known, "takes": sorted(shop.arguments)})


def _serve_main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m honeybee_eval.perf_refunds")
    parser.add_argument("command", choices=("serve",))
    parser.add_argument("--level", required=True)
    parser.add_argument("--delay-ms", type=int, default=0)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--moments", type=Path, required=True)
    for workload in AMOUNTS:
        parser.add_argument(f"--{workload.replace('_', '-')}", type=int, required=True)
    args = parser.parse_args(argv)
    agents = {workload: getattr(args, workload) for workload in AMOUNTS}
    served, moments = Served(args.level, args.delay_ms), list[tuple[float, float]]()
    perf.run_server(serve(served, args.port, args.state, moments, agents))
    args.moments.write_text(json.dumps(moments), encoding="utf-8")
    return 0


# ------------------------------------------------------------------------------- the client
def prepared(server: perf.ServerProcess, workload: str) -> Iterator[list[bytes]]:
    """The requests of one agent after the other, each of them ready to be sent."""
    takes = server.info["takes"]
    for key, refunds in server.info["refunds"][workload]:
        out = []
        for payment, ticket, customer in refunds:
            named = {"payment_id": payment, "ticket_id": ticket, "customer_id": customer,
                     "amount": AMOUNTS[workload]}  # fmt: skip
            arguments = {name: value for name, value in named.items() if name in takes}
            headers = (f"Idempotency-Key: refund-of-{payment}",)
            out.append(perf.tool_call(server.port, key, TOOL, arguments, f"refund-of-{payment}", headers))
        yield out


def agents_needed(steps: Sequence[Step], repetitions: int) -> dict[str, int]:
    return {
        workload: repetitions * sum(s.agents for s in steps if s.workload == workload)
        + (WARM_UP.agents if WARM_UP.workload == workload else 0)
        for workload in AMOUNTS
    }


def last_look(
    moments: Sequence[tuple[float, float]], windows: Sequence[tuple[float, float]]
) -> dict[str, Any] | None:
    """From the last look at a payment to its refund, for the refunds that arrived in one of ``windows``."""
    found = sorted(ago * 1000 for at, ago in moments if any(a <= at <= b for a, b in windows))
    if not found:
        return None
    cuts = perf.percentiles(found)
    named = {f"p{n}": round(cuts[n - 1], 2) for n in (50, 95, 99)}
    return {"refunds": len(found), **named, "longest": round(found[-1], 2)}


async def run(
    *,
    served: Sequence[Served] = SERVED,
    steps: Sequence[Step] = STEPS,
    repetitions: int = 3,
    usd_per_vcpu_hour: float,
    work_dir: Path,
    progress: Callable[[str], None],
) -> dict[str, Any]:
    from honeybee_eval.world import reset_database

    started = time.perf_counter()
    reset_database()
    agents = agents_needed(steps, repetitions)
    given = [part for w, n in agents.items() for part in (f"--{w.replace('_', '-')}", str(n))]
    by_key = {found.key: found for found in served}
    running: dict[str, perf.ServerProcess] = {}
    waiting: dict[tuple[str, str], Iterator[list[bytes]]] = {}
    windows: dict[str, dict[str, list[perf.Window]]] = {k: {s.key: [] for s in steps} for k in by_key}
    when: dict[tuple[str, str], list[tuple[float, float]]] = {}
    moments = {key: work_dir / f"moments-{key}.json" for key in by_key}

    async def window(key: str, step: Step) -> perf.Window:
        server = running[key]
        sequences = [next(waiting[key, step.workload]) for _ in range(step.agents)]
        found, sent = by_key[key], [perf.Target(server.port, server.pid, sequences)]
        began = time.perf_counter()
        done = await perf.run_window(
            sent, step.workload, step.connections, found.seconds(step), found.status(step.workload), once=True
        )
        when.setdefault((key, step.key), []).append((began, time.perf_counter()))
        return done

    try:
        for key, found in by_key.items():
            named = ["--level", found.level, "--delay-ms", str(found.delay_ms),
                     "--moments", str(moments[key]), *given]  # fmt: skip
            moments[key].unlink(missing_ok=True)
            running[key] = perf.launch("honeybee_eval.perf_refunds", f"refunds-{key}", named, work_dir)
            waiting |= {(key, w): prepared(running[key], w) for w in AMOUNTS}
            progress(f"{key}: serving")
        for key in by_key:  # warm-up, discarded
            await window(key, WARM_UP)
        for repetition in range(repetitions):
            for n, step in enumerate(steps):
                for key in order(list(by_key), repetition * len(steps) + n):
                    done = await window(key, step)
                    windows[key][step.key].append(done)
                    perf.report_window(progress, f"{repetition + 1}/{repetitions} {key}", done.summary())
        info = {key: perf.server_info(server) for key, server in running.items()}
    finally:
        codes = {key: perf.stop_server(server) for key, server in running.items()}
        progress(f"servers stopped (exit {codes})")

    summaries = {k: {s: [w.summary() for w in ws] for s, ws in by.items()} for k, by in windows.items()}
    looked = {key: json.loads(path.read_text(encoding="utf-8")) for key, path in moments.items()}
    return {
        "plan": {
            "steps": [{"key": s.key, "workload": s.workload, "connections": s.connections,
                       "seconds": s.seconds} for s in steps],
            "repetitions": repetitions,
            "warmup_seconds": WARM_UP.seconds,
            "agents": agents,
            "refunds_per_agent": PER_AGENT,
            "amounts_in_cents": AMOUNTS,
        },
        "machine": {"memory_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1)},
        "reference": REFERENCE,
        "served": {
            key: {
                "level": found.level,
                "delay_ms": found.delay_ms,
                "server": info[key],
                "steps": {
                    s: {
                        "status": found.status(s.partition("@")[0]),
                        "windows": ws,
                        "latency_ms": pooled(windows[key][s]),
                        "last_look_ms": last_look(looked[key], when[key, s]),
                        "summary": perf.summarize(ws, usd_per_vcpu_hour),
                        "change_percent": perf.paired_change(summaries[REFERENCE][s], ws)
                        if key != REFERENCE and REFERENCE in by_key
                        else None,
                    }
                    for s, ws in summaries[key].items()
                },
            }
            for key, found in by_key.items()
        },
        "duration_seconds": round(time.perf_counter() - started, 1),
    }  # fmt: skip


def quick() -> tuple[Step, ...]:
    """A harness check: short windows (results are never reported)."""
    return tuple(replace(s, seconds=1.5, agents=max(s.connections, s.agents // 5)) for s in STEPS)


if __name__ == "__main__":
    raise SystemExit(_serve_main())
