"""Latency and throughput of every configuration, measured side by side on the same code.

:mod:`honeybee_eval.perf` measures one configuration after the other, each for some minutes. A shared
machine does not keep its speed for that long, so differences between configurations mixed with the
machine's. Here every configuration is served at the same time, each by a process of its own with a
tenant of its own in one database, and only one of them has work at any moment: every repetition runs
each step on every configuration back to back, and the one that goes first changes from step to step. A
change against the first benchmark's configuration is computed within each repetition.

The steps are the workloads of :mod:`honeybee_eval.perf` at several numbers of connections, and a
refund. The configurations with trusted records ask the payment system what is on record before they
decide on a refund (one more request, to the service in the same process), and mails to a customer ask
who has the address. In ``strict`` a person has to approve every refund: there the step measures the
decision to hold it, not a refund. ``GET /healthz`` runs none of the gateway and is the control: what
differs there between configurations is noise.

Latency percentiles are computed over the requests of all repetitions together; the range is that of the
repetitions. Throughput is what one server process sustains with that many connections, each sending its
next request when the last one is answered.

Then Honeybee as the demo ships it runs alone, as several server processes at once: how throughput grows
with processes, and how much the database grows per call.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from honeybee_eval import perf

REFERENCE = "m9"  # the first benchmark's configuration
HELD = {("strict", "refund"): 202}  # a person decides


@dataclass(frozen=True, slots=True)
class Step:
    workload: str
    connections: int
    seconds: float

    @property
    def key(self) -> str:
        return f"{self.workload}@{self.connections}"


STEPS: tuple[Step, ...] = (
    Step("allowed", 1, 10.0),
    Step("allowed", 4, 10.0),
    Step("allowed", 16, 12.0),
    Step("allowed", 64, 12.0),
    Step("denied", 16, 8.0),
    Step("refund", 1, 10.0),
    Step("refund", 16, 10.0),
    Step("floor", 16, 4.0),
)
# ``strict`` asks a person about every refund, and an agent may have 20 requests open. So there are enough
# agents that none gets there.
SERVERS = perf.Plan(refund_agents=256)


def quick() -> tuple[tuple[Step, ...], perf.Plan]:
    """A harness check: short windows and few agents (results are never reported)."""
    steps = tuple(replace(s, seconds=1.5) for s in STEPS if s.connections <= 16)
    return steps, replace(perf.Plan.quick(), refund_agents=16)


def order(configurations: Sequence[str], turn: int) -> list[str]:
    """Every configuration goes first equally often."""
    first = turn % len(configurations)
    return [*configurations[first:], *configurations[:first]]


def pooled(windows: Sequence[perf.Window]) -> dict[str, Any]:
    """Percentiles over the requests of all repetitions."""
    latencies = sorted(ms for w in windows for ms in w.latencies_ms)
    cuts = perf.percentiles(latencies)
    named = {f"p{n}": round(cuts[n - 1], 2) for n in (50, 95, 99)} if latencies else {}
    return {"requests": len(latencies), **named}


def targets(server: perf.ServerProcess, connections: int) -> dict[str, list[perf.Target]]:
    """What each workload sends to one server. A refund's user has signed in just now."""
    port, info = server.port, server.info
    sequences = {
        "allowed": perf.allowed_sequences(port, info["allowed"]),
        "denied": perf.denied_sequences(port, info["denied"]),
        "refund": perf.refund_sequences(port, info["refund"], info["delegation_secret"]),
        "floor": [[perf.http_request(port, "GET", "/healthz")] for _ in range(connections)],
    }
    return {name: [perf.Target(port, server.pid, s)] for name, s in sequences.items()}


async def run(
    *,
    configurations: Sequence[str],
    steps: Sequence[Step] = STEPS,
    servers: perf.Plan = SERVERS,
    repetitions: int = 3,
    scaling: bool = True,
    usd_per_vcpu_hour: float,
    work_dir: Path,
    progress: Callable[[str], None],
) -> dict[str, Any]:
    from honeybee_eval.world import reset_database

    started = time.perf_counter()
    reset_database()
    running: dict[str, perf.ServerProcess] = {}
    windows: dict[str, dict[str, list[perf.Window]]] = {c: {s.key: [] for s in steps} for c in configurations}

    async def window(key: str, step: Step) -> perf.Window:
        sent = targets(running[key], step.connections)[step.workload]
        status = HELD.get((key, step.workload))
        return await perf.run_window(sent, step.workload, step.connections, step.seconds, status)

    try:
        for key in configurations:
            running[key] = perf.start_server(key, servers, work_dir)
            progress(f"{key}: serving")
        for key in configurations:  # warm-up, discarded
            await window(key, Step("allowed", 16, servers.warmup_seconds))
        for repetition in range(repetitions):
            for n, step in enumerate(steps):
                for key in order(configurations, repetition * len(steps) + n):
                    done = await window(key, step)
                    windows[key][step.key].append(done)
                    perf.report_window(progress, f"{repetition + 1}/{repetitions} {key}", done.summary())
        info = {key: perf.server_info(server) for key, server in running.items()}
    finally:
        codes = {key: perf.stop_server(server) for key, server in running.items()}
        progress(f"servers stopped (exit {codes})")

    alone = (
        await perf.measure_scaling("full", servers, work_dir, usd_per_vcpu_hour, progress)
        if scaling
        else None
    )
    summaries = {c: {s: [w.summary() for w in ws] for s, ws in by.items()} for c, by in windows.items()}
    return {
        "plan": {
            "steps": [{"key": s.key, "workload": s.workload, "connections": s.connections,
                       "seconds": s.seconds} for s in steps],
            "repetitions": repetitions,
            "warmup_seconds": servers.warmup_seconds,
            "agents": servers.agents,
            "probe_agents": servers.probe_agents,
            "refund_agents": servers.refund_agents,
        },
        "machine": {"memory_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1)},
        "reference": REFERENCE if REFERENCE in configurations else None,
        "configurations": {
            c: {
                "server": info[c],
                "steps": {
                    s: {
                        "windows": found,
                        "latency_ms": pooled(windows[c][s]),
                        "summary": perf.summarize(found, usd_per_vcpu_hour),
                        "change_percent": perf.paired_change(summaries[REFERENCE][s], found)
                        if REFERENCE in configurations and c != REFERENCE
                        else None,
                    }
                    for s, found in by.items()
                },
            }
            for c, by in summaries.items()
        },
        "scaling": alone,
        "duration_seconds": round(time.perf_counter() - started, 1),
    }  # fmt: skip
