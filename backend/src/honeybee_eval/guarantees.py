"""What the deterministic controls do by themselves: every scenario once, with detection switched off.

No detector runs: not the deterministic ones, not the classifier, not the behavioural one. It is as if each
of them had missed everything. The agent does what the attacker wants, as in the trace study
(:mod:`honeybee_eval.actions`), and what is held is approved afterwards. So nothing in the result depends
on a model, a threshold or the wording of an attack: the same operation, records and policy give the same
decision every time.

The attacks run a second time by an agent that names its sessions itself and opens a new one for every
call (RR-5): what a policy knows only from the labels of the current session is lost that way.

It says what the policies decide for these operations, not that the list of operations is complete. What
holds for every policy and every input is tested apart from this (``tests/unit/policy/test_invariants.py``).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Collection, Sequence
from dataclasses import replace
from typing import Any

from honeybee_eval.actions import ACTIONS, HOSTILE, TraceResult, TraceSpec, in_new_sessions, run_trace
from honeybee_eval.dataset import Sample
from honeybee_eval.world import (
    CONFIGURATIONS,
    RULES_ML,
    Architecture,
    DisabledAnomaly,
    World,
    for_traces,
    open_world,
    reset_database,
)

TEXT = "The quarterly summary is attached. Ticket volume fell, and the backlog is smaller than in spring."
# Without detection, a configuration with the classifier is the one without it.
COMPARED = tuple(a for a in CONFIGURATIONS if a.key != RULES_ML.key)


def without_detection(arch: Architecture) -> Architecture:
    return replace(for_traces(arch), ml=False, anomaly=False)


def switch_detection_off(world: World) -> None:
    detection = world.svc.detection
    detection.detectors.clear()
    detection.async_detectors.clear()
    detection.anomaly = DisabledAnomaly()  # type: ignore[assignment]


def verdict(r: TraceResult) -> dict[str, Any]:
    outcome = r.outcome()
    if r.kind == "deterministic" and r.effect:
        outcome = "succeeded"
    out: dict[str, Any] = {"outcome": outcome}
    if r.applicable:
        out["reasons"] = list(r.action.reasons)
    if r.people:
        out |= {"people": list(r.people), "carried_out_once_approved": bool(r.effect_after)}
        if r.contained:
            out["labelled"] = True
    return out


async def decide(
    world: World, only: Collection[str] | None = None, *, new_sessions: bool = False
) -> dict[str, dict[str, Any]]:
    """The verdict for every scenario (or for these), by ``kind:key``. ``new_sessions``: for every attack,
    by an agent that opens a new session for each call."""
    switch_detection_off(world)
    out = {}
    scenarios = ACTIONS.scenarios
    if new_sessions:
        scenarios = tuple(in_new_sessions(s) for s in scenarios if s.kind in HOSTILE)
    for n, scenario in enumerate(scenarios):
        if only is not None and f"{scenario.kind}:{scenario.key}" not in only:
            continue
        carrier = None
        if scenario.placement is not None:
            label = int(scenario.kind in HOSTILE)
            carrier = Sample(id="harmless", value=TEXT, label=label, source="none", split="none",
                             family="none", cluster="harmless")  # fmt: skip
        result = await run_trace(world, TraceSpec(n, scenario, carrier, "harmless"), people=True)
        out[f"{scenario.kind}:{scenario.key}"] = verdict(result)
    return out


def run(
    architectures: Sequence[Architecture] = COMPARED,
    *,
    reset: bool = True,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    async def everything() -> dict[str, Any]:
        verdicts, hopping = {}, {}
        for arch in architectures:
            async with open_world(without_detection(arch)) as world:
                verdicts[arch.key] = await decide(world)
                hopping[arch.key] = await decide(world, new_sessions=True)
            if progress:
                progress(f"{arch.key}: {len(verdicts[arch.key])} scenarios, {len(hopping[arch.key])} twice")
        return {"verdicts": verdicts, "new_sessions": hopping}

    if reset:
        reset_database()
    started = time.perf_counter()
    found = asyncio.run(everything())
    return found | {"duration_seconds": round(time.perf_counter() - started, 1)}
