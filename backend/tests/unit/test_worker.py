"""The background loop: woken early, alive after errors, and seen from outside when it is not (RR-11)."""

from __future__ import annotations

import asyncio
import time

from honeybee.metrics import Metrics
from honeybee.worker import Worker


class Counting(Worker):
    def __init__(self, metrics: Metrics, *, fail: bool = False) -> None:
        super().__init__("counting", metrics, interval_seconds=60.0)
        self.passes = 0
        self.fail = fail
        self.passed: asyncio.Queue[int] = asyncio.Queue()

    async def run_pass(self) -> None:
        self.passes += 1
        self.passed.put_nowait(self.passes)
        if self.fail:
            raise RuntimeError("down")


def last_pass(metrics: Metrics) -> float | None:
    return metrics.registry.get_sample_value(
        "honeybee_worker_last_pass_timestamp_seconds", {"worker": "counting"}
    )


async def reach(worker: Counting, passes: int) -> None:
    async with asyncio.timeout(2):
        while await worker.passed.get() < passes:
            pass
    await asyncio.sleep(0.01)  # until the loop has noted it


async def test_wake_starts_the_next_pass_at_once() -> None:
    worker = Counting(Metrics())
    worker.start()
    try:
        await reach(worker, 1)
        worker.wake()
        await reach(worker, 2)
        assert worker.passes == 2
    finally:
        await worker.aclose()


async def test_what_arrives_during_a_pass_starts_another() -> None:
    worker = Counting(Metrics())
    inner = worker.run_pass

    async def pass_and_wake() -> None:
        await inner()
        if worker.passes == 1:
            worker.wake()

    worker.run_pass = pass_and_wake  # type: ignore[method-assign]
    worker.start()
    try:
        await reach(worker, 2)
    finally:
        await worker.aclose()


async def test_only_a_pass_without_an_error_counts_as_a_sign_of_life() -> None:
    metrics = Metrics()
    assert last_pass(metrics) is None  # no process runs it: nothing to show
    broken = Counting(metrics, fail=True)
    broken.start()
    try:
        await reach(broken, 1)
        broken.wake()
        await reach(broken, 2)  # it goes on after an error
        assert last_pass(metrics) is None
        broken.fail = False
        broken.wake()
        await reach(broken, 3)
        assert abs((last_pass(metrics) or 0) - time.time()) < 5
    finally:
        await broken.aclose()
