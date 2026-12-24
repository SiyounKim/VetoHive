"""A background loop of an API process: one pass, then a pause, until the process stops.

``honeybee.app`` starts the loops when ``background_tasks_enabled`` is on. Every replica runs all
of them, so a pass must be safe to run in two processes at once: it claims the rows it works on
with ``FOR UPDATE SKIP LOCKED``.

Each loop exports when it last finished a pass. An alert on that says when no process runs it, or
when it hangs or fails every time: the gauges that a worker keeps would then show an old value.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from abc import ABC, abstractmethod

from honeybee.metrics import Metrics

log = logging.getLogger("honeybee.worker")


class Worker(ABC):
    def __init__(self, name: str, metrics: Metrics, *, interval_seconds: float) -> None:
        self.name = name
        self.interval = interval_seconds
        self._last_pass = metrics.worker_last_pass
        self._task: asyncio.Task[None] | None = None
        self._woken = asyncio.Event()

    @abstractmethod
    async def run_pass(self) -> None:
        """Do everything that is due now. An exception is logged, and the next pass runs anyway."""

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop(), name=f"honeybee-{self.name}")

    def wake(self) -> None:
        """Start the next pass now instead of after the pause."""
        self._woken.set()

    async def aclose(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _loop(self) -> None:
        while True:
            self._woken.clear()  # before the pass: what arrives during it is not missed
            try:
                await self.run_pass()
                self._last_pass.labels(self.name).set_to_current_time()
            except Exception:  # keep the loop alive whatever one pass does
                log.exception("a pass of the %s worker failed", self.name)
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._woken.wait(), timeout=self.interval)
