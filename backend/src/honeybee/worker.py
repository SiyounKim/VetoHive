"""A background loop of an API process: one pass, then a pause, until the process stops.

``honeybee.app`` starts the loops when ``background_tasks_enabled`` is on. Every replica runs all
of them, so a pass must be safe to run in two processes at once: it claims the rows it works on
with ``FOR UPDATE SKIP LOCKED``.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from abc import ABC, abstractmethod

log = logging.getLogger("honeybee.worker")


class Worker(ABC):
    def __init__(self, name: str, *, interval_seconds: float) -> None:
        self.name = name
        self.interval = interval_seconds
        self._task: asyncio.Task[None] | None = None

    @abstractmethod
    async def run_pass(self) -> None:
        """Do everything that is due now. An exception is logged, and the next pass runs anyway."""

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._loop(), name=f"honeybee-{self.name}")

    async def aclose(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _loop(self) -> None:
        while True:
            try:
                await self.run_pass()
            except Exception:  # keep the loop alive whatever one pass does
                log.exception("a pass of the %s worker failed", self.name)
            await asyncio.sleep(self.interval)
