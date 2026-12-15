"""In-process delivery of committed security events to consumers.

The database layer publishes the events a transaction wrote, after it committed (never on
rollback); every event source is covered (gateway, authentication, admin API, response
engine). Consumers run in subscription order; a failing consumer is logged and affects neither
the other consumers nor the request that produced the events.

Delivery is at most once per process. If the process stops between commit and consumption,
the events are still in the database (the cursor-based SIEM export API is the reliable
integration), but automated response for them is skipped. A transactional outbox is on the
roadmap.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from honeybee.events import EventRef

log = logging.getLogger("honeybee.eventbus")

Consumer = Callable[[list[EventRef]], Awaitable[None]]


class EventBus:
    def __init__(self) -> None:
        self._consumers: list[tuple[str, Consumer]] = []

    def subscribe(self, name: str, consumer: Consumer) -> None:
        if any(existing == name for existing, _ in self._consumers):
            raise ValueError(f"consumer {name!r} is already subscribed")
        self._consumers.append((name, consumer))

    @property
    def consumers(self) -> list[str]:
        return [name for name, _ in self._consumers]

    async def publish(self, refs: list[Any]) -> None:
        events = [r for r in refs if isinstance(r, EventRef)]
        if not events:
            return
        for name, consumer in self._consumers:
            try:
                await consumer(events)
            except Exception:  # isolation: one broken consumer must not starve the others
                log.exception("event consumer %s failed", name)
