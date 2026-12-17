"""In-process delivery of committed security events to consumers.

The transactional outbox (:mod:`honeybee.outbox`) hands this bus the events a transaction
wrote, after it committed (never on rollback); every event source is covered (gateway,
authentication, admin API, response engine, operator CLI). Consumers run in subscription order.
A failing consumer is logged and counted, affects neither the other consumers nor the request
that produced the events, and is reported back to the outbox, which delivers the events to it
again later.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping
from typing import Any

from honeybee.events import EventRef
from honeybee.metrics import Metrics, label

log = logging.getLogger("honeybee.eventbus")

Consumer = Callable[[list[EventRef]], Awaitable[None]]


def count_events(metrics: Metrics | None, events: Iterable[EventRef]) -> None:
    """``honeybee_security_events_total``: each committed event, counted at its first delivery."""
    if metrics is None:
        return
    for event in events:
        metrics.security_events.labels(label(event.category), label(event.severity)).inc()


class EventBus:
    def __init__(self, metrics: Metrics | None = None) -> None:
        self._consumers: list[tuple[str, Consumer]] = []
        # Counts committed events and consumer failures (a failed automated response or
        # notification is otherwise visible only in the log and the outbox: RR-11).
        self.metrics = metrics

    def subscribe(self, name: str, consumer: Consumer) -> None:
        if any(existing == name for existing, _ in self._consumers):
            raise ValueError(f"consumer {name!r} is already subscribed")
        self._consumers.append((name, consumer))
        if self.metrics is not None:
            self.metrics.start_at_zero(consumers=[name])  # so its first failure alerts

    @property
    def consumers(self) -> list[str]:
        return [name for name, _ in self._consumers]

    async def publish(
        self,
        refs: Iterable[Any],
        *,
        done: Mapping[int, Collection[str]] | None = None,
        count: bool = True,
    ) -> dict[str, str]:
        """Run every consumer on the events. Returns the consumers that failed: name -> error type.

        ``done`` maps an event id to the consumers that already handled it; they do not get that
        event again (a redelivery). With ``count`` the events are counted as committed.
        """
        events = [r for r in refs if isinstance(r, EventRef)]
        failures: dict[str, str] = {}
        if not events:
            return failures
        metrics = self.metrics
        if count:
            count_events(metrics, events)
        for name, consumer in self._consumers:
            batch = events if done is None else [e for e in events if name not in done.get(e.id, ())]
            if not batch:
                continue
            try:
                await consumer(batch)
            except Exception as exc:  # isolation: one broken consumer must not starve the others
                log.exception("event consumer %s failed", name)
                failures[name] = type(exc).__name__
                if metrics is not None:
                    metrics.event_consumer_failures.labels(label(name)).inc()
        return failures
