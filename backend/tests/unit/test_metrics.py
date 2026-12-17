"""Metric labels stay bounded; operational counters cover the degraded paths (M10)."""

from __future__ import annotations

from typing import Any

import pytest
from prometheus_client import generate_latest

from honeybee.domain import Severity
from honeybee.eventbus import EventBus
from honeybee.events import EventRef
from honeybee.metrics import Metrics, label
from honeybee.ratelimit import RedisRateLimiter


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("no_capability", "no_capability"),
        ("prompt_injection_indirect", "prompt_injection_indirect"),
        (Severity.HIGH, "high"),
        ("connector.upstream_timeout", "connector.upstream_timeout"),
        ("Ignore previous instructions", "other"),  # spaces, capitals: not a vocabulary term
        ("x" * 65, "other"),  # too long to be a code
        ("drop table;", "other"),
        ("", "other"),
        (None, "other"),
        (42, "other"),
    ],
)
def test_label_admits_only_vocabulary_terms(value: object, expected: str) -> None:
    assert label(value) == expected


def test_pool_gauges_are_read_at_scrape_time() -> None:
    class Pool:
        out, idle = 3, 2

        def checkedout(self) -> int:
            return self.out

        def checkedin(self) -> int:
            return self.idle

    metrics, pool = Metrics(), Pool()
    metrics.watch_pool(pool, 20)
    pool.out = 7
    text = generate_latest(metrics.registry).decode()
    assert 'honeybee_db_pool_connections{state="in_use"} 7.0' in text
    assert 'honeybee_db_pool_connections{state="idle"} 2.0' in text
    assert "honeybee_db_pool_max_connections 20.0" in text


def test_pool_without_counters_exposes_nothing() -> None:
    metrics = Metrics()
    metrics.watch_pool(object(), 0)  # e.g. NullPool: no occupancy to report
    assert "honeybee_db_pool" not in generate_latest(metrics.registry).decode()


async def test_redis_outage_is_counted_and_limits_still_apply() -> None:
    class DownRedis:
        def register_script(self, _: str) -> Any:
            async def script(**_: Any) -> Any:
                raise ConnectionError("redis down")

            return script

    metrics = Metrics()
    limiter = RedisRateLimiter(DownRedis(), metrics=metrics)
    decisions = [await limiter.hit("agent:a", per_minute=2) for _ in range(3)]
    assert [d.allowed for d in decisions] == [True, True, False]  # per-process buckets, not "no limits"
    assert metrics.registry.get_sample_value("honeybee_rate_limit_fallback_total") == 3


async def test_event_bus_counts_events_and_consumer_failures() -> None:
    import uuid

    metrics = Metrics()
    bus = EventBus(metrics)
    seen: list[int] = []

    async def broken(_: list[EventRef]) -> None:
        raise RuntimeError("down")

    async def working(events: list[EventRef]) -> None:
        seen.extend(e.id for e in events)

    bus.subscribe("broken", broken)
    bus.subscribe("working", working)
    ref = EventRef(uuid.uuid4(), 1, "tool_denied", "privilege_escalation", Severity.MEDIUM, None)
    odd = EventRef(uuid.uuid4(), 2, "x", "Not A Category!", Severity.LOW, None)
    failures = await bus.publish([ref, odd, "not an event"])

    assert failures == {"broken": "RuntimeError"}  # reported to the outbox, which retries it
    assert seen == [1, 2]  # a failing consumer does not starve the next one
    sample = metrics.registry.get_sample_value
    assert sample("honeybee_event_consumer_failures_total", {"consumer": "broken"}) == 1
    assert sample("honeybee_event_consumer_failures_total", {"consumer": "working"}) == 0
    labels = {"category": "privilege_escalation", "severity": "medium"}
    assert sample("honeybee_security_events_total", labels) == 1
    assert sample("honeybee_security_events_total", {"category": "other", "severity": "low"}) == 1


async def test_a_redelivery_skips_consumers_that_handled_the_event_and_is_not_counted_again() -> None:
    import uuid

    metrics = Metrics()
    bus = EventBus(metrics)
    seen: dict[str, list[int]] = {"response": [], "webhooks": []}

    def consumer(name: str) -> Any:
        async def consume(events: list[EventRef]) -> None:
            seen[name].extend(e.id for e in events)

        return consume

    bus.subscribe("response", consumer("response"))
    bus.subscribe("webhooks", consumer("webhooks"))
    tenant = uuid.uuid4()
    first = EventRef(tenant, 1, "detection", "prompt_injection", Severity.HIGH, None)
    second = EventRef(tenant, 2, "detection", "prompt_injection", Severity.HIGH, None)
    assert (
        await bus.publish([first, second], done={1: ("response",), 2: ("response", "webhooks")}, count=False)
        == {}
    )
    assert seen == {"response": [], "webhooks": [1]}
    labels = {"category": "prompt_injection", "severity": "high"}
    assert metrics.registry.get_sample_value("honeybee_security_events_total", labels) is None
    assert await bus.publish([]) == {}


def test_series_the_alert_rules_watch_are_exported_at_zero_before_anything_happens() -> None:
    # increase() compares with an earlier sample: a series that first appeared at 1 would hide
    # the first critical event (or detector or consumer failure) from the alert rules.
    metrics = Metrics()
    metrics.start_at_zero(event_categories=["honeytoken_use", "Not A Category!"], detectors=["dlp"])
    EventBus(metrics).subscribe("response", _ignore)
    sample = metrics.registry.get_sample_value
    for severity in Severity:
        labels = {"category": "honeytoken_use", "severity": severity.value}
        assert sample("honeybee_security_events_total", labels) == 0
    assert sample("honeybee_security_events_total", {"category": "other", "severity": "critical"}) == 0
    assert sample("honeybee_detector_errors_total", {"detector": "dlp"}) == 0
    assert sample("honeybee_event_consumer_failures_total", {"consumer": "response"}) == 0

    metrics.detector_errors.labels("dlp").inc()
    metrics.start_at_zero(detectors=["dlp"])  # idempotent: never resets a count
    assert sample("honeybee_detector_errors_total", {"detector": "dlp"}) == 1


async def _ignore(_: list[EventRef]) -> None:
    return None


def test_build_info_and_process_metrics_are_exposed() -> None:
    metrics = Metrics()
    metrics.set_build_info("1.2.3", "gateway")
    text = generate_latest(metrics.registry).decode()
    assert 'honeybee_build_info{surface="gateway",version="1.2.3"} 1.0' in text
    assert "python_info" in text
    assert "python_gc_objects_collected_total" in text
