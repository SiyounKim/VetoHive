"""Rate limiting and denial-of-wallet controls (SR-16, T07, T35)."""

from __future__ import annotations

import asyncio
import os
import uuid
from typing import Any

import httpx
import pytest

from honeybee.ratelimit import PAUSE_SECONDS, MemoryRateLimiter, RedisRateLimiter
from tests.integration.conftest import (
    Session,
    call,
    create_agent,
    standard_setup,
)


@pytest.mark.db
async def test_rate_limit_returns_429_and_records_an_event(client: httpx.AsyncClient, admin: Session) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"], rate_limit_per_minute=3)
    args = {"to": "a@acme.example", "subject": "s", "body": "b"}
    mails = [args | {"subject": f"s-{i}"} for i in range(5)]
    statuses = [(await call(client, agent, "email.send", mail)).status_code for mail in mails]
    assert statuses[:3] == [200, 200, 200]
    assert statuses[3:] == [429, 429]
    r = await call(client, agent, "email.send", args)
    assert int(r.headers["retry-after"]) >= 1
    events = await admin.ok("get", "/v1/admin/events?category=resource_exhaustion")
    assert len(events["events"]) == 1  # deduplicated per agent and minute


class _UnavailableRedis:
    """Stands in for a Redis client whose server is down, until ``works`` says otherwise."""

    def __init__(self) -> None:
        self.asked, self.works = 0, False

    def register_script(self, _source: str) -> Any:
        async def run(*, keys: list[str], args: list[Any]) -> Any:
            self.asked += 1
            if not self.works:
                raise ConnectionError("redis unavailable")
            return [1, "0", "7"]

        return run


async def test_redis_outage_degrades_to_local_limits_not_to_no_limits() -> None:
    """T35: losing Redis must never switch rate limiting off."""
    limiter = RedisRateLimiter(_UnavailableRedis(), fallback=MemoryRateLimiter(clock=lambda: 1000.0))
    decisions = [await limiter.hit("agent:a", per_minute=2) for _ in range(3)]
    assert [d.allowed for d in decisions] == [True, True, False]
    assert decisions[-1].retry_after > 0


async def test_a_failing_redis_is_left_alone_for_a_while() -> None:
    """Finding out that it does not answer costs a call half a second: one call, not every call."""
    now, redis = [100.0], _UnavailableRedis()
    limiter = RedisRateLimiter(redis, fallback=MemoryRateLimiter(clock=lambda: 0.0), clock=lambda: now[0])
    for _ in range(5):
        assert (await limiter.hit("agent:a", per_minute=60)).allowed
    assert redis.asked == 1
    now[0] += PAUSE_SECONDS
    await asyncio.gather(*(limiter.hit("agent:a", per_minute=60) for _ in range(5)))
    assert redis.asked == 2  # one of them looks whether it is back
    redis.works = True
    now[0] += PAUSE_SECONDS - 0.1
    assert (await limiter.hit("agent:a", per_minute=60)).remaining != 7
    now[0] += 0.1
    decisions = [await limiter.hit("agent:a", per_minute=60) for _ in range(3)]
    assert [d.remaining for d in decisions] == [7, 7, 7] and redis.asked == 5


async def test_redis_token_bucket_script() -> None:
    """The Lua token bucket against a real Redis (skipped when none is reachable)."""
    import redis.asyncio as aioredis

    client = aioredis.from_url(os.environ.get("HONEYBEE_TEST_REDIS_URL", "redis://localhost:6379/15"))
    try:
        await client.ping()
    except (aioredis.ConnectionError, aioredis.TimeoutError, OSError):  # pragma: no cover
        await client.aclose()
        pytest.skip("no Redis available")
    prefix = f"hb:test:{uuid.uuid4().hex}:"
    try:
        limiter = RedisRateLimiter(client, prefix=prefix)
        decisions = [await limiter.hit("agent:a", per_minute=3) for _ in range(4)]
        assert [d.allowed for d in decisions] == [True, True, True, False]
        assert 0 < decisions[-1].retry_after <= 20.0  # one token refills in 60/3 seconds
        assert (await limiter.hit("agent:b", per_minute=3)).allowed  # buckets are per key
        assert 0 < await client.pttl(prefix + "agent:a") <= 61_000  # expires once fully refilled
    finally:
        keys = [k async for k in client.scan_iter(match=prefix + "*")]
        if keys:
            await client.delete(*keys)
        await client.aclose()
