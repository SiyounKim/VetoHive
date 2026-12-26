"""Token-bucket rate limiting (denial of service / denial of wallet, threat T31).

Redis gives limits that hold across gateway replicas. If Redis is unavailable the limiter
degrades to per-process buckets instead of disabling limits. It then leaves Redis alone for a few
seconds, and lets one call find out whether it is back: a Redis that answers nobody must not cost
every call its time limit.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from honeybee.metrics import Metrics

log = logging.getLogger("honeybee.ratelimit")


@dataclass(frozen=True, slots=True)
class RateDecision:
    allowed: bool
    retry_after: float = 0.0
    remaining: float = 0.0


class RateLimiter(Protocol):
    async def hit(self, key: str, *, per_minute: int, burst: int | None = None) -> RateDecision: ...


class MemoryRateLimiter:
    def __init__(self, max_keys: int = 100_000, clock: Any = time.monotonic):
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._max_keys = max_keys
        self._clock = clock
        self._lock = asyncio.Lock()

    async def hit(self, key: str, *, per_minute: int, burst: int | None = None) -> RateDecision:
        if per_minute <= 0:
            return RateDecision(False, 60.0, 0.0)
        capacity = float(burst or per_minute)
        rate = per_minute / 60.0
        async with self._lock:
            now = self._clock()
            tokens, updated = self._buckets.get(key, (capacity, now))
            tokens = min(capacity, tokens + (now - updated) * rate)
            if tokens >= 1.0:
                tokens -= 1.0
                decision = RateDecision(True, 0.0, tokens)
            else:
                decision = RateDecision(False, (1.0 - tokens) / rate, tokens)
            self._buckets[key] = (tokens, now)
            self._buckets.move_to_end(key)
            while len(self._buckets) > self._max_keys:
                self._buckets.popitem(last=False)
            return decision


_LUA = """
local key = KEYS[1]
local rate = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local data = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1]) or capacity
local ts = tonumber(data[2]) or now
tokens = math.min(capacity, tokens + math.max(0, now - ts) / 1000.0 * rate)
local allowed = 0
local retry = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
else
  retry = (1 - tokens) / rate
end
redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(now))
redis.call('PEXPIRE', key, math.ceil(capacity / rate * 1000) + 1000)
return {allowed, tostring(retry), tostring(tokens)}
"""


# Of connecting, and of one answer. Redis is not needed for a decision, so a call does not wait for it.
REDIS_TIMEOUT_SECONDS = 0.5
PAUSE_SECONDS = 5.0  # between two attempts to reach a Redis that failed


def redis_client(url: str, ssl_context: ssl.SSLContext | None = None) -> Any:
    """With a context (:func:`honeybee.tls.redis_ssl`), connections are made only to a server that this
    context accepts. The client's own TLS options would let the machine's public CAs vouch for it as well."""
    from redis.asyncio import Redis
    from redis.asyncio.connection import Connection, SSLConnection

    class Verified(SSLConnection):
        def __init__(self, **options: Any) -> None:
            super().__init__(**options)
            self.ssl_context.context = ssl_context

    return Redis.from_url(
        url,
        connection_class=Connection if ssl_context is None else Verified,
        socket_connect_timeout=REDIS_TIMEOUT_SECONDS,  # the client's own default is 5 s
        socket_timeout=REDIS_TIMEOUT_SECONDS,
    )


class RedisRateLimiter:
    def __init__(
        self,
        client: Any,
        prefix: str = "hb:rl:",
        fallback: MemoryRateLimiter | None = None,
        metrics: Metrics | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._redis = client
        self._prefix = prefix
        self._script = client.register_script(_LUA)
        self._fallback = fallback or MemoryRateLimiter()
        self._clock = clock
        self._retry_at: float | None = None  # when Redis is asked again; None: it works
        self._last_warning = -60.0
        self.metrics = metrics  # counts checks answered by the per-process fallback

    async def hit(self, key: str, *, per_minute: int, burst: int | None = None) -> RateDecision:
        if per_minute <= 0:
            return RateDecision(False, 60.0, 0.0)
        capacity = burst or per_minute
        if self._ask_redis():
            try:
                allowed, retry, remaining = await self._script(
                    keys=[self._prefix + key], args=[per_minute / 60.0, capacity]
                )
            except Exception:  # degrade to local limits, never to "no limits"
                now = self._clock()
                self._retry_at = now + PAUSE_SECONDS
                if now - self._last_warning >= 60:
                    self._last_warning = now
                    log.warning("redis rate limiter unavailable; using per-process limits", exc_info=True)
            else:
                self._retry_at = None
                return RateDecision(bool(int(allowed)), float(retry), float(remaining))
        if self.metrics is not None:
            self.metrics.rate_limit_fallback.inc()
        return await self._fallback.hit(key, per_minute=per_minute, burst=burst)

    def _ask_redis(self) -> bool:
        """Unless it failed a moment ago. After the pause one call asks; the others do not wait for it."""
        if self._retry_at is None:
            return True
        now = self._clock()
        if now < self._retry_at:
            return False
        self._retry_at = now + PAUSE_SECONDS
        return True
