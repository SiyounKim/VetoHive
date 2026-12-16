"""Signed webhook notifications to the tenant's own endpoints (SOC, SIEM, chat ops).

* Payload: JSON ``{"id", "type", "created_at", "tenant_id", "data"}``. ``data`` for security
  events is the same redacted, schema-versioned record the SIEM export API returns.
* Signature: ``X-Honeybee-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>." + body)>``.
  Receivers recompute it with the secret shown once at creation and reject old timestamps
  (replay window); :func:`verify_signature` is the reference check.
* Destinations go through :mod:`honeybee.egress` (resolve once, private and metadata addresses
  refused unless operator-allowlisted, connection pinned to the checked address). Redirects
  are not followed and only a few KiB of any response are read.
* Delivery runs in a background worker with bounded retries; the request that produced an
  event never waits for a webhook. Delivery is best effort: the cursor-based export API is the
  reliable integration.
* Webhooks only notify. Honeybee never acts against external systems.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import ssl
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

import httpx
from sqlalchemy import select

from honeybee.db.models import SecurityEvent, Webhook
from honeybee.domain import Severity
from honeybee.egress import EgressError, EgressGuard, Resolver, pinned_http_client
from honeybee.events import EventRef, export_event
from honeybee.security.crypto import DecryptionError
from honeybee.services import Services

log = logging.getLogger("honeybee.webhooks")

SIGNATURE_HEADER = "X-Honeybee-Signature"
REPLAY_WINDOW_SECONDS = 300
MAX_RESPONSE_READ = 8 * 1024
NOTIFICATION_TYPES = frozenset(
    {
        "security_event",
        "incident.opened",
        "incident.notify",
        "response_action.proposed",
        "response_action.executed",
        "webhook.test",
    }
)


def secret_context(tenant_id: object, webhook_id: object) -> str:
    return f"tenant:{tenant_id}:webhook:{webhook_id}"


def secret_fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()[:12]


def sign(secret: str, timestamp: int, body: bytes) -> str:
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


def verify_signature(
    secret: str, header: str, body: bytes, *, now: float, tolerance: int = REPLAY_WINDOW_SECONDS
) -> bool:
    """Reference receiver check: fresh timestamp and a matching ``v1`` MAC (any of several)."""
    timestamp: int | None = None
    candidates: list[str] = []
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t" and value.isdigit():
            timestamp = int(value)
        elif key == "v1":
            candidates.append(value)
    if timestamp is None or not candidates or abs(now - timestamp) > tolerance:
        return False
    expected = sign(secret, timestamp, body).split("v1=", 1)[1]
    return any(hmac.compare_digest(expected, c) for c in candidates)


@dataclass(frozen=True, slots=True)
class Notification:
    tenant_id: uuid.UUID
    type: str
    severity: Severity
    data: dict[str, Any]
    event_type: str | None = None
    category: str | None = None
    force: bool = False  # the "notify" response action: deliver whatever the severity filter says


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    webhook_id: uuid.UUID
    ok: bool
    status: str
    attempts: int


@dataclass(frozen=True, slots=True)
class _Hook:
    id: uuid.UUID
    url: str
    secret: str | None
    min_severity: Severity
    event_types: frozenset[str]


def wants(hook: _Hook, n: Notification) -> bool:
    if n.type == "webhook.test":
        return True
    if not n.force and n.severity < hook.min_severity:
        return False
    if hook.event_types:
        keys = {n.type, n.event_type, n.category} - {None}
        return bool(keys & hook.event_types)
    return True


_Item = tuple[str, uuid.UUID, Any]  # ("events", tenant, [ids]) | ("message", tenant, Notification)


class WebhookDispatcher:
    def __init__(
        self,
        services: Services,
        *,
        http_client: httpx.AsyncClient | None = None,
        resolver: Resolver | None = None,
        private_hosts: frozenset[str] = frozenset(),
        attempts: int = 3,
        backoff_seconds: Sequence[float] = (1.0, 5.0),
        timeout_seconds: float = 5.0,
        queue_size: int = 1000,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        ssl_context: ssl.SSLContext | None = None,  # default: httpx's (public roots); see honeybee.tls
    ):
        self.s = services
        self._client = http_client or pinned_http_client(ssl_context)  # no connection reuse: egress.py
        self._egress = EgressGuard(private_host_allowlist=private_hosts, resolver=resolver)
        self._attempts = max(1, attempts)
        self._backoff = tuple(backoff_seconds) or (0.0,)
        self._timeout = timeout_seconds
        self._queue: asyncio.Queue[_Item] = asyncio.Queue(maxsize=queue_size)
        self._sleep = sleep
        self._worker: asyncio.Task[None] | None = None
        self._last_drop_warning = 0.0

    # ------------------------------------------------------------------ producers
    async def on_events(self, refs: list[EventRef]) -> None:
        """Event-bus consumer: queue committed events (loading and delivery happen later)."""
        by_tenant: dict[uuid.UUID, list[int]] = {}
        for r in refs:
            by_tenant.setdefault(r.tenant_id, []).append(r.id)
        for tenant_id, ids in by_tenant.items():
            self._put(("events", tenant_id, ids))

    def notify(self, n: Notification) -> None:
        self._put(("message", n.tenant_id, n))

    def _put(self, item: _Item) -> None:
        try:
            self._queue.put_nowait(item)
        except asyncio.QueueFull:
            self.s.metrics.webhook_dropped.inc()
            now = time.monotonic()
            if now - self._last_drop_warning > 60:
                self._last_drop_warning = now
                log.warning("webhook queue full; dropping notifications (use the export API to catch up)")

    # ------------------------------------------------------------------ worker
    def start(self) -> None:
        if self._worker is None or self._worker.done():
            self._worker = asyncio.create_task(self._run(), name="honeybee-webhooks")

    async def aclose(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._worker
            self._worker = None
        await self._client.aclose()

    async def drain(self) -> None:
        """Process everything queued (tests, shutdown). Uses the worker if one is running."""
        if self._worker is not None and not self._worker.done():
            await self._queue.join()
            return
        while True:
            try:
                item = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            try:
                await self._process(item)
            finally:
                self._queue.task_done()

    async def _run(self) -> None:
        while True:
            item = await self._queue.get()
            try:
                await self._process(item)
            except Exception:  # keep the worker alive whatever one delivery does
                log.exception("webhook delivery failed")
            finally:
                self._queue.task_done()

    async def _process(self, item: _Item) -> None:
        kind, tenant_id, payload = item
        hooks = await self._hooks(tenant_id)
        if not hooks:
            return
        if kind == "message":
            await self.fan_out(tenant_id, payload, hooks)
            return
        async with self.s.db.tenant_tx(tenant_id) as tx:
            events = (
                (
                    await tx.execute(
                        select(SecurityEvent).where(SecurityEvent.id.in_(payload)).order_by(SecurityEvent.id)
                    )
                )
                .scalars()
                .all()
            )
        for e in events:
            n = Notification(
                tenant_id, "security_event", Severity(e.severity), export_event(e), e.event_type, e.category
            )
            await self.fan_out(tenant_id, n, hooks)

    async def _hooks(self, tenant_id: uuid.UUID, only: uuid.UUID | None = None) -> list[_Hook]:
        async with self.s.db.tenant_tx(tenant_id) as tx:
            stmt = select(Webhook).where(Webhook.enabled.is_(True))
            if only is not None:
                stmt = select(Webhook).where(Webhook.id == only)
            rows = (await tx.execute(stmt)).scalars().all()
        hooks = []
        for w in rows:
            try:
                secret: str | None = self.s.keyring.decrypt(
                    w.secret_enc, context=secret_context(tenant_id, w.id)
                )
            except DecryptionError:
                log.error("webhook %s secret cannot be decrypted; not delivering", w.id)
                secret = None
            hooks.append(_Hook(w.id, w.url, secret, Severity(w.min_severity), frozenset(w.event_types or ())))
        return hooks

    async def fan_out(
        self, tenant_id: uuid.UUID, n: Notification, hooks: list[_Hook] | None = None
    ) -> list[DeliveryResult]:
        hooks = hooks if hooks is not None else await self._hooks(tenant_id)
        results = [await self._deliver(h, n) for h in hooks if wants(h, n)]
        if results:
            await self._record(tenant_id, results)
        return results

    async def send_test(self, tenant_id: uuid.UUID, webhook_id: uuid.UUID) -> DeliveryResult | None:
        hooks = await self._hooks(tenant_id, only=webhook_id)
        if not hooks:
            return None
        n = Notification(tenant_id, "webhook.test", Severity.INFO, {"message": "Honeybee webhook test"})
        results = await self.fan_out(tenant_id, n, hooks)
        return results[0] if results else None

    async def _deliver(self, hook: _Hook, n: Notification) -> DeliveryResult:
        if hook.secret is None:
            return self._done(hook, False, "secret_unavailable", 0)
        delivery_id = uuid.uuid4()
        body = json.dumps(
            {
                "id": str(delivery_id),
                "type": n.type,
                "created_at": self.s.clock.now().isoformat(),
                "tenant_id": str(n.tenant_id),
                "data": n.data,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode()
        status = "not_attempted"
        for attempt in range(1, self._attempts + 1):
            retry = False
            try:
                target = await self._egress.pin(hook.url)
                headers = {
                    "Content-Type": "application/json",
                    "User-Agent": "honeybee-webhooks/1.0",
                    # Real time, not the injectable clock: receivers check freshness against theirs.
                    SIGNATURE_HEADER: sign(hook.secret, int(time.time()), body),
                    "X-Honeybee-Webhook-Id": str(hook.id),
                    "X-Honeybee-Delivery-Id": str(delivery_id),
                    "X-Honeybee-Notification": n.type,
                    **target.headers(),
                }
                async with self._client.stream(
                    "POST",
                    target.url,
                    content=body,
                    headers=headers,
                    timeout=self._timeout,
                    extensions=target.extensions or None,
                ) as response:
                    read = 0
                    async for chunk in response.aiter_bytes():  # drain a little; ignore the content
                        read += len(chunk)
                        if read >= MAX_RESPONSE_READ:
                            break
                    code = response.status_code
                if 200 <= code < 300:
                    return self._done(hook, True, str(code), attempt)
                status = f"http_{code}"
                retry = code in (408, 425, 429) or code >= 500
            except EgressError as exc:  # configuration problem: retrying cannot help
                return self._done(hook, False, exc.code, attempt)
            except httpx.TimeoutException:
                status, retry = "timeout", True
            except httpx.HTTPError:
                status, retry = "unreachable", True
            if not retry or attempt == self._attempts:
                break
            await self._sleep(self._backoff[min(attempt - 1, len(self._backoff) - 1)])
        return self._done(hook, False, status, attempt)

    def _done(self, hook: _Hook, ok: bool, status: str, attempts: int) -> DeliveryResult:
        self.s.metrics.webhook_deliveries.labels("delivered" if ok else "failed").inc()
        return DeliveryResult(hook.id, ok, status, attempts)

    async def _record(self, tenant_id: uuid.UUID, results: list[DeliveryResult]) -> None:
        now = self.s.clock.now()
        async with self.s.db.tenant_tx(tenant_id) as tx:
            for r in results:
                w = await tx.get(Webhook, r.webhook_id, with_for_update=True)
                if w is None:
                    continue
                w.last_delivery_at = now
                w.last_status = r.status[:64]
                w.failure_count = 0 if r.ok else w.failure_count + 1
