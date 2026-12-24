"""Signed webhook notifications to the tenant's own endpoints (SOC, SIEM, chat ops).

* Payload: JSON ``{"id", "type", "created_at", "tenant_id", "data"}``. ``data`` for security
  events is the same redacted, schema-versioned record the SIEM export API returns.
* Signature: ``X-Honeybee-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>." + body)>``.
  Receivers recompute it with the secret shown once at creation and reject old timestamps
  (replay window); :func:`verify_signature` is the reference check.
* Durable (RR-11, RR-12): a notification is a row in ``webhook_deliveries``, one per webhook that
  wants it, written in the transaction of what it reports. So an incident is not opened without
  the notification about it, and a restart loses none. The worker below sends the rows and deletes
  each once the receiver has answered with 2xx.
* At least once, in no promised order: a process that stops between the receiver's answer and the
  deletion sends the notification again, with the same ``id``. Receivers recognize repeats by it.
* A receiver that does not answer, or answers 408, 425, 429 or 5xx, is left alone for 5 seconds,
  then for twice as long each time, up to 15 minutes, however much is waiting for it. A
  notification that it refuses (any other status) waits by itself, so that one that a receiver
  cannot read does not hold up the rest.
* Bounded: what nobody took within three days is dropped, and so is what goes beyond 10,000
  notifications waiting for one webhook. Both are counted, and an alert reports them.
* Destinations go through :mod:`honeybee.egress` (resolve once, private and metadata addresses
  refused unless operator-allowlisted, connection pinned to the checked address). Redirects
  are not followed, the body of the answer is not read, and an attempt ends after 10 seconds.
  Every webhook has a sender of its own, so a slow receiver holds up no other.
* Webhooks only notify. Honeybee never acts against external systems.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import ssl
import time
import uuid
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any

import httpx
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import Approval, SecurityEvent, Webhook, WebhookDelivery
from honeybee.db.session import AFTER_COMMIT_KEY
from honeybee.domain import Severity
from honeybee.egress import EgressError, EgressGuard, Resolver, pinned_http_client
from honeybee.events import EventRef, export_event
from honeybee.outbox import claim
from honeybee.security.crypto import DecryptionError
from honeybee.services import Services
from honeybee.worker import Worker

log = logging.getLogger("honeybee.webhooks")

CONSUMER = "webhooks"  # its name on the event bus and in the outbox's claims
SIGNATURE_HEADER = "X-Honeybee-Signature"
REPLAY_WINDOW_SECONDS = 300

# What a webhook can be told, besides security events. An approval request goes only to webhooks
# whose ``event_types`` name it: it is a request for work, not a security signal.
APPROVAL_REQUESTED = "approval.requested"
NOTIFICATION_TYPES = frozenset(
    {
        "security_event",
        "incident.opened",
        "incident.notify",
        "response_action.proposed",
        "response_action.executed",
        "webhook.test",
        APPROVAL_REQUESTED,
    }
)

MAX_WEBHOOKS = 20  # per tenant
MAX_WAITING = 10_000  # notifications waiting for one webhook
KEEP_SECONDS = 3 * 86_400.0
INTERVAL_SECONDS = 5.0  # between the worker's passes, when nothing wakes it
STEP_SECONDS = 5.0  # to connect, to send, and for the answer to begin
ATTEMPT_SECONDS = 10.0  # for all of that together
BATCH = 50  # notifications a sender takes at once
SEND_FOR_SECONDS = 60.0  # then it hands back what it has not sent
LEASE_SECONDS = 120.0  # rows a sender took are not taken again for this long (a crashed process)
MAX_SENDERS = 32  # webhooks served at the same time, by one process
MAX_SENDERS_PER_TENANT = 4
RECEIVER_BACKOFF = (5.0, 900.0)  # after the first failure, and at most
REFUSED_BACKOFF = (60.0, 21_600.0)
REFUSALS_IN_A_ROW = 3  # then the receiver is out of order, not the notifications
BUSY = frozenset({408, 425, 429})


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
    type: str
    severity: Severity
    data: dict[str, Any]
    event_type: str | None = None
    category: str | None = None
    force: bool = False  # the "notify" response action: deliver whatever the severity filter says
    keep_seconds: float = KEEP_SECONDS  # nobody needs it after that


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    webhook_id: uuid.UUID
    ok: bool
    status: str
    attempts: int = 1


@dataclass(frozen=True, slots=True)
class Recipient:
    """An enabled webhook, and what it wants to hear about."""

    id: uuid.UUID
    min_severity: Severity
    event_types: frozenset[str]


@dataclass(frozen=True, slots=True)
class _Receiver:
    tenant_id: uuid.UUID
    id: uuid.UUID
    url: str
    fingerprint: str | None  # of the secret
    secret: str | None


@dataclass(frozen=True, slots=True)
class _Waiting:
    id: uuid.UUID
    type: str
    body: str


@dataclass(frozen=True, slots=True)
class _Answer:
    outcome: str  # delivered, refused (this notification), unavailable (the receiver)
    status: str


def wants(
    hook: Recipient,
    type_: str,
    severity: Severity,
    event_type: str | None = None,
    category: str | None = None,
    *,
    force: bool = False,
) -> bool:
    if type_ == APPROVAL_REQUESTED:
        return type_ in hook.event_types
    if not force and severity < hook.min_severity:
        return False
    if hook.event_types:
        return bool({type_, event_type, category} & hook.event_types)
    return True


# Every statement below runs in a tenant transaction, so row-level security limits it to that
# tenant's rows. Lock order: the webhook first, then its deliveries; and a webhook before the
# tenant's audit chain (see ``recipients``).
_TAKE = text(
    "UPDATE webhook_deliveries d "
    "SET next_attempt_at = now() + make_interval(secs => CAST(:lease AS double precision)) "
    "WHERE d.id IN (SELECT id FROM webhook_deliveries WHERE webhook_id = :webhook "
    "AND next_attempt_at <= now() + make_interval(secs => CAST(:lookahead AS double precision)) "
    "ORDER BY created_at, id LIMIT :batch FOR UPDATE SKIP LOCKED) "
    "RETURNING d.id, d.type, d.body, d.created_at"
)
_REFUSED = text(
    "UPDATE webhook_deliveries SET refusals = refusals + 1, next_attempt_at = now() + "
    "make_interval(secs => LEAST(CAST(:base AS double precision) * power(2, LEAST(refusals, 30)), "
    "CAST(:cap AS double precision))) WHERE id = :id"
)
_HAND_BACK = text("UPDATE webhook_deliveries SET next_attempt_at = now() WHERE id = ANY(:ids)")
_RECEIVER_FAILED = text(
    "UPDATE webhooks SET failure_count = failure_count + 1, last_delivery_at = :now, last_status = :status, "
    "retry_at = CASE WHEN :pause THEN now() + make_interval(secs => LEAST("
    "CAST(:base AS double precision) * power(2, LEAST(failure_count, 30)), CAST(:cap AS double precision))) "
    "ELSE retry_at END WHERE id = :id RETURNING enabled, url, secret_fingerprint"
)
_INSERT = text(
    "INSERT INTO webhook_deliveries (id, tenant_id, webhook_id, type, body, expires_at) "
    "VALUES (:id, :tenant, :webhook, :type, :body, "
    "now() + make_interval(secs => CAST(:keep AS double precision)))"
)
# Cross-tenant, through the SECURITY DEFINER lookups: ids and counts, no tenant rows.
_DUE = text(
    "SELECT tenant_id, webhook_id FROM hb_auth.webhooks_due("
    "now() + make_interval(secs => CAST(:lookahead AS double precision)), :limit)"
)
_BACKLOG = text("SELECT pending, oldest_seconds FROM hb_auth.webhook_backlog()")


class WebhookDispatcher(Worker):
    """Queues notifications in the database, and sends what is due."""

    def __init__(
        self,
        services: Services,
        *,
        http_client: httpx.AsyncClient | None = None,
        resolver: Resolver | None = None,
        private_hosts: frozenset[str] = frozenset(),
        attempt_seconds: float = ATTEMPT_SECONDS,
        interval_seconds: float = INTERVAL_SECONDS,
        max_waiting: int = MAX_WAITING,
        ssl_context: ssl.SSLContext | None = None,  # default: httpx's (public roots); see honeybee.tls
    ):
        super().__init__("webhooks", services.metrics, interval_seconds=interval_seconds)
        self.s = services
        self._client = http_client or pinned_http_client(ssl_context)  # no connection reuse: egress.py
        self._egress = EgressGuard(private_host_allowlist=private_hosts, resolver=resolver)
        self._attempt_seconds = attempt_seconds
        self._max_waiting = max_waiting
        self._senders: dict[tuple[uuid.UUID, uuid.UUID], asyncio.Task[bool]] = {}
        self._count_again_at = 0.0
        self._say_full_again: dict[uuid.UUID, float] = {}

    # ------------------------------------------------------------------ queueing
    async def recipients(self, tx: AsyncSession) -> list[Recipient]:
        """The tenant's enabled webhooks, kept from being deleted until ``tx`` ends.

        Call it before anything that writes to the audit log. The webhook API locks a webhook and
        then the audit chain; a transaction that did it the other way round could deadlock with it.
        """
        rows = await tx.execute(
            select(Webhook.id, Webhook.min_severity, Webhook.event_types)
            .where(Webhook.enabled.is_(True))
            .order_by(Webhook.id)
            .with_for_update(read=True, key_share=True)
        )
        return [Recipient(r.id, Severity(r.min_severity), frozenset(r.event_types or ())) for r in rows]

    async def enqueue(
        self,
        tx: AsyncSession,
        tenant_id: uuid.UUID,
        recipients: Sequence[Recipient],
        notifications: Sequence[Notification],
    ) -> int:
        """Write the notifications for the webhooks that want them, as part of ``tx``."""
        wanted = [(hook, [n for n in notifications if _wanted(hook, n)]) for hook in recipients]
        wanted = [(hook, items) for hook, items in wanted if items]
        if not wanted:
            return 0
        counted = await tx.execute(
            select(WebhookDelivery.webhook_id, func.count().label("waiting"))
            .where(WebhookDelivery.webhook_id.in_([hook.id for hook, _ in wanted]))
            .group_by(WebhookDelivery.webhook_id)
        )
        waiting = {row.webhook_id: row.waiting for row in counted}
        created_at = self.s.clock.now().isoformat()
        rows = []
        for hook, items in wanted:
            room = max(0, self._max_waiting - waiting.get(hook.id, 0))
            if len(items) > room:
                self.s.metrics.webhook_dropped.labels("backlog_full").inc(len(items) - room)
                if time.monotonic() >= self._say_full_again.get(hook.id, 0.0):  # not for each of them
                    self._say_full_again[hook.id] = time.monotonic() + 600
                    log.warning(
                        "webhook %s has %d notifications waiting; dropping new ones",
                        hook.id,
                        self._max_waiting,
                    )
            for n in items[:room]:
                delivery_id = uuid.uuid4()
                rows.append(
                    {
                        "id": delivery_id,
                        "tenant": tenant_id,
                        "webhook": hook.id,
                        "type": n.type,
                        "body": _body(delivery_id, tenant_id, created_at, n),
                        "keep": n.keep_seconds,
                    }
                )
        if rows:
            await tx.execute(_INSERT, rows)
            tx.info.setdefault(AFTER_COMMIT_KEY, []).append(self.wake)
        return len(rows)

    async def on_events(self, refs: list[EventRef]) -> None:
        """Event-bus consumer. Raises after trying every tenant if one tenant's could not be queued."""
        by_tenant: dict[uuid.UUID, list[EventRef]] = {}
        for r in refs:
            by_tenant.setdefault(r.tenant_id, []).append(r)
        failed: list[Exception] = []
        for tenant_id, items in by_tenant.items():
            try:
                await self._queue_events(tenant_id, items)
            except Exception as exc:  # noqa: BLE001 - re-raised below, after the other tenants
                exc.add_note(f"webhook notifications for tenant {tenant_id}")
                failed.append(exc)
        if len(failed) == 1:
            raise failed[0]
        if failed:
            raise ExceptionGroup("webhook notifications failed for several tenants", failed)

    async def _queue_events(self, tenant_id: uuid.UUID, refs: list[EventRef]) -> None:
        async with self.s.db.tenant_tx(tenant_id) as tx:
            hooks = await self.recipients(tx)
            ids = [
                r.id
                for r in refs
                if any(wants(h, "security_event", r.severity, r.event_type, r.category) for h in hooks)
            ]
            ids = sorted(await claim(tx, CONSUMER, ids))  # an event delivered again is not notified again
            if not ids:
                return
            events = (
                await tx.execute(
                    select(SecurityEvent).where(SecurityEvent.id.in_(ids)).order_by(SecurityEvent.id)
                )
            ).scalars()
            await self.enqueue(
                tx,
                tenant_id,
                hooks,
                [
                    Notification(
                        "security_event", Severity(e.severity), export_event(e), e.event_type, e.category
                    )
                    for e in events
                ],
            )

    async def announce_approval(
        self, tx: AsyncSession, approval: Approval, *, agent: str, reasons: Sequence[str]
    ) -> None:
        """Tell the webhooks that ask for it that somebody has to decide, for as long as that is true."""
        hooks = [h for h in await self.recipients(tx) if APPROVAL_REQUESTED in h.event_types]
        if not hooks:
            return
        # Which operation, and why it waits. What it would do to whom is shown to those who sign in.
        data = {
            "approval_id": str(approval.id),
            "tool_call_id": str(approval.tool_call_id),
            "tool": approval.tool_name,
            "agent_id": str(approval.agent_id),
            "agent_slug": agent,
            "reasons": list(reasons),
            "risk_level": (approval.risk or {}).get("level"),
            "approvers_required": approval.approvers_required,
            "requested_at": approval.requested_at.isoformat(),
            "expires_at": approval.expires_at.isoformat(),
        }
        keep = (approval.expires_at - approval.requested_at).total_seconds()
        note = Notification(APPROVAL_REQUESTED, Severity.INFO, data, keep_seconds=keep)
        await self.enqueue(tx, approval.tenant_id, hooks, [note])

    # ------------------------------------------------------------------ sending
    async def run_pass(self) -> None:
        """Give every webhook with something due a sender, unless it has one. Does not wait for them."""
        await self._start_senders()
        if time.monotonic() >= self._count_again_at:  # a pass per notification needs no count per pass
            await self._refresh_gauges()
            self._count_again_at = time.monotonic() + self.interval

    async def drain(self, *, lookahead_seconds: float = 0.0) -> None:
        """Send everything that is due, and wait for it (tests, and the evaluation).

        ``lookahead_seconds`` treats what becomes due within that time as due already.
        """
        while await self._start_senders(lookahead_seconds):
            if True not in await asyncio.gather(*self._senders.values(), return_exceptions=True):
                return
            lookahead_seconds = 0.0  # once: a receiver that is down would fail again and again

    async def aclose(self) -> None:
        await super().aclose()
        senders = list(self._senders.values())
        for task in senders:
            task.cancel()
        await asyncio.gather(*senders, return_exceptions=True)
        await self._client.aclose()

    async def _start_senders(self, lookahead_seconds: float = 0.0) -> int:
        async with self.s.db.system_tx() as tx:
            params = {"lookahead": lookahead_seconds, "limit": MAX_SENDERS * 4}
            due = [(r.tenant_id, r.webhook_id) for r in (await tx.execute(_DUE, params)).all()]
        started = 0
        for key in due:
            if key in self._senders:
                continue
            if len(self._senders) >= MAX_SENDERS:
                break
            if sum(tenant == key[0] for tenant, _ in self._senders) >= MAX_SENDERS_PER_TENANT:
                continue
            task = asyncio.create_task(
                self._send_for(*key, lookahead_seconds), name="honeybee-webhook-sender"
            )
            self._senders[key] = task
            task.add_done_callback(partial(self._sender_done, key))
            started += 1
        return started

    def _sender_done(self, key: tuple[uuid.UUID, uuid.UUID], task: asyncio.Task[bool]) -> None:
        self._senders.pop(key, None)
        if not task.cancelled() and task.result():
            self.wake()  # more may be waiting for this webhook, or for the place it had

    async def _send_for(self, tenant_id: uuid.UUID, webhook_id: uuid.UUID, lookahead: float) -> bool:
        """Send one webhook what is waiting for it, until it is done, the receiver fails or time is up.

        Returns whether it sent anything. If not, the next pass is soon enough to look again: another
        process has the rows, or the database fails.
        """
        sent = False
        try:
            receiver, rows = await self._take(tenant_id, webhook_id, lookahead)
            if receiver is None:
                return False
            until = time.monotonic() + SEND_FOR_SECONDS
            refused = 0
            for i, row in enumerate(rows):
                answer = await self._post(receiver, row)
                refused = refused + 1 if answer.outcome == "refused" else 0
                down = answer.outcome == "unavailable" or refused >= REFUSALS_IN_A_ROW
                stop = down or time.monotonic() > until
                rest = [r.id for r in rows[i + 1 :]]
                go_on = await self._settle(receiver, row, answer, rest, pause=down, stop=stop)
                sent = True
                if down:
                    log.warning("webhook %s does not take notifications (%s)", webhook_id, answer.status)
                if not go_on:
                    break
        except Exception:  # what it took is due again when the lease ends
            log.exception("sending to webhook %s failed", webhook_id)
        return sent

    async def _take(
        self, tenant_id: uuid.UUID, webhook_id: uuid.UUID, lookahead: float
    ) -> tuple[_Receiver | None, list[_Waiting]]:
        async with self.s.db.tenant_tx(tenant_id) as tx:
            hook = await tx.get(Webhook, webhook_id)
            if hook is None:
                return None, []
            overdue = delete(WebhookDelivery).where(
                WebhookDelivery.webhook_id == webhook_id, WebhookDelivery.expires_at <= func.now()
            )
            expired = int(getattr(await tx.execute(overdue), "rowcount", 0) or 0)
            taken = []
            if hook.enabled:
                params = {
                    "webhook": webhook_id,
                    "lease": LEASE_SECONDS,
                    "lookahead": lookahead,
                    "batch": BATCH,
                }
                taken = sorted((await tx.execute(_TAKE, params)).all(), key=lambda r: (r.created_at, r.id))
        if expired:
            self.s.metrics.webhook_dropped.labels("expired").inc(expired)
            log.warning("webhook %s did not take %d notifications in time; dropped", webhook_id, expired)
        if not taken:
            return None, []
        return self._receiver(hook), [_Waiting(r.id, r.type, r.body) for r in taken]

    def _receiver(self, hook: Webhook) -> _Receiver:
        try:
            secret: str | None = self.s.keyring.decrypt(
                hook.secret_enc, context=secret_context(hook.tenant_id, hook.id)
            )
        except DecryptionError:
            log.error("webhook %s secret cannot be decrypted; not delivering", hook.id)
            secret = None
        return _Receiver(hook.tenant_id, hook.id, hook.url, hook.secret_fingerprint, secret)

    async def _post(self, receiver: _Receiver, row: _Waiting) -> _Answer:
        """One attempt, with an end: a receiver that answers byte by byte cannot stretch it."""
        answer = await self._attempt(receiver, row)
        self.s.metrics.webhook_deliveries.labels(answer.outcome).inc()
        return answer

    async def _attempt(self, receiver: _Receiver, row: _Waiting) -> _Answer:
        if receiver.secret is None:
            return _Answer("unavailable", "secret_unavailable")
        body = row.body.encode()
        try:
            async with asyncio.timeout(self._attempt_seconds):
                target = await self._egress.pin(receiver.url)
                headers = {
                    "Content-Type": "application/json",
                    "User-Agent": "honeybee-webhooks/1.0",
                    # Real time, not the injectable clock: receivers check freshness against theirs.
                    SIGNATURE_HEADER: sign(receiver.secret, int(time.time()), body),
                    "X-Honeybee-Webhook-Id": str(receiver.id),
                    "X-Honeybee-Delivery-Id": str(row.id),
                    "X-Honeybee-Notification": row.type,
                    **target.headers(),
                }
                async with self._client.stream(
                    "POST",
                    target.url,
                    content=body,
                    headers=headers,
                    timeout=min(STEP_SECONDS, self._attempt_seconds),
                    extensions=target.extensions or None,
                ) as response:
                    code = response.status_code  # the status is the answer; the body is not read
        except EgressError as exc:
            return _Answer("unavailable", exc.code)
        except (TimeoutError, httpx.TimeoutException):
            return _Answer("unavailable", "timeout")
        except (httpx.HTTPError, httpx.InvalidURL):
            return _Answer("unavailable", "unreachable")
        if 200 <= code < 300:
            return _Answer("delivered", str(code))
        return _Answer("unavailable" if code in BUSY or code >= 500 else "refused", f"http_{code}")

    async def _settle(
        self,
        receiver: _Receiver,
        row: _Waiting,
        answer: _Answer,
        rest: Collection[uuid.UUID],
        *,
        pause: bool,
        stop: bool,
    ) -> bool:
        """Record one attempt: the notification is gone, or tried again later. Returns whether to go on.

        An administrator may have changed the webhook meanwhile. The sender then stops: what is left
        waits for the new address or secret, or is gone because the webhook was switched off.
        """
        async with self.s.db.tenant_tx(receiver.tenant_id) as tx:
            current = await self._note(tx, receiver.id, answer, pause=pause)
            stop = stop or current != (True, receiver.url, receiver.fingerprint)
            back = list(rest) if stop else []
            if answer.outcome == "delivered":
                await tx.execute(delete(WebhookDelivery).where(WebhookDelivery.id == row.id))
            elif answer.outcome == "refused":
                base, cap = REFUSED_BACKOFF
                await tx.execute(_REFUSED, {"id": row.id, "base": base, "cap": cap})
            else:
                back.append(row.id)  # its receiver is given the pause, not the notification
            if back:
                await tx.execute(_HAND_BACK, {"ids": back})
        return not stop

    async def _note(
        self, tx: AsyncSession, webhook_id: uuid.UUID, answer: _Answer, *, pause: bool
    ) -> tuple[bool, str, str | None] | None:
        """The webhook's own record of the attempt. Returns what the webhook is now (None: deleted).

        Locks the webhook, so it comes before anything that locks its deliveries.
        """
        now = self.s.clock.now()
        if answer.outcome == "delivered":
            noted = await tx.execute(
                update(Webhook)
                .where(Webhook.id == webhook_id)
                .values(last_delivery_at=now, last_status=answer.status[:64], failure_count=0, retry_at=None)
                .returning(Webhook.enabled, Webhook.url, Webhook.secret_fingerprint)
            )
        else:
            base, cap = RECEIVER_BACKOFF
            params = {"id": webhook_id, "now": now, "status": answer.status[:64], "pause": pause}
            noted = await tx.execute(_RECEIVER_FAILED, params | {"base": base, "cap": cap})
        row = noted.one_or_none()
        return None if row is None else (row.enabled, row.url, row.secret_fingerprint)

    async def send_test(self, tenant_id: uuid.UUID, webhook_id: uuid.UUID) -> DeliveryResult | None:
        """One attempt now, whether or not the webhook is enabled or its receiver has a pause."""
        async with self.s.db.tenant_tx(tenant_id) as tx:
            hook = await tx.get(Webhook, webhook_id)
        if hook is None:
            return None
        receiver, test_id = self._receiver(hook), uuid.uuid4()
        note = Notification("webhook.test", Severity.INFO, {"message": "Honeybee webhook test"})
        body = _body(test_id, tenant_id, self.s.clock.now().isoformat(), note)
        answer = await self._post(receiver, _Waiting(test_id, note.type, body))
        async with self.s.db.tenant_tx(tenant_id) as tx:
            await self._note(tx, webhook_id, answer, pause=False)
        ok = answer.outcome == "delivered"
        if ok:
            self.wake()  # it takes notifications again: send what waited
        return DeliveryResult(webhook_id, ok, answer.status)

    async def _refresh_gauges(self) -> None:
        """Export what is waiting across all tenants (counts only)."""
        async with self.s.db.system_tx() as tx:
            row = (await tx.execute(_BACKLOG)).one()
        self.s.metrics.webhook_pending.set(row.pending)
        self.s.metrics.webhook_oldest.set(row.oldest_seconds)


def _wanted(hook: Recipient, n: Notification) -> bool:
    return wants(hook, n.type, n.severity, n.event_type, n.category, force=n.force)


def _body(delivery_id: uuid.UUID, tenant_id: uuid.UUID, created_at: str, n: Notification) -> str:
    # ASCII only: no character in it can make the database refuse the row, and with it the response
    # that the notification reports.
    return json.dumps(
        {
            "id": str(delivery_id),
            "type": n.type,
            "created_at": created_at,
            "tenant_id": str(tenant_id),
            "data": n.data,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )


def forget_waiting(webhook_ids: Iterable[uuid.UUID]) -> Any:
    """Drop what is waiting for these webhooks (an administrator switched them off)."""
    return delete(WebhookDelivery).where(WebhookDelivery.webhook_id.in_(list(webhook_ids)))
