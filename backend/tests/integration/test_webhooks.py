"""Signed webhook notifications: signatures, filters, destination checks, durable delivery (SR-26, SR-48,
T42, T43, T49, RR-12)."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import delete, select, text, update

from honeybee.bootstrap import provision_tenant
from honeybee.db.models import Webhook, WebhookDelivery
from honeybee.db.session import Database
from honeybee.domain import Severity
from honeybee.services import Services
from honeybee.webhooks import (
    APPROVAL_REQUESTED,
    LEASE_SECONDS,
    MAX_WEBHOOKS,
    SIGNATURE_HEADER,
    Notification,
    Recipient,
    WebhookDispatcher,
    secret_fingerprint,
    verify_signature,
)
from tests.conftest import unique_slug
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    BASE_POLICY,
    Session,
    TenantInfo,
    WebhookSink,
    call,
    create_agent,
    login,
    publish_policy,
    read_poisoned,
    role_session,
    standard_setup,
)

pytestmark = pytest.mark.db

SIEM_URL = "https://siem.example/hooks/honeybee"


async def add_webhook(admin: Session, **overrides: Any) -> dict[str, Any]:
    body = {"name": "SIEM", "url": SIEM_URL, "min_severity": "high", **overrides}
    return dict(await admin.ok("post", "/v1/admin/webhooks", body, status=201))


async def webhook_view(admin: Session, webhook_id: str) -> dict[str, Any]:
    hooks = (await admin.ok("get", "/v1/admin/webhooks"))["webhooks"]
    return next(h for h in hooks if h["id"] == webhook_id)


def delivered(sink: WebhookSink) -> list[dict[str, Any]]:
    return [json.loads(r.content) for r in sink.requests]


async def test_deliveries_are_signed_pinned_and_filtered(
    client: httpx.AsyncClient,
    admin: Session,
    services: Services,
    webhook_sink: WebhookSink,
    tenant: TenantInfo,
) -> None:
    await standard_setup(admin)
    hook = await add_webhook(admin)
    secret = hook["secret"]
    assert secret.startswith("whsec_")
    assert hook["secret_fingerprint"] == secret_fingerprint(secret)
    agent = await create_agent(admin, ["support"])
    assert (await call(client, agent, "no.such_tool", {})).status_code == 403  # a LOW event
    await read_poisoned(client, agent)  # HIGH events, and an incident by the default rules
    await services.webhooks.drain()

    assert webhook_sink.requests
    for request in webhook_sink.requests:
        # Signed with the secret shown once; any change to the body breaks the signature.
        header = request.headers[SIGNATURE_HEADER]
        assert verify_signature(secret, header, request.content, now=time.time())
        assert not verify_signature(secret, header, request.content + b" ", now=time.time())
        assert not verify_signature(secret, header, request.content, now=time.time() + 3600)
        # Connected to the address that was checked; the name only travels in Host (and SNI).
        assert request.url.host == "93.184.216.34"
        assert request.url.path == "/hooks/honeybee"
        assert request.headers["host"] == "siem.example"
        assert request.headers["x-honeybee-webhook-id"] == hook["id"]
    bodies = delivered(webhook_sink)
    assert {b["tenant_id"] for b in bodies} == {str(tenant.id)}
    assert len({b["id"] for b in bodies}) == len(bodies)  # unique delivery ids for de-duplication
    types = [b["type"] for b in bodies]
    assert "incident.opened" in types
    events = [b["data"] for b in bodies if b["type"] == "security_event"]
    assert events
    assert all(e["severity"] in ("high", "critical") for e in events)  # the LOW event stayed home
    assert "prompt_injection_indirect" in {e["category"] for e in events}

    view = await webhook_view(admin, hook["id"])
    assert "secret" not in view
    assert view["last_status"] == "204"
    assert view["failure_count"] == 0


async def test_event_type_filters_and_forced_notifications(
    client: httpx.AsyncClient, admin: Session, services: Services, webhook_sink: WebhookSink
) -> None:
    """The ``notify`` response action reaches a webhook whatever its severity filter says."""
    await standard_setup(admin)
    page = {"id": "page-on-probing", "when": {"min_severity": "low"}, "actions": ["notify"]}
    await publish_policy(admin, BASE_POLICY | {"response_rules": [page]})
    pager = await add_webhook(admin, name="pager", min_severity="critical")
    incidents_only = await add_webhook(
        admin, name="tickets", min_severity="info", event_types=["incident.opened"]
    )
    agent = await create_agent(admin, ["support"])
    assert (await call(client, agent, "no.such_tool", {})).status_code == 403
    await services.webhooks.drain()

    by_hook: dict[str, list[str]] = {}
    for request in webhook_sink.requests:
        by_hook.setdefault(request.headers["x-honeybee-webhook-id"], []).append(
            json.loads(request.content)["type"]
        )
    assert by_hook[pager["id"]] == ["incident.notify"]  # forced; the LOW event itself is filtered
    assert incidents_only["id"] not in by_hook  # a notify-only rule opens no incident
    assert (await admin.ok("get", "/v1/admin/incidents"))["incidents"] == []


@pytest.mark.parametrize(
    ("url", "code"),
    [
        ("https://10.0.0.5/hook", "destination_not_allowed"),
        ("https://169.254.169.254/latest/meta-data", "destination_not_allowed"),
        ("https://[::1]/hook", "destination_not_allowed"),
        ("https://user:pass@siem.example/hook", "invalid_url"),
        ("ftp://siem.example/hook", "invalid_url"),
        ("https://siem.example/hook#frag", "invalid_url"),
        ("/relative", "invalid_url"),
    ],
)
async def test_unsafe_destinations_are_refused_at_creation(admin: Session, url: str, code: str) -> None:
    r = await admin.post("/v1/admin/webhooks", {"name": "x", "url": url})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == code


async def test_names_are_resolved_and_checked_at_every_delivery(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    """DNS can change after creation (rebinding), so the check that counts is the one at send time."""
    results = {}
    for host in ("metadata.example", "intranet.example", "nowhere.example"):
        hook = await add_webhook(admin, name=host, url=f"https://{host}/hook")
        results[host] = await admin.ok("post", f"/v1/admin/webhooks/{hook['id']}/test")
    assert results["metadata.example"] == {"ok": False, "status": "destination_not_allowed", "attempts": 1}
    assert results["intranet.example"]["status"] == "destination_not_allowed"
    assert results["nowhere.example"]["ok"] is False
    assert webhook_sink.requests == []  # nothing left the platform

    # An operator can allow a named private host (an internal SIEM collector); metadata never.
    dispatcher = WebhookDispatcher(
        services,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(webhook_sink.handler)),
        resolver=webhook_sink.resolve,
        private_hosts=frozenset({"intranet.example", "metadata.example"}),
    )
    try:
        hooks = (await admin.ok("get", "/v1/admin/webhooks"))["webhooks"]
        ids = {h["name"]: uuid.UUID(h["id"]) for h in hooks}
        internal = await dispatcher.send_test(tenant.id, ids["intranet.example"])
        metadata = await dispatcher.send_test(tenant.id, ids["metadata.example"])
    finally:
        await dispatcher.aclose()
    assert internal is not None and internal.ok
    assert metadata is not None and metadata.status == "destination_not_allowed"
    [request] = webhook_sink.requests
    assert request.url.host == "10.1.2.3"
    assert request.headers["host"] == "intranet.example"


async def test_secrets_are_shown_once_and_can_be_rotated(
    admin: Session, services: Services, webhook_sink: WebhookSink
) -> None:
    hook = await add_webhook(admin)
    old = hook["secret"]
    rotated = await admin.ok("post", f"/v1/admin/webhooks/{hook['id']}/rotate-secret")
    new = rotated["secret"]
    assert new != old
    assert rotated["secret_fingerprint"] == secret_fingerprint(new) != hook["secret_fingerprint"]

    assert (await admin.ok("post", f"/v1/admin/webhooks/{hook['id']}/test"))["ok"] is True
    [request] = webhook_sink.requests
    assert json.loads(request.content)["type"] == "webhook.test"
    header = request.headers[SIGNATURE_HEADER]
    assert verify_signature(new, header, request.content, now=time.time())
    assert not verify_signature(old, header, request.content, now=time.time())

    # Neither secret appears in any API response after creation, nor in the audit log.
    listing = (await admin.get("/v1/admin/webhooks")).text
    audit = (await admin.get("/v1/admin/audit?limit=500")).text
    for secret in (old, new):
        assert secret not in listing
        assert secret not in audit
    actions = [e["action"] for e in (await admin.ok("get", "/v1/admin/audit?limit=500"))["entries"]]
    assert {"webhook.create", "webhook.rotate_secret"} <= set(actions)


async def test_webhook_lifecycle_and_permissions(
    admin: Session, services: Services, tenant: TenantInfo, webhook_sink: WebhookSink
) -> None:
    hook = await add_webhook(admin, event_types=["incident.opened", "prompt_injection"])
    assert hook["event_types"] == ["incident.opened", "prompt_injection"]
    bad = await admin.patch(f"/v1/admin/webhooks/{hook['id']}", {"event_types": ["Robert'); DROP"]})
    assert bad.status_code == 422
    unsafe = await admin.patch(f"/v1/admin/webhooks/{hook['id']}", {"url": "https://127.0.0.1/x"})
    assert unsafe.status_code == 422
    off = await admin.ok("patch", f"/v1/admin/webhooks/{hook['id']}", {"enabled": False})
    assert off["enabled"] is False

    analyst = await role_session(admin, services, tenant, "security_analyst")
    try:
        assert (await analyst.get("/v1/admin/webhooks")).status_code == 403
        r = await analyst.post("/v1/admin/webhooks", {"name": "exfil", "url": "https://siem.example/x"})
        assert r.status_code == 403
    finally:
        await analyst.client.aclose()

    r = await admin.client.delete(f"/v1/admin/webhooks/{hook['id']}", headers={"X-CSRF-Token": admin.csrf})
    assert r.status_code == 200
    assert (await admin.ok("get", "/v1/admin/webhooks"))["webhooks"] == []
    assert (await admin.post(f"/v1/admin/webhooks/{hook['id']}/test")).status_code == 404


async def queue(services: Services, tenant: TenantInfo, count: int = 1) -> int:
    """Notifications as the response engine writes them, without an attack in front of each."""
    async with services.db.tenant_tx(tenant.id) as tx:
        notes = [Notification("incident.opened", Severity.HIGH, {"n": n}) for n in range(count)]
        return int(
            await services.webhooks.enqueue(tx, tenant.id, await services.webhooks.recipients(tx), notes)
        )


def another_process(services: Services, handler: Any, **options: Any) -> WebhookDispatcher:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return WebhookDispatcher(services, http_client=client, resolver=WebhookSink().resolve, **options)


def dropped(services: Services, reason: str) -> float:
    labels = {"reason": reason}
    return services.metrics.registry.get_sample_value("honeybee_webhook_dropped_total", labels) or 0.0


async def test_an_incident_and_its_notification_are_written_together(
    client: httpx.AsyncClient, admin: Session, services: Services, webhook_sink: WebhookSink,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    """RR-11: when the response cannot be completed, neither exists; delivered again, each does once."""
    await standard_setup(admin)
    await add_webhook(admin, event_types=["incident.opened"])
    agent = await create_agent(admin, ["support"])
    write = services.webhooks.enqueue

    async def write_and_fail(*args: Any) -> int:
        await write(*args)
        raise ConnectionError("the database went away before the commit")

    monkeypatch.setattr(services.webhooks, "enqueue", write_and_fail)
    await read_poisoned(client, agent)
    await services.webhooks.drain()
    assert (await admin.ok("get", "/v1/admin/incidents"))["incidents"] == []
    assert webhook_sink.requests == []

    monkeypatch.undo()
    for _ in range(3):  # however often the events are delivered again
        await services.outbox.drain_once(lookahead_seconds=3600)
        await services.webhooks.drain()
    [incident] = (await admin.ok("get", "/v1/admin/incidents"))["incidents"]
    [body] = delivered(webhook_sink)
    assert body["data"]["incident"]["id"] == incident["id"]


async def test_an_event_that_is_delivered_again_is_not_notified_again(
    client: httpx.AsyncClient, admin: Session, services: Services, webhook_sink: WebhookSink,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    """Another consumer fails, so the outbox delivers the events again. The webhooks had their turn."""
    await standard_setup(admin)
    await add_webhook(admin, event_types=["security_event"])
    agent = await create_agent(admin, ["support"])

    async def broken(refs: Any) -> None:
        raise RuntimeError("down")

    services.bus.subscribe("broken", broken)
    await read_poisoned(client, agent)
    await services.webhooks.drain()
    first = delivered(webhook_sink)
    assert first
    await services.outbox.drain_once(lookahead_seconds=3600)
    await services.webhooks.drain()
    assert delivered(webhook_sink) == first


async def test_nothing_is_lost_when_a_process_stops(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    """RR-12. Queued: another process sends it. Sent, but not yet noted: sent again, with the same id."""
    hook = await add_webhook(admin)
    assert await queue(services, tenant) == 1

    async def stopped(*args: Any, **options: Any) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(services.webhooks, "_settle", stopped)
    await services.webhooks.drain()
    [first] = webhook_sink.requests
    assert (await webhook_view(admin, hook["id"]))["waiting"] == 1

    other = another_process(services, webhook_sink.handler)
    try:
        await other.drain()
        assert len(webhook_sink.requests) == 1  # the first one may still be busy with it
        await other.drain(lookahead_seconds=LEASE_SECONDS)
    finally:
        await other.aclose()
    [_, second] = webhook_sink.requests
    assert second.content == first.content
    assert second.headers["x-honeybee-delivery-id"] == json.loads(first.content)["id"]
    assert (await webhook_view(admin, hook["id"]))["waiting"] == 0


async def test_a_receiver_that_is_down_is_left_alone_and_then_gets_everything(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    hook = await add_webhook(admin)
    await queue(services, tenant, 5)
    webhook_sink.statuses[:] = [503, 500]
    await services.webhooks.drain()
    assert len(webhook_sink.requests) == 1  # one attempt, however much is waiting
    view = await webhook_view(admin, hook["id"])
    assert (view["last_status"], view["failure_count"], view["waiting"]) == ("http_503", 1, 5)
    assert view["retry_at"] is not None

    await queue(services, tenant)
    await services.webhooks.drain()
    assert len(webhook_sink.requests) == 1  # a new notification does not shorten the pause
    await services.webhooks.drain(lookahead_seconds=6)
    assert len(webhook_sink.requests) == 2
    longer = await webhook_view(admin, hook["id"])
    pauses = [datetime.fromisoformat(v["retry_at"]) for v in (view, longer)]
    assert pauses[1] - pauses[0] > timedelta(seconds=4)  # 5 seconds, then 10

    webhook_sink.requests.clear()
    await services.webhooks.drain(lookahead_seconds=11)
    assert len({b["id"] for b in delivered(webhook_sink)}) == 6
    view = await webhook_view(admin, hook["id"])
    assert (view["last_status"], view["failure_count"], view["waiting"]) == ("204", 0, 0)
    assert view["retry_at"] is None
    assert view["oldest_waiting_at"] is None


async def test_a_notification_that_is_refused_does_not_hold_up_the_others(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    hook = await add_webhook(admin)
    await queue(services, tenant, 4)
    webhook_sink.statuses[:] = [204, 400, 302, 204]  # redirects are not followed
    await services.webhooks.drain()
    assert len(webhook_sink.requests) == 4
    view = await webhook_view(admin, hook["id"])
    assert (view["waiting"], view["retry_at"], view["failure_count"]) == (2, None, 0)
    await services.webhooks.drain(lookahead_seconds=61)
    assert (await webhook_view(admin, hook["id"]))["waiting"] == 0
    assert len({b["id"] for b in delivered(webhook_sink)}) == 4

    # A receiver that refuses everything is out of order (its address or its token is wrong).
    webhook_sink.requests.clear()
    webhook_sink.statuses[:] = [404] * 10
    await queue(services, tenant, 8)
    await services.webhooks.drain()
    assert len(webhook_sink.requests) == 3
    view = await webhook_view(admin, hook["id"])
    assert view["waiting"] == 8
    assert view["retry_at"] is not None


async def test_no_text_can_stop_a_response_from_being_recorded(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    """The row is written in the transaction that contains an attack, so writing it must not fail."""
    await add_webhook(admin)
    data = {"nul": "a\x00b", "half a pair": "\ud800", "emoji": "\U0001f41d", "when": datetime(2026, 1, 1)}
    async with services.db.tenant_tx(tenant.id) as tx:
        notes = [Notification("incident.opened", Severity.HIGH, data)]
        assert await services.webhooks.enqueue(tx, tenant.id, await services.webhooks.recipients(tx), notes)
    await services.webhooks.drain()
    [body] = delivered(webhook_sink)
    assert body["data"] == data | {"when": "2026-01-01 00:00:00"}


async def test_what_nobody_takes_is_given_up_and_counted(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    hook = await add_webhook(admin)
    await queue(services, tenant, 2)
    async with services.db.tenant_tx(tenant.id) as tx:
        kept = (await tx.execute(select(WebhookDelivery.expires_at - WebhookDelivery.created_at))).scalars()
        assert set(kept) == {timedelta(days=3)}
        await tx.execute(update(WebhookDelivery).values(expires_at=text("now() - interval '1 second'")))
    before = dropped(services, "expired")
    await services.webhooks.drain()
    assert webhook_sink.requests == []
    assert dropped(services, "expired") == before + 2
    assert (await webhook_view(admin, hook["id"]))["waiting"] == 0

    # A receiver that has been down for days cannot fill the database.
    small = another_process(services, webhook_sink.handler, max_waiting=3)
    before = dropped(services, "backlog_full")
    try:
        async with services.db.tenant_tx(tenant.id) as tx:
            notes = [Notification("incident.opened", Severity.HIGH, {"n": n}) for n in range(5)]
            assert await small.enqueue(tx, tenant.id, await small.recipients(tx), notes) == 3
        async with services.db.tenant_tx(tenant.id) as tx:
            assert await small.enqueue(tx, tenant.id, await small.recipients(tx), notes) == 0
    finally:
        await small.aclose()
    assert dropped(services, "backlog_full") == before + 7


async def test_what_waits_follows_the_webhooks_settings(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    """A corrected address or a new secret counts for what is waiting. Switching off drops it."""
    hook = await add_webhook(admin)
    path = f"/v1/admin/webhooks/{hook['id']}"
    webhook_sink.statuses[:] = [503]
    await queue(services, tenant)
    await services.webhooks.drain()
    secret = (await admin.ok("post", f"{path}/rotate-secret"))["secret"]
    corrected = await admin.ok("patch", path, {"url": "https://siem.example/hooks/new"})
    assert corrected["retry_at"] is None  # tried again at once
    await services.webhooks.drain()
    request = webhook_sink.requests[-1]
    assert request.url.path == "/hooks/new"
    assert verify_signature(secret, request.headers[SIGNATURE_HEADER], request.content, now=time.time())

    webhook_sink.requests.clear()
    await queue(services, tenant, 2)
    await admin.ok("patch", path, {"enabled": False})
    assert await queue(services, tenant) == 0  # nothing is queued for a webhook that is off
    await admin.ok("patch", path, {"enabled": True})
    await services.webhooks.drain()
    assert webhook_sink.requests == []

    await queue(services, tenant, 2)
    r = await admin.client.delete(path, headers={"X-CSRF-Token": admin.csrf})
    assert r.status_code == 200
    async with services.db.tenant_tx(tenant.id) as tx:
        assert (await tx.execute(select(WebhookDelivery.id))).all() == []


async def test_a_change_stops_what_is_being_sent(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    """The sender has taken a batch when somebody notices that the address is wrong."""
    hook = await add_webhook(admin)
    path = f"/v1/admin/webhooks/{hook['id']}"
    changes: list[dict[str, Any]] = [{"url": "https://siem.example/hooks/right"}, {"enabled": False}]

    async def handler(request: httpx.Request) -> httpx.Response:
        if len(webhook_sink.requests) in (1, 4):  # during the second request, and the third at the new one
            await admin.ok("patch", path, changes.pop(0))
        return webhook_sink.handler(request)

    dispatcher = another_process(services, handler)
    await queue(services, tenant, 8)
    try:
        await dispatcher.drain()
    finally:
        await dispatcher.aclose()
    assert [r.url.path for r in webhook_sink.requests] == ["/hooks/honeybee"] * 2 + ["/hooks/right"] * 3
    view = await webhook_view(admin, hook["id"])
    assert (view["enabled"], view["waiting"]) == (False, 0)


async def test_a_successful_test_ends_the_pause(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    hook = await add_webhook(admin)
    test = f"/v1/admin/webhooks/{hook['id']}/test"
    await queue(services, tenant)
    webhook_sink.statuses[:] = [500, 500]
    await services.webhooks.drain()
    assert await admin.ok("post", test) == {"ok": False, "status": "http_500", "attempts": 1}
    assert (await webhook_view(admin, hook["id"]))["retry_at"] is not None
    assert (await admin.ok("post", test))["ok"] is True
    await services.webhooks.drain()
    assert (await webhook_view(admin, hook["id"]))["waiting"] == 0


async def test_tenants_are_kept_apart(
    admin: Session,
    services: Services,
    webhook_sink: WebhookSink,
    tenant: TenantInfo,
    owner_database: Database,
) -> None:
    """The worker serves every tenant (T86). Each gets its own notifications, signed with its secret."""
    slug = unique_slug("other")
    email = f"admin@{slug}.example"
    created = await provision_tenant(
        owner_database, services.audit, slug=slug, name="Other (synthetic)", admin_email=email,
        admin_password=ADMIN_PASSWORD, temporary_password_hours=None, clock=services.clock,
    )  # fmt: skip
    other = TenantInfo(created.tenant_id, slug, email, created.admin_user_id)
    other_admin = await login(services, slug, email, ADMIN_PASSWORD)
    hooks = {str(tenant.id): await add_webhook(admin), str(other.id): await add_webhook(other_admin)}
    assert (await queue(services, tenant, 2), await queue(services, other, 3)) == (2, 3)
    async with services.db.tenant_tx(tenant.id) as tx:
        assert len((await tx.execute(select(WebhookDelivery.id))).all()) == 2
        # Even a row that named the other tenant's webhook would not be sent there.
        theirs = Recipient(uuid.UUID(hooks[str(other.id)]["id"]), Severity.INFO, frozenset())
        note = Notification("incident.opened", Severity.HIGH, {})
        assert await services.webhooks.enqueue(tx, tenant.id, [theirs], [note]) == 1
    await services.webhooks.drain()
    assert Counter(b["tenant_id"] for b in delivered(webhook_sink)) == {str(tenant.id): 2, str(other.id): 3}
    for request in webhook_sink.requests:
        hook = hooks[json.loads(request.content)["tenant_id"]]
        assert request.headers["x-honeybee-webhook-id"] == hook["id"]
        signature = request.headers[SIGNATURE_HEADER]
        assert verify_signature(hook["secret"], signature, request.content, now=time.time())
    async with services.db.tenant_tx(other.id) as tx:
        await tx.execute(delete(Webhook))
    await other_admin.client.aclose()


async def test_a_failing_sender_does_not_spin(
    admin: Session, services: Services, tenant: TenantInfo, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The database refuses, say. The worker tries again at its next pass, not at once."""
    await add_webhook(admin)
    await queue(services, tenant)
    tries = 0

    async def fails(*args: Any) -> Any:
        nonlocal tries
        tries += 1
        raise ConnectionError("the database is away")

    monkeypatch.setattr(services.webhooks, "_take", fails)
    services.webhooks.start()
    await asyncio.sleep(0.3)
    assert tries == 1


async def test_two_processes_share_the_work(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    await add_webhook(admin)
    await queue(services, tenant, 120)

    async def handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.001)
        return webhook_sink.handler(request)

    processes = [another_process(services, handler) for _ in range(3)]
    try:
        await asyncio.gather(*(p.drain() for p in processes))
    finally:
        for p in processes:
            await p.aclose()
    ids = [b["id"] for b in delivered(webhook_sink)]
    assert len(ids) == len(set(ids)) == 120


async def test_a_slow_receiver_holds_up_no_other(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    slow = await add_webhook(admin, name="slow", url="https://siem.example/slow")
    await add_webhook(admin, name="quick")
    never = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/slow":
            await never.wait()
        return webhook_sink.handler(request)

    dispatcher = another_process(services, handler, attempt_seconds=1.0)
    try:
        for n in range(3):  # also what arrives while the slow one is still being tried
            await queue(services, tenant)
            started = time.monotonic()
            await dispatcher.run_pass()
            while len(webhook_sink.requests) <= n:
                assert time.monotonic() - started < 0.9
                await asyncio.sleep(0.01)
        await dispatcher.drain()
        await asyncio.gather(*dispatcher._senders.values())
    finally:
        await dispatcher.aclose()
    view = await webhook_view(admin, slow["id"])
    assert (view["last_status"], view["waiting"]) == ("timeout", 3)


async def test_an_attempt_ends_whatever_the_receiver_does(
    admin: Session, services: Services, tenant: TenantInfo
) -> None:
    """A receiver that sends its answer byte by byte never runs into a timeout per step."""

    async def drip(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 200 OK\r\n")
        try:
            while True:
                writer.write(b"X-Slow: 1\r\n")
                await writer.drain()
                await asyncio.sleep(0.05)
        except ConnectionError:
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(drip, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    hook = await add_webhook(admin)
    async with services.db.tenant_tx(tenant.id) as tx:
        await tx.execute(
            text("UPDATE webhooks SET url = :url WHERE id = :id"),
            {"url": f"http://127.0.0.1:{port}/", "id": uuid.UUID(hook["id"])},
        )
    dispatcher = WebhookDispatcher(services, private_hosts=frozenset({"127.0.0.1"}), attempt_seconds=0.5)
    started = time.monotonic()
    try:
        result = await dispatcher.send_test(tenant.id, uuid.UUID(hook["id"]))
    finally:
        await dispatcher.aclose()
        server.close()
    assert result is not None
    assert (result.ok, result.status) == (False, "timeout")
    assert time.monotonic() - started < 3


async def test_approval_requests_go_to_the_webhooks_that_ask_for_them(
    client: httpx.AsyncClient, admin: Session, services: Services, webhook_sink: WebhookSink,
    tenant: TenantInfo,
) -> None:  # fmt: skip
    """Somebody learns that an agent waits. The message says which operation, not what is in it."""
    await standard_setup(admin)
    pager = await add_webhook(
        admin, name="reviewers", min_severity="critical", event_types=[APPROVAL_REQUESTED]
    )
    await add_webhook(admin, name="everything", min_severity="info")
    agent = await create_agent(admin, ["support", "finance"])
    held = await call(client, agent, "payments.delete_account", {"account_id": "a-1001"})
    assert held.status_code == 202, held.text
    again = await call(client, agent, "payments.delete_account", {"account_id": "a-1001"})
    assert again.json()["approval"]["id"] == held.json()["approval"]["id"]
    async with services.db.tenant_tx(tenant.id) as tx:
        rows = (
            await tx.execute(select(WebhookDelivery).where(WebhookDelivery.type == APPROVAL_REQUESTED))
        ).all()
        assert len(rows) == 1  # the second call waits for the same approval
        [kept] = (
            await tx.execute(
                select(WebhookDelivery.expires_at - WebhookDelivery.created_at).where(
                    WebhookDelivery.type == APPROVAL_REQUESTED
                )
            )
        ).scalars()
    assert timedelta(minutes=1) <= kept <= timedelta(minutes=15)  # nobody needs it once the approval is over
    await services.webhooks.drain()

    [request] = [r for r in webhook_sink.requests if json.loads(r.content)["type"] == APPROVAL_REQUESTED]
    assert request.headers["x-honeybee-webhook-id"] == pager["id"]
    data = json.loads(request.content)["data"]
    assert data["approval_id"] == held.json()["approval"]["id"]
    assert data["tool"] == "payments.delete_account"
    assert "irreversible_operation" in data["reasons"]
    assert data["approvers_required"] == 1
    assert "a-1001" not in request.content.decode()


async def test_administration_and_enforcement_do_not_block_each_other(
    client: httpx.AsyncClient, admin: Session, services: Services
) -> None:
    """Both lock a webhook and the audit chain. In different orders, some of these would deadlock."""
    await standard_setup(admin)
    hooks = [
        await add_webhook(
            admin, name=f"h{n}", min_severity="info", event_types=[APPROVAL_REQUESTED, "security_event"]
        )
        for n in range(3)
    ]
    agents = [await create_agent(admin, ["support", "finance"]) for _ in range(3)]

    async def administer(n: int) -> int:
        path = f"/v1/admin/webhooks/{hooks[n % 3]['id']}"
        return (await admin.patch(path, {"name": f"renamed {n}"})).status_code

    async def work(n: int) -> int:
        agent = agents[n % 3]
        if n % 2:
            return (await call(client, agent, "no.such_tool", {"n": n})).status_code
        return (await call(client, agent, "payments.delete_account", {"account_id": f"a-{n}"})).status_code

    for _ in range(4):
        answers = await asyncio.gather(*(f(n) for n in range(9) for f in (administer, work)))
        assert set(answers) <= {200, 202, 403, 429}, answers


async def test_a_tenant_has_a_limited_number_of_webhooks(admin: Session) -> None:
    for n in range(MAX_WEBHOOKS):
        await add_webhook(admin, name=str(n))
    r = await admin.post("/v1/admin/webhooks", {"name": "one more", "url": SIEM_URL})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "too_many_webhooks")
