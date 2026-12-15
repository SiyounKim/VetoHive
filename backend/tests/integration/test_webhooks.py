"""Signed webhook notifications: signatures, filters, destination checks, retries (SR-26, T42, T43)."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import httpx
import pytest

from honeybee.services import Services
from honeybee.webhooks import SIGNATURE_HEADER, WebhookDispatcher, secret_fingerprint, verify_signature
from tests.integration.conftest import (
    BASE_POLICY,
    Session,
    TenantInfo,
    WebhookSink,
    call,
    create_agent,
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


async def test_retries_are_bounded_and_failures_are_counted(
    admin: Session, services: Services, webhook_sink: WebhookSink, tenant: TenantInfo
) -> None:
    sleeps: list[float] = []

    async def no_wait(seconds: float) -> None:
        sleeps.append(seconds)

    dispatcher = WebhookDispatcher(
        services,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(webhook_sink.handler)),
        resolver=webhook_sink.resolve,
        sleep=no_wait,
    )
    hook = await add_webhook(admin)
    hook_id = uuid.UUID(hook["id"])

    async def attempt(statuses: list[int]) -> tuple[bool, str, int, int]:
        webhook_sink.requests.clear()
        webhook_sink.statuses[:] = statuses
        result = await dispatcher.send_test(tenant.id, hook_id)
        assert result is not None
        return result.ok, result.status, result.attempts, len(webhook_sink.requests)

    try:
        assert await attempt([500, 503, 204]) == (True, "204", 3, 3)  # transient errors: retried
        assert sleeps == [1.0, 5.0]
        assert (await webhook_view(admin, hook["id"]))["failure_count"] == 0
        assert await attempt([400]) == (False, "http_400", 1, 1)  # the receiver refused: no retry
        assert await attempt([302]) == (False, "http_302", 1, 1)  # redirects are not followed
        assert await attempt([500, 500, 500, 500]) == (False, "http_500", 3, 3)  # bounded
        assert await attempt([429, 204]) == (True, "204", 2, 2)
    finally:
        await dispatcher.aclose()

    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("receiver too slow", request=request)

    timeouts = WebhookDispatcher(
        services,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(slow)),
        resolver=webhook_sink.resolve,
        attempts=2,
        sleep=no_wait,
    )
    try:
        result = await timeouts.send_test(tenant.id, hook_id)
    finally:
        await timeouts.aclose()
    assert result is not None
    assert (result.ok, result.status, result.attempts) == (False, "timeout", 2)
    view = await webhook_view(admin, hook["id"])
    assert view["failure_count"] == 1  # reset by the 429 -> 204 success, then one failure
    assert view["last_status"] == "timeout"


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


async def test_a_full_queue_drops_notifications_instead_of_blocking(
    services: Services, tenant: TenantInfo, webhook_sink: WebhookSink
) -> None:
    from honeybee.domain import Severity
    from honeybee.webhooks import Notification

    dispatcher = WebhookDispatcher(
        services,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(webhook_sink.handler)),
        resolver=webhook_sink.resolve,
        queue_size=2,
    )
    before = services.metrics.registry.get_sample_value("honeybee_webhook_dropped_total") or 0.0
    try:
        for _ in range(5):
            dispatcher.notify(Notification(tenant.id, "incident.opened", Severity.HIGH, {}))
        await dispatcher.drain()
    finally:
        await dispatcher.aclose()
    after = services.metrics.registry.get_sample_value("honeybee_webhook_dropped_total")
    assert after == before + 3
