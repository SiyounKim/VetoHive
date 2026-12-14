"""Security events: triage, SIEM export (JSON/CEF), overview metrics (SR-24)."""

from __future__ import annotations

import json

import httpx
import pytest

from tests.integration.conftest import (
    Session,
    call,
    create_agent,
    standard_setup,
)

pytestmark = pytest.mark.db


async def test_events_triage_and_siem_export(client: httpx.AsyncClient, admin: Session) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    await call(client, agent, "docs.read", {"doc_id": "d-1"})
    events = await admin.ok("get", "/v1/admin/events?min_severity=high")
    assert events["events"]
    event = events["events"][0]
    assert event["schema"] == "honeybee.event.v1"
    assert event["frameworks"]["mitre_atlas"]["techniques"]
    updated = await admin.ok(
        "patch", f"/v1/admin/events/{event['id']}", {"status": "acknowledged", "note": "seen"}
    )
    assert updated["status"] == "acknowledged"

    r = await admin.get("/v1/admin/events/export?format=json")
    assert r.headers["content-type"].startswith("application/x-ndjson")
    lines = [json.loads(x) for x in r.text.splitlines()]
    assert {x["id"] for x in lines} >= {event["id"]}
    nxt = r.headers["x-honeybee-next-after-id"]
    again = await admin.get(f"/v1/admin/events/export?format=json&after_id={nxt}")
    assert again.text == ""
    cef = await admin.get("/v1/admin/events/export?format=cef")
    assert cef.text.startswith("CEF:0|Honeybee Security|Gateway|")


async def test_overview_and_usage(client: httpx.AsyncClient, admin: Session) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    await call(client, agent, "email.send", {"to": "a@acme.example", "subject": "s", "body": "b"})
    await call(client, agent, "payments.refund", {"payment_id": "p-1", "amount": 1})
    overview = await admin.ok("get", "/v1/admin/overview?hours=24")
    assert overview["tool_calls"]["total"] == 2
    assert overview["tool_calls"]["allow"] == 1
    assert overview["tool_calls"]["deny"] == 1
    assert overview["series"]["tool_calls"]
    assert overview["gateway_latency_ms"]["p50"] is not None
    usage = await admin.ok("get", "/v1/admin/usage?days=7")
    assert usage["totals"]["tool_calls"] == 2
    assert usage["per_agent"][0]["agent_slug"] == agent.slug
