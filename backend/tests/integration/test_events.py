"""Security events: triage, SIEM export (JSON/CEF), overview and detection metrics (SR-24)."""

from __future__ import annotations

import json

import httpx
import pytest

from tests.integration.conftest import (
    Session,
    call,
    create_agent,
    read_poisoned,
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


async def test_detection_metrics_use_only_labelled_events(client: httpx.AsyncClient, admin: Session) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    await read_poisoned(client, agent)  # prompt injection in tool output: HIGH events
    denied = await call(client, agent, "payments.refund", {"payment_id": "p-1", "amount": 1})
    assert denied.json()["decision"] == "deny"
    # The platform's own containment actions are events too, but not findings to measure.
    await admin.ok("post", f"/v1/admin/agents/{agent.id}/suspend", {"reason": "triage drill"})
    await admin.ok("post", f"/v1/admin/agents/{agent.id}/reactivate", {"reason": "drill over"})

    all_events = (await admin.ok("get", "/v1/admin/events?limit=500"))["events"]
    events = [e for e in all_events if e["type"] != "response_action"]
    assert len(events) >= 2 and len(all_events) - len(events) == 2
    first, second = events[0], events[1]
    await admin.ok("patch", f"/v1/admin/events/{first['id']}", {"status": "resolved"})
    await admin.ok("patch", f"/v1/admin/events/{second['id']}", {"status": "false_positive"})

    body = await admin.ok("get", "/v1/admin/detection-metrics?days=7")
    assert body["totals"] == {
        "events": len(events), "labelled": 2, "false_positive": 1, "platform_actions_excluded": 2,
    }  # fmt: skip
    rows = {r["detector"]: r for r in body["detectors"]}
    assert sum(r["events"] for r in rows.values()) == len(events)
    # Findings without a detector are attributed to the deterministic control that produced them.
    assert "unknown" not in rows and "response_action" not in rows
    assert rows["policy_decision"]["kind"] == "enforcement"
    assert all(r["kind"] == "detector" for name, r in rows.items() if name != "policy_decision")
    for r in rows.values():
        assert sum(r["by_severity"].values()) == sum(r["by_status"].values()) == r["events"]
        if r["labelled"] == 0:
            assert r["precision"] is None and r["precision_ci95"] is None  # unlabelled: no estimate
        else:
            low, high = r["precision_ci95"]
            assert 0 <= low <= r["precision"] <= high <= 1
    labelled = [r for r in rows.values() if r["labelled"]]
    assert sum(r["by_status"]["resolved"] for r in labelled) == 1
    assert sum(r["by_status"]["false_positive"] for r in labelled) == 1
    assert sum(c["events"] for c in body["categories"]) == len(events)
    assert body["deny_reasons"] and all(d["count"] >= 1 for d in body["deny_reasons"])

    # Viewers can read metrics; the endpoint is tenant-scoped like every other admin read.
    assert (await admin.get("/v1/admin/detection-metrics?days=0")).status_code == 422
