"""Automated incident response: correlation, graduated actions, circuit breaker (SR-25, W9, T41)."""

from __future__ import annotations

import ast
import copy
import pathlib
from typing import Any, get_args

import httpx
import pytest

from honeybee.clock import FixedClock
from honeybee.policy.document import ResponseActionName
from honeybee.services import Services
from tests.integration.conftest import (
    BASE_POLICY,
    AgentInfo,
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    delegation_secret,
    publish_policy,
    read_poisoned,
    role_session,
    standard_setup,
    user_token,
)

pytestmark = pytest.mark.db


def policy_with(response_rules: list[dict[str, Any]] | None, **settings: Any) -> dict[str, Any]:
    document = copy.deepcopy(BASE_POLICY)
    document["settings"].update(settings)
    if response_rules is not None:
        document["response_rules"] = response_rules
    return document


async def agent_view(admin: Session, agent: AgentInfo) -> dict[str, Any]:
    return dict(await admin.ok("get", f"/v1/admin/agents/{agent.id}"))


async def test_high_events_open_one_incident_per_agent(client: httpx.AsyncClient, admin: Session) -> None:
    """Default rules: incidents for high/critical events, correlated per agent; no containment."""
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    await read_poisoned(client, agent)
    await read_poisoned(client, agent)

    [incident] = (await admin.ok("get", "/v1/admin/incidents"))["incidents"]
    assert incident["status"] == "open"
    assert incident["agent_id"] == agent.id
    assert agent.slug in incident["title"]
    assert incident["severity"] in ("high", "critical")
    detail = await admin.ok("get", f"/v1/admin/incidents/{incident['id']}")
    assert incident["event_count"] == len(detail["events"]) >= 2
    kinds = [t["kind"] for t in detail["timeline"]]
    assert kinds[0] == "opened"
    assert kinds.count("event") == incident["event_count"]
    assert all(e["incident_id"] == incident["id"] for e in detail["events"])
    assert (await agent_view(admin, agent))["restricted_mode"] is False  # injection alone: no containment

    # Analyst workflow; a closed incident is never reused.
    await admin.ok(
        "patch", f"/v1/admin/incidents/{incident['id']}", {"status": "investigating", "note": "triage"}
    )
    await admin.ok(
        "post", f"/v1/admin/incidents/{incident['id']}/notes", {"message": "vendor portal compromised"}
    )
    await admin.ok("patch", f"/v1/admin/incidents/{incident['id']}", {"status": "closed"})
    r = await admin.patch(f"/v1/admin/incidents/{incident['id']}", {"status": "open"})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "invalid_transition"
    await read_poisoned(client, agent)
    incidents = (await admin.ok("get", "/v1/admin/incidents"))["incidents"]
    assert [i["number"] for i in incidents] == [2, 1]
    assert incidents[0]["status"] == "open"


async def test_an_incident_is_not_reopened_beside_an_open_one_for_the_same_agent(
    client: httpx.AsyncClient, admin: Session
) -> None:
    """One open incident per agent: what belongs together is not split between two of them."""
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    await read_poisoned(client, agent)
    [first] = (await admin.ok("get", "/v1/admin/incidents"))["incidents"]
    await admin.ok("patch", f"/v1/admin/incidents/{first['id']}", {"status": "resolved"})
    await admin.ok("patch", f"/v1/admin/incidents/{first['id']}", {"status": "investigating"})  # reopened
    await admin.ok("patch", f"/v1/admin/incidents/{first['id']}", {"status": "resolved"})
    await read_poisoned(client, agent)
    r = await admin.patch(f"/v1/admin/incidents/{first['id']}", {"status": "investigating"})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "another_incident_open"), r.text
    incidents = (await admin.ok("get", "/v1/admin/incidents"))["incidents"]
    assert [(i["number"], i["status"]) for i in incidents] == [(2, "open"), (1, "resolved")]


async def test_suspension_is_proposed_and_executed_only_by_a_human(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    await standard_setup(admin)
    rule = {
        "id": "propose",
        "when": {"min_severity": "high"},
        "actions": ["create_incident", "propose_suspension"],
    }
    await publish_policy(admin, policy_with([rule]))
    agent = await create_agent(admin, ["support", "finance"])
    token = user_token(await delegation_secret(admin), agent, clock, ["finance_manager"])
    held = await call(
        client, agent, "payments.refund", {"payment_id": "p-1", "amount": 900}, user_context=token
    )
    assert held.status_code == 202
    approval_id = held.json()["approval"]["id"]

    await read_poisoned(client, agent)
    await read_poisoned(client, agent)
    [proposal] = (await admin.ok("get", "/v1/admin/response-actions?status=proposed"))["response_actions"]
    assert proposal["action"] == "suspend_agent"
    assert proposal["automatic"] is False
    assert (await agent_view(admin, agent))["status"] == "active"  # nothing happens without a person

    analyst = await role_session(admin, services, tenant, "security_analyst")
    try:
        decided = await analyst.ok(
            "post",
            f"/v1/admin/response-actions/{proposal['id']}/decision",
            {"approve": True, "note": "confirmed"},
        )
        assert decided["status"] == "executed"
        again = await analyst.post(f"/v1/admin/response-actions/{proposal['id']}/decision", {"approve": True})
        assert again.status_code == 409
    finally:
        await analyst.client.aclose()
    assert (await agent_view(admin, agent))["status"] == "suspended"
    approval = await admin.ok("get", f"/v1/admin/approvals/{approval_id}")
    assert approval["status"] == "cancelled"  # AC-11: suspension empties the agent's approval queue
    r = await call(client, agent, "docs.read", {"doc_id": "d-1"})
    assert r.status_code == 403


async def test_automatic_suspension_is_capped_by_the_circuit_breaker(
    client: httpx.AsyncClient, admin: Session
) -> None:
    """An attacker who can plant content must not be able to switch off every agent (W9)."""
    await standard_setup(admin)
    rule = {"id": "auto", "when": {"min_severity": "high"}, "actions": ["suspend_agent"]}
    await publish_policy(
        admin, policy_with([rule], auto_suspension_limit=1, auto_suspension_window_minutes=60)
    )
    first = await create_agent(admin, ["support"])
    second = await create_agent(admin, ["support"])
    await read_poisoned(client, first)
    assert (await agent_view(admin, first))["status"] == "suspended"

    await read_poisoned(client, second)
    assert (await agent_view(admin, second))["status"] == "active"
    proposals = (await admin.ok("get", "/v1/admin/response-actions?status=proposed"))["response_actions"]
    assert [p["target_agent_id"] for p in proposals] == [second.id]
    events = (await admin.ok("get", "/v1/admin/events?event_type=response_action"))["events"]
    assert any("limit reached" in e["title"] for e in events)


async def test_restriction_and_grant_revocation_are_automatic(
    client: httpx.AsyncClient, admin: Session
) -> None:
    await standard_setup(admin)
    rule = {"id": "contain", "when": {"min_severity": "high"}, "actions": ["restrict_agent", "revoke_grants"]}
    await publish_policy(admin, policy_with([rule]))
    agent = await create_agent(admin, ["support"])
    grant = await admin.ok(
        "post",
        f"/v1/admin/agents/{agent.id}/grants",
        {"tools": ["payments.refund"], "duration_minutes": 30, "reason": "month-end"},
    )
    await read_poisoned(client, agent)
    view = await agent_view(admin, agent)
    assert view["restricted_mode"] is True
    assert {g["id"]: g["state"] for g in view["grants"]}[grant["id"]] == "revoked"
    # Restricted mode: side effects now need a human, reads still work.
    email = {"to": "a@acme.example", "subject": "s", "body": "b"}
    r = await call(client, agent, "email.send", email, session_id="fresh")
    assert r.status_code == 202
    assert "agent_restricted_mode" in codes(r)
    assert (await call(client, agent, "docs.read", {"doc_id": "d-1"})).status_code == 200


async def test_response_can_be_switched_off_and_never_feeds_back(
    client: httpx.AsyncClient, admin: Session
) -> None:
    await standard_setup(admin)
    await publish_policy(admin, policy_with([]))  # explicit opt-out
    agent = await create_agent(admin, ["support"])
    await read_poisoned(client, agent)
    assert (await admin.ok("get", "/v1/admin/incidents"))["incidents"] == []

    # Response events (suspension, kill switch) never trigger rules, whatever the rules say.
    everything = {"id": "all", "when": {"min_severity": "info"}, "actions": ["create_incident"]}
    await publish_policy(admin, policy_with([everything]))
    await admin.ok("post", f"/v1/admin/agents/{agent.id}/suspend", {"reason": "maintenance"})
    assert (await admin.ok("get", "/v1/admin/incidents"))["incidents"] == []


async def test_kill_switch_cancels_pending_approvals(
    client: httpx.AsyncClient, admin: Session, clock: FixedClock
) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["finance"])
    token = user_token(await delegation_secret(admin), agent, clock, ["finance_manager"])
    held = await call(
        client, agent, "payments.refund", {"payment_id": "p-2", "amount": 700}, user_context=token
    )
    assert held.status_code == 202
    body = await admin.ok("post", "/v1/admin/tenant/kill-switch", {"enabled": True, "reason": "incident 7"})
    assert body["approvals_cancelled"] == 1
    approval = await admin.ok("get", f"/v1/admin/approvals/{held.json()['approval']['id']}")
    assert approval["status"] == "cancelled"


def test_response_actions_are_internal_only() -> None:
    """No retaliation: every action changes Honeybee's own state or notifies the tenant."""
    assert set(get_args(ResponseActionName)) == {
        "create_incident",
        "notify",
        "restrict_agent",
        "propose_suspension",
        "suspend_agent",
        "revoke_grants",
    }
    source = pathlib.Path(__file__).resolve().parents[2] / "src" / "honeybee" / "response.py"
    imported = {
        alias.name if isinstance(node, ast.Import) else node.module or ""
        for node in ast.walk(ast.parse(source.read_text()))
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in node.names
    }
    assert not {"httpx", "socket", "honeybee.egress", "honeybee.gateway.connectors"} & imported
