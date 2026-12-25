"""Policy lifecycle: validation, versioning, activation, simulation, deny by default (T09)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from tests.integration.conftest import (
    BASE_POLICY,
    Session,
    call,
    create_agent,
    publish_policy,
    standard_setup,
    tool_def,
)

pytestmark = pytest.mark.db


async def test_policy_versions_validation_and_simulation(admin: Session) -> None:
    bad = {"rules": [{"id": "r", "effect": "deny", "match": {"tools": ["*"]},
                      "conditions": [{"attr": "risk.level", "op": "lt", "value": "high"}]}]}  # fmt: skip
    r = await admin.post("/v1/admin/policies", {"document": bad})
    assert r.status_code == 422  # anti-monotone risk condition (ADR-0004)
    assert r.json()["error"]["details"]

    await standard_setup(admin)
    v2 = await publish_policy(admin, {**BASE_POLICY, "description": "v2"})
    versions = await admin.ok("get", "/v1/admin/policies")
    statuses = {v["version"]: v["status"] for v in versions["versions"]}
    assert statuses[v2] == "active"
    assert list(statuses.values()).count("active") == 1

    agent = await create_agent(admin, ["finance"])
    sim = await admin.ok(
        "post",
        "/v1/admin/policies/simulate",
        {"agent_id": agent.id, "tool": "payments.refund", "arguments": {"payment_id": "p-1", "amount": 900},
         "user_subject": "u", "user_roles": ["finance_manager"]},
    )  # fmt: skip
    assert sim["decision"] == "require_approval"
    assert sim["simulated"] is True
    sim = await admin.ok(
        "post",
        "/v1/admin/policies/simulate",
        {"agent_id": agent.id, "tool": "payments.refund", "arguments": {"payment_id": "bad", "amount": 900},
         "user_subject": "u", "user_roles": ["finance_manager"]},
    )  # fmt: skip
    assert sim["decision"] == "deny"
    assert sim["reasons"][0]["code"] == "invalid_arguments"


async def test_policies_saved_and_activated_at_the_same_time(admin: Session) -> None:
    """Each version gets a number of its own, and exactly one of them is active afterwards."""
    saved = await asyncio.gather(
        *(admin.ok("post", "/v1/admin/policies", {"document": BASE_POLICY}) for _ in range(5))
    )
    versions = [v["version"] for v in saved]
    assert len(set(versions)) == 5
    await asyncio.gather(*(admin.ok("post", f"/v1/admin/policies/{v}/activate") for v in versions))
    listed = (await admin.ok("get", "/v1/admin/policies"))["versions"]
    active = [v["version"] for v in listed if v["status"] == "active"]
    assert len(active) == 1
    assert active[0] in versions


async def test_new_tenant_is_deny_by_default(client: httpx.AsyncClient, admin: Session) -> None:
    await admin.ok("post", "/v1/admin/tools", tool_def("kb.search"))
    agent = await create_agent(admin, ["support"])  # role does not exist in the default policy
    r = await call(client, agent, "kb.search", {})
    assert r.status_code == 403
    assert r.json()["reasons"][0]["code"] == "no_capability"
