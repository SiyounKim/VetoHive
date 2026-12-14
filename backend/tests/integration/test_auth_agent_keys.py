"""Agent API keys: verification, revocation, expiry, scopes (SR-01, T01)."""

from __future__ import annotations

import httpx
import pytest

from honeybee.clock import FixedClock
from tests.integration.conftest import (
    Session,
    create_agent,
    standard_setup,
)

pytestmark = pytest.mark.db


async def test_agent_authentication_failures(client: httpx.AsyncClient, admin: Session) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    body = {"tool": "email.send", "arguments": {}}
    assert (await client.post("/v1/gateway/tool-calls", json=body)).status_code == 401
    bad = {"Authorization": "Bearer hb_ak_aaaaaaaaaaaaaaaa_" + "A" * 43}
    assert (await client.post("/v1/gateway/tool-calls", json=body, headers=bad)).status_code == 401
    tampered = {"Authorization": f"Bearer {agent.key[:-4]}AAAA"}
    assert (await client.post("/v1/gateway/tool-calls", json=body, headers=tampered)).status_code == 401
    key_id = agent.key.split("_")[2]
    await admin.ok("post", f"/v1/admin/agents/{agent.id}/keys/{key_id}/revoke")
    assert (await client.post("/v1/gateway/tool-calls", json=body, headers=agent.headers)).status_code == 401
    events = await admin.ok("get", "/v1/admin/events?category=authentication_failure")
    assert events["events"]  # failed agent authentication is a security signal


async def test_admin_api_rejects_agent_keys(client: httpx.AsyncClient, admin: Session) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    r = await client.get("/v1/admin/agents", headers=agent.headers)
    assert r.status_code == 401


async def test_key_scopes_limit_what_a_key_can_do(client: httpx.AsyncClient, admin: Session) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    read_only = await admin.ok(
        "post", f"/v1/admin/agents/{agent.id}/keys", {"name": "inventory", "scopes": ["gateway:read"]}
    )
    headers = {"Authorization": f"Bearer {read_only['api_key']}"}
    assert (await client.get("/v1/gateway/tools", headers=headers)).status_code == 200
    r = await client.post(
        "/v1/gateway/tool-calls", json={"tool": "email.send", "arguments": {}}, headers=headers
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "insufficient_scope"

    default = await admin.ok("post", f"/v1/admin/agents/{agent.id}/keys", {"name": "default"})
    assert default["scopes"] == ["gateway:call", "gateway:read"]  # LLM proxy and MCP are opt-in
    for scopes, code in (([], "scopes_required"), (["gateway:admin"], "unknown_scope")):
        r = await admin.post(f"/v1/admin/agents/{agent.id}/keys", {"name": "x", "scopes": scopes})
        assert r.status_code == 422
        assert r.json()["error"]["code"] == code


async def test_key_expiry_and_last_use(client: httpx.AsyncClient, admin: Session, clock: FixedClock) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    short = await admin.ok(
        "post", f"/v1/admin/agents/{agent.id}/keys", {"name": "short", "expires_in_days": 1}
    )
    headers = {"Authorization": f"Bearer {short['api_key']}"}
    assert (await client.get("/v1/gateway/tools", headers=headers)).status_code == 200
    detail = await admin.ok("get", f"/v1/admin/agents/{agent.id}")
    key = next(k for k in detail["keys"] if k["key_id"] == short["key_id"])
    assert key["state"] == "active"
    assert key["last_used_at"] is not None

    clock.advance(days=1, seconds=1)
    assert (await client.get("/v1/gateway/tools", headers=headers)).status_code == 401
