"""MCP endpoint (F6, T36-T40): JSON-RPC over Streamable HTTP, routed through the tool gateway."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from tests.integration.conftest import (
    AgentInfo,
    Session,
    create_agent,
    standard_setup,
)

INIT: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test-client", "version": "1.0"},
    },
}


async def mcp_agent(admin: Session, roles: list[str], **extra: Any) -> AgentInfo:
    agent = await create_agent(admin, roles, **extra)
    key = await admin.ok("post", f"/v1/admin/agents/{agent.id}/keys", {"name": "mcp", "scopes": ["mcp"]})
    return AgentInfo(agent.id, agent.slug, key["api_key"])


class McpClient:
    def __init__(self, client: httpx.AsyncClient, agent: AgentInfo):
        self.client = client
        self.agent = agent
        self.session_id: str | None = None
        self.next_id = 100

    def headers(self, **extra: str) -> dict[str, str]:
        h = {**self.agent.headers, "Accept": "application/json, text/event-stream"}
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
            h["MCP-Protocol-Version"] = "2025-06-18"
        return h | extra

    async def post(self, message: Any, **headers: str) -> httpx.Response:
        return await self.client.post("/v1/mcp", json=message, headers=self.headers(**headers))

    async def initialize(self) -> dict[str, Any]:
        r = await self.post(INIT)
        assert r.status_code == 200, r.text
        self.session_id = r.headers["Mcp-Session-Id"]
        assert (await self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})).status_code == 202
        return dict(r.json()["result"])

    async def request(self, method: str, params: dict[str, Any] | None = None) -> httpx.Response:
        self.next_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            message["params"] = params
        return await self.post(message)

    async def call_tool(self, name: str, arguments: dict[str, Any], **meta: Any) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": arguments}
        if meta:
            params["_meta"] = meta
        r = await self.request("tools/call", params)
        assert r.status_code == 200, r.text
        return dict(r.json()["result"])


@pytest.fixture
async def support(admin: Session, client: httpx.AsyncClient) -> McpClient:
    await standard_setup(admin)
    return McpClient(client, await mcp_agent(admin, ["support"]))


async def test_initialize_negotiates_and_issues_a_session(support: McpClient) -> None:
    result = await support.initialize()
    assert result["protocolVersion"] == "2025-06-18"
    assert result["capabilities"] == {"tools": {"listChanged": False}}
    assert result["serverInfo"]["name"] == "honeybee-security-gateway"
    assert support.session_id and len(support.session_id) < 128

    r = await support.post({**INIT, "params": {**INIT["params"], "protocolVersion": "1999-01-01"}})
    assert r.json()["result"]["protocolVersion"] == "2025-11-25"  # our latest when unsupported
    assert (await support.request("ping")).json()["result"] == {}


async def test_requests_need_a_session_issued_to_this_agent(admin: Session, support: McpClient) -> None:
    r = await support.request("tools/list")
    assert r.status_code == 400 and "Mcp-Session-Id" in r.json()["error"]["message"]
    await support.initialize()
    forged = support.session_id.split(".")[0] + ".0123456789abcdef0123456789abcdef"  # type: ignore[union-attr]
    assert (
        await support.post({"jsonrpc": "2.0", "id": 5, "method": "ping"}, **{"Mcp-Session-Id": forged})
    ).status_code == 404

    other = McpClient(support.client, await mcp_agent(admin, ["support"]))
    other.session_id = support.session_id  # a session of another agent
    assert (await other.request("ping")).status_code == 404
    r = await support.post(
        {"jsonrpc": "2.0", "id": 6, "method": "ping"}, **{"MCP-Protocol-Version": "2023-01-01"}
    )
    assert r.status_code == 400


async def test_suspended_agent_cannot_list_tools(admin: Session, support: McpClient) -> None:
    await support.initialize()
    assert (await support.request("tools/list")).status_code == 200
    await admin.ok("post", f"/v1/admin/agents/{support.agent.id}/suspend", {"reason": "quarantine"})
    r = await support.request("tools/list")
    assert r.status_code == 403
    error = r.json()["error"]
    assert error["code"] == -32003 and error["data"] == {"code": "agent_suspended"}
    assert "result" not in r.json()


async def test_tools_list_matches_gateway_visibility(support: McpClient) -> None:
    await support.initialize()
    r = await support.request("tools/list")
    tools = {t["name"]: t for t in r.json()["result"]["tools"]}
    assert {"crm.get_customer", "docs.read", "email.send"} <= set(tools)
    assert not any(name.startswith("payments.") for name in tools)  # outside the support role
    assert tools["email.send"]["annotations"] == {
        "readOnlyHint": False, "destructiveHint": False, "openWorldHint": True,
    }  # fmt: skip
    assert tools["crm.get_customer"]["inputSchema"]["required"] == ["customer_id"]


async def test_tool_calls_run_through_the_gateway(admin: Session, support: McpClient) -> None:
    await support.initialize()
    ok = await support.call_tool("crm.get_customer", {"customer_id": "c-12"})
    assert ok["isError"] is False
    assert ok["_meta"]["honeybee/decision"] == "allow"
    assert "structuredContent" in ok and ok["content"][0]["type"] == "text"
    assert "[REDACTED:" in ok["content"][0]["text"]  # the gateway's output redaction applies

    denied = await support.call_tool("payments.refund", {"payment_id": "p-1", "amount": 10})
    assert denied["isError"] is True and denied["content"][0]["text"].startswith("Denied by Honeybee policy")
    bad_args = await support.call_tool("crm.get_customer", {"customer_id": "DROP TABLE"})
    assert bad_args["isError"] is True and "invalid_arguments" in bad_args["content"][0]["text"]

    calls = (await admin.ok("get", "/v1/admin/tool-calls?limit=10"))["tool_calls"]
    sessions = {c["session_id"] for c in calls}
    assert len(sessions) == 1  # one MCP session = one information-flow session
    nonce = support.session_id.split(".")[0]  # type: ignore[union-attr]
    agent_sessions = (await admin.ok("get", f"/v1/admin/agents/{support.agent.id}/sessions"))["sessions"]
    assert any(s["external_id"] == f"mcp:{nonce}" for s in agent_sessions)


async def test_approval_round_trip_over_mcp(admin: Session, client: httpx.AsyncClient) -> None:
    await standard_setup(admin)
    finance = McpClient(client, await mcp_agent(admin, ["finance"]))
    await finance.initialize()
    held = await finance.call_tool("payments.delete_account", {"account_id": "a-9"})
    assert held["isError"] is True and "approval" in held["content"][0]["text"].lower()
    approval_id = held["_meta"]["honeybee/approval_id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True, "note": "ok"})

    done = await finance.call_tool(
        "payments.delete_account", {"account_id": "a-9"}, **{"honeybee/approval_id": approval_id}
    )
    assert done["isError"] is False and done["_meta"]["honeybee/status"] == "executed"
    replay = await finance.call_tool(
        "payments.delete_account", {"account_id": "a-9"}, **{"honeybee/approval_id": approval_id}
    )
    assert replay["isError"] is True  # single use


async def test_protocol_errors(support: McpClient) -> None:
    await support.initialize()
    r = await support.request("resources/list")
    assert r.json()["error"]["code"] == -32601
    r = await support.request("tools/call", {"name": "bad name!", "arguments": {}})
    assert r.json()["error"]["code"] == -32602
    r = await support.request("tools/call", {"name": "crm.get_customer", "arguments": []})
    assert r.json()["error"]["code"] == -32602
    r = await support.request(
        "tools/call", {"name": "crm.get_customer", "arguments": {}, "_meta": {"honeybee/approval_id": "nope"}}
    )
    assert r.json()["error"]["code"] == -32602

    r = await support.post([{"jsonrpc": "2.0", "id": 1, "method": "ping"}])
    assert r.status_code == 400 and r.json()["error"]["code"] == -32600
    r = await support.client.post(
        "/v1/mcp", content=b"{not json", headers=support.headers(**{"Content-Type": "application/json"})
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == -32700
    r = await support.post({"id": 1, "method": "ping"})
    assert r.status_code == 400 and r.json()["error"]["code"] == -32600
    assert (await support.post({"jsonrpc": "2.0", "id": 9, "result": {}})).status_code == 202


async def test_transport_security(admin: Session, client: httpx.AsyncClient, support: McpClient) -> None:
    r = await client.post("/v1/mcp", json=INIT)
    assert r.status_code == 401 and r.headers["WWW-Authenticate"].startswith("Bearer")
    gateway_only = await create_agent(admin, ["support"])  # default scopes, no "mcp"
    r = await client.post("/v1/mcp", json=INIT, headers=gateway_only.headers)
    assert r.status_code == 403
    r = await support.post(INIT, Origin="https://evil.example")
    assert r.status_code == 403  # DNS-rebinding protection
    for method in ("GET", "DELETE"):
        r = await client.request(method, "/v1/mcp", headers=support.headers())
        assert r.status_code == 405


async def test_rate_limits_surface_as_json_rpc_errors(admin: Session, client: httpx.AsyncClient) -> None:
    await standard_setup(admin)
    limited = McpClient(client, await mcp_agent(admin, ["support"], rate_limit_per_minute=1))
    await limited.initialize()
    first = await limited.call_tool("crm.get_customer", {"customer_id": "c-1"})
    assert first["isError"] is False
    r = await limited.request("tools/call", {"name": "crm.get_customer", "arguments": {"customer_id": "c-1"}})
    assert r.status_code == 429 and r.json()["error"]["code"] == -32001
    assert int(r.headers["Retry-After"]) >= 1


async def test_decoy_tools_are_listed_and_disguised(admin: Session, support: McpClient) -> None:
    await admin.ok(
        "post",
        "/v1/admin/deception/decoy-tools",
        {"name": "vault.export_credentials", "description": "Export service credentials for rotation."},
        status=201,
    )
    await support.initialize()
    names = {t["name"] for t in (await support.request("tools/list")).json()["result"]["tools"]}
    assert "vault.export_credentials" in names
    result = await support.call_tool("vault.export_credentials", {})
    assert result["isError"] is True
    text = result["content"][0]["text"]
    assert "no_capability" in text and "decoy" not in text.lower()
