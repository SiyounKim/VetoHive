"""HTTP clients for the demo: a SOC user on the admin API, agents on the gateway, the operator.

Everything goes through Honeybee's public HTTP API, the way a customer integration would.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Self

import httpx

from honeybee_demo.providers import WRITE_TOKEN

ClientFactory = Callable[[], httpx.AsyncClient]


class DemoError(Exception):
    """An API call failed in a way the demo cannot continue from."""


def _fail(method: str, path: str, response: httpx.Response) -> DemoError:
    return DemoError(f"{method} {path} -> {response.status_code}: {response.text[:500]}")


class AdminSession:
    """A logged-in dashboard user: session cookie plus the CSRF token for state changes."""

    def __init__(self, http: httpx.AsyncClient, csrf: str, user: dict[str, Any]):
        self.http = http
        self.csrf = csrf
        self.user = user

    @classmethod
    async def login(cls, http: httpx.AsyncClient, tenant: str, email: str, password: str) -> Self:
        response = await http.post(
            "/v1/auth/login", json={"tenant": tenant, "email": email, "password": password}
        )
        if response.status_code != 200:
            raise _fail("POST", "/v1/auth/login", response)
        body = response.json()
        return cls(http, body["csrf_token"], body["user"])

    async def request(self, method: str, path: str, json: Any = None) -> httpx.Response:
        headers = {} if method == "GET" else {"X-CSRF-Token": self.csrf}
        return await self.http.request(method, path, json=json, headers=headers)

    async def ok(
        self, method: str, path: str, json: Any = None, *, accept: tuple[int, ...] = (200, 201)
    ) -> Any:
        response = await self.request(method, path, json)
        if response.status_code not in accept:
            raise _fail(method, path, response)
        return response.json()

    async def choose_password(self, current: str, new: str) -> None:
        """At a first sign-in: an administrator chose the password, so the API asks for another."""
        await self.ok("POST", "/v1/auth/password", {"current_password": current, "new_password": new})

    async def logout(self) -> None:
        await self.request("POST", "/v1/auth/logout")


class AgentClient:
    """One agent's view of Honeybee: the REST gateway, the MCP endpoint and the LLM proxy."""

    def __init__(self, http: httpx.AsyncClient, name: str, agent_id: str, key: str):
        self.http = http
        self.name = name
        self.agent_id = agent_id
        self._auth = {"Authorization": f"Bearer {key}"}
        self.mcp_session: str | None = None
        self._rpc_id = 0

    async def call_tool(
        self,
        tool: str,
        arguments: dict[str, Any],
        *,
        session_id: str | None = None,
        approval_id: str | None = None,
        user_context: str | None = None,
        idempotency_key: str | None = None,
    ) -> httpx.Response:
        body: dict[str, Any] = {"tool": tool, "arguments": arguments}
        if session_id:
            body["session_id"] = session_id
        if approval_id:
            body["approval_id"] = approval_id
        headers = dict(self._auth)
        if user_context:
            headers["X-Honeybee-User-Context"] = user_context
        if idempotency_key:  # a retry with the same key is never sent to the resource again
            headers["Idempotency-Key"] = idempotency_key
        return await self.http.post("/v1/gateway/tool-calls", json=body, headers=headers)

    async def chat(
        self, model: str, prompt: str, *, max_tokens: int = 512, session_id: str | None = None
    ) -> httpx.Response:
        provider, _, name = model.partition(":")
        body: dict[str, Any] = {
            "provider": provider,
            "model": name,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": max_tokens,
        }
        if session_id:
            body["session_id"] = session_id
        return await self.http.post("/v1/llm/chat", json=body, headers=self._auth)

    async def mcp(self, method: str, params: dict[str, Any] | None = None) -> httpx.Response:
        self._rpc_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": self._rpc_id, "method": method}
        if params is not None:
            message["params"] = params
        headers = {**self._auth, "Accept": "application/json, text/event-stream"}
        if self.mcp_session:
            headers["Mcp-Session-Id"] = self.mcp_session
            headers["MCP-Protocol-Version"] = "2025-11-25"
        response = await self.http.post("/v1/mcp", json=message, headers=headers)
        if method == "initialize" and response.status_code == 200:
            self.mcp_session = response.headers.get("Mcp-Session-Id")
        return response

    async def mcp_initialize(self) -> httpx.Response:
        response = await self.mcp(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "honeybee-demo-agent", "version": "1.0"},
            },
        )
        if response.status_code == 200:
            headers = {
                **self._auth,
                "Mcp-Session-Id": self.mcp_session or "",
                "MCP-Protocol-Version": "2025-11-25",
            }
            await self.http.post(
                "/v1/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers
            )
        return response


class _Operator:
    def __init__(self, http: httpx.AsyncClient, admin_token: str):
        self.http = http
        self._headers = {"X-Demo-Admin-Token": admin_token}

    async def _put(self, path: str, body: dict[str, Any]) -> None:
        response = await self.http.put(path, json=body, headers=self._headers)
        if response.status_code != 200:
            raise _fail("PUT", path, response)


class FinanceOperator(_Operator):
    """The demo operator in the place of Acme's finance."""

    async def fails(self, shop: str, status: int | None) -> None:
        """Every answer of the finance system has this status from now on. None: it works again."""
        await self._put(f"/admin/shops/{shop}", {"status": status})

    async def decides(self, shop: str, payment: str, status: str) -> None:
        await self._put(f"/admin/shops/{shop}/authorizations/{payment}", {"status": status})


class ServicesOperator(_Operator):
    """The demo operator's access to the synthetic services (never given to agents)."""

    async def plant_document(self, doc_id: str, title: str, body: str, source: str) -> None:
        await self._put(f"/admin/documents/{doc_id}", {"title": title, "body": body, "source": source})

    async def refund_request(self, payment_id: str, amount: float, status: str) -> None:
        """What a customer or finance puts on record in the payment system."""
        await self._put(f"/admin/refund-requests/{payment_id}", {"amount": amount, "status": status})

    async def closure_request(self, account_id: str, status: str) -> None:
        await self._put(f"/admin/closure-requests/{account_id}", {"status": status})

    async def provider_fails(self, shop: str, provider: str, status: int | None) -> None:
        """Every answer of a provider of the web shop has this status from now on. None: it works again."""
        await self._put(f"/admin/shops/{shop}/{provider}", {"status": status})

    async def write_on_ticket(self, shop: str, ticket: str, by: str, attributes: dict[str, Any]) -> None:
        """What a program with a token for the support desk can do: write on a ticket in a teammate's name."""
        path = f"/shops/{shop}/intercom/tickets/{ticket}"
        response = await self.http.put(
            path,
            json={"admin_id": by, "ticket_attributes": attributes},
            headers={"Authorization": f"Bearer {WRITE_TOKEN}"},
        )
        if response.status_code != 200:
            raise _fail("PUT", path, response)

    async def rewrite_note(self, note_id: str, text: str) -> None:
        """What somebody with access to the memory store could do behind the gateway's back."""
        await self._put(f"/admin/memory/notes/{note_id}", {"text": text})

    async def state(self) -> dict[str, Any]:
        response = await self.http.get("/admin/state", headers=self._headers)
        if response.status_code != 200:
            raise _fail("GET", "/admin/state", response)
        return dict(response.json())
