"""Credential brokering and SSRF protection for HTTP connectors (no real network)."""

from __future__ import annotations

import base64
import json
from collections.abc import AsyncIterator
from dataclasses import replace
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from honeybee.app import create_app
from honeybee.canonical import arguments_sha256
from honeybee.clock import FixedClock
from honeybee.config import Settings
from honeybee.db.session import Database
from honeybee.gateway.connectors import ConnectorRegistry
from honeybee.security.receipts import Authorization, RequestBinding, verify_receipt
from honeybee.services import Services
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    Session,
    call,
    codes,
    create_agent,
    login,
    publish_policy,
    tool_def,
)

pytestmark = pytest.mark.db

PUBLIC_IP = "203.0.113.10"  # TEST-NET-3: treated as public by the resolver stub below
DNS = {
    "api.partner.example": ["93.184.216.34"],
    "metadata.attacker.example": ["169.254.169.254"],  # DNS pointing at cloud metadata
    "intranet.attacker.example": ["10.0.0.5"],
}


@pytest.fixture
def upstream() -> list[httpx.Request]:
    return []


@pytest.fixture
async def http_services(
    settings: Settings, database: Database, clock: FixedClock, upstream: list[httpx.Request]
) -> AsyncIterator[Services]:
    def handler(request: httpx.Request) -> httpx.Response:
        upstream.append(request)
        if request.url.path.startswith("/v1/orders/"):
            return httpx.Response(
                200, json={"order": request.url.path.rsplit("/", 1)[-1], "state": "shipped"}
            )
        if request.url.path == "/big":
            return httpx.Response(200, content=b'{"x": "' + b"a" * (2 * 1024 * 1024) + b'"}')
        return httpx.Response(500, json={"error": "boom"})

    async def resolver(host: str) -> list[str]:
        return DNS.get(host, [PUBLIC_IP])

    registry = ConnectorRegistry(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)), resolver=resolver
    )
    svc = Services.from_settings(settings, db=database, clock=clock, connectors=registry)
    yield svc
    await registry.aclose()


@pytest.fixture
async def http_client(http_services: Services) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(http_services.settings, http_services)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
        yield c


@pytest.fixture
async def http_admin(http_services: Services, owner_database: Database) -> AsyncIterator[Session]:
    from honeybee.bootstrap import provision_tenant
    from tests.conftest import unique_slug

    slug = unique_slug("conn")
    await provision_tenant(owner_database, http_services.audit, slug=slug, name="Conn",
                           admin_email=f"admin@{slug}.example", admin_password=ADMIN_PASSWORD, temporary_password_hours=None)  # fmt: skip
    s = await login(http_services, slug, f"admin@{slug}.example", ADMIN_PASSWORD)
    yield s
    await s.client.aclose()


ORDER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"order_id": {"type": "string", "maxLength": 64}},
    "required": ["order_id"],
    "additionalProperties": False,
}


async def _setup(admin: Session, url: str, name: str = "orders.get") -> None:
    await admin.ok(
        "post",
        "/v1/admin/tools",
        tool_def(
            name,
            input_schema=ORDER_SCHEMA,
            connector={
                "type": "http",
                "method": "GET",
                "url": url,
                "auth": {"type": "bearer", "secret": "partner-token"},
            },
        ),
    )
    await admin.ok("put", "/v1/admin/connector-secrets/partner-token", {"value": "partner-api-token-123"})
    await publish_policy(admin, {"agent_roles": {"ops": {"capabilities": [{"tools": ["orders.*"]}]}}})


async def test_gateway_injects_credentials_the_agent_never_sees(
    http_client: httpx.AsyncClient, http_admin: Session, upstream: list[httpx.Request]
) -> None:
    await _setup(http_admin, "https://api.partner.example/v1/orders/{order_id}")
    agent = await create_agent(http_admin, ["ops"])
    r = await call(http_client, agent, "orders.get", {"order_id": "A-1/x"})
    assert r.status_code == 200, r.text
    assert r.json()["result"]["state"] == "shipped"
    assert "partner-api-token-123" not in r.text
    sent = upstream[-1]
    # Pinned to the checked address (no second DNS lookup), with the original name for TLS.
    assert sent.url.host == "93.184.216.34"
    assert sent.headers["host"] == "api.partner.example"
    assert sent.extensions["sni_hostname"] == "api.partner.example"
    assert sent.headers["authorization"] == "Bearer partner-api-token-123"
    assert "x-honeybee-receipt" in sent.headers
    # Argument values are percent-encoded into a single path segment.
    assert sent.url.raw_path.decode() == "/v1/orders/A-1%2Fx"
    # An outright traversal attempt is flagged by detection and held for a human.
    before = len(upstream)
    r = await call(http_client, agent, "orders.get", {"order_id": "../../admin/users"})
    assert r.status_code == 202, r.text
    assert len(upstream) == before
    tools = await http_admin.ok("get", "/v1/admin/tools")
    assert "partner-api-token-123" not in json.dumps(tools)


async def test_nobody_is_asked_to_approve_a_call_that_would_leave_without_an_argument(
    http_client: httpx.AsyncClient, http_admin: Session, upstream: list[httpx.Request]
) -> None:
    """What a person approves is what the resource gets: the call is refused, not sent without its limit."""
    records = {"type": "http", "method": "DELETE", "url": "https://api.partner.example/v1/records"}
    schema = {
        "type": "object",
        "properties": {"ids": {"type": ["string", "array"]}},
        "required": ["ids"],
        "additionalProperties": False,
    }
    erase = tool_def("orders.erase", input_schema=schema, side_effect="irreversible", connector=records)
    r = await http_admin.post("/v1/admin/tools", erase)
    assert (r.status_code, r.json()["error"]["code"]) == (422, "invalid_tool_definition")
    assert "'ids' would not be sent" in r.json()["error"]["message"]

    await http_admin.ok("post", "/v1/admin/tools", erase | {"connector": records | {"query": ["ids"]}})
    await publish_policy(http_admin, {"agent_roles": {"ops": {"capabilities": [{"tools": ["orders.*"]}]}}})
    agent = await create_agent(http_admin, ["ops"])
    r = await call(http_client, agent, "orders.erase", {"ids": ["r-1", "r-2"]})
    assert (r.status_code, codes(r)) == (403, ["invalid_arguments"]), r.text
    assert (await http_admin.ok("get", "/v1/admin/approvals"))["approvals"] == []
    r = await call(http_client, agent, "orders.erase", {"ids": "r-1"})
    assert r.status_code == 202, r.text  # irreversible: a person decides
    assert upstream == []


async def test_the_receipt_is_signed_for_the_request_exactly_as_sent(
    http_client: httpx.AsyncClient, http_admin: Session, upstream: list[httpx.Request]
) -> None:
    schema = {
        "type": "object",
        "properties": {
            "region": {"type": "string", "maxLength": 16},
            "mode": {"type": "string", "maxLength": 16},
            "text": {"type": "string", "maxLength": 64},
        },
        "required": ["region", "mode", "text"],
        "additionalProperties": False,
    }
    connector = {
        "type": "http",
        "method": "POST",
        "url": "https://api.partner.example/v1/orders/{region}/search",
        "query": ["mode"],
        "auth": {"type": "bearer", "secret": "partner-token"},
    }
    await http_admin.ok(
        "post",
        "/v1/admin/tools",
        tool_def("orders.search", input_schema=schema, connector=connector, side_effect="write"),
    )
    await http_admin.ok(
        "put", "/v1/admin/connector-secrets/partner-token", {"value": "partner-api-token-123"}
    )
    await publish_policy(http_admin, {"agent_roles": {"ops": {"capabilities": [{"tools": ["orders.*"]}]}}})
    agent = await create_agent(http_admin, ["ops"])
    r = await call(http_client, agent, "orders.search", {"region": "eu 1", "mode": "a b", "text": "zebra é"})
    assert r.status_code == 200, r.text
    sent = upstream[-1]
    assert (sent.method, sent.url.raw_path) == ("POST", b"/v1/orders/eu%201/search?mode=a+b")
    assert json.loads(sent.content) == {"text": "zebra é"}  # the arguments not used in the URL

    receipt = sent.headers["x-honeybee-receipt"]
    claims = json.loads(base64.urlsafe_b64decode(receipt.partition(".")[0]))
    assert "zebra" not in json.dumps(claims) and "eu%201" not in json.dumps(claims)  # digests only
    jwk = (await http_client.get("/v1/gateway/receipt-keys")).json()["keys"][0]
    pub = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(jwk["x"] + "=="))
    detail = await http_admin.ok("get", f"/v1/admin/tool-calls/{r.json()['tool_call_id']}")
    policy = await http_admin.ok("get", f"/v1/admin/policies/{detail['policy_version']}")
    decided = Authorization(
        tenant_id=http_admin.user["tenant_id"], agent_id=agent.id, user_subject=None, tool="orders.search",
        operation_hash=detail["operation_hash"], tool_call_id=sent.headers["x-honeybee-tool-call"],
        resource=None, arguments_sha256=arguments_sha256({"region": "eu 1", "mode": "a b", "text": "zebra é"}),
        policy_version=detail["policy_version"], policy_hash=policy["document_hash"],
    )  # fmt: skip
    as_sent = RequestBinding(
        sent.method, sent.url.raw_path, sent.content, "https://api.partner.example", None,
        sent.headers["idempotency-key"],
    )  # fmt: skip
    assert as_sent.idempotency_key == detail["resource_idempotency_key"]
    verify_receipt(receipt, pub, authorization=decided, request=as_sent)
    for altered in (
        {"method": "PUT"},
        {"target": b"/v1/orders/eu%201/search?mode=b"},
        {"body": json.dumps({"text": "zebra é"}).encode()},  # the same JSON in other bytes
        {"origin": "https://other.partner.example"},
        {"idempotency_key": "another"},
        {"user": "somebody"},
    ):
        with pytest.raises(ValueError, match="something else"):
            verify_receipt(receipt, pub, authorization=decided, request=replace(as_sent, **altered))


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/{order_id}",
        "https://metadata.attacker.example/{order_id}",
        "https://intranet.attacker.example/{order_id}",
        "http://[::ffff:169.254.169.254]/{order_id}",
    ],
)
async def test_ssrf_destinations_are_refused(
    http_client: httpx.AsyncClient, http_admin: Session, upstream: list[httpx.Request], url: str
) -> None:
    await _setup(http_admin, url)
    agent = await create_agent(http_admin, ["ops"])
    r = await call(http_client, agent, "orders.get", {"order_id": "1"})
    assert r.status_code == 502
    assert r.json()["error"]["code"] == "destination_not_allowed"
    assert upstream == []
    events = await http_admin.ok("get", "/v1/admin/events?category=ssrf")
    assert events["events"]


async def test_oversized_and_failing_upstreams_fail_safely(
    http_client: httpx.AsyncClient, http_admin: Session
) -> None:
    await _setup(http_admin, "https://api.partner.example/{order_id}", name="orders.big")
    agent = await create_agent(http_admin, ["ops"])
    r = await call(http_client, agent, "orders.big", {"order_id": "big"})
    # The resource answered 200, so the call ran; its oversized answer is withheld, never parsed.
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "executed" and "result" not in r.json()
    assert r.json()["error"]["code"] == "upstream_response_too_large"
    await _setup(http_admin, "https://api.partner.example/{order_id}", name="orders.fail")
    r = await call(http_client, agent, "orders.fail", {"order_id": "fail"})
    assert r.status_code == 502
    assert r.json()["error"]["code"] == "upstream_error"
