"""HTTP connector safety without a database: destination checks and address pinning."""

from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest

from honeybee.gateway.connectors import ConnectorError, ConnectorRegistry, ExecutionContext

CTX = ExecutionContext(
    tenant_id=uuid.uuid4(), agent_id=uuid.uuid4(), tool_call_id=uuid.uuid4(), tool_name="t", user_subject=None
)


async def _no_secrets(name: str) -> str:
    raise AssertionError("no secret expected")


def _registry(dns: dict[str, list[str]], seen: list[httpx.Request], **kw: Any) -> ConnectorRegistry:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    async def resolver(host: str) -> list[str]:
        return dns[host]

    return ConnectorRegistry(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)), resolver=resolver, **kw
    )


async def test_ipv6_destination_is_pinned_with_brackets() -> None:
    seen: list[httpx.Request] = []
    reg = _registry({"v6.example": ["2606:4700:4700::1111"]}, seen)
    cfg = {"type": "http", "method": "GET", "url": "https://v6.example:8443/x"}
    assert await reg.execute(cfg, {}, CTX, _no_secrets) == {"ok": True}
    assert seen[0].url.host == "2606:4700:4700::1111"
    assert seen[0].url.port == 8443
    assert seen[0].headers["host"] == "v6.example:8443"
    assert seen[0].extensions["sni_hostname"] == "v6.example"


async def test_ip_literal_urls_are_not_rewritten() -> None:
    seen: list[httpx.Request] = []
    reg = _registry({}, seen)
    await reg.execute(
        {"type": "http", "method": "GET", "url": "http://93.184.216.34/x"}, {}, CTX, _no_secrets
    )
    assert seen[0].url.host == "93.184.216.34"
    assert "sni_hostname" not in seen[0].extensions


@pytest.mark.parametrize(
    "answers",
    [
        ["127.0.0.1"],
        ["10.1.2.3"],
        ["169.254.169.254"],
        ["93.184.216.34", "192.168.1.1"],
        ["::1"],
        ["fe80::1"],
    ],
)
async def test_any_non_public_answer_refuses_the_destination(answers: list[str]) -> None:
    seen: list[httpx.Request] = []
    reg = _registry({"svc.example": answers}, seen)
    with pytest.raises(ConnectorError) as exc:
        await reg.execute(
            {"type": "http", "method": "GET", "url": "https://svc.example/"}, {}, CTX, _no_secrets
        )
    assert exc.value.code == "destination_not_allowed"
    assert seen == []


async def test_allowlisted_internal_host_is_permitted_but_metadata_never_is() -> None:
    seen: list[httpx.Request] = []
    reg = _registry(
        {"crm.internal": ["10.0.0.7"], "meta.internal": ["169.254.169.254"]},
        seen,
        private_host_allowlist=frozenset({"crm.internal", "meta.internal"}),
    )
    await reg.execute({"type": "http", "method": "GET", "url": "http://crm.internal/x"}, {}, CTX, _no_secrets)
    assert seen[0].url.host == "10.0.0.7"
    with pytest.raises(ConnectorError):
        await reg.execute(
            {"type": "http", "method": "GET", "url": "http://meta.internal/x"}, {}, CTX, _no_secrets
        )
