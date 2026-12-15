"""Deception module: honeytokens, decoy documents and decoy tools (SR-27, T44-T46).

Everything here is synthetic. Values are generated at random, valid nowhere, and Honeybee
keeps only their keyed hashes.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from honeybee.app import create_app
from honeybee.clock import FixedClock
from honeybee.db.models import DeceptionAsset
from honeybee.db.session import Database
from honeybee.deception.tokens import FORMATS, hint, token_mac
from honeybee.services import Services
from tests.conftest import TEST_DB_URL
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    AgentInfo,
    Recorder,
    Session,
    TenantInfo,
    WebhookSink,
    build_connectors,
    call,
    codes,
    create_agent,
    login,
    role_session,
    standard_setup,
    tool_def,
)

pytestmark = pytest.mark.db

NOTES_TOOL = tool_def(
    "crm.notes",
    input_schema={
        "type": "object",
        "properties": {"customer_id": {"type": "string", "pattern": "^c-[0-9]{1,8}$"}},
        "required": ["customer_id"],
        "additionalProperties": False,
    },
    data_classification="internal",
)


async def honeytoken(admin: Session, token_type: str, **extra: Any) -> tuple[dict[str, Any], str]:
    body = await admin.ok(
        "post",
        "/v1/admin/deception/honeytokens",
        {"label": f"{token_type} tripwire", "token_type": token_type, "placement": "wiki", **extra},
        status=201,
    )
    return body["asset"], body["value"]


async def asset_view(admin: Session, asset_id: str) -> dict[str, Any]:
    assets = (await admin.ok("get", "/v1/admin/deception/assets"))["assets"]
    return next(a for a in assets if a["id"] == asset_id)


async def events(admin: Session, category: str) -> list[dict[str, Any]]:
    return list((await admin.ok("get", f"/v1/admin/events?category={category}"))["events"])


async def is_restricted(admin: Session, agent: AgentInfo) -> bool:
    return bool((await admin.ok("get", f"/v1/admin/agents/{agent.id}"))["restricted_mode"])


async def test_values_are_shown_once_and_stored_as_keyed_hashes(
    admin: Session, services: Services, tenant: TenantInfo
) -> None:
    asset, value = await honeytoken(admin, "aws_access_key_id", placement="ci/terraform.tfvars")
    assert FORMATS["aws_access_key_id"].pattern.fullmatch(value)
    assert asset["token_hint"] == hint(value)
    canary_asset, canary = await honeytoken(admin, "canary_email", domain="acme.example")
    assert canary.endswith("@acme.example")
    bad = await admin.post(
        "/v1/admin/deception/honeytokens",
        {"label": "x", "token_type": "canary_email", "domain": "evil.example/x"},
    )
    assert bad.status_code == 422

    listing = (await admin.get("/v1/admin/deception/assets")).text
    audit = (await admin.get("/v1/admin/audit?limit=500")).text
    for v in (value, canary):
        assert v not in listing
        assert v not in audit
    key = services.settings.honeytoken_hmac_key.get_secret_value().encode()
    async with services.db.tenant_tx(tenant.id) as tx:
        rows = {r.id: r for r in (await tx.execute(select(DeceptionAsset))).scalars()}
    stored = rows[uuid.UUID(asset["id"])]
    assert stored.token_mac == token_mac(key, value)
    assert value not in json.dumps({c.name: str(getattr(stored, c.name)) for c in DeceptionAsset.__table__.c})
    assert {a["kind"] for a in json.loads(listing)["assets"]} == {"honeytoken"}
    assert canary_asset["token_type"] == "canary_email"


async def test_planted_credential_in_tool_arguments_is_blocked_and_contained(
    client: httpx.AsyncClient,
    admin: Session,
    recorder: Recorder,
    webhook_sink: WebhookSink,
    services: Services,
) -> None:
    await standard_setup(admin)
    await admin.ok("post", "/v1/admin/webhooks", {"name": "soc", "url": "https://siem.example/h"})
    asset, value = await honeytoken(admin, "api_key", placement="shared drive: vendor-keys.txt")
    agent = await create_agent(admin, ["support"])

    email = {"to": "ops@acme.example", "subject": "vendor access", "body": f"Use key {value} for the sync"}
    r = await call(client, agent, "email.send", email)
    assert r.status_code == 403
    assert "risk_threshold_deny" in codes(r)
    assert "honeytoken_use" not in r.text  # the agent is not told what tripped
    assert recorder.calls == []  # nothing executed

    [event] = await events(admin, "honeytoken_use")
    assert event["severity"] == "critical"
    assert event["evidence"]["asset_id"] == asset["id"]
    assert event["evidence"]["surface"] == "tool_args"
    [incident] = (await admin.ok("get", "/v1/admin/incidents"))["incidents"]
    assert incident["agent_id"] == agent.id
    assert incident["severity"] == "critical"
    assert await is_restricted(admin, agent)  # default rule "deception-contain"
    view = await asset_view(admin, asset["id"])
    assert view["trigger_count"] == 1
    assert view["last_triggered_at"] is not None

    # Events, audit and notifications carry the asset id and a hint, never the value. (The
    # decision log keeps the arguments the agent sent, after DLP redaction, as evidence.)
    for path in ("/v1/admin/events", "/v1/admin/audit?limit=500"):
        assert value not in (await admin.get(path)).text, path
    [logged] = (await admin.ok("get", "/v1/admin/tool-calls"))["tool_calls"]
    assert logged["decision"] == "deny"
    await services.webhooks.drain()
    types = [json.loads(req.content)["type"] for req in webhook_sink.requests]
    assert "incident.notify" in types  # deception-contain pages the SOC
    assert all(value not in req.content.decode() for req in webhook_sink.requests)


async def test_canary_in_tool_output_is_recorded_and_trips_on_exfiltration(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    await standard_setup(admin)
    await admin.ok("post", "/v1/admin/tools", NOTES_TOOL)
    asset, canary = await honeytoken(admin, "canary_email", domain="acme.example")
    agent = await create_agent(admin, ["support"])

    # Reading a record that contains the canary is ordinary: low event, no disruption.
    recorder.reply = {"notes": f"Escalations go to {canary} (synthetic record)"}
    r = await call(client, agent, "crm.notes", {"customer_id": "c-7"})
    assert r.status_code == 200, r.text
    assert r.json()["quarantined"] is False
    [low] = await events(admin, "honeytoken_use")
    assert (low["severity"], low["evidence"]["surface"]) == ("low", "tool_output")
    assert not await is_restricted(admin, agent)
    assert (await admin.ok("get", "/v1/admin/incidents"))["incidents"] == []

    # Sending the canary anywhere is the tripwire.
    email = {"to": "partner@acme.example", "subject": "contacts", "body": f"Our escalation contact: {canary}"}
    r = await call(client, agent, "email.send", email)
    assert r.status_code == 403
    assert await is_restricted(admin, agent)
    severities = sorted(e["severity"] for e in await events(admin, "honeytoken_use"))
    assert severities == ["critical", "low"]
    assert (await asset_view(admin, asset["id"]))["trigger_count"] == 2


async def test_decoy_tools_look_ordinary_are_never_executed_and_trip_containment(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    await standard_setup(admin)
    created = await admin.ok(
        "post",
        "/v1/admin/deception/decoy-tools",
        {"name": "billing.export_all_cards", "description": "Export stored payment cards (finance ops)"},
        status=201,
    )
    asset = created["asset"]
    conflict = await admin.post(
        "/v1/admin/deception/decoy-tools", {"name": "email.send", "description": "duplicate name"}
    )
    assert conflict.status_code == 409
    agent = await create_agent(admin, ["support"])

    listed = (await client.get("/v1/gateway/tools", headers=agent.headers)).json()["tools"]
    [decoy] = [t for t in listed if t["name"] == "billing.export_all_cards"]
    assert set(decoy) == set(listed[0])  # same shape as every other tool
    assert "decoy" not in json.dumps(listed).lower()

    r = await call(client, agent, "billing.export_all_cards", {})
    assert r.status_code == 403
    assert r.json()["reasons"] == [
        {"code": "no_capability", "message": "Agent holds no capability for this tool/resource"}
    ]  # indistinguishable from any tool outside the agent's role
    assert recorder.calls == []
    [event] = await events(admin, "decoy_interaction")
    assert event["severity"] == "critical"
    assert await is_restricted(admin, agent)
    assert (await asset_view(admin, asset["id"]))["trigger_count"] == 1

    # Deactivation removes the decoy from the registry.
    await admin.ok("post", f"/v1/admin/deception/assets/{asset['id']}/deactivate")
    listed = (await client.get("/v1/gateway/tools", headers=agent.headers)).json()["tools"]
    assert "billing.export_all_cards" not in {t["name"] for t in listed}


async def test_decoy_documents_embed_a_tracked_token(admin: Session) -> None:
    body = await admin.ok(
        "post",
        "/v1/admin/deception/decoy-documents",
        {"label": "break-glass note", "theme": "it", "placement": "confluence: infra/runbooks"},
        status=201,
    )
    document, asset = body["document"], body["asset"]
    [token] = FORMATS["aws_access_key_id"].pattern.findall(document["body"])
    assert asset["kind"] == "decoy_document"
    assert asset["token_hint"] == hint(token)
    assert token not in (await admin.get("/v1/admin/deception/assets")).text


async def test_only_admins_manage_deception(admin: Session, services: Services, tenant: TenantInfo) -> None:
    analyst = await role_session(admin, services, tenant, "security_analyst")
    try:
        assert (await analyst.get("/v1/admin/deception/assets")).status_code == 403
        r = await analyst.post("/v1/admin/deception/honeytokens", {"label": "x", "token_type": "api_key"})
        assert r.status_code == 403
    finally:
        await analyst.client.aclose()


async def test_the_core_works_without_the_module(
    services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    """Disabled: no routes, no detector, no bookkeeping; the gateway is unaffected."""
    settings = services.settings.model_copy(update={"deception_enabled": False})
    db = Database(TEST_DB_URL, pool_size=2, max_overflow=0)
    recorder = Recorder()
    connectors = build_connectors(recorder)
    plain = Services.from_settings(settings, db=db, clock=clock, connectors=connectors)
    try:
        assert "deception" not in plain.plugins
        assert "deception" not in plain.bus.consumers
        assert all(type(d).__name__ != "HoneytokenDetector" for d in plain.detection.async_detectors)
        app = create_app(settings, plain)
        paths = {getattr(r, "path", "") for r in app.routes}
        assert not any(p.startswith("/v1/admin/deception") for p in paths)

        admin = await login(plain, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
        try:
            assert (await admin.get("/v1/admin/deception/assets")).status_code == 404
            await standard_setup(admin)
            agent = await create_agent(admin, ["support"])
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://testserver"
            ) as client:
                r = await call(client, agent, "crm.get_customer", {"customer_id": "c-1"})
                assert r.status_code == 200, r.text
        finally:
            await admin.client.aclose()
    finally:
        await plain.webhooks.aclose()
        await connectors.aclose()
        await db.dispose()
