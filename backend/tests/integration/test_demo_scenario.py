"""The enterprise demo end to end (M7): seed a tenant over the admin API, run every step.

The synthetic services run in-process behind the real HTTP connector: egress guard with a
private-host allowlist, the service credential held as a connector secret, and decision
receipts that the services verify on every call. Agents and the SOC analyst use only
Honeybee's HTTP API. Agent errors are terse (production default), so every expectation is
checked through the SOC's view of the decision.
"""

from __future__ import annotations

import base64
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from pydantic import SecretStr

from honeybee.app import create_app
from honeybee.bootstrap import provision_tenant
from honeybee.clock import SystemClock
from honeybee.config import Settings
from honeybee.db.session import Database
from honeybee.gateway.connectors import ConnectorRegistry
from honeybee.security.receipts import ReceiptSigner
from honeybee.services import Services
from honeybee_demo.client import DemoError, ServicesOperator
from honeybee_demo.receipts import ReceiptVerifier, public_key_from_jwk
from honeybee_demo.scenario import run_scenario
from honeybee_demo.seed import SeededTenant, seed
from honeybee_demo.services import ServicesConfig
from honeybee_demo.services import create_app as create_services_app
from tests.conftest import TEST_DB_OWNER_URL, TEST_DB_URL, unique_slug

pytestmark = pytest.mark.db

DEMO_HOST = "demo-services.internal"
ADMIN_PASSWORD = "demo-admin-passphrase-2026"


async def fake_dns(host: str) -> list[str]:
    if host != DEMO_HOST:
        raise OSError("unknown host")
    return ["10.20.30.40"]  # private: reachable only because the host is allowlisted


@dataclass
class DemoEnv:
    gateway: httpx.AsyncClient
    services: httpx.AsyncClient
    tenant: str
    admin_email: str
    service_token: str
    admin_token: str
    operator: ServicesOperator

    async def seed(self, **kw: object) -> SeededTenant:
        return await seed(
            self.gateway,
            self.services,
            tenant=self.tenant,
            admin_email=self.admin_email,
            admin_password=ADMIN_PASSWORD,
            services_url=f"http://{DEMO_HOST}",
            services_token=self.service_token,
            services_admin_token=self.admin_token,
            **kw,  # type: ignore[arg-type]
        )


@pytest.fixture
async def demo(database: Database, owner_database: Database) -> AsyncIterator[DemoEnv]:
    raw_key = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    receipt_key = base64.b64encode(raw_key).decode()
    jwk = ReceiptSigner.from_b64(receipt_key).public_jwk()

    service_token, admin_token = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    verifier = ReceiptVerifier(keys={jwk["kid"]: public_key_from_jwk(jwk)})
    services_app = create_services_app(ServicesConfig(service_token, admin_token, verifier))

    settings = Settings(
        env="test",
        database_url=TEST_DB_URL,
        database_owner_url=TEST_DB_OWNER_URL,
        redis_url=None,
        verbose_agent_errors=False,
        connector_private_hosts=[DEMO_HOST],
        receipt_signing_key=SecretStr(receipt_key),
        llm_mock_enabled=True,
        deception_enabled=True,
    )
    connectors = ConnectorRegistry(
        http_client=httpx.AsyncClient(transport=httpx.ASGITransport(app=services_app)),
        private_host_allowlist=frozenset({DEMO_HOST}),
        resolver=fake_dns,
    )
    svc = Services.from_settings(
        settings,
        db=database,
        clock=SystemClock(),  # delegation tokens and receipts use real time
        connectors=connectors,
        webhook_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(204))),
    )
    slug = unique_slug("acme")
    admin_email = f"admin@{slug}.example"
    await provision_tenant(
        owner_database,
        svc.audit,
        slug=slug,
        name="Acme Retail (synthetic)",
        admin_email=admin_email,
        admin_password=ADMIN_PASSWORD,
        clock=svc.clock,
    )
    app = create_app(settings, svc)
    async with (
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as gateway,
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=services_app), base_url=f"http://{DEMO_HOST}"
        ) as ops,
    ):
        yield DemoEnv(
            gateway, ops, slug, admin_email, service_token, admin_token, ServicesOperator(ops, admin_token)
        )
    await svc.webhooks.aclose()
    await connectors.aclose()


async def test_the_enterprise_demo_scenario_holds_end_to_end(demo: DemoEnv) -> None:
    seeded = await demo.seed()
    assert seeded.deception and seeded.decoy_tool and seeded.decoy_document
    assert set(seeded.agents) == {"support-bot", "finance-bot", "ops-bot", "assistant-bot"}

    report = await run_scenario(demo.gateway, seeded, operator=demo.operator)
    rendered = report.render()
    print(rendered)  # visible with `pytest -s`
    assert report.passed, rendered
    ids = [s.id for s in report.steps]
    for criterion in ("BASE-1", "BASE-2", "AC-01", "AC-02", "AC-03", "AC-04", "AC-05", "AC-06", "AC-07",
                      "AC-08", "AC-11", "AC-12", "SR-09", "SR-11", "SR-13", "SR-23", "SR-31", "IMPACT"):  # fmt: skip
        assert criterion in ids, rendered


async def test_seeding_is_one_time_and_works_without_llm_or_decoys(demo: DemoEnv) -> None:
    seeded = await demo.seed(llm_model=None, deception=False)
    assert "assistant-bot" not in seeded.agents
    assert seeded.decoy_tool is None and seeded.decoy_document is None
    with pytest.raises(DemoError, match="already seeded"):
        await demo.seed()

    report = await run_scenario(demo.gateway, seeded, operator=demo.operator)
    assert report.passed, report.render()
    assert not {"AC-06", "AC-07", "AC-12", "SR-13"} & {s.id for s in report.steps}
    assert any("LLM proxy steps skipped" in n for n in report.notes)


async def test_agents_cannot_reach_the_services_around_the_gateway(demo: DemoEnv) -> None:
    seeded = await demo.seed(llm_model=None, deception=False)
    agent_key = seeded.agents["support-bot"].key

    # The agent's Honeybee key is not a service credential.
    r = await demo.services.get("/crm/customers/c-1001", headers={"Authorization": f"Bearer {agent_key}"})
    assert r.status_code == 401
    # Even the service credential is useless without a fresh receipt for the exact tool.
    service = {"Authorization": f"Bearer {demo.service_token}"}
    r = await demo.services.get("/crm/customers/c-1001", headers=service)
    assert (r.status_code, r.json()["error"]["code"]) == (403, "receipt_required")
    # Operator endpoints are not tools and need their own token.
    r = await demo.services.get("/admin/state", headers=service)
    assert r.status_code == 401
