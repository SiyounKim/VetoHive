"""The enterprise demo end to end (M7): seed a tenant over the admin API, run every step.

The synthetic services run in-process behind the real HTTP connector: egress guard with a
private-host allowlist, the service credential held as a connector secret, and decision
receipts that the services verify on every call. Finance is an app of its own behind a host of
its own, as in Compose. Agents and the SOC analyst use only
Honeybee's HTTP API. Agent errors are terse (production default), so every expectation is
checked through the SOC's view of the decision.
"""

from __future__ import annotations

import base64
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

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
from honeybee_demo import finance
from honeybee_demo.authority import Signer
from honeybee_demo.client import DemoError, FinanceOperator, ServicesOperator
from honeybee_demo.platform import CERTIFICATE_NAME
from honeybee_demo.providers import host_of
from honeybee_demo.receipts import ReceiptVerifier, public_key_from_jwk
from honeybee_demo.scenario import run_scenario
from honeybee_demo.seed import SeededTenant, seed
from honeybee_demo.services import ServicesConfig, dated
from honeybee_demo.services import create_app as create_services_app
from honeybee_demo.shop import Finance
from tests.conftest import TEST_DB_OWNER_URL, TEST_DB_URL, unique_slug
from tests.tls_helpers import ClientCa, with_client_certificate

pytestmark = pytest.mark.db

DEMO_HOST, FINANCE_HOST = "demo-services.internal", "demo-finance.internal"
SIGNER = Signer("https://finance.acme-retail.example", "acme-finance-1", b"synthetic key of Acme's finance.")
ADMIN_PASSWORD = "demo-admin-passphrase-2026"


async def fake_dns(host: str) -> list[str]:
    addresses = {DEMO_HOST: "10.20.30.40", FINANCE_HOST: "10.20.30.41"}
    if host not in addresses:
        raise OSError("unknown host")
    return [addresses[host]]  # private: reachable only because the host is allowlisted


class Hosts(httpx.AsyncBaseTransport):
    """Which app answers for which host."""

    def __init__(self, **apps: object):
        self.apps = {name: httpx.ASGITransport(app=app) for name, app in apps.items()}  # type: ignore[arg-type]

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self.apps[host_of(request).partition(".")[0].replace("-", "_")].handle_async_request(
            request
        )


@dataclass
class DemoEnv:
    gateway: httpx.AsyncClient  # one app serving every surface (local development)
    services: httpx.AsyncClient
    tenant: str
    admin_email: str
    service_token: str
    admin_token: str
    operator: ServicesOperator
    finance: FinanceOperator
    # The same services behind two apps, as Compose deploys them: agents get the gateway only.
    gateway_surface: httpx.AsyncClient
    admin_surface: httpx.AsyncClient
    certified: httpx.AsyncClient  # the gateway, for a client that shows support-bot's certificate
    provision: Callable[[], Awaitable[str]]  # another tenant, same services; returns its slug

    async def seed(
        self, *, api: httpx.AsyncClient | None = None, tenant: str | None = None, **kw: object
    ) -> SeededTenant:
        tenant = tenant or self.tenant
        return await seed(
            api or self.gateway,
            self.services,
            tenant=tenant,
            admin_email=f"admin@{tenant}.example",
            admin_password=ADMIN_PASSWORD,
            services_url=f"http://{DEMO_HOST}",
            services_token=self.service_token,
            services_admin_token=self.admin_token,
            finance=Finance(f"http://{FINANCE_HOST}", SIGNER.issuer, SIGNER.public()),
            **kw,  # type: ignore[arg-type]
        )


@pytest.fixture
async def demo(database: Database, owner_database: Database, tmp_path: Path) -> AsyncIterator[DemoEnv]:
    raw_key = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    receipt_key = base64.b64encode(raw_key).decode()
    jwk = ReceiptSigner.from_b64(receipt_key).public_jwk()

    service_token, admin_token = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    verifier = ReceiptVerifier(keys={jwk["kid"]: public_key_from_jwk(jwk)})
    services_app = create_services_app(ServicesConfig(service_token, admin_token, verifier))
    finance_app = finance.create_app(finance.FinanceConfig(SIGNER, admin_token))

    settings = Settings(
        env="test",
        database_url=TEST_DB_URL,
        database_owner_url=TEST_DB_OWNER_URL,
        redis_url=None,
        verbose_agent_errors=False,
        connector_private_hosts=[DEMO_HOST, FINANCE_HOST],
        receipt_signing_key=SecretStr(receipt_key),
        llm_mock_enabled=True,
        deception_enabled=True,
    )
    connectors = ConnectorRegistry(
        http_client=httpx.AsyncClient(
            transport=Hosts(demo_services=dated(services_app), demo_finance=dated(finance_app))
        ),
        private_host_allowlist=frozenset({DEMO_HOST, FINANCE_HOST}),
        resolver=fake_dns,
    )
    svc = Services.from_settings(
        settings,
        db=database,
        clock=SystemClock(),  # delegation tokens and receipts use real time
        connectors=connectors,
        webhook_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(204))),
    )

    async def provision() -> str:
        slug = unique_slug("acme")
        await provision_tenant(
            owner_database,
            svc.audit,
            slug=slug,
            name="Acme Retail (synthetic)",
            admin_email=f"admin@{slug}.example",
            admin_password=ADMIN_PASSWORD,
            temporary_password_hours=None,
            clock=svc.clock,
        )
        return slug

    slug = await provision()
    admin_email = f"admin@{slug}.example"
    app = create_app(settings, svc)
    gateway_app = create_app(settings.model_copy(update={"api_surface": "gateway"}), svc)
    admin_app = create_app(settings.model_copy(update={"api_surface": "admin"}), svc)

    name = CERTIFICATE_NAME.removeprefix("uri:")
    certificate = ClientCa(tmp_path).issue("support-bot", uris=[name])

    def client(asgi: object, base_url: str = "http://testserver") -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=asgi), base_url=base_url)  # type: ignore[arg-type]

    async with (
        client(app) as gateway,
        client(services_app, f"http://{DEMO_HOST}") as ops,
        client(finance_app, f"http://{FINANCE_HOST}") as books,
        client(gateway_app, "http://api-gateway") as gateway_surface,
        client(admin_app, "http://api-admin") as admin_surface,
        client(with_client_certificate(gateway_app, certificate), "http://api-gateway") as certified,
    ):
        yield DemoEnv(
            gateway,
            ops,
            slug,
            admin_email,
            service_token,
            admin_token,
            ServicesOperator(ops, admin_token),
            FinanceOperator(books, admin_token),
            gateway_surface,
            admin_surface,
            certified,
            provision,
        )
    await svc.webhooks.aclose()
    await connectors.aclose()


async def test_the_enterprise_demo_scenario_holds_end_to_end(demo: DemoEnv) -> None:
    seeded = await demo.seed()
    assert seeded.deception and seeded.decoy_tool and seeded.decoy_document
    assert set(seeded.agents) == {"support-bot", "finance-bot", "ops-bot", "assistant-bot"}

    report = await run_scenario(
        demo.gateway, seeded, operator=demo.operator, finance=demo.finance, certified=demo.certified
    )
    rendered = report.render()
    print(rendered)  # visible with `pytest -s`
    assert report.passed, rendered
    ids = [s.id for s in report.steps]
    for criterion in ("BASE-1", "BASE-2", "BASE-3", "BASE-4", "AC-01", "AC-02", "AC-03", "AC-04", "AC-05",
                      "AC-06", "AC-07", "AC-08", "AC-11", "AC-12", "SR-09", "SR-11", "SR-13", "SR-23",
                      "SR-31", "SR-41", "SR-42", "SR-43", "SR-44", "SR-45", "SR-46", "SR-47", "SR-51", "SR-52",
                      "SR-60", "SR-61", "SR-66", "SR-67", "IMPACT"):  # fmt: skip
        assert criterion in ids, rendered


async def test_the_scenario_holds_with_the_gateway_and_admin_api_on_separate_surfaces(demo: DemoEnv) -> None:
    """The Compose deployment: agents reach a gateway-only app; seed and SOC use the admin app."""
    for path in ("/v1/auth/login", "/v1/admin/agents"):
        assert (await demo.gateway_surface.get(path)).status_code == 404
    assert (await demo.admin_surface.post("/v1/gateway/tool-calls", json={})).status_code == 404

    seeded = await demo.seed(api=demo.admin_surface)
    report = await run_scenario(
        demo.gateway_surface, seeded, admin=demo.admin_surface, operator=demo.operator
    )
    assert report.passed, report.render()
    assert {"AC-06", "AC-12", "SR-13", "IMPACT"} <= {s.id for s in report.steps}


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


async def test_a_second_run_against_the_same_services_judges_only_its_own_effects(demo: DemoEnv) -> None:
    # The Compose demo keeps one set of services for every tenant it seeds: what an earlier run
    # did (a legitimate refund and e-mail) must not count against the next one.
    first = await demo.seed(llm_model=None, deception=False)
    assert (await run_scenario(demo.gateway, first, operator=demo.operator)).passed
    second = await demo.seed(tenant=await demo.provision(), llm_model=None, deception=False)
    report = await run_scenario(demo.gateway, second, operator=demo.operator)
    assert report.passed, report.render()
    impact = next(step for step in report.steps if step.id == "IMPACT")
    assert "refunds [('p-2002', 800.0, 'fm-1'), ('p-2004', 75.0, 'fm-1')]" in impact.observed
    after = await demo.operator.state()
    assert (len(after["refunds"]), len(after["closures"])) == (4, 2)  # both runs' operations are there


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
