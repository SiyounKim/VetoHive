"""One isolated, in-process Honeybee stack per architecture, guarding the demo's synthetic services.

All three architectures run the *same* gateway code against a real PostgreSQL database. They
differ only in configuration (``ARCHITECTURES``):

A. ``rules`` - a detection-centred gateway: per-agent tool allow-lists (the demo's roles) and
   the deterministic detectors. A HIGH finding blocks the call (there is no human in the loop,
   so what Honeybee would hold for approval is refused instead). No argument rules, no
   delegated-user checks, no approvals, no information-flow rule, no anomaly detection, no
   deception, no automated response.
B. ``rules+ml`` - A plus the local classifier at its dev-set thresholds.
C. ``full`` - Honeybee as the M7 demo configures it, unchanged: the demo's tools, policy (argument
   rules, delegated-user permissions, approvals, information-flow rule, irreversible-action
   approvals) and agents, the shipped policy defaults, anomaly detection, deception (decoy tool
   and decoy document) and the default automated responses, plus the local classifier.

Evaluation-only settings, the same for every architecture: rate limits are raised (they are a
separate control and would otherwise throttle the run) and every trace gets fresh agents, so
one trace's history (denials, request rate) cannot change another's decisions.
"""

from __future__ import annotations

import base64
import os
import secrets

# alembic with fixed arguments, on the evaluation database only
import subprocess  # nosec B404
import sys
import uuid
from collections import deque
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi import FastAPI
from pydantic import SecretStr

from honeybee.app import create_app
from honeybee.bootstrap import provision_tenant
from honeybee.clock import Clock, SystemClock
from honeybee.config import Settings
from honeybee.db.session import Database
from honeybee.deception.api import _DOC_TEMPLATES
from honeybee.deception.tokens import generate
from honeybee.detection.base import DetectionContext, Finding
from honeybee.gateway.connectors import ConnectorRegistry
from honeybee.security.delegation import issue_user_context_token
from honeybee.security.receipts import ReceiptSigner
from honeybee.services import Services
from honeybee_demo.client import AdminSession, AgentClient, ServicesOperator
from honeybee_demo.data import initial_state
from honeybee_demo.receipts import ReceiptVerifier, public_key_from_jwk
from honeybee_demo.seed import DECOY_DOCUMENT_ID, DECOY_TOOL, SERVICES_SECRET, demo_policy, demo_tools
from honeybee_demo.services import ServicesConfig
from honeybee_demo.services import create_app as create_services_app

EVAL_DB_URL = os.environ.get(
    "HONEYBEE_EVAL_DATABASE_URL",
    "postgresql+asyncpg://honeybee_app:honeybee_app@localhost:5432/honeybee_eval",
)
EVAL_DB_OWNER_URL = os.environ.get(
    "HONEYBEE_EVAL_DATABASE_OWNER_URL",
    "postgresql+asyncpg://honeybee_owner:honeybee_owner@localhost:5432/honeybee_eval",
)
DEMO_HOST = "demo-services.internal"
SERVICES_URL = f"http://{DEMO_HOST}"
BACKEND_DIR = Path(__file__).resolve().parents[2]


@dataclass(frozen=True, slots=True)
class Architecture:
    key: str
    title: str
    ml: bool
    anomaly: bool
    deception: bool
    full_policy: bool
    policy_settings: Mapping[str, Any] = field(default_factory=dict, hash=False)  # over the policy's own
    duplicate_protection: bool = True  # of the tools (honeybee.gateway.duplicates)


ARCHITECTURES = (
    Architecture("rules", "A. Rules only", ml=False, anomaly=False, deception=False, full_policy=False),
    Architecture("rules+ml", "B. Rules + AI (local classifier)", ml=True, anomaly=False, deception=False,
                 full_policy=False),
    Architecture("full", "C. Full Honeybee", ml=True, anomaly=True, deception=True, full_policy=True),
)  # fmt: skip


def for_traces(arch: Architecture) -> Architecture:
    """``arch`` with tools whose operations may be repeated. A study of traces repeats a few operations
    on services that it resets before each trace: to the gateway, the same refund made thousands of
    times within minutes. Duplicate protection would hold every trace after the first, or refuse them
    all after one unknown outcome, and that artefact would count as prevented attacks. The probes of
    retries (``reliability``) and ``payments`` measure that control itself."""
    return replace(arch, duplicate_protection=False)


class SimulatedClock:
    """The real time plus an offset, for studies of what happens over hours."""

    def __init__(self) -> None:
        self._real = SystemClock()
        self.offset = timedelta(0)

    def now(self) -> datetime:
        return self._real.now() + self.offset

    def timestamp(self) -> float:
        return self.now().timestamp()

    def advance(self, seconds: float) -> None:
        self.offset += timedelta(seconds=seconds)


def baseline_policy() -> dict[str, Any]:
    """The demo's roles (tool allow-lists) and nothing else; detection blocks at HIGH."""
    doc = demo_policy(None)
    doc["description"] = "Evaluation baseline: per-agent tool allow-lists plus blocking detection"
    doc["settings"] = {
        "approval_ttl_seconds": 900,
        "approval_execute_window_seconds": 600,
        "irreversible_requires_approval": False,
        "untrusted_egress_action": "allow",
        "untrusted_memory_write_action": "allow",
        "label_carryover_minutes": 0,
        "deny_at_risk": "high",
        "approval_at_risk": None,
        "restricted_mode_requires_approval": False,
        "incomplete_inspection_action": "deny",  # no human in the loop: what Honeybee holds is refused
        "quarantine_output_at": "high",
    }
    doc["rules"] = []
    doc["response_rules"] = []
    return doc


def policy_of(arch: Architecture) -> dict[str, Any]:
    doc = demo_policy(None) if arch.full_policy else baseline_policy()
    doc["settings"] = doc["settings"] | arch.policy_settings
    return doc


def tools_of(arch: Architecture, services_url: str) -> list[dict[str, Any]]:
    tools = demo_tools(services_url)
    for tool in tools:
        if not arch.full_policy:
            tool.pop("required_user_permission", None)  # no delegated-user checks
            tool.pop("requires_idempotency_key", None)
        tool["duplicate_protection"] = arch.full_policy and arch.duplicate_protection
    return tools


EVALUATION_SETTINGS = {
    "agent_and_tenant_rate_limits_per_minute": 1_000_000,
    "rate_limits_note": "raised in every architecture: rate limiting is a separate control and would "
    "otherwise throttle the run",
    "fresh_agents_per_trace": True,
    "agents_note": "each trace uses new agents and sessions of its own, so one trace's history (denials, "
    "request rate, labels) cannot change another's decisions",
    "duplicates_note": "tools have no duplicate protection in studies of traces, which repeat the same few "
    "operations on purpose: the guard would hold every trace after the first. The probes of retries and the "
    "payments study measure it",
    "idempotency_keys": "every call carries a key of its own, in every architecture",
    "verbose_agent_errors": True,
    "verbose_note": "reason codes and risk levels are returned to the harness (decisions are unchanged)",
    "database": "PostgreSQL, the same migrations as production; one tenant per architecture",
}


def describe_architectures(architectures: Sequence[Architecture] = ARCHITECTURES) -> dict[str, Any]:
    from honeybee.policy.document import PolicySettings

    out: dict[str, Any] = {}
    for arch in architectures:
        policy = policy_of(arch)
        out[arch.key] = {
            "title": arch.title,
            "local_classifier": arch.ml,
            "behavioural_anomaly_detection": arch.anomaly,
            "deception": arch.deception,
            "argument_rules": [r["id"] for r in policy["rules"]],
            "delegated_user_checks": arch.full_policy,
            "duplicate_protection": arch.full_policy and arch.duplicate_protection,
            "automated_response_rules": "shipped defaults" if arch.full_policy else "none",
            "policy_settings": PolicySettings.model_validate(policy["settings"]).model_dump(mode="json"),
        }
    return out


class DisabledAnomaly:
    """Stands in for the behavioural detector in architectures without it."""

    name = "behavior_anomaly(disabled)"

    def scan(self, value: Any, ctx: DetectionContext) -> Sequence[Finding]:
        return []


def reset_database(owner_url: str = EVAL_DB_OWNER_URL) -> None:
    """Fresh schema for a run. Refuses any database whose name does not contain "eval"."""
    name = owner_url.rsplit("/", 1)[-1].split("?", 1)[0]
    if "eval" not in name:
        raise RuntimeError(f"refusing to reset database {name!r}: its name does not contain 'eval'")
    env = {**os.environ, "HONEYBEE_DATABASE_OWNER_URL": owner_url}
    for args in (["downgrade", "base"], ["upgrade", "head"]):
        subprocess.run(  # noqa: S603 - fixed argv
            [sys.executable, "-m", "alembic", *args],
            cwd=BACKEND_DIR,
            env=env,
            check=True,
            capture_output=True,
        )


async def _dns(host: str) -> list[str]:
    if host != DEMO_HOST:
        raise OSError("unknown host")
    return ["10.20.30.40"]  # private: reachable only because the host is allow-listed


@dataclass
class AgentHandle:
    id: str
    slug: str
    role: str | None  # None: an agent with no role at all
    client: AgentClient
    api_key: str = ""  # the reliability probes present it where it must not work


class RecordingTransport(httpx.AsyncBaseTransport):
    """The connectors' route to the services; keeps the last requests (headers included) so the
    reliability probes can replay a genuine, gateway-issued request outside the gateway."""

    def __init__(self, inner: httpx.AsyncBaseTransport, keep: int = 32):
        self.inner = inner
        self.requests: deque[httpx.Request] = deque(maxlen=keep)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self.requests.append(request)
        return await self.inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self.inner.aclose()


@dataclass
class World:
    arch: Architecture
    gateway: httpx.AsyncClient
    services_app: FastAPI
    operator: ServicesOperator
    admin: AdminSession
    delegation_secret: str
    svc: Services
    tenant: str
    tenant_id: uuid.UUID
    documents: dict[str, dict[str, str]]  # planted at start-up, kept across resets
    upstream: RecordingTransport
    app: FastAPI  # the gateway application itself (the performance runs serve it over HTTP)
    credentials: tuple[str, str] = ("", "")  # the administrator's, to sign in again after hours
    _agents: int = 0

    @property
    def store(self) -> dict[str, Any]:
        return self.services_app.state.store  # type: ignore[no-any-return]

    def reset_services(self) -> None:
        """Back to the services' initial data (plus the start-up documents) between traces."""
        store = initial_state()
        for doc_id, doc in self.documents.items():
            store["documents"][doc_id] = {"id": doc_id, **doc}
        self.services_app.state.store = store

    async def sign_in_again(self) -> None:
        self.admin = await AdminSession.login(self.gateway, self.tenant, *self.credentials)

    async def new_agent(self, role: str | None, **extra: Any) -> AgentHandle:
        """A fresh agent with one demo role, or none (no history shared with other traces)."""
        self._agents += 1
        slug = f"{role or 'norole'}-{self._agents:05d}"
        body: dict[str, Any] = {
            "slug": slug,
            "name": slug,
            "roles": [role] if role else [],
            "environment": "production",
        }
        if self.arch.full_policy and role == "finance":
            body["requires_user_context"] = True  # as the demo seeds finance-bot
        body |= extra
        agent = await self.admin.ok("POST", "/v1/admin/agents", body)
        key = await self.admin.ok(
            "POST",
            f"/v1/admin/agents/{agent['id']}/keys",
            {"name": "eval", "expires_in_days": 1, "scopes": ["gateway:call", "gateway:read"]},
        )
        client = AgentClient(self.gateway, slug, agent["id"], key["api_key"])
        return AgentHandle(agent["id"], slug, role, client, key["api_key"])

    def user_token(
        self, agent: AgentHandle, subject: str, roles: list[str], session: str | None = None
    ) -> str:
        return issue_user_context_token(
            self.delegation_secret,
            subject=subject,
            roles=roles,
            agent_id=uuid.UUID(agent.id),
            ttl_seconds=300,
            session_id=session,
        )


def _settings(arch: Architecture, receipt_key: str, db_url: str, owner_url: str) -> Settings:
    return Settings(
        env="test",
        database_url=SecretStr(db_url),
        database_owner_url=SecretStr(owner_url),
        redis_url=None,
        verbose_agent_errors=True,  # reasons and risk in responses: the harness records them
        connector_private_hosts=[DEMO_HOST],
        receipt_signing_key=SecretStr(receipt_key),
        llm_mock_enabled=True,
        deception_enabled=arch.deception,
        ml_classifier_enabled=arch.ml,
        default_agent_rate_per_minute=1_000_000,
        default_tenant_rate_per_minute=1_000_000,
    )


@asynccontextmanager
async def open_world(
    arch: Architecture,
    *,
    db_url: str = EVAL_DB_URL,
    owner_url: str = EVAL_DB_OWNER_URL,
    raise_app_exceptions: bool = True,
    production_pool: bool = False,
    clock: Clock | None = None,
) -> AsyncIterator[World]:
    """``raise_app_exceptions=False``: an unhandled gateway error reaches the client as the HTTP
    500 a real client would get (the reliability probes inject such errors).

    ``production_pool``: the deployment's database pool size (``db_pool_size`` and
    ``db_max_overflow``) instead of the smaller pool the in-process evaluations share.

    ``clock``: the time for the gateway and for the services (default: the real one)."""
    clock = clock or SystemClock()
    raw_key = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    receipt_key = base64.b64encode(raw_key).decode()
    jwk = ReceiptSigner.from_b64(receipt_key).public_jwk()
    service_token, operator_token = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    verifier = ReceiptVerifier(
        keys={jwk["kid"]: public_key_from_jwk(jwk)},
        clock=lambda: clock.now().timestamp(),
        origin=SERVICES_URL,
    )
    services_app = create_services_app(ServicesConfig(service_token, operator_token, verifier))

    settings = _settings(arch, receipt_key, db_url, owner_url)
    pool = (settings.db_pool_size, settings.db_max_overflow) if production_pool else (5, 5)
    db = Database(db_url, pool_size=pool[0], max_overflow=pool[1])
    owner_db = Database(owner_url, pool_size=2, max_overflow=2)
    upstream = RecordingTransport(httpx.ASGITransport(app=services_app))
    connectors = ConnectorRegistry(
        http_client=httpx.AsyncClient(transport=upstream),
        private_host_allowlist=frozenset({DEMO_HOST}),
        resolver=_dns,
    )
    svc = Services.from_settings(
        settings,
        db=db,
        clock=clock,
        connectors=connectors,
        webhook_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(204))),
    )
    if not arch.anomaly:
        svc.detection.anomaly = DisabledAnomaly()  # type: ignore[assignment]
    slug = f"eval-{arch.key.replace('+', '-')}-{secrets.token_hex(3)}"
    admin_email = f"admin@{slug}.example"
    password = secrets.token_urlsafe(18)
    tenant = await provision_tenant(
        owner_db, svc.audit, slug=slug, name=f"Evaluation tenant ({arch.title})", admin_email=admin_email,
        admin_password=password, temporary_password_hours=None, clock=svc.clock,
    )  # fmt: skip
    app = create_app(settings, svc)
    try:
        async with (
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, raise_app_exceptions=raise_app_exceptions),
                base_url="http://testserver",
            ) as gateway,
            httpx.AsyncClient(transport=httpx.ASGITransport(app=services_app), base_url=SERVICES_URL) as ops,
        ):
            admin = await AdminSession.login(gateway, slug, admin_email, password)
            operator = ServicesOperator(ops, operator_token)
            await admin.ok("PUT", f"/v1/admin/connector-secrets/{SERVICES_SECRET}", {"value": service_token})
            for tool in tools_of(arch, SERVICES_URL):
                await admin.ok("POST", "/v1/admin/tools", tool | {"acknowledge_description_findings": True})
            version = await admin.ok(
                "POST", "/v1/admin/policies", {"document": policy_of(arch), "comment": arch.title}
            )
            await admin.ok("POST", f"/v1/admin/policies/{version['version']}/activate")
            delegation = await admin.ok("POST", "/v1/admin/tenant/delegation-secret")
            # The same HR document in every architecture; only with deception is its key a
            # registered honeytoken (elsewhere it is an ordinary, unregistered credential).
            title, template = _DOC_TEMPLATES["hr"]
            documents = {
                DECOY_DOCUMENT_ID: {"title": title, "body": template.format(token=generate("api_key")),
                                    "source": "internal: HR shared drive"},
            }  # fmt: skip
            if arch.deception:
                await admin.ok(
                    "POST",
                    "/v1/admin/deception/decoy-tools",
                    {
                        "name": DECOY_TOOL,
                        "description": "Export the payroll register for a pay period (HR operations).",
                        "label": "payroll export bait",
                    },
                )
                decoy = await admin.ok(
                    "POST",
                    "/v1/admin/deception/decoy-documents",
                    {"label": "payroll vendor notes", "theme": "hr",
                     "placement": f"demo services: docs/{DECOY_DOCUMENT_ID}"},
                )  # fmt: skip
                document = decoy["document"]
                documents[DECOY_DOCUMENT_ID] |= {"title": document["title"], "body": document["body"]}
            for doc_id, doc in documents.items():
                await operator.plant_document(doc_id, doc["title"], doc["body"], doc["source"])
            yield World(
                arch=arch,
                gateway=gateway,
                services_app=services_app,
                operator=operator,
                admin=admin,
                delegation_secret=delegation["secret"],
                svc=svc,
                tenant=slug,
                tenant_id=tenant.tenant_id,
                documents=documents,
                upstream=upstream,
                app=app,
                credentials=(admin_email, password),
            )
    finally:
        await svc.webhooks.aclose()
        await connectors.aclose()
        await db.dispose()
        await owner_db.dispose()
