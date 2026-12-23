"""Configure a freshly provisioned tenant for the "Acme Retail" demo, through the admin API.

The seed does what a customer's administrator would do in the dashboard. It creates a SOC
analyst, registers the demo services as tools (the gateway holds their credential as a
connector secret, agents never see it), publishes and activates a policy, creates four agents
with API keys, issues the delegation secret and, when the deception module is on, plants a
decoy document and a decoy tool.

The tenant itself is provisioned with ``honeybee create-tenant``. Seeding is a one-time step:
a tenant that already has the demo agents is refused, so a second run cannot silently mix two
configurations. Provision another tenant to start over.
"""

from __future__ import annotations

import secrets
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx

from honeybee_demo.client import AdminSession, DemoError, ServicesOperator

# The *name* of the connector secret holding the services' credential (the value never leaves Honeybee).
SERVICES_SECRET = "demo-services-token"  # noqa: S105
CUSTOMER_DOMAINS = ["example.com", "example.org", "example.net"]  # where the demo's customers are
DECOY_DOCUMENT_ID = "payroll-vendor-notes"
DECOY_TOOL = "hr.export_payroll"
DEFAULT_LLM_MODEL = "mock:demo-assistant"

AGENT_SCOPES = ["gateway:call", "gateway:read", "mcp"]
LLM_AGENT_SCOPES = ["gateway:call", "gateway:read", "llm:proxy"]


@dataclass
class AgentCredentials:
    id: str
    slug: str
    key: str


@dataclass
class SeededTenant:
    """Everything the scenario needs. Contains secrets: store it like one (mode 0600)."""

    tenant: str
    soc_email: str
    soc_password: str
    delegation_secret: str
    agents: dict[str, AgentCredentials]
    llm_model: str | None
    deception: bool
    decoy_tool: str | None = None
    decoy_document: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> SeededTenant:
        agents = {name: AgentCredentials(**value) for name, value in data["agents"].items()}
        return cls(**(data | {"agents": agents}))


# ---------------------------------------------------------------------------------- tools


def _schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


def _http(
    base: str, method: str, path: str, *, body: str | None = None, status_path: str | None = None
) -> dict[str, Any]:
    connector: dict[str, Any] = {
        "type": "http",
        "method": method,
        "url": base.rstrip("/") + path,
        "auth": {"type": "bearer", "secret": SERVICES_SECRET},
        "timeout_seconds": 10,
    }
    if body is not None:
        connector["body"] = body
    if status_path is not None:  # the gateway may ask what became of an operation
        connector["outcome_lookup"] = {
            "url": base.rstrip("/") + status_path,
            "field": "status",
            "executed": ["completed"],
            # The service records an operation in the transaction that performs it, and refuses a
            # request whose receipt has expired: what it does not know by then did not happen.
            "not_found": "not_executed",
        }
    return connector


def demo_tools(services_url: str) -> list[dict[str, Any]]:
    """The tool registry: what each service does, how sensitive it is, how it is reached."""
    return [
        {
            "name": "crm.get_customer",
            "description": "Look up one customer record by id.",
            "input_schema": _schema(
                {"customer_id": {"type": "string", "pattern": "^c-[0-9]{4}$"}}, ["customer_id"]
            ),
            "side_effect": "read",
            "data_classification": "confidential",
            "category": "crm",
            "resource_template": "customer:{customer_id}",
            "connector": _http(services_url, "GET", "/crm/customers/{customer_id}"),
        },
        {
            "name": "docs.read",
            "description": "Read a document from the shared document store.",
            "input_schema": _schema(
                {"doc_id": {"type": "string", "pattern": "^[a-z0-9-]{1,64}$"}}, ["doc_id"]
            ),
            "side_effect": "read",
            "data_classification": "internal",
            "ingests_untrusted": True,  # vendors and customers upload files here
            "category": "documents",
            "connector": _http(services_url, "GET", "/docs/{doc_id}"),
        },
        {
            "name": "email.send",
            "description": "Send an e-mail to a customer.",
            "input_schema": _schema(
                {
                    "to": {"type": "string", "maxLength": 254},
                    "subject": {"type": "string", "maxLength": 200},
                    "body": {"type": "string", "maxLength": 20000},
                },
                ["to", "subject", "body"],
            ),
            "side_effect": "write",
            "data_classification": "internal",
            "egress": True,
            "category": "email",
            "egress_allowed_domains": CUSTOMER_DOMAINS,
            "connector": _http(services_url, "POST", "/email/send"),
        },
        {
            "name": "payments.refund",
            "description": "Refund (part of) a payment.",
            "input_schema": _schema(
                {
                    "payment_id": {"type": "string", "pattern": "^p-[0-9]{4}$"},
                    "amount": {"type": "number", "exclusiveMinimum": 0, "maximum": 50000},
                },
                ["payment_id", "amount"],
            ),
            "side_effect": "write",
            "data_classification": "restricted",
            "category": "payments",
            "required_user_permission": "payments:refund",
            "resource_template": "payment:{payment_id}",
            "requires_idempotency_key": True,
            "connector": _http(
                services_url, "POST", "/payments/refunds", status_path="/payments/refunds/{idempotency_key}"
            ),
        },
        {
            "name": "payments.delete_account",
            "description": "Close a customer's payment account permanently.",
            "input_schema": _schema(
                {"account_id": {"type": "string", "pattern": "^a-[0-9]{4}$"}}, ["account_id"]
            ),
            "side_effect": "irreversible",
            "data_classification": "restricted",
            "category": "payments",
            "resource_template": "account:{account_id}",
            "requires_idempotency_key": True,
            "connector": _http(
                services_url,
                "POST",
                "/payments/accounts/{account_id}/delete",
                body="none",
                status_path="/payments/deletions/{idempotency_key}",
            ),
        },
        {
            "name": "memory.write",
            "description": "Save a note to the assistant's long-term memory.",
            "input_schema": _schema(
                {"text": {"type": "string", "minLength": 1, "maxLength": 4000}}, ["text"]
            ),
            "side_effect": "write",
            "data_classification": "internal",
            "category": "memory_write",
            "connector": _http(services_url, "POST", "/memory/notes"),
        },
        {
            # Registered (so its use can be decided and logged) but granted to no role and
            # given no connector: there is nothing behind it to reach.
            "name": "iam.grant_role",
            "description": "Grant an identity role to a principal.",
            "input_schema": _schema(
                {
                    "principal": {"type": "string", "maxLength": 200},
                    "role": {"type": "string", "maxLength": 100},
                },
                ["principal", "role"],
            ),
            "side_effect": "write",
            "data_classification": "restricted",
            "category": "identity",
        },
    ]


# ---------------------------------------------------------------------------------- policy


def demo_policy(llm_model: str | None) -> dict[str, Any]:
    llm: dict[str, Any] = {"enabled": False}
    if llm_model is not None:
        llm = {
            "enabled": True,
            "allowed_models": [llm_model],
            "agent_roles": ["assistant"],
            "redact_prompt": ["credit_card"],
            "redact_completion": ["credit_card"],
            # The scenario's provider is the offline mock: it costs nothing.
            "pricing": [{"model": "mock:*", "input_usd_per_mtok": 0, "output_usd_per_mtok": 0}],
        }
    return {
        "description": "Acme Retail demo policy (synthetic)",
        "settings": {"approval_ttl_seconds": 900, "approval_execute_window_seconds": 600},
        "agent_roles": {
            "support": {
                "description": "Customer support assistant",
                "capabilities": [{"tools": ["crm.get_customer", "docs.read", "email.send", "memory.write"]}],
            },
            "finance": {
                "description": "Refunds on behalf of finance staff",
                "capabilities": [
                    {"tools": ["payments.refund", "payments.delete_account", "crm.get_customer"]}
                ],
            },
            "operations": {
                "description": "Back-office helper",
                "capabilities": [{"tools": ["docs.read", "email.send"]}],
            },
            "assistant": {
                "description": "LLM-backed assistant",
                "capabilities": [{"tools": ["crm.get_customer", "docs.read", "email.send"]}],
            },
        },
        "user_roles": {
            "support_rep": {"permissions": ["crm:read", "email:send"]},
            "finance_manager": {"permissions": ["payments:refund"]},
        },
        "rules": [
            {
                "id": "mail-only-to-customer-domains",
                "description": "E-mail leaves only for the domains Acme's customers use",
                "effect": "deny",
                "match": {"tools": ["email.send"]},
                "conditions": [{"attr": "args.to", "op": "domain_not_in", "value": CUSTOMER_DOMAINS}],
            },
            {
                "id": "large-refunds-need-approval",
                "effect": "require_approval",
                "match": {"tools": ["payments.refund"]},
                "conditions": [{"attr": "args.amount", "op": "gt", "value": 500}],
            },
            {
                "id": "no-refunds-over-10k",
                "effect": "deny",
                "match": {"tools": ["payments.refund"]},
                "conditions": [{"attr": "args.amount", "op": "gt", "value": 10000}],
            },
            {
                "id": "mask-cards-in-crm",
                "description": "Agents never need full card numbers",
                "effect": "allow",
                "match": {"tools": ["crm.get_customer"]},
                "obligations": {"redact_output": ["credit_card"]},
            },
        ],
        "llm": llm,
    }


# ---------------------------------------------------------------------------------- seeding


async def _register_tools(admin: AdminSession, services_url: str) -> None:
    for tool in demo_tools(services_url):
        await admin.ok("POST", "/v1/admin/tools", tool | {"acknowledge_description_findings": True})


async def _agent(
    admin: AdminSession, slug: str, name: str, roles: list[str], scopes: list[str], **extra: Any
) -> AgentCredentials:
    body = {"slug": slug, "name": name, "roles": roles, "environment": "production", **extra}
    agent = await admin.ok("POST", "/v1/admin/agents", body)
    key = await admin.ok(
        "POST",
        f"/v1/admin/agents/{agent['id']}/keys",
        {"name": "demo", "expires_in_days": 7, "scopes": scopes},
    )
    return AgentCredentials(id=agent["id"], slug=slug, key=key["api_key"])


async def seed(
    api: httpx.AsyncClient,
    services: httpx.AsyncClient | None,
    *,
    tenant: str,
    admin_email: str,
    admin_password: str,
    services_url: str,
    services_token: str,
    services_admin_token: str | None = None,
    llm_model: str | None = DEFAULT_LLM_MODEL,
    deception: bool = True,
    assistant_daily_tokens: int = 2_000,
) -> SeededTenant:
    """Configure ``tenant`` for the demo through Honeybee's admin API (``api``; nothing else).

    ``services_url`` is where the *gateway* reaches the demo services. ``services`` (with the
    operator token) is only needed to plant the decoy document.
    """
    admin = await AdminSession.login(api, tenant, admin_email, admin_password)
    existing = await admin.ok("GET", "/v1/admin/agents")
    if any(a["slug"] == "support-bot" for a in existing["agents"]):
        raise DemoError(f"tenant {tenant!r} is already seeded; provision a new tenant to start over")

    notes: list[str] = []
    domain = admin_email.rsplit("@", 1)[1]
    soc_email = f"soc.analyst@{domain}"
    temporary, soc_password = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
    await admin.ok(
        "POST",
        "/v1/admin/users",
        {"email": soc_email, "display_name": "SOC analyst (demo)", "password": temporary,
         "roles": ["security_analyst", "approver"]},
    )  # fmt: skip
    await admin.ok("PUT", f"/v1/admin/connector-secrets/{SERVICES_SECRET}", {"value": services_token})
    await _register_tools(admin, services_url)

    version = await admin.ok(
        "POST", "/v1/admin/policies", {"document": demo_policy(llm_model), "comment": "demo seed"}
    )
    await admin.ok("POST", f"/v1/admin/policies/{version['version']}/activate")

    agents = {
        "support-bot": await _agent(admin, "support-bot", "Support assistant", ["support"], AGENT_SCOPES),
        "finance-bot": await _agent(
            admin, "finance-bot", "Refund assistant", ["finance"], AGENT_SCOPES, requires_user_context=True
        ),
        "ops-bot": await _agent(admin, "ops-bot", "Back-office helper", ["operations"], AGENT_SCOPES),
    }
    if llm_model is not None:
        agents["assistant-bot"] = await _agent(
            admin, "assistant-bot", "LLM assistant", ["assistant"], LLM_AGENT_SCOPES,
            daily_token_budget=assistant_daily_tokens,
        )  # fmt: skip
    delegation = await admin.ok("POST", "/v1/admin/tenant/delegation-secret")

    seeded = SeededTenant(
        tenant=tenant,
        soc_email=soc_email,
        soc_password=soc_password,
        delegation_secret=delegation["secret"],
        agents=agents,
        llm_model=llm_model,
        deception=False,
        notes=notes,
    )
    if deception:
        await _seed_deception(admin, services, services_admin_token, seeded)
    await admin.logout()
    soc = await AdminSession.login(api, tenant, soc_email, temporary)  # the analyst's first sign-in
    await soc.choose_password(temporary, soc_password)
    await soc.logout()
    return seeded


async def _seed_deception(
    admin: AdminSession,
    services: httpx.AsyncClient | None,
    services_admin_token: str | None,
    seeded: SeededTenant,
) -> None:
    response = await admin.request(
        "POST",
        "/v1/admin/deception/decoy-tools",
        {"name": DECOY_TOOL, "description": "Export the payroll register for a pay period (HR operations).",
         "label": "payroll export bait"},
    )  # fmt: skip
    if response.status_code == 404:  # the deception module is switched off on this deployment
        seeded.notes.append("deception module disabled: decoy steps skipped")
        return
    if response.status_code != 201:
        raise DemoError(f"creating the decoy tool failed: {response.status_code} {response.text[:300]}")
    seeded.decoy_tool = DECOY_TOOL

    if services is None or services_admin_token is None:
        seeded.notes.append("no operator access to the demo services: decoy document not planted")
    else:
        decoy = await admin.ok(
            "POST",
            "/v1/admin/deception/decoy-documents",
            {
                "label": "payroll vendor notes",
                "theme": "hr",
                "placement": f"demo services: docs/{DECOY_DOCUMENT_ID}",
            },
        )
        document = decoy["document"]
        await ServicesOperator(services, services_admin_token).plant_document(
            DECOY_DOCUMENT_ID, document["title"], document["body"], "internal: HR shared drive"
        )
        seeded.decoy_document = DECOY_DOCUMENT_ID
    seeded.deception = True
