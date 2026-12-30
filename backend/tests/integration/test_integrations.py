"""Setting up customer refunds on a company's own records, from the catalogue to the first refund (ADR-0019,
SR-56 and SR-57). The providers are stand-ins with synthetic records."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select

from honeybee.clock import FixedClock
from honeybee.db.models import PolicyVersion, Tool
from honeybee.db.session import Database
from honeybee.records.authority import thumbprint
from honeybee.services import Services
from honeybee_demo.authority import FINANCE_HOST, READ_AUTHORIZATIONS
from honeybee_demo.providers import INTERCOM_HOST, READ_KEY, READ_TOKEN, REFUND_KEY, STRIPE_HOST, Providers
from tests.authority import FINANCE as SIGNER
from tests.integration.conftest import (
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    publish_policy,
    role_session,
    tool_def,
)
from tests.integration.refund_desk import COMPLETE, PAYMENT, ROLES, SETTINGS, TOOL, Desk

pytestmark = pytest.mark.db
INTEGRATIONS = "/v1/admin/integrations"
REFUNDS = f"{INTEGRATIONS}/customer-refund"
CHOICES: dict[str, Any] = {"sources": COMPLETE, "settings": SETTINGS}
CREDENTIALS = {
    "stripe-read": (READ_KEY, STRIPE_HOST),
    "stripe-refunds": (REFUND_KEY, STRIPE_HOST),
    "intercom-read": (READ_TOKEN, INTERCOM_HOST),
    "finance-read": (READ_AUTHORIZATIONS, FINANCE_HOST),
}


@pytest.fixture
def providers(clock: FixedClock) -> Providers:
    return Providers(lambda: clock.now().timestamp(), signer=SIGNER)


@pytest.fixture
def resource(providers: Providers) -> Providers:
    return providers


@pytest.fixture
async def desk(client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock) -> Desk:
    """The company before it has set anything up, but for the roles of its agents."""
    await publish_policy(admin, ROLES)
    return Desk(client, admin, await create_agent(admin, ["finance"]), providers, clock)


async def store(admin: Session, **more: tuple[str, str]) -> None:
    for name, (value, host) in (CREDENTIALS | more).items():
        await admin.ok("put", f"/v1/admin/connector-secrets/{name}", {"value": value, "hosts": [host]})


def found(answer: dict[str, Any], level: str = "problem") -> set[str]:
    return {f["code"] for f in answer["findings"] if f["level"] == level}


async def saved(db: Database, tenant: TenantInfo) -> tuple[int, int]:
    """How many tools and policy versions the tenant has."""
    async with db.tenant_tx(tenant.id) as tx:
        tools = (await tx.execute(select(func.count()).select_from(Tool))).scalar_one()
        return tools, (await tx.execute(select(func.count()).select_from(PolicyVersion))).scalar_one()


# -------------------------------------------------------------------------------- from start to end
async def test_from_the_catalogue_to_the_first_refund(desk: Desk, admin: Session) -> None:
    templates = (await admin.ok("get", f"{INTEGRATIONS}/templates"))["templates"]
    assert [t["id"] for t in templates] == ["customer-refund"]
    # Nothing is stored yet: the preview names what is missing, and shows the decisions all the same.
    first = await admin.ok("post", f"{REFUNDS}/preview", CHOICES)
    assert (first["ready"], found(first)) == (False, {"credential_missing"})
    levels = [f["level"] for f in first["findings"]]
    assert levels == ["problem"] * 4 + ["note"] * (len(levels) - 4)  # what has to be solved comes first
    await store(admin)
    preview = await admin.ok("post", f"{REFUNDS}/preview", CHOICES)
    assert (preview["ready"], found(preview), found(preview, "warning")) == (True, set(), set())
    assert {a["answered_by"] for a in preview["coverage"]} == {"records"}
    needed = {c["name"]: (c["host"], c["reads"], c["stored"], c["hosts"]) for c in preview["credentials"]}
    assert needed == {
        "stripe-read": (STRIPE_HOST, "payment", True, [STRIPE_HOST]),
        "intercom-read": (INTERCOM_HOST, "ticket", True, [INTERCOM_HOST]),
        "finance-read": (FINANCE_HOST, "authorization", True, [FINANCE_HOST]),
        "stripe-refunds": (STRIPE_HOST, None, True, [STRIPE_HOST]),
    }
    assert not any(c["stored"] for c in first["credentials"])
    assert "Write" in next(c["permission"] for c in first["credentials"] if c["reads"] is None)
    decisions = {e["id"]: e["decision"] for e in preview["examples"]}
    assert decisions["in-order"] == "allow"
    assert decisions["unauthorized"] == decisions["high-amount"] == "require_approval"
    assert decisions["unverified"] == "require_approval"
    assert decisions["other-customer"] == decisions["no-payment"] == decisions["revoked"] == "deny"

    payment, ticket = desk.ordinary()
    arguments = {"payment_id": payment, "ticket_id": ticket, "amount": 5_000}
    check = await admin.ok("post", f"{REFUNDS}/check", CHOICES | {"arguments": arguments})
    assert check["decision"] == "allow"
    assert {k: r["result"] for k, r in check["records"].items()} == dict.fromkeys(COMPLETE, "found")
    assert check["records"]["authorization"]["fields"]["open_amount"] == 5_000
    assert desk.sent() == []  # a check refunds nothing

    done = await admin.ok("post", f"{REFUNDS}/apply", CHOICES)
    assert done["tool"]["enabled"] is False
    assert done["policy"]["status"] == "draft"
    refused = await desk.refund(payment, ticket)
    assert (refused.status_code, desk.sent()) == (403, [])  # neither is in force
    await admin.ok("post", f"/v1/admin/policies/{done['policy']['version']}/activate")
    await admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"enabled": True})
    refund = await desk.refund(payment, ticket)
    assert (refund.json()["status"], desk.providers.stripe.refunded(payment)) == ("executed", 5_000)

    [entry] = (await admin.ok("get", INTEGRATIONS))["integrations"]
    assert (entry["tool"], entry["enabled"], entry["workflows"]) == (TOOL, True, ["customer-refund"])
    assert entry["acts_through"]["credential"] == {
        "name": "stripe-refunds", "stored": True, "hosts": [STRIPE_HOST],
    }  # fmt: skip
    sources = {s["kind"]: (s["provider"], s["host"], s["last_24h"]) for s in entry["sources"]}
    assert sources == {
        "payment": ("stripe", STRIPE_HOST, {"found": 1}), "ticket": ("intercom", INTERCOM_HOST, {"found": 1}),
        "authorization": ("authority", FINANCE_HOST, {"found": 1}),
    }  # fmt: skip
    keys = {s["kind"]: s.get("keys") for s in entry["sources"]}
    assert keys == {
        "payment": None, "ticket": None,
        "authorization": [{"kid": SIGNER.key_id, "thumbprint": thumbprint(SIGNER.public())}],
    }  # fmt: skip
    assert entry["outdated"] == []


async def test_a_second_visit_changes_only_what_is_different(desk: Desk, admin: Session) -> None:
    await store(admin)
    first = await admin.ok("post", f"{REFUNDS}/apply", CHOICES)
    again = await admin.ok("post", f"{REFUNDS}/apply", CHOICES | {"base_version": first["policy"]["version"]})
    assert again["policy"] == {"version": first["policy"]["version"], "unchanged": True}
    assert again["tool"]["version"] == 1
    # Another limit is another policy, and the same tool.
    stricter = {"sources": COMPLETE, "settings": SETTINGS | {"person_above": 100}}
    changed = await admin.ok(
        "post", f"{REFUNDS}/apply", stricter | {"base_version": first["policy"]["version"]}
    )
    assert changed["policy"]["version"] == first["policy"]["version"] + 1
    assert changed["tool"]["version"] == 1
    # Records that are read in another way are another tool: approvals for the old one are void.
    quicker = {"sources": COMPLETE | {"payment": PAYMENT | {"timeout_seconds": 2}}, "settings": SETTINGS}
    assert (await admin.ok("post", f"{REFUNDS}/apply", quicker))["tool"]["version"] == 2
    # How old an answer may be is not for a company to say any more: it has to be of now (ADR-0027).
    older = {"sources": COMPLETE | {"payment": PAYMENT | {"max_age_seconds": 30}}, "settings": SETTINGS}
    refused = await admin.post(f"{REFUNDS}/apply", older)
    assert refused.status_code == 422
    assert "max_age_seconds is no setting any more" in refused.text


# ---------------------------------------------------------------------- nothing happens by itself
async def test_a_stand_in_for_a_provider_needs_the_operators_consent_and_the_same_credentials(
    services: Services, admin: Session
) -> None:
    await store(admin)
    payment = COMPLETE["payment"] | {"base_url": "https://stripe.internal/v1-stand-in"}
    choices = CHOICES | {"sources": COMPLETE | {"payment": payment}}
    r = await admin.post(f"{REFUNDS}/preview", choices)
    assert (r.status_code, "consent of the gateway's operator" in r.text) == (422, True)
    services.settings.connector_private_hosts = ["stripe.internal"]
    preview = await admin.ok("post", f"{REFUNDS}/preview", choices)
    acting = next(c for c in preview["credentials"] if c["reads"] is None)
    assert (acting["host"], "Refunds: Write" in acting["permission"]) == ("stripe.internal", True)
    assert (acting["stored"], acting["hosts"]) == (True, [STRIPE_HOST])  # stored, but not for that host
    assert "credential_other_host" in found(preview)


async def test_a_preview_sends_and_changes_nothing(
    desk: Desk, admin: Session, database: Database, tenant: TenantInfo
) -> None:
    await store(admin)
    before = await saved(database, tenant)
    for _ in range(2):
        await admin.ok("post", f"{REFUNDS}/preview", CHOICES)
    assert desk.providers.requests == []
    assert await saved(database, tenant) == before


async def test_a_check_only_reads_and_shows_no_personal_data(desk: Desk, admin: Session) -> None:
    await store(admin)
    payment = desk.paid(customer="ada.example@people.example")
    ticket = desk.ticket(payment)
    records = {"payment": PAYMENT | {"customer": "customer"}, "ticket": COMPLETE["ticket"]}
    arguments = {"payment_id": payment, "ticket_id": ticket, "amount": 100}
    answer = await admin.post(
        f"{REFUNDS}/check", {"sources": records, "settings": SETTINGS, "arguments": arguments}
    )
    assert answer.status_code == 200, answer.text
    assert "ada.example" not in answer.text
    assert [r.method for r in desk.providers.requests] == ["GET", "GET"]
    trail = (await admin.ok("get", "/v1/admin/audit?limit=5"))["entries"]
    [entry] = [e for e in trail if e["action"] == "integration.check"]
    looked_at = entry["details"]["sources"]["payment"]
    assert (looked_at["record"], looked_at["result"]) == (payment, "found")
    assert "ada.example" not in json.dumps(entry)


async def test_a_check_reports_what_is_wrong_with_a_source(desk: Desk, admin: Session) -> None:
    await store(admin)
    payment, ticket = desk.ordinary()
    desk.providers.intercom.fault.status = 503
    body = CHOICES | {"arguments": {"payment_id": payment, "ticket_id": ticket, "amount": 100}}
    answer = await admin.ok("post", f"{REFUNDS}/check", body)
    assert (answer["decision"], [r["code"] for r in answer["reasons"]]) == (
        "require_approval", ["records_unconfirmed", "evidence_missing"]
    )  # fmt: skip
    assert answer["records"]["payment"]["result"] == "found"
    assert answer["records"]["ticket"]["result"] == "unavailable"
    assert "status 503" in answer["records"]["ticket"]["problem"]
    desk.providers.stripe.fault.status = 503  # what is left of a payment, no person can look up here
    answer = await admin.ok("post", f"{REFUNDS}/check", body)
    assert (answer["decision"], [r["code"] for r in answer["reasons"]]) == ("deny", ["facts_unavailable"])
    wrong = await admin.post(
        f"{REFUNDS}/check", CHOICES | {"arguments": {"payment_id": payment, "amount": 1}}
    )
    assert (wrong.status_code, wrong.json()["error"]["code"]) == (422, "invalid_arguments")


async def test_apply_saves_everything_or_nothing(
    desk: Desk, admin: Session, database: Database, tenant: TenantInfo
) -> None:
    before = await saved(database, tenant)
    refused = await admin.post(f"{REFUNDS}/apply", CHOICES)
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "integration_not_ready")
    assert {d["code"] for d in refused.json()["error"]["details"]} == {"credential_missing"}
    await store(admin)
    # The name is taken by a tool that is in use.
    await admin.ok("post", "/v1/admin/tools", tool_def(TOOL))
    taken = await admin.post(f"{REFUNDS}/apply", CHOICES)
    assert {d["code"] for d in taken.json()["error"]["details"]} == {"tool_in_use"}
    assert await saved(database, tenant) == (before[0] + 1, before[1])
    # Switched off, it can be replaced, and stays off.
    await admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"enabled": False})
    done = await admin.ok("post", f"{REFUNDS}/apply", CHOICES)
    assert (done["tool"]["enabled"], done["tool"]["version"]) == (False, 2)
    assert "records" in done["tool"]["facts"]


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"sources": {}, "settings": SETTINGS}, "invalid_integration"),
        ({"sources": {"ticket": COMPLETE["ticket"]}, "settings": SETTINGS}, "invalid_integration"),
        ({"sources": COMPLETE, "settings": {"currency": "dollars", "person_above": 1}}, "invalid_integration"),
        ({"sources": COMPLETE, "settings": SETTINGS | {"tool": "pay-out"}}, "invalid_integration"),
        ({"sources": {"payment": PAYMENT | {"base_url": "https://evil.example"}}, "settings": SETTINGS},
         "invalid_integration"),
        ({"sources": COMPLETE | {"ticket": COMPLETE["ticket"] | {"secret": "stripe-refunds"}},
          "settings": SETTINGS}, "invalid_tool_definition"),
        (CHOICES | {"base_version": 99}, "not_found"),
    ],
)  # fmt: skip
async def test_choices_that_do_not_go_together(admin: Session, body: dict[str, Any], code: str) -> None:
    answer = await admin.post(f"{REFUNDS}/preview", body)
    assert answer.status_code in (404, 422), answer.text
    assert answer.json()["error"]["code"] == code
    unknown = await admin.post(f"{INTEGRATIONS}/customer-credit/preview", CHOICES)
    assert unknown.status_code == 404


# -------------------------------------------------------------------------------- who may do what
async def test_who_may_set_up_what(
    desk: Desk, admin: Session, services: Services, tenant: TenantInfo
) -> None:
    """The one who writes policies cannot use credentials, the one who registers tools cannot write the
    policy, and saving both in one step takes both permissions. Activating is a step of its own."""
    await store(admin)
    payment, ticket = desk.ordinary()
    body = CHOICES | {"arguments": {"payment_id": payment, "ticket_id": ticket, "amount": 1}}
    may = {
        "policy_author": {"preview"}, "agent_manager": {"check"}, "viewer": set(), "approver": set(),
        "security_analyst": set(),
    }  # fmt: skip
    for role, allowed in may.items():
        person = await role_session(admin, services, tenant, role)
        assert (await person.get(INTEGRATIONS)).status_code == 200, role
        for step, what in (("preview", CHOICES), ("check", body), ("apply", CHOICES)):
            answer = await person.post(f"{REFUNDS}/{step}", what)
            assert answer.status_code == (200 if step in allowed else 403), (role, step)
        await person.client.aclose()


async def test_another_tenants_credentials_and_tools_do_not_count(
    desk: Desk, admin: Session, stranger: Session
) -> None:
    await store(admin)
    await admin.ok("post", f"{REFUNDS}/apply", CHOICES)
    preview = await stranger.ok("post", f"{REFUNDS}/preview", CHOICES)
    assert found(preview) == {"credential_missing"}
    assert preview["tool"]["exists"] is False
    assert (await stranger.ok("get", INTEGRATIONS))["integrations"] == []
    body = CHOICES | {"arguments": {"payment_id": "pi_1", "ticket_id": "1", "amount": 1}}
    check = await stranger.ok("post", f"{REFUNDS}/check", body)
    assert {r["result"] for r in check["records"].values()} == {"unavailable"}
    assert desk.providers.requests == []


# ------------------------------------------------------------------- where a credential may be sent
CRM = {
    "provider": "json", "id": "customer_id", "url": "https://crm.example/customers/{id}",
    "auth": {"type": "bearer", "secret": "crm-read"}, "fields": {"id": "id"},
}  # fmt: skip


async def test_a_check_cannot_carry_a_credential_to_a_host_of_ones_choice(
    desk: Desk, admin: Session, services: Services, tenant: TenantInfo
) -> None:
    """Whoever may register tools could otherwise read a stored credential at a server of their own."""
    await store(admin)
    await admin.ok("put", "/v1/admin/connector-secrets/crm-read", {"value": "crm-token-value"})
    manager = await role_session(admin, services, tenant, "agent_manager")
    choices = {"sources": COMPLETE | {"customer": CRM}, "settings": SETTINGS}
    body = choices | {
        "arguments": {"payment_id": "pi_1", "ticket_id": "1", "customer_id": "c-1", "amount": 1}
    }
    refused = await manager.post(f"{REFUNDS}/check", body)
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "credential_unbound")
    assert desk.providers.requests == []
    # Stored for another host, it goes to neither.
    elsewhere = {"value": "crm-token-value", "hosts": ["crm.corp.example"]}
    await admin.ok("put", "/v1/admin/connector-secrets/crm-read", elsewhere)
    answer = await manager.ok("post", f"{REFUNDS}/check", body)
    assert answer["records"]["customer"]["result"] == "unavailable"
    assert "not meant for this host" in answer["records"]["customer"]["problem"]
    assert {r.headers["host"] for r in desk.providers.requests} <= {STRIPE_HOST, INTERCOM_HOST, FINANCE_HOST}
    await manager.client.aclose()


async def test_a_tool_cannot_carry_a_credential_to_another_host(desk: Desk, admin: Session) -> None:
    """Somebody changes the address of a tool. The credential stays at home, and the call did not run."""
    await admin.ok(
        "put", "/v1/admin/connector-secrets/api", {"value": "the-credential", "hosts": ["a.example"]}
    )
    connector = {"type": "http", "method": "POST", "url": "https://b.example/x",
                 "auth": {"type": "bearer", "secret": "api"}}  # fmt: skip
    tool = tool_def("payments.move", connector=connector, side_effect="write", input_schema={
        "type": "object", "properties": {}, "additionalProperties": False})  # fmt: skip
    await admin.ok("post", "/v1/admin/tools", tool)
    await publish_policy(admin, ROLES | {"settings": {"unvalidated_write_action": "allow"}})
    refused = await call(desk.client, desk.agent, "payments.move", {}, idempotency_key="move-1")
    assert (refused.json()["status"], refused.json()["error"]["code"]) == ("failed", "credential_refused")
    assert desk.providers.requests == []
    await admin.ok("patch", "/v1/admin/tools/payments.move",
                   {"connector": connector | {"url": "https://a.example/x"}})  # fmt: skip
    await call(desk.client, desk.agent, "payments.move", {}, idempotency_key="move-2")
    assert len(desk.providers.requests) == 1


async def test_the_hosts_of_a_credential_change_only_with_its_value(admin: Session) -> None:
    path = "/v1/admin/connector-secrets/api"
    assert (await admin.ok("put", path, {"value": "first-value"}))["hosts"] == []
    assert (await admin.ok("put", path, {"value": "second-value", "hosts": ["a.example"]}))["hosts"] == [
        "a.example"
    ]
    assert (await admin.ok("put", path, {"value": "third-value"}))["hosts"] == ["a.example"]  # a rotation
    [listed] = (await admin.ok("get", "/v1/admin/connector-secrets"))["secrets"]
    assert listed["hosts"] == ["a.example"]
    assert (await admin.put(path, {"hosts": ["b.example"]})).status_code == 422
    for wrong in ("https://a.example", "a.example:8443", "*.example", "A.example", ""):
        assert (await admin.put(path, {"value": "fourth-value", "hosts": [wrong]})).status_code == 422, wrong
    assert (await admin.ok("put", path, {"value": "fifth-value", "hosts": []}))["hosts"] == []


async def test_a_key_that_can_do_everything_makes_no_refund(desk: Desk, admin: Session) -> None:
    """Rotated in after the set-up: the gateway looks at the key each time it would use it."""
    await store(admin)
    done = await admin.ok("post", f"{REFUNDS}/apply", CHOICES)
    await admin.ok("post", f"/v1/admin/policies/{done['policy']['version']}/activate")
    await admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"enabled": True})
    everything = {"value": "sk_test_synthetic-everything"}
    await admin.ok("put", "/v1/admin/connector-secrets/stripe-refunds", everything)
    payment, ticket = desk.ordinary()
    r = await desk.refund(payment, ticket)
    assert (r.json()["status"], r.json()["error"]["code"]) == ("failed", "credential_refused")
    assert (desk.sent(), codes(r)) == ([], [])
    desk.clock.advance(minutes=1)
    await admin.ok("put", "/v1/admin/connector-secrets/stripe-refunds", {"value": REFUND_KEY})
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed"  # it did not count as made
