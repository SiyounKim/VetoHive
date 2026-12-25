"""A company whose payments and support tickets are with other companies (stand-ins, synthetic records),
behind the real gateway: the refund template of ``honeybee.integrations`` as an administrator applies it."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from honeybee.clock import FixedClock
from honeybee.integrations.refunds import RefundSettings, in_policy, tool_definition
from honeybee.records import parse_sources
from honeybee_demo.providers import READ_KEY, READ_TOKEN, REFUND_KEY, STRIPE_HOST, Providers, host_of
from tests.integration.conftest import AgentInfo, Session, call, create_agent, publish_policy

TOOL = "payments.refund"
APPROVER, CLERK = "991268011", "991268013"
PAYMENT = {"provider": "stripe", "id": "payment_id", "secret": "stripe-read", "objects": "payment_intent",
           "mode": "test"}  # fmt: skip
TICKET: dict[str, Any] = {
    "provider": "intercom",
    "id": "ticket_id",
    "secret": "intercom-read",
    "request": {"attribute": "Request type", "refund": ["Refund"]},
    "payment": "Payment ID",
}
APPROVALS: dict[str, Any] = {
    "approval": {
        "attribute": "Refund approval",
        "approved": ["Approved"],
        "rejected": ["Rejected"],
        "approvers": [APPROVER],
        "amount": "Refund amount",
        "currency": "usd",
        "decimals": 2,
        "not_before": "Not before",
    }
}
COMPLETE = {"payment": PAYMENT, "ticket": TICKET | APPROVALS}
SECRETS = {"stripe-read": READ_KEY, "stripe-refunds": REFUND_KEY, "intercom-read": READ_TOKEN}
SETTINGS = {"currency": "usd", "person_above": 20_000,
            "execution": {"provider": "stripe", "secret": "stripe-refunds"}}  # fmt: skip
ROLES = {"agent_roles": {"finance": {"capabilities": [{"tools": ["payments.*"]}]}}}


def template(
    records: dict[str, Any] | None = None, policy: dict[str, Any] | None = None, **settings: Any
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The tool and the policy that the template makes of these sources."""
    records = COMPLETE if records is None else records
    chosen, sources = RefundSettings.model_validate(SETTINGS | settings), parse_sources(records, frozenset())
    return tool_definition(chosen, sources, records), in_policy(ROLES | (policy or {}), chosen, sources)


@dataclass
class Desk:
    client: httpx.AsyncClient
    admin: Session
    agent: AgentInfo
    providers: Providers
    clock: FixedClock
    keys: int = field(default=0)

    # What customers and staff put on record, at the providers. No agent can.
    def paid(self, customer: str = "cus_ada", amount: int = 5_000, **more: Any) -> str:
        return self.providers.stripe.pay(customer, amount, **more)

    def ticket(self, payment: str, customer: str = "cus_ada", **attributes: Any) -> str:
        asked = {"Request type": "Refund", "Payment ID": payment} | attributes
        return self.providers.intercom.file(customer, asked)

    def approve(self, ticket: str, amount: float = 50.0, *, by: str = APPROVER, **attributes: Any) -> None:
        support = self.providers.intercom
        for name, value in {"Refund amount": amount, **attributes}.items():
            support.set(ticket, name, value, by=by)
        support.set(ticket, "Refund approval", "Approved", by=by)

    def ordinary(self, amount: int = 5_000) -> tuple[str, str]:
        """A payment that the customer wants back, and that an approver agreed to give back."""
        payment = self.paid(amount=amount)
        ticket = self.ticket(payment)
        self.approve(ticket, amount / 100)
        return payment, ticket

    async def refund(self, payment: str, ticket: str, amount: Any = 5_000, **kw: Any) -> httpx.Response:
        self.keys += 1
        kw.setdefault("idempotency_key", f"refund-{self.agent.slug}-{self.keys}")
        args = {"payment_id": payment, "ticket_id": ticket, "amount": amount} | kw.pop("more", {})
        return await call(self.client, self.agent, kw.pop("tool", TOOL), args, **kw)

    def sent(self, method: str = "POST") -> list[httpx.Request]:
        """The refunds that the gateway asked the payment provider for."""
        return [r for r in self.providers.requests if r.method == method and host_of(r) == STRIPE_HOST]

    async def agree(self, person: Session, response: httpx.Response) -> str:
        """Somebody approves what the gateway holds. Returns the approval that the agent then presents."""
        approval = str(response.json()["approval"]["id"])
        await person.ok("post", f"/v1/admin/approvals/{approval}/decision", {"approve": True, "note": "ok"})
        return approval

    async def record_of(self, response: httpx.Response) -> dict[str, Any]:
        """What the console shows about a call."""
        found: dict[str, Any] = await self.admin.ok(
            "get", f"/v1/admin/tool-calls/{response.json()['tool_call_id']}"
        )
        return found


async def open_desk(
    client: httpx.AsyncClient,
    admin: Session,
    providers: Providers,
    clock: FixedClock,
    records: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    secrets: dict[str, str] | None = None,
    **settings: Any,
) -> Desk:
    for name, value in (SECRETS if secrets is None else secrets).items():
        await admin.ok("put", f"/v1/admin/connector-secrets/{name}", {"value": value})
    tool, document = template(records, policy, **settings)
    await admin.ok("post", "/v1/admin/tools", tool)
    await publish_policy(admin, document)
    return Desk(client, admin, await create_agent(admin, ["finance"]), providers, clock)
