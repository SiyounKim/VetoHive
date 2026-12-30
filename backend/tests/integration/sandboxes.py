"""The two providers, as ``test_sandboxes.py`` sees them: the stand-ins of ``honeybee_demo.providers``, and the
providers' own test environments when somebody has given credentials for them (docs/integrations.md).

**No live account can be reached with this.** Nothing is sent but to the one host, and only with a credential
that is meant for it. A key for Stripe's live mode is refused before that, and an answer about live data ends the
test. Intercom's tokens do not say what they open. So whoever runs this names the workspace, and it has to
give the same name itself before anything is written there. The token that only reads may not ask for that name.
It reads the tickets that the other one has made, and nothing else.
"""

from __future__ import annotations

import os
import re
import uuid
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from honeybee_demo.providers import (
    INTERCOM_HOST,
    INTERCOM_VERSION,
    READ_KEY,
    READ_TOKEN,
    REFUND_KEY,
    STRIPE_HOST,
    STRIPE_VERSION,
    Providers,
    host_of,
)

Handler = Callable[[httpx.Request], Awaitable[httpx.Response]]
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
STRIPE = {
    "read": "HONEYBEE_SANDBOX_STRIPE_READ_KEY",  # what the gateway reads payments with
    "refund": "HONEYBEE_SANDBOX_STRIPE_REFUND_KEY",  # what it makes refunds with
    "set_up": "HONEYBEE_SANDBOX_STRIPE_SETUP_KEY",  # makes the payments that the tests need
}
INTERCOM = {
    "read": "HONEYBEE_SANDBOX_INTERCOM_READ_TOKEN",
    "write": "HONEYBEE_SANDBOX_INTERCOM_WRITE_TOKEN",  # makes the tickets that the tests need
    "workspace": "HONEYBEE_SANDBOX_INTERCOM_WORKSPACE",  # the id of the test workspace, as in its URLs
    "ticket_type": "HONEYBEE_SANDBOX_INTERCOM_TICKET_TYPE",  # with the attributes below
}
WISH, PAYMENT_ID = "Request type", "Payment ID"  # a list with the item "Refund", and a text


class NotASandboxError(Exception):
    """This could be somebody's real data. Nothing was sent, or nothing more is."""


def given(names: Mapping[str, str], environ: Mapping[str, str] = os.environ) -> dict[str, str] | None:
    """The credentials of a sandbox, None when there are none. Half of them are a mistake, not a reason to skip."""
    found = {what: environ.get(name, "").strip() for what, name in names.items()}
    if not any(found.values()):
        return None
    if missing := [names[what] for what, value in found.items() if not value]:
        raise NotASandboxError(f"not set: {', '.join(missing)}")
    return found


class Network:
    """The way to one provider's test environment, and to nothing else."""

    def __init__(
        self, host: str, keys: set[str], look: Callable[[Any], None], client: httpx.AsyncClient | None = None
    ) -> None:
        self.host, self._keys, self._look = host, keys, look
        self.client = client or httpx.AsyncClient(timeout=30)

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        """For ``httpx.MockTransport``. The gateway puts the address that it has checked in the URL, and the
        name of the host in the header."""
        if host_of(request) != self.host or request.headers.get("authorization") not in {
            f"Bearer {key}" for key in self._keys
        }:
            raise NotASandboxError("a request to another host, or with another credential, was not sent")
        kept = ("authorization", "accept", "cache-control", "content-type", "idempotency-key",
                "stripe-version", "intercom-version")  # fmt: skip
        answer = await self.client.request(
            request.method,
            request.url.copy_with(scheme="https", host=self.host, port=None),
            headers={name: request.headers[name] for name in kept if name in request.headers},
            content=request.content,
        )
        try:
            said = answer.json()
        except ValueError:
            said = None
        self._look(said)
        gone = ("content-encoding", "content-length", "transfer-encoding")
        headers = [(n, v) for n, v in answer.headers.multi_items() if n.lower() not in gone]
        return httpx.Response(answer.status_code, headers=headers, content=answer.content)


def no_live_payment(said: Any) -> None:
    """Every object of Stripe says which mode it belongs to."""
    if isinstance(said, dict):
        if said.get("livemode") is True:
            raise NotASandboxError("an answer about live data")
        for value in said.values():
            no_live_payment(value)
    elif isinstance(said, list):
        for value in said:
            no_live_payment(value)


# ------------------------------------------------------------------------------------ payments
@dataclass(frozen=True)
class Paid:
    intent: str
    charge: str
    customer: str


@dataclass
class Payments(ABC):
    """Where payments are, and what customers and staff do there."""

    read_key: str = READ_KEY
    refund_key: str = REFUND_KEY

    @abstractmethod
    async def http(self, request: httpx.Request) -> httpx.Response: ...

    @abstractmethod
    async def pay(self, amount: int, *, captured: bool = True) -> Paid: ...

    @abstractmethod
    async def refund(self, payment: Paid, amount: int) -> None:
        """As somebody does in the provider's own dashboard."""

    @abstractmethod
    async def refunded(self, payment: Paid) -> int:
        """What has been paid back, by the provider's own list of refunds."""

    async def close(self) -> None:
        return None


@dataclass
class StandInPayments(Payments):
    providers: Providers = field(default_factory=lambda: Providers(lambda: datetime.now(UTC).timestamp()))

    async def http(self, request: httpx.Request) -> httpx.Response:
        return self.providers(request)

    async def pay(self, amount: int, *, captured: bool = True) -> Paid:
        customer = f"cus_{uuid.uuid4().hex[:14]}"
        intent = self.providers.stripe.pay(customer, amount, captured=captured)
        return Paid(intent, self.providers.stripe.charge_of(intent)["id"], customer)

    async def refund(self, payment: Paid, amount: int) -> None:
        self.providers.stripe.refund(payment.intent, amount)

    async def refunded(self, payment: Paid) -> int:
        return self.providers.stripe.refunded(payment.intent)


class SandboxPayments(Payments):
    """Stripe's test mode. Its test card and a made-up customer pay."""

    def __init__(self, keys: Mapping[str, str], client: httpx.AsyncClient | None = None) -> None:
        for what in ("read", "refund"):  # restricted ones, as in a deployment
            if not re.fullmatch(r"rk_test_[A-Za-z0-9_]+", keys[what]):
                raise NotASandboxError(
                    f"{STRIPE[what]} has to be a restricted key of the test mode (rk_test_...)"
                )
        if not re.fullmatch(r"(sk|rk)_test_[A-Za-z0-9_]+", keys["set_up"]):
            raise NotASandboxError(f"{STRIPE['set_up']} has to be a key of the test mode")
        super().__init__(keys["read"], keys["refund"])
        self._set_up = keys["set_up"]
        self._network = Network(STRIPE_HOST, set(keys.values()), no_live_payment, client)

    async def http(self, request: httpx.Request) -> httpx.Response:
        return await self._network(request)

    async def close(self) -> None:
        await self._network.client.aclose()

    async def _ask(self, method: str, path: str, form: dict[str, str] | None = None) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self._set_up}", "Stripe-Version": STRIPE_VERSION}
        answer = await self._network(
            httpx.Request(method, f"https://{STRIPE_HOST}{path}", headers=headers, data=form or None)
        )
        assert answer.status_code == 200, answer.text
        found: dict[str, Any] = answer.json()
        return found

    async def pay(self, amount: int, *, captured: bool = True) -> Paid:
        customer = await self._ask("POST", "/v1/customers", {"description": "synthetic (Honeybee's tests)"})
        made = await self._ask("POST", "/v1/payment_intents", {
            "amount": str(amount), "currency": "usd", "customer": customer["id"], "confirm": "true",
            "payment_method": "pm_card_visa", "automatic_payment_methods[enabled]": "true",
            "automatic_payment_methods[allow_redirects]": "never",
            "capture_method": "automatic" if captured else "manual",
        })  # fmt: skip
        return Paid(made["id"], made["latest_charge"], customer["id"])

    async def refund(self, payment: Paid, amount: int) -> None:
        await self._ask("POST", "/v1/refunds", {"payment_intent": payment.intent, "amount": str(amount)})

    async def refunded(self, payment: Paid) -> int:
        listed = await self._ask("GET", f"/v1/refunds?limit=100&payment_intent={payment.intent}")
        return sum(r["amount"] for r in listed["data"] if r["status"] not in ("failed", "canceled"))


# ------------------------------------------------------------------------------------- tickets
@dataclass
class Tickets(ABC):
    """Where support tickets are, and what customers and staff do there."""

    read_token: str = READ_TOKEN

    @abstractmethod
    async def http(self, request: httpx.Request) -> httpx.Response: ...

    @abstractmethod
    async def file(self, customer: str, attributes: Mapping[str, str]) -> str: ...

    @abstractmethod
    async def change(self, ticket: str, attributes: Mapping[str, str]) -> None:
        """As a program does with a token that may write, in the name of the teammate it belongs to."""

    @abstractmethod
    async def close_ticket(self, ticket: str) -> None: ...

    async def close(self) -> None:
        return None


@dataclass
class StandInTickets(Tickets):
    providers: Providers = field(default_factory=lambda: Providers(lambda: datetime.now(UTC).timestamp()))

    async def http(self, request: httpx.Request) -> httpx.Response:
        return self.providers(request)

    async def file(self, customer: str, attributes: Mapping[str, str]) -> str:
        return self.providers.intercom.file(customer, attributes)

    async def change(self, ticket: str, attributes: Mapping[str, str]) -> None:
        for name, value in attributes.items():
            self.providers.intercom.set(ticket, name, value, by="991268011")

    async def close_ticket(self, ticket: str) -> None:
        self.providers.intercom.move(ticket, "resolved", by="991268011")


class SandboxTickets(Tickets):
    """A test workspace of Intercom. Use :meth:`open`: it asks the workspace for its name first."""

    def __init__(self, given: Mapping[str, str], client: httpx.AsyncClient | None = None) -> None:
        super().__init__(given["read"])
        self._write, self._type, self._workspace = given["write"], given["ticket_type"], given["workspace"]
        self._network = Network(INTERCOM_HOST, {given["read"], given["write"]}, lambda said: None, client)
        self._teammate = ""

    async def open(self) -> SandboxTickets:
        me = await self._ask("GET", "/me")
        if (me.get("app") or {}).get("id_code") != self._workspace:
            raise NotASandboxError(f"this is not the workspace that {INTERCOM['workspace']} names")
        self._teammate = str(me["id"])
        return self

    async def http(self, request: httpx.Request) -> httpx.Response:
        if not self._teammate:
            raise NotASandboxError("nobody has looked which workspace this is")
        return await self._network(request)

    async def close(self) -> None:
        await self._network.client.aclose()

    async def _ask(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self._write}", "Intercom-Version": INTERCOM_VERSION}
        answer = await self._network(
            httpx.Request(method, f"https://{INTERCOM_HOST}{path}", headers=headers, json=body)
            if body is not None
            else httpx.Request(method, f"https://{INTERCOM_HOST}{path}", headers=headers)
        )
        assert answer.status_code == 200, answer.text
        found: dict[str, Any] = answer.json()
        return found

    async def file(self, customer: str, attributes: Mapping[str, str]) -> str:
        contact = await self._ask("POST", "/contacts", {"role": "user", "external_id": customer})
        ticket = await self._ask("POST", "/tickets", {
            "ticket_type_id": self._type, "contacts": [{"id": contact["id"]}],
            "ticket_attributes": dict(attributes), "skip_notifications": True,
        })  # fmt: skip
        return str(ticket["id"])

    async def change(self, ticket: str, attributes: Mapping[str, str]) -> None:
        given = {"ticket_attributes": dict(attributes), "admin_id": int(self._teammate)}
        await self._ask("PUT", f"/tickets/{ticket}", given | {"skip_notifications": True})

    async def close_ticket(self, ticket: str) -> None:
        given = {"open": False, "admin_id": int(self._teammate), "skip_notifications": True}
        await self._ask("PUT", f"/tickets/{ticket}", given)
