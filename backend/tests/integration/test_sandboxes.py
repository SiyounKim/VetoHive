"""What Honeybee assumes about Stripe and Intercom, and whether they are as assumed.

Every test here is there twice. Against the stand-ins of ``honeybee_demo.providers`` it always runs, and shows
that it asks what it means to ask. Against the provider's own test environment it runs when somebody has given
credentials for that (docs/integrations.md, "Asking the providers' own test environments"), and shows whether
the real service does the same. Without them it is skipped, and then **nothing here says anything about the
real services**. It costs nothing there: no money moves in either.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from honeybee.clock import SystemClock
from honeybee.gateway.connectors import Answer, ConnectorRegistry, ExecutionContext
from honeybee.gateway.lookups import Lookup, ask
from honeybee.gateway.service import GatewayService
from honeybee.records import parse_sources
from honeybee.services import Services
from honeybee_demo.providers import INTERCOM_HOST, STRIPE_HOST, Providers, host_of
from tests.authority import FINANCE as SIGNER
from tests.integration.conftest import Session, codes
from tests.integration.refund_desk import COMPLETE, PAYMENT, SECRETS, TICKET, open_desk, template
from tests.integration.sandboxes import (
    INTERCOM,
    PAYMENT_ID,
    STRIPE,
    WISH,
    Handler,
    NotASandboxError,
    Paid,
    Payments,
    SandboxPayments,
    SandboxTickets,
    StandInPayments,
    StandInTickets,
    Tickets,
    given,
)
from tests.unit.records.samples import OFFICIAL

HERE_AND_THERE = pytest.mark.parametrize("where", ["stand-in", "sandbox"], indirect=True)
KEYS = {"read": "rk_test_1", "refund": "rk_test_2", "set_up": "sk_test_3"}
SPACE = {"read": "reads", "write": "writes", "workspace": "abc123", "ticket_type": "7"}


@pytest.fixture
def where(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
async def payments(where: str) -> AsyncIterator[Payments]:
    keys = given(STRIPE) if where == "sandbox" else {}
    if keys is None:
        pytest.skip("no credentials for Stripe's test mode")
    target = SandboxPayments(keys) if keys else StandInPayments()
    yield target
    await target.close()


@pytest.fixture
async def tickets(where: str) -> AsyncIterator[Tickets]:
    keys = given(INTERCOM) if where == "sandbox" else {}
    if keys is None:
        pytest.skip("no credentials for a test workspace of Intercom")
    target = await SandboxTickets(keys).open() if keys else StandInTickets()
    yield target
    await target.close()


async def public_address(host: str) -> list[str]:
    return ["93.184.216.34"]  # nothing is ever sent to it: what the gateway sends goes to a handler


def gateway(handler: Handler) -> ConnectorRegistry:
    """The gateway's own way to other systems, as far as the network."""
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return ConnectorRegistry(http_client=http, resolver=public_address)


async def look(
    target: Payments | Tickets, record_id: str, earlier: Lookup | None = None, **settings: Any
) -> Lookup:
    """The gateway asks for a record, with the credential that can only read."""
    if isinstance(target, Payments):
        records, host, key = {"payment": PAYMENT | settings}, STRIPE_HOST, target.read_key
    else:
        records, host, key = {"ticket": TICKET | settings}, INTERCOM_HOST, target.read_token
    [configured] = parse_sources(records, frozenset()).values()

    async def secret(name: str, to: str) -> str:
        assert to == host
        return key

    args = {configured.source.id: record_id}
    connectors = gateway(target.http)
    try:
        return await ask(configured, args, connectors, secret, datetime.now(UTC), earlier)
    finally:
        await connectors.aclose()


def said(found: Lookup) -> Mapping[str, Any]:
    assert found.record is not None, found.problem
    return found.record.values


# ----------------------------------------------------------------------------- payments: reading
@HERE_AND_THERE
@pytest.mark.parametrize("objects", ["payment_intent", "charge"])
async def test_a_payment_is_read_with_a_key_that_can_only_read(payments: Payments, objects: str) -> None:
    paid = await payments.pay(5_000)
    name = paid.intent if objects == "payment_intent" else paid.charge
    found = await look(payments, name, objects=objects)
    values = said(found)
    assert (values["status"], values["currency"], values["customer"]) == ("paid", "usd", paid.customer)
    assert (values["captured_amount"], values["refunded_amount"], values["remaining_amount"]) == (
        5_000,
        0,
        5_000,
    )
    assert (values["disputed"], values["live"], values["id"]) == (False, False, name)
    assert found.record is not None and (found.record.refunds, found.record.one_name) == ((), paid.intent)


@HERE_AND_THERE
async def test_every_answer_about_a_payment_shows_that_it_is_new(payments: Payments) -> None:
    """Without a number of its own on each answer, a person would decide on every refund (ADR-0027)."""
    paid = await payments.pay(5_000)
    earlier, numbers = None, []
    for name in [paid.intent] * 5 + [f"pi_{uuid.uuid4().hex[:24]}"]:
        found = await look(payments, name, earlier)
        assert found.problem is None and found.shown_by == "number"
        numbers.append(found.number)
        earlier = found
    assert None not in numbers and len(set(numbers)) == 6


@HERE_AND_THERE
async def test_a_refund_shows_as_soon_as_somebody_asks(payments: Payments) -> None:
    """The second look, right before the money leaves, is worth as much as this."""
    paid = await payments.pay(5_000)
    for back in (500, 1_500, 2_250):
        await payments.refund(paid, back - said(await look(payments, paid.intent))["refunded_amount"])
        found = await look(payments, paid.intent)
        assert (said(found)["refunded_amount"], said(found)["remaining_amount"]) == (back, 5_000 - back)
        assert found.record is not None and found.record.refunds is not None and found.record.notes == ()


@HERE_AND_THERE
async def test_money_that_is_only_reserved_was_not_paid(payments: Payments) -> None:
    paid = await payments.pay(5_000, captured=False)
    values = said(await look(payments, paid.intent))
    assert (values["status"], values["captured_amount"]) == ("authorized", 0)


@HERE_AND_THERE
async def test_a_payment_that_nobody_made_is_not_there(payments: Payments) -> None:
    found = await look(payments, f"pi_{uuid.uuid4().hex[:24]}")
    assert found.result == "not_found" and found.problem is None


# ----------------------------------------------------------------------------- payments: refunding
class Desk:
    """The tool that the template makes, and its requests as the gateway sends them."""

    def __init__(self, payments: Payments) -> None:
        self.payments, self.connectors = payments, gateway(payments.http)
        self.connector = template({"payment": PAYMENT, "ticket": TICKET})[0]["connector"]

    def call(self, key: str | None = None, decided_at: int | None = None) -> ExecutionContext:
        return ExecutionContext(
            tenant_id=uuid.uuid4(), agent_id=uuid.uuid4(), tool_call_id=uuid.uuid4(), tool_name="refund",
            user_subject=None, idempotency_key=key, decided_at=decided_at,
        )  # fmt: skip

    async def refund(self, paid: Paid, amount: int, ctx: ExecutionContext, key: str | None = None) -> Answer:
        async def secret(name: str, host: str) -> str:
            assert host == STRIPE_HOST
            return key or self.payments.refund_key

        args = {"payment_id": paid.intent, "ticket_id": "7001", "amount": amount}
        return await self.connectors.execute(self.connector, args, ctx, secret)

    async def became(self, ctx: ExecutionContext) -> bool | None:
        async def secret(name: str, host: str) -> str:
            return self.payments.refund_key

        return await self.connectors.look_up(self.connector, ctx, secret)


@pytest.fixture
async def desk(payments: Payments) -> AsyncIterator[Desk]:
    desk = Desk(payments)
    yield desk
    await desk.connectors.aclose()


@HERE_AND_THERE
async def test_the_key_that_reads_cannot_refund(payments: Payments, desk: Desk) -> None:
    paid = await payments.pay(5_000)
    answer = await desk.refund(paid, 1_000, desk.call(uuid.uuid4().hex), payments.read_key)
    assert answer.refused_authorization and await payments.refunded(paid) == 0


@HERE_AND_THERE
async def test_one_idempotency_key_is_one_refund(payments: Payments, desk: Desk) -> None:
    paid, call = await payments.pay(5_000), desk.call(uuid.uuid4().hex)
    first, again = [await desk.refund(paid, 1_000, call) for _ in range(2)]
    assert (first.status, again.status, first.payload["id"]) == (200, 200, again.payload["id"])
    # The same key with something else is a mistake, and the provider says so.
    assert (await desk.refund(paid, 2_000, call)).status == 400
    assert await payments.refunded(paid) == 1_000


@HERE_AND_THERE
async def test_the_provider_itself_refunds_no_more_than_is_left(payments: Payments, desk: Desk) -> None:
    """What stays of the last moment (RR-42) ends at this."""
    paid = await payments.pay(5_000)
    assert (await desk.refund(paid, 4_000, desk.call(uuid.uuid4().hex))).status == 200
    assert (await desk.refund(paid, 2_000, desk.call(uuid.uuid4().hex))).status == 400
    assert await payments.refunded(paid) == 4_000


@HERE_AND_THERE
async def test_a_refund_whose_answer_was_lost_is_found_again(payments: Payments, desk: Desk) -> None:
    paid, before = await payments.pay(5_000), int(datetime.now(UTC).timestamp()) - 60
    made, never = desk.call(uuid.uuid4().hex, before), desk.call(uuid.uuid4().hex, before)
    assert (await desk.refund(paid, 1_000, made)).status == 200
    assert await desk.became(made) is True
    assert await desk.became(never) is None  # not in the list does not mean not made


# -------------------------------------------------------------------------------------- tickets
@HERE_AND_THERE
async def test_a_ticket_is_read_with_a_token_that_can_only_read(tickets: Tickets) -> None:
    customer = f"synthetic-{uuid.uuid4().hex[:12]}"
    ticket = await tickets.file(customer, {WISH: "Refund", PAYMENT_ID: "pi_synthetic1"})
    values = said(await look(tickets, ticket))
    assert {k: values.get(k) for k in ("status", "customer", "request", "payment", "id")} == {
        "status": "open", "customer": customer, "request": "refund", "payment": "pi_synthetic1", "id": ticket,
    }  # fmt: skip


@HERE_AND_THERE
async def test_every_answer_about_a_ticket_shows_that_it_is_new(tickets: Tickets) -> None:
    ticket = await tickets.file(f"synthetic-{uuid.uuid4().hex[:12]}", {WISH: "Refund"})
    earlier, numbers = None, []
    for name in [ticket] * 5 + ["9" * 18]:
        found = await look(tickets, name, earlier)
        assert found.problem is None and found.shown_by == "number"
        numbers.append(found.number)
        earlier = found
    assert None not in numbers and len(set(numbers)) == 6
    assert found.result == "not_found"


@HERE_AND_THERE
async def test_what_somebody_changes_on_a_ticket_shows_as_soon_as_somebody_asks(tickets: Tickets) -> None:
    ticket = await tickets.file(
        f"synthetic-{uuid.uuid4().hex[:12]}", {WISH: "Refund", PAYMENT_ID: "pi_synthetic1"}
    )
    await tickets.change(ticket, {PAYMENT_ID: "pi_synthetic2"})
    found = await look(tickets, ticket)
    # Either the new value counts, or the history shows that a program has set it. Never the old one.
    assert said(found).get("payment") == "pi_synthetic2" or (found.record is not None and found.record.notes)
    assert (await look(tickets, ticket, bots_may_file=True)).record.values["payment"] == "pi_synthetic2"  # type: ignore[union-attr]
    await tickets.close_ticket(ticket)
    assert said(await look(tickets, ticket))["status"] == "closed"


@HERE_AND_THERE
async def test_the_token_that_reads_cannot_write(tickets: Tickets) -> None:
    ticket = await tickets.file(
        f"synthetic-{uuid.uuid4().hex[:12]}", {WISH: "Refund", PAYMENT_ID: "pi_synthetic1"}
    )
    assert said(await look(tickets, ticket))["id"] == ticket  # so it is the same workspace
    request = httpx.Request(
        "PUT", f"https://{INTERCOM_HOST}/tickets/{ticket}", json={"ticket_attributes": {PAYMENT_ID: "pi_other"}},
        headers={"Authorization": f"Bearer {tickets.read_token}", "Intercom-Version": "2.19"},
    )  # fmt: skip
    assert (await tickets.http(request)).status_code in (401, 403)
    assert said(await look(tickets, ticket))["payment"] == "pi_synthetic1"


# -------------------------------------------------------------------- the whole way, with a real payment
class TestThroughTheGateway:
    """The payment is at the provider. The ticket and finance's word are with stand-ins, in both cases."""

    pytestmark = pytest.mark.db

    @pytest.fixture
    def clock(self) -> SystemClock:
        return SystemClock()  # the provider's clock is a real one

    @pytest.fixture
    def others(self) -> Providers:
        return Providers(lambda: datetime.now(UTC).timestamp(), signer=SIGNER)

    @pytest.fixture
    def resource(self, payments: Payments, others: Providers) -> Handler:
        async def by_host(request: httpx.Request) -> httpx.Response:
            if host_of(request) != STRIPE_HOST:
                return others(request)
            others.requests.append(request)
            return await payments.http(request)

        return by_host

    @HERE_AND_THERE
    async def test_a_refund_is_made_once_and_not_after_somebody_else_made_one(
        self, client: httpx.AsyncClient, admin: Session, services: Services, payments: Payments,
        others: Providers, clock: SystemClock, monkeypatch: pytest.MonkeyPatch,
    ) -> None:  # fmt: skip
        services.detection.detectors.clear()
        services.detection.async_detectors.clear()
        keys = SECRETS | {"stripe-read": payments.read_key, "stripe-refunds": payments.refund_key}
        desk = await open_desk(client, admin, others, clock, COMPLETE, secrets=keys)  # type: ignore[arg-type]
        paid = await payments.pay(5_000)
        ticket = desk.ticket(paid.intent, paid.customer)
        desk.authorize(paid.intent, 5_000, paid.customer)

        for _ in range(2):  # the agent asks again with the same key
            r = await desk.refund(paid.intent, ticket, 5_000, idempotency_key="the-same-key")
            assert (r.status_code, r.json()["status"]) == (200, "executed"), r.text
        assert await payments.refunded(paid) == 5_000 and len(desk.sent()) == 1

        # Between the decision and the refund, a colleague refunds a part of another payment.
        other = await payments.pay(5_000)
        ticket = desk.ticket(other.intent, other.customer)
        desk.authorize(other.intent, 5_000, other.customer)
        confirm = GatewayService._confirm

        async def a_moment_later(*args: Any, **more: Any) -> Any:
            await payments.refund(other, 1_000)
            return await confirm(*args, **more)

        monkeypatch.setattr(GatewayService, "_confirm", a_moment_later)
        r = await desk.refund(other.intent, ticket, 5_000)
        assert (r.status_code, r.json()["error"]["code"]) == (409, "records_changed"), codes(r)
        assert await payments.refunded(other) == 1_000 and len(desk.sent()) == 1


# ---------------------------------------------------------------- nothing live is reached with any of this
@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("read", "rk_live_1"),
        ("refund", "sk_test_1"),  # a key that can do everything is none that a deployment should have
        ("refund", "rk_live_1"),
        ("set_up", "sk_live_1"),
        ("set_up", "whatever"),
    ],
)
def test_a_key_that_is_not_for_the_test_mode_is_not_used(name: str, key: str) -> None:
    with pytest.raises(NotASandboxError):
        SandboxPayments(KEYS | {name: key})


def test_half_of_the_credentials_are_a_mistake() -> None:
    assert given(STRIPE, {}) is None
    with pytest.raises(NotASandboxError, match="HONEYBEE_SANDBOX_STRIPE_SETUP_KEY"):
        given(STRIPE, {STRIPE["read"]: "rk_test_1", STRIPE["refund"]: "rk_test_2"})


async def test_an_answer_about_live_data_ends_the_test() -> None:
    asked: list[httpx.Request] = []

    def live(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        return httpx.Response(200, json={"object": "list", "data": [{"id": "re_1", "livemode": True}]})

    target = SandboxPayments(KEYS, httpx.AsyncClient(transport=httpx.MockTransport(live)))
    with pytest.raises(NotASandboxError, match="live data"):
        await target.pay(5_000)
    assert len(asked) == 1
    for headers in ({"Authorization": "Bearer rk_test_other"}, {}):
        with pytest.raises(NotASandboxError, match="was not sent"):
            await target.http(httpx.Request("GET", f"https://{STRIPE_HOST}/v1/charges/ch_1", headers=headers))
    ours = {"Authorization": "Bearer rk_test_1"}
    with pytest.raises(NotASandboxError, match="was not sent"):
        await target.http(httpx.Request("GET", "https://elsewhere.example/v1/charges/ch_1", headers=ours))
    assert len(asked) == 1


async def test_what_the_set_up_sends_is_what_the_providers_describe() -> None:
    """Nobody has run it at the providers yet. So at least every name in it has to be in their descriptions."""
    asked: list[httpx.Request] = []

    def anything(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        given = {"id": "17", "latest_charge": "ch_1", "app": {"id_code": SPACE["workspace"]}, "data": []}
        return httpx.Response(200, json=given)

    def client() -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(anything))

    payments, tickets = SandboxPayments(KEYS, client()), SandboxTickets(SPACE, client())
    paid = await payments.pay(5_000)
    await payments.pay(5_000, captured=False)
    await payments.refund(paid, 100)
    await payments.refunded(paid)
    await tickets.open()
    await tickets.file("somebody", {WISH: "Refund"})
    await tickets.change("17", {PAYMENT_ID: "pi_1"})
    await tickets.close_ticket("17")
    assert len(asked) == 11
    for request in asked:
        provider = "stripe" if request.url.host == STRIPE_HOST else "intercom"
        path = re.sub(r"/tickets/\w+$", "/tickets/{ticket_id}", request.url.path)
        described = OFFICIAL[provider]["operations"][f"{request.method} {path}"]
        assert set(request.url.params) <= set(described["parameters"])
        if request.method != "GET":
            form = provider == "stripe"
            sent = parse_qs(request.content.decode()) if form else json.loads(request.content)
            assert {name.partition("[")[0] for name in sent} <= set(described["body"]["fields"]), path
            assert request.headers["content-type"] == described["body"]["media"]


async def test_nothing_is_written_in_a_workspace_with_another_name() -> None:
    asked: list[httpx.Request] = []

    def workspace(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        return httpx.Response(200, json={"type": "admin", "id": "1", "app": {"id_code": "the-real-one"}})

    target = SandboxTickets(SPACE, httpx.AsyncClient(transport=httpx.MockTransport(workspace)))
    with pytest.raises(NotASandboxError, match="nobody has looked"):
        await target.http(httpx.Request("GET", f"https://{INTERCOM_HOST}/tickets/1"))
    with pytest.raises(NotASandboxError, match="this is not the workspace"):
        await target.open()
    assert [(r.method, r.url.path) for r in asked] == [("GET", "/me")]
