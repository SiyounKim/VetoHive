"""The gateway asks the resource what became of a call it got no answer to (RR-25).

The payment service here loses answers and requests as told, performs each request it receives,
and keeps no other promise: whatever happens, nothing in these tests may refund twice.
"""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from honeybee.app import create_app
from honeybee.bootstrap import provision_tenant
from honeybee.clock import FixedClock
from honeybee.config import Settings
from honeybee.db.session import Database
from honeybee.gateway.connectors import ConnectorRegistry
from honeybee.gateway.outcomes import LOOKUP_DELAYS, SETTLED_AFTER, OpenCalls
from honeybee.services import Services
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    AgentInfo,
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    login,
    publish_policy,
    tool_def,
    unique_slug,
)

pytestmark = pytest.mark.db

REFUND = {"payment_id": "p-1", "amount": 40}
SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "payment_id": {"type": "string", "pattern": "^p-[0-9]{1,8}$"},
        "amount": {"type": "integer", "minimum": 1},
    },
    "required": ["payment_id", "amount"],
    "additionalProperties": False,
}


@dataclass
class PaymentService:
    """Performs every refund that reaches it. ``lose``: the "answer", the "request" or nothing."""

    lose: str | None = None
    refunds: list[str] = field(default_factory=list)  # by idempotency key
    questions: list[httpx.Request] = field(default_factory=list)
    unreachable: bool = False  # for questions
    during_question: Any = None

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        key = request.headers["idempotency-key"]
        if request.method == "GET":
            self.questions.append(request)
            if self.during_question is not None:
                await self.during_question()
            if self.unreachable:
                raise httpx.ConnectError("down")
            known = key in self.refunds and request.url.path == f"/refunds/{key}"
            return httpx.Response(200 if known else 404, json={"status": "completed"} if known else {})
        if self.lose == "request":  # the gateway cannot tell this from a lost answer
            raise httpx.ReadTimeout("no answer")
        self.refunds.append(key)
        if self.lose == "answer":
            raise httpx.ReadTimeout("no answer")
        return httpx.Response(200, json={"status": "accepted"})


@pytest.fixture
def payments() -> PaymentService:
    return PaymentService()


@pytest.fixture
async def services(
    settings: Settings, database: Database, clock: FixedClock, payments: PaymentService
) -> AsyncIterator[Services]:
    async def resolver(host: str) -> list[str]:
        return ["93.184.216.34"]

    client = httpx.AsyncClient(transport=httpx.MockTransport(payments))
    registry = ConnectorRegistry(http_client=client, resolver=resolver)
    svc = Services.from_settings(settings, db=database, clock=clock, connectors=registry)
    yield svc
    await registry.aclose()


@pytest.fixture
async def client(services: Services) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(services.settings, services)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
        yield c


async def setup(admin: Session, *, not_found: str | None = "not_executed", **tool: Any) -> AgentInfo:
    lookup: dict[str, Any] = {
        "url": "https://pay.example/refunds/{idempotency_key}",
        "field": "status",
        "executed": ["completed"],
    }
    if not_found:
        lookup["not_found"] = not_found
    connector = {
        "type": "http",
        "method": "POST",
        "url": "https://pay.example/refunds",
        "outcome_lookup": lookup,
    }
    definition = tool_def("payments.refund", input_schema=SCHEMA, side_effect="write", connector=connector)
    await admin.ok("post", "/v1/admin/tools", definition | tool)
    await publish_policy(admin, {"agent_roles": {"finance": {"capabilities": [{"tools": ["payments.*"]}]}}})
    return await create_agent(admin, ["finance"])


async def lose(
    client: httpx.AsyncClient, payments: PaymentService, agent: AgentInfo, what: str, **kw: Any
) -> str:
    payments.lose = what
    r = await call(client, agent, "payments.refund", REFUND, **kw)
    payments.lose = None
    assert (r.status_code, r.json()["status"]) == (502, "unknown"), r.text
    return str(r.json()["tool_call_id"])


async def row(admin: Session, call_id: str) -> dict[str, Any]:
    return dict(await admin.ok("get", f"/v1/admin/tool-calls/{call_id}"))


async def reconciled(admin: Session, call_id: str) -> list[dict[str, Any]]:
    entries = (await admin.ok("get", "/v1/admin/audit?action=tool_call.reconcile&limit=100"))["entries"]
    return [e for e in entries if e["target_id"] == call_id]


def lookups(services: Services, result: str) -> float:
    name = "honeybee_outcome_lookups_total"
    return services.metrics.registry.get_sample_value(name, {"result": result}) or 0.0


async def test_the_resource_says_that_it_ran(
    client: httpx.AsyncClient, admin: Session, payments: PaymentService, services: Services, clock: FixedClock
) -> None:
    agent = await setup(admin)
    call_id = await lose(client, payments, agent, "answer", idempotency_key="k-1")
    view = await row(admin, call_id)
    assert view["next_lookup_at"] == (clock.now() + LOOKUP_DELAYS[0]).isoformat()
    await services.open_calls.run_pass()  # not due yet
    assert payments.questions == []

    clock.advance(seconds=LOOKUP_DELAYS[0].total_seconds())
    await services.open_calls.run_pass()
    (question,) = payments.questions
    assert (
        question.url.path
        == f"/refunds/{view['resource_idempotency_key']}"
        == f"/refunds/{payments.refunds[0]}"
    )
    claims = json.loads(base64.urlsafe_b64decode(question.headers["x-honeybee-receipt"].partition(".")[0]))
    assert (claims["mod"], claims["tc"], claims["mth"]) == ("lookup", call_id, "GET")

    view = await row(admin, call_id)
    assert (view["status"], view["error_code"], view["next_lookup_at"]) == (
        "executed",
        "upstream_timeout",
        None,
    )
    assert (view["reconciliation"]["by"], view["lookup_attempts"]) == ("system:lookup", 1)
    assert [e["status"] for e in view["events"]] == ["resolved"]
    (entry,) = await reconciled(admin, call_id)
    assert (entry["actor_type"], entry["actor_id"]) == ("system", "system:lookup")
    assert (entry["details"]["outcome"], entry["details"]["attempt"]) == ("executed", 1)
    assert lookups(services, "executed") == 1

    retry = await call(client, agent, "payments.refund", REFUND, idempotency_key="k-1")
    assert (retry.status_code, retry.json()["status"], retry.json()["replayed"]) == (200, "executed", True)
    asked_again = await call(client, agent, "payments.refund", REFUND)
    assert codes(asked_again) == ["duplicate_operation"]
    assert len(payments.refunds) == 1


async def test_that_it_did_not_run_counts_once_the_request_cannot_arrive_any_more(
    client: httpx.AsyncClient, admin: Session, payments: PaymentService, services: Services, clock: FixedClock
) -> None:
    agent = await setup(admin)
    call_id = await lose(client, payments, agent, "request", idempotency_key="k-1")
    sent_at = clock.now()
    for delay in LOOKUP_DELAYS[:2]:
        clock.advance(seconds=delay.total_seconds())
        await services.open_calls.run_pass()
        assert (await row(admin, call_id))["status"] == "unknown"
    assert clock.now() - sent_at < SETTLED_AFTER and lookups(services, "inconclusive") == 2
    refused = await call(client, agent, "payments.refund", REFUND, idempotency_key="k-1")
    assert (refused.status_code, refused.json()["status"]) == (502, "unknown")

    clock.advance(seconds=LOOKUP_DELAYS[2].total_seconds())
    assert clock.now() - sent_at >= SETTLED_AFTER
    await services.open_calls.run_pass()
    view = await row(admin, call_id)
    assert (view["status"], view["error_code"], view["idempotency_key_sha256"]) == (
        "failed",
        "not_executed",
        None,
    )
    assert (await reconciled(admin, call_id))[0]["details"]["outcome"] == "not_executed"
    assert len(payments.questions) == 3

    # The agent repeats it with its key, and the resource gets the key it was told the first time.
    retry = await call(client, agent, "payments.refund", REFUND, idempotency_key="k-1")
    assert retry.json()["status"] == "executed", retry.text
    assert payments.refunds == [payments.questions[0].headers["idempotency-key"]]


async def test_an_answer_that_settles_nothing_is_left_to_an_operator(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, payments: PaymentService, services: Services,
    clock: FixedClock,
) -> None:  # fmt: skip
    """A resource that does not say that it keeps every key: "not found" may mean "not kept"."""
    agent = await setup(admin, not_found=None)
    call_id = await lose(client, payments, agent, "request")
    for n, delay in enumerate(LOOKUP_DELAYS, start=1):
        payments.unreachable = n % 2 == 0
        clock.advance(seconds=delay.total_seconds() - 1)
        await services.open_calls.run_pass()
        assert len(payments.questions) == n - 1  # not before its time
        clock.advance(seconds=1)
        await services.open_calls.run_pass()
        assert len(payments.questions) == n
    clock.advance(minutes=60 * 24 * 7)
    await services.open_calls.run_pass()
    assert len(payments.questions) == len(LOOKUP_DELAYS)
    assert (lookups(services, "inconclusive"), lookups(services, "error")) == (4, 3)

    later = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
    view = await row(later, call_id)
    assert (view["status"], view["next_lookup_at"], view["lookup_attempts"]) == (
        "unknown",
        None,
        len(LOOKUP_DELAYS),
    )
    refused = await call(client, agent, "payments.refund", REFUND)
    assert refused.json()["error"]["code"] == "operation_in_doubt"  # a week later, too
    finding = {"outcome": "not_executed", "note": "no refund of p-1 in the ledger"}
    await later.ok("post", f"/v1/admin/tool-calls/{call_id}/reconcile", finding)
    assert (await call(client, agent, "payments.refund", REFUND)).json()["status"] == "executed"
    assert len(payments.refunds) == 1


async def test_the_window_starts_when_it_became_known_that_the_operation_ran(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, payments: PaymentService, services: Services,
    clock: FixedClock,
) -> None:  # fmt: skip
    """Refused while the outcome was in doubt, the agent asks again once that is over. By then the
    call itself is older than the window (60 minutes), and the refund must still not be repeated."""
    agent = await setup(admin, not_found=None)
    call_id = await lose(client, payments, agent, "answer")
    payments.unreachable = True  # nobody can tell for two hours
    for _ in range(4):
        clock.advance(minutes=30)
        await services.open_calls.run_pass()
        waiting = await call(client, agent, "payments.refund", REFUND)
        assert waiting.json()["error"]["code"] == "operation_in_doubt"
    later = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
    finding = {"outcome": "executed", "note": "the refund is in the books"}
    await later.ok("post", f"/v1/admin/tool-calls/{call_id}/reconcile", finding)

    clock.advance(minutes=59)
    again = await call(client, agent, "payments.refund", REFUND)
    assert (again.status_code, codes(again)) == (202, ["duplicate_operation"]), again.text
    clock.advance(minutes=1)  # it is another refund by now, as after any other hour
    assert (await call(client, agent, "payments.refund", REFUND)).json()["status"] == "executed"
    assert len(payments.refunds) == 2


async def test_two_replicas_ask_once(
    client: httpx.AsyncClient, admin: Session, payments: PaymentService, services: Services, clock: FixedClock
) -> None:
    agent = await setup(admin)
    call_id = await lose(client, payments, agent, "answer")
    clock.advance(seconds=5)

    async def slow() -> None:
        await asyncio.sleep(0.2)

    payments.during_question = slow
    await asyncio.gather(*(OpenCalls(services).run_pass() for _ in range(3)))
    assert len(payments.questions) == 1
    assert len(await reconciled(admin, call_id)) == 1


async def test_a_resource_that_does_not_answer_holds_up_no_other_tenant(
    client: httpx.AsyncClient, admin: Session, payments: PaymentService, services: Services, clock: FixedClock,
    owner_database: Database,
) -> None:  # fmt: skip
    first = await lose(client, payments, await setup(admin), "answer")  # waits longest: asked about first
    slug = unique_slug("other")
    email = f"admin@{slug}.example"
    await provision_tenant(
        owner_database, services.audit, slug=slug, name="Other (synthetic)", admin_email=email,
        admin_password=ADMIN_PASSWORD, temporary_password_hours=None, clock=clock,
    )  # fmt: skip
    neighbour = await login(services, slug, email, ADMIN_PASSWORD)
    second = await lose(client, payments, await setup(neighbour), "answer")
    slow_path = f"/refunds/{(await row(admin, first))['resource_idempotency_key']}"
    answers = asyncio.Event()

    async def hang() -> None:
        if payments.questions[-1].url.path == slow_path:
            await answers.wait()

    payments.during_question = hang
    clock.advance(seconds=5)
    pass_ = asyncio.create_task(services.open_calls.run_pass())
    try:
        for _ in range(250):
            settled = (await row(neighbour, second))["status"] == "executed"
            if settled:
                break
            await asyncio.sleep(0.02)
        assert settled, "waits for the other tenant's resource"
        assert (await row(admin, first))["status"] == "unknown" and not pass_.done()
    finally:
        answers.set()
        await pass_
    assert (await row(admin, first))["status"] == "executed"


async def test_an_operator_can_be_faster_than_the_question(
    client: httpx.AsyncClient, admin: Session, payments: PaymentService, services: Services, clock: FixedClock
) -> None:
    agent = await setup(admin)
    call_id = await lose(client, payments, agent, "answer")
    clock.advance(seconds=5)

    async def meanwhile() -> None:
        finding = {"outcome": "executed", "note": "refund found"}
        await admin.ok("post", f"/v1/admin/tool-calls/{call_id}/reconcile", finding)

    payments.during_question = meanwhile
    await services.open_calls.run_pass()
    view = await row(admin, call_id)
    assert (view["status"], view["reconciliation"]["by"]) == ("executed", admin.user["email"])
    assert len(await reconciled(admin, call_id)) == 1


async def test_nothing_is_asked_for_a_stopped_tenant(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, payments: PaymentService, services: Services,
    owner_database: Database, clock: FixedClock,
) -> None:  # fmt: skip
    agent = await setup(admin)
    call_id = await lose(client, payments, agent, "answer")
    clock.advance(seconds=5)

    async def set_status(status: str) -> None:
        async with owner_database.tenant_tx(tenant.id) as tx:
            statement = text("UPDATE tenants SET status = :status WHERE id = :id")
            await tx.execute(statement, {"status": status, "id": tenant.id})

    await set_status("suspended")
    await services.open_calls.run_pass()
    assert payments.questions == []
    await set_status("active")
    await services.open_calls.run_pass()
    assert len(payments.questions) == 1 and (await row(admin, call_id))["status"] == "executed"


async def test_a_call_whose_process_died_is_looked_up_too(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, payments: PaymentService, services: Services,
    clock: FixedClock,
) -> None:  # fmt: skip
    """The process stops between sending the request and recording the answer: the row says
    "executing", and nothing else is left of the call."""
    agent = await setup(admin)
    done = await call(client, agent, "payments.refund", REFUND, idempotency_key="k-1")
    call_id = done.json()["tool_call_id"]
    async with services.db.tenant_tx(tenant.id) as tx:
        await tx.execute(
            text("UPDATE tool_calls SET status = 'executing', completed_at = NULL WHERE id = :id"),
            {"id": call_id},
        )
    refused = await call(client, agent, "payments.refund", REFUND)
    assert refused.json()["error"]["code"] == "operation_in_doubt"
    clock.advance(minutes=5, seconds=1)
    await services.open_calls.run_pass()  # found
    assert (await row(admin, call_id))["status"] == "unknown"
    clock.advance(seconds=5)
    await services.open_calls.run_pass()  # settled
    view = await row(admin, call_id)
    assert (view["status"], view["error_code"]) == ("executed", "outcome_not_recorded")
    assert len(payments.refunds) == 1


async def test_a_tool_that_changed_meanwhile(
    client: httpx.AsyncClient, admin: Session, payments: PaymentService, services: Services, clock: FixedClock
) -> None:
    """The lookup follows the tool's current definition: one that cannot be asked any more is not."""
    agent = await setup(admin)
    call_id = await lose(client, payments, agent, "answer")
    connector = {"type": "http", "method": "POST", "url": "https://pay.example/refunds"}
    await admin.ok("patch", "/v1/admin/tools/payments.refund", {"connector": connector})
    clock.advance(seconds=5)
    await services.open_calls.run_pass()
    view = await row(admin, call_id)
    assert payments.questions == [] and (view["status"], view["next_lookup_at"]) == ("unknown", None)


def test_the_first_lookups_come_while_an_agent_still_waits_and_the_last_after_a_day() -> None:
    assert LOOKUP_DELAYS[0] <= timedelta(seconds=10)
    assert list(LOOKUP_DELAYS) == sorted(LOOKUP_DELAYS)
    # One of them comes soon after "it did not run" can be believed.
    elapsed, moments = timedelta(0), []
    for delay in LOOKUP_DELAYS:
        elapsed += delay
        moments.append(elapsed)
    after = min(m for m in moments if m >= SETTLED_AFTER)
    assert after - SETTLED_AFTER < timedelta(minutes=2)
    assert moments[-1] > timedelta(days=1)
