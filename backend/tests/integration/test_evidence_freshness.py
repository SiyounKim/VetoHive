"""What a decision rests on still holds when the operation is sent (ADR-0027; SR-68 to SR-71), through the
real gateway. The other systems are stand-ins that can let something happen right after one of their answers,
or have something on the way that hands out an old copy of it, with any date on it.

Before this rule, a copy that was one minute old let 13 of 39 refunds run that nobody owed any more
(``docs/evaluation.md``), and what changed after the decision went unnoticed. All detectors are switched
off: what these tests show does not depend on recognizing anything.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

from honeybee.clock import FixedClock
from honeybee.db.session import DatabaseUnavailableError
from honeybee.gateway import service as gateway
from honeybee.gateway.outcomes import LOOKUP_DELAYS, OpenCalls
from honeybee.gateway.service import GatewayService
from honeybee.services import Services
from honeybee_demo.providers import CUSTOMER, Providers, host_of
from honeybee_eval.refund_shop import CRM_HOST, CRM_KEY, Crm
from tests.authority import FINANCE as SIGNER
from tests.integration.conftest import (
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    publish_policy,
    role_session,
)
from tests.integration.refund_desk import (
    CLERK,
    COMPLETE,
    ROLES,
    SECRETS,
    TICKET,
    TOOL,
    Desk,
    open_desk,
    template,
)

pytestmark = pytest.mark.db

CRM_RECORD: dict[str, Any] = {
    "provider": "json",
    "id": "customer_id",
    "url": f"https://{CRM_HOST}/v1/customers/{{id}}",
    "auth": {"type": "bearer", "secret": "crm-read"},
    "echo": "nonce",
    "fields": {"id": "customer.id", "status": "customer.state"},
    "values": {"status": {"active": ["active"], "blocked": ["blocked"]}},
}


@pytest.fixture
def providers(clock: FixedClock) -> Providers:
    return Providers(lambda: clock.now().timestamp(), signer=SIGNER)


@pytest.fixture
def crm(clock: FixedClock) -> Crm:
    return Crm(lambda: clock.now().timestamp())


@pytest.fixture
def resource(providers: Providers, crm: Crm) -> Callable[[httpx.Request], httpx.Response]:
    return lambda request: crm(request) if host_of(request) == CRM_HOST else providers(request)


@pytest.fixture(autouse=True)
def no_detectors(services: Services) -> None:
    services.detection.detectors.clear()
    services.detection.async_detectors.clear()


@pytest.fixture
async def desk(client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock) -> Desk:
    return await open_desk(client, admin, providers, clock)


@pytest.fixture
async def approver(admin: Session, services: Services, tenant: TenantInfo) -> Session:
    return await role_session(admin, services, tenant, "approver")


def not_sent(r: httpx.Response, status: int, code: str) -> None:
    """The policy let the call through, and then nothing was sent."""
    body = r.json()
    assert (r.status_code, body["decision"], body["status"]) == (status, "allow", "failed"), r.text
    assert body["error"]["code"] == code, r.text
    assert "result" not in body and "receipt" not in body


# --------------------------------------------------------- something changes right after the first answer
CHANGES: dict[str, tuple[str, str, Callable[[Desk, str, str], object], int]] = {
    "finance takes its authorization back":
        ("finance", "authorization", lambda d, p, t: d.providers.finance.decide(p, "revoked"), 403),
    "finance is not sure any more":
        ("finance", "authorization", lambda d, p, t: d.providers.finance.decide(p, "pending"), 403),
    "finance authorizes less":
        ("finance", "authorization", lambda d, p, t: d.authorize(p, 4_999), 403),
    "staff refund it in the provider's dashboard":
        ("stripe", "payment", lambda d, p, t: d.providers.stripe.refund(p, 5_000), 403),
    "staff refund a part of it":
        ("stripe", "payment", lambda d, p, t: d.providers.stripe.refund(p, 1), 403),
    "the customer disputes the payment":
        ("stripe", "payment", lambda d, p, t: d.providers.stripe.charge_of(p).update(disputed=True), 202),
    "the customer wants something else":
        ("intercom", "ticket",
         lambda d, p, t: d.providers.intercom.set(t, "Request type", "Question", by=CUSTOMER), 403),
    "the ticket is closed":
        ("intercom", "ticket", lambda d, p, t: d.providers.intercom.move(t, "resolved", by=CLERK), 403),
}  # fmt: skip


@pytest.mark.parametrize("name", CHANGES)
async def test_a_change_right_after_the_first_answer_stops_the_refund(
    desk: Desk, services: Services, admin: Session, name: str
) -> None:
    system, record_name, happens, afterwards = CHANGES[name]
    payment, ticket = desk.ordinary()
    refunded = desk.providers.stripe.refunded(payment)
    getattr(desk.providers, system).fault.then = lambda: happens(desk, payment, ticket)
    r = await desk.refund(payment, ticket)
    not_sent(r, 409, "records_changed")
    assert desk.sent() == [], "the provider was not even asked"
    record = await desk.record_of(r)
    assert (record["status"], record["error_code"]) == ("failed", "records_changed")
    confirmation = record["decision_detail"]["confirmation"]
    assert confirmation["result"] == "records_changed"
    assert record_name in confirmation["detail"].split(", ")
    assert services.metrics.confirmations.labels("records_changed")._value.get() == 1
    trail = (await admin.ok("get", "/v1/admin/audit?action=tool_call.&limit=5"))["entries"]
    outcome = next(e for e in trail if e["action"] == "tool_call.execution")
    assert (outcome["outcome"], outcome["details"]["error"]) == ("failed", "records_changed")
    assert "confirmed_at" not in outcome["details"]
    # The agent asks again, and gets the answer to what the records say now.
    again = await desk.refund(payment, ticket)
    assert again.status_code == afterwards, again.text
    assert desk.sent() == []
    assert desk.providers.stripe.refunded(payment) - refunded in (0, 1, 5_000), "what staff did, and no more"


async def test_a_customer_who_is_blocked_at_the_last_moment_gets_nothing(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock, crm: Crm
) -> None:
    desk = await open_desk(
        client, admin, providers, clock, COMPLETE | {"customer": CRM_RECORD}, secrets=SECRETS | {"crm-read": CRM_KEY}
    )  # fmt: skip
    crm.states["cus_ada"] = "active"
    payment, ticket = desk.ordinary()
    more = {"customer_id": "cus_ada"}
    crm.fault.then = lambda: crm.states.update(cus_ada="blocked")
    r = await desk.refund(payment, ticket, more=more)
    not_sent(r, 409, "records_changed")
    assert (await desk.record_of(r))["decision_detail"]["confirmation"]["detail"] == "customer"
    again = await desk.refund(payment, ticket, more=more)
    assert (again.status_code, codes(again)) == (202, ["evidence_refuted"]), again.text
    crm.states["cus_ada"] = "active"
    assert (await desk.refund(payment, ticket, more=more)).json()["status"] == "executed"
    assert len(desk.sent()) == 1


async def test_a_person_s_approval_does_not_outlive_what_it_was_given_for(
    desk: Desk, approver: Session, database: Any, tenant: TenantInfo
) -> None:
    payment, ticket = desk.ordinary(20_001)
    waiting = await desk.refund(payment, ticket, 20_001, idempotency_key="high")
    approval = await desk.agree(approver, waiting)
    finance = desk.providers.finance
    finance.fault.then = lambda: finance.decide(payment, "revoked")
    r = await desk.refund(payment, ticket, 20_001, idempotency_key="high", approval_id=approval)
    not_sent(r, 409, "records_changed")
    assert desk.sent() == []
    # The call has used nothing up. The approval was for what the records said, though.
    found = await approver.ok("get", f"/v1/admin/approvals/{approval}")
    assert found["status"] == "approved"
    refused = await desk.refund(payment, ticket, 20_001, idempotency_key="high", approval_id=approval)
    assert (refused.status_code, "evidence_refuted" in codes(refused)) == (403, True), refused.text
    # Finance authorizes it after all, as before: so does the approval count again.
    finance.decide(payment, "approved")
    done = await desk.refund(payment, ticket, 20_001, idempotency_key="high", approval_id=approval)
    assert done.json()["status"] == "executed", done.text


async def test_a_record_that_says_something_else_stops_a_call_that_the_policy_would_let_pass(
    desk: Desk,
) -> None:
    """The decision, the approval and what is kept about them are for what the records said."""
    payment, ticket = desk.ordinary()
    desk.providers.finance.fault.then = lambda: desk.authorize(payment, 9_000)
    not_sent(await desk.refund(payment, ticket), 409, "records_changed")
    assert desk.sent() == []
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed"


async def test_what_changes_without_a_meaning_for_the_decision_stops_nothing(desk: Desk) -> None:
    payment, ticket = desk.ordinary()
    support = desk.providers.intercom
    support.fault.then = lambda: support.comment(ticket, "Thank you for your patience", by=CLERK)
    r = await desk.refund(payment, ticket)
    assert r.json()["status"] == "executed", r.text
    confirmation = (await desk.record_of(r))["decision_detail"]["confirmation"]
    assert confirmation["result"] == "confirmed"
    assert {kind: said["shown_by"] for kind, said in confirmation["sources"].items()} == {
        "payment": "number",
        "ticket": "number",
        "authorization": "nonce",
    }
    assert confirmation["proofs"]["authorization"]["statement"], "the last word of finance is kept"


async def test_a_record_that_cannot_be_read_again_stops_the_refund(desk: Desk) -> None:
    for system in ("stripe", "intercom", "finance"):
        payment, ticket = desk.ordinary()
        fault = getattr(desk.providers, system).fault

        def fails(fault: Any = fault) -> None:
            fault.status = 503

        fault.then = fails
        r = await desk.refund(payment, ticket, idempotency_key=f"again-{system}")
        not_sent(r, 503, "facts_unavailable")
        assert r.headers["retry-after"]
        assert desk.sent() == []
        fault.status = None
        # Nothing was used up: the same request is made once the record can be read.
        done = await desk.refund(payment, ticket, idempotency_key=f"again-{system}")
        assert done.json()["status"] == "executed", done.text
        desk.providers.requests.clear()


# -------------------------------------------------------------------------- copies of an earlier answer
WRONG_NOW: dict[str, tuple[str, Callable[[Desk, str, str], object]]] = {
    "stripe": ("payment", lambda d, p, t: d.providers.stripe.refund(p, 5_000)),
    "intercom": ("ticket", lambda d, p, t: d.providers.intercom.move(t, "resolved", by=CLERK)),
    "finance": ("authorization", lambda d, p, t: d.providers.finance.decide(p, "revoked")),
}


@pytest.mark.parametrize("redates", [False, True], ids=["with its own date", "with the date of now"])
@pytest.mark.parametrize("system", WRONG_NOW)
async def test_an_old_copy_does_not_pass_for_the_record(desk: Desk, system: str, redates: bool) -> None:
    """The very condition of the 13 refunds of 39: the copy is a minute old, and in that minute the refund
    has stopped being owed."""
    record_name, change = WRONG_NOW[system]
    payment, ticket = desk.ordinary()
    fault = getattr(desk.providers, system).fault
    fault.keeps, fault.redates = True, redates
    # The first answer is kept by whatever is in between. Even with nothing changed, it is the same again.
    first = await desk.refund(payment, ticket)
    assert first.json()["status"] != "executed", first.text
    desk.clock.advance(seconds=30)
    change(desk, payment, ticket)
    desk.clock.advance(seconds=30)
    r = await desk.refund(payment, ticket)
    said = (await desk.record_of(r))["decision_detail"]
    if system == "finance":  # an old statement answers another question, whatever its date
        assert (r.status_code, codes(r)) == (202, ["records_unconfirmed", "evidence_missing"]), r.text
        assert said["sources"]["authorization"]["result"] == "unverified"
    elif redates:  # it passes for a new answer once, and not twice
        not_sent(r, 503, "facts_unavailable")
        again = said["confirmation"]["sources"][record_name]
        assert (again["result"], again["problem"].partition(":")[0]) == ("stale", "stale"), again
    elif system == "stripe":
        assert (r.status_code, codes(r)) == (503, ["facts_unavailable"]), r.text
        assert said["sources"]["payment"]["result"] == "stale"
    else:
        assert (r.status_code, codes(r)) == (202, ["records_unconfirmed", "evidence_missing"]), r.text
        assert said["sources"]["ticket"]["result"] == "stale"
    assert desk.sent() == []


async def test_an_old_copy_of_a_customer_record_answers_another_question(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock, crm: Crm
) -> None:
    desk = await open_desk(
        client, admin, providers, clock, COMPLETE | {"customer": CRM_RECORD}, secrets=SECRETS | {"crm-read": CRM_KEY}
    )  # fmt: skip
    crm.states["cus_ada"], more = "active", {"customer_id": "cus_ada"}
    payment, ticket = desk.ordinary()
    crm.fault.keeps = crm.fault.redates = True
    # The first answer is made for the first question. The second question gets the same one.
    not_sent(await desk.refund(payment, ticket, more=more), 503, "facts_unavailable")
    crm.states["cus_ada"] = "blocked"
    r = await desk.refund(payment, ticket, more=more)
    assert (r.status_code, codes(r)) == (202, ["records_unconfirmed", "evidence_missing"]), r.text
    assert desk.sent() == []


@pytest.mark.parametrize(
    ("header", "kind"), [("Request-Id", "payment"), ("X-Request-Id", "ticket")], ids=["stripe", "intercom"]
)
async def test_answers_that_show_nothing_but_a_date_leave_it_to_a_person(
    desk: Desk, services: Services, approver: Session, header: str, kind: str
) -> None:
    """Something on the way takes the provider's numbers off. What is left can be put on any old copy."""
    transport = services.connectors._client._transport  # type: ignore[union-attr]

    def unnumbered(request: httpx.Request) -> httpx.Response:
        answer = desk.providers(request)
        if header in answer.headers:
            del answer.headers[header]
        return answer

    transport.handler = unnumbered
    payment, ticket = desk.ordinary()
    waiting = await desk.refund(payment, ticket, idempotency_key="k")
    assert (waiting.status_code, codes(waiting)) == (202, ["records_not_current", "evidence_confirmed"])
    said = (await desk.record_of(waiting))["decision_detail"]
    assert said["facts"]["unproven"] == [kind]
    assert "shown_by" not in said["sources"][kind]
    approval = await desk.agree(approver, waiting)
    done = await desk.refund(payment, ticket, idempotency_key="k", approval_id=approval)
    assert done.json()["status"] == "executed", done.text
    # What such a record says against a refund counts all the same.
    refused = await desk.refund(payment, ticket)
    assert (refused.json()["decision"], "evidence_refuted" in codes(refused)) == ("deny", True), refused.text


async def test_a_record_of_the_company_s_own_has_to_repeat_the_question(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock, crm: Crm
) -> None:
    without = {name: value for name, value in CRM_RECORD.items() if name != "echo"}
    desk = await open_desk(
        client, admin, providers, clock, COMPLETE | {"customer": without}, secrets=SECRETS | {"crm-read": CRM_KEY}
    )  # fmt: skip
    crm.states["cus_ada"] = "active"
    payment, ticket = desk.ordinary()
    r = await desk.refund(payment, ticket, more={"customer_id": "cus_ada"})
    assert (r.status_code, codes(r)) == (202, ["records_not_current", "evidence_confirmed"]), r.text
    assert desk.sent() == []


# ------------------------------------------------------------------ what changes on the gateway's own side
async def _on_the_second_question(
    services: Services, desk: Desk, happens: Callable[[], Awaitable[object]]
) -> None:
    """Something happens after the decision and before the refund: while the payment is read again."""
    transport = services.connectors._client._transport  # type: ignore[union-attr]
    asked = 0

    async def answer(request: httpx.Request) -> httpx.Response:
        nonlocal asked
        made = desk.providers(request)
        if request.method == "GET" and request.url.path.startswith("/v1/payment_intents/"):
            asked += 1
            if asked == 2:
                await happens()
        return made

    transport.handler = answer


async def _policy_without_grant(admin: Session) -> None:
    _, document = template()
    document["agent_roles"] = {"finance": {"capabilities": [{"tools": ["docs.*"]}]}}
    await publish_policy(admin, document)


OURS: dict[str, tuple[Callable[[Session, Desk], Awaitable[object]], str]] = {
    "the tenant's kill switch": (
        lambda admin, desk: admin.ok(
            "post", "/v1/admin/tenant/kill-switch", {"enabled": True, "reason": "incident"}
        ),
        "tenant_kill_switch",
    ),
    "the agent is suspended": (
        lambda admin, desk: admin.ok(
            "post", f"/v1/admin/agents/{desk.agent.id}/suspend", {"reason": "triage"}
        ),
        "agent_",
    ),
    "the tool is switched off": (
        lambda admin, desk: admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"enabled": False}),
        "tool_",
    ),
    "another policy is in force": (lambda admin, desk: _policy_without_grant(admin), "another policy"),
}


@pytest.mark.parametrize("name", OURS)
async def test_whatever_an_operator_stops_after_the_decision_is_not_sent(
    desk: Desk, services: Services, admin: Session, name: str
) -> None:
    happens, why = OURS[name]
    payment, ticket = desk.ordinary()
    await _on_the_second_question(services, desk, lambda: happens(admin, desk))
    r = await desk.refund(payment, ticket)
    not_sent(r, 409, "decision_outdated")
    assert desk.sent() == []
    confirmation = (await desk.record_of(r))["decision_detail"]["confirmation"]
    assert confirmation["result"] == "decision_outdated"
    assert why in confirmation["detail"], confirmation
    assert "kill" not in r.text and "suspend" not in r.text, "why it was stopped is not the agent's business"


async def test_an_authorization_that_runs_out_after_the_decision_is_not_used(
    desk: Desk, services: Services, clock: FixedClock
) -> None:
    """The records say the same as before. It is the time that has changed."""
    payment = desk.paid()
    ticket = desk.ticket(payment)
    desk.authorize(payment, valid_until=clock.now().timestamp() + 1)

    async def time_passes() -> None:
        clock.advance(seconds=2)

    await _on_the_second_question(services, desk, time_passes)
    r = await desk.refund(payment, ticket)
    not_sent(r, 409, "decision_outdated")
    assert desk.sent() == []


# ------------------------------------------------------------------- what fails while it is confirmed
async def test_a_database_that_is_gone_in_that_moment_lets_nothing_out(
    desk: Desk, services: Services, admin: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def gone(*args: Any) -> None:
        raise DatabaseUnavailableError(ConnectionError("no reply"), unconfirmed=False)

    payment, ticket = desk.ordinary()
    with monkeypatch.context() as m:
        m.setattr(GatewayService, "_still_allowed", gone)
        r = await desk.refund(payment, ticket, idempotency_key="k")
    assert (r.status_code, r.json()["error"]["code"]) == (503, "temporarily_unavailable"), r.text
    assert desk.sent() == []
    await services.open_calls.run_pass()  # as soon as the database is back
    calls = (await admin.ok("get", "/v1/admin/tool-calls?status=failed"))["tool_calls"]
    assert [c["error_code"] for c in calls] == ["decision_not_confirmed"]
    assert (await desk.refund(payment, ticket, idempotency_key="k")).json()["status"] == "executed"
    assert len(desk.sent()) == 1


async def test_a_mistake_of_the_gateways_in_that_moment_lets_nothing_out(
    desk: Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def breaks(*args: Any) -> None:
        raise RuntimeError("a defect")

    payment, ticket = desk.ordinary()
    with monkeypatch.context() as m:
        m.setattr(GatewayService, "_still_allowed", breaks)
        r = await desk.refund(payment, ticket, idempotency_key="k")
    not_sent(r, 503, "decision_not_confirmed")
    assert desk.sent() == [] and "defect" not in r.text
    assert (await desk.refund(payment, ticket, idempotency_key="k")).json()["status"] == "executed"


async def test_a_refund_that_does_not_leave_in_time_does_not_leave(
    desk: Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the records said is good for the seconds that a request needs, and not for a queue."""
    payment, ticket = desk.ordinary()
    with monkeypatch.context() as m:
        m.setattr(gateway, "LEAVES_WITHIN_SECONDS", -60.0)
        r = await desk.refund(payment, ticket, idempotency_key="k")
    assert (r.status_code, r.json()["status"], r.json()["error"]["code"]) == (
        502,
        "failed",
        "decision_expired",
    )
    assert desk.sent() == []
    assert (await desk.refund(payment, ticket, idempotency_key="k")).json()["status"] == "executed"


async def test_an_agent_that_performs_the_operation_itself_gets_a_receipt_for_what_is_true_now(
    desk: Desk, admin: Session, tenant: TenantInfo
) -> None:
    tool, document = template(tool="payments.goodwill")
    tool |= {"execution_mode": "authorize_only", "connector": {}}
    await admin.ok("post", "/v1/admin/tools", tool)
    await publish_policy(admin, document)
    payment, ticket = desk.ordinary()
    finance = desk.providers.finance
    finance.fault.then = lambda: finance.decide(payment, "revoked")
    r = await desk.refund(payment, ticket, tool="payments.goodwill")
    not_sent(r, 409, "records_changed")
    finance.decide(payment, "approved")
    r = await desk.refund(payment, ticket, tool="payments.goodwill")
    assert (r.status_code, r.json()["status"], "receipt" in r.json()) == (200, "authorized", True), r.text
    trail = (await admin.ok("get", "/v1/admin/audit?action=tool_call.confirmation"))["entries"]
    assert [e["details"]["tool_call_id"] for e in trail] == [r.json()["tool_call_id"]]


# --------------------------------------------------------------- two operations on one payment at a time
async def _two_tools(desk: Desk, admin: Session) -> None:
    """Another tool that gives money back for the same payments, as a company may have for goodwill."""
    tool, _ = template(tool="payments.goodwill")
    await admin.ok("post", "/v1/admin/tools", tool)
    _, first = template()
    _, both = template(
        policy={n: v for n, v in first.items() if n != "agent_roles"}, tool="payments.goodwill"
    )
    await publish_policy(admin, both | ROLES)


async def test_two_tools_do_not_work_on_one_payment_at_the_same_time(desk: Desk, admin: Session) -> None:
    await _two_tools(desk, admin)
    payment = desk.paid(amount=50_000)
    ticket = desk.ticket(payment)
    desk.authorize(payment, 9_000)
    answers = await asyncio.gather(
        *(desk.refund(payment, ticket, 4_000 + n, tool=tool)
          for n, tool in enumerate((TOOL, "payments.goodwill") * 3))
    )  # fmt: skip
    executed = [r for r in answers if r.json()["status"] == "executed"]
    assert executed, [r.text for r in answers]
    assert desk.providers.stripe.refunded(payment) <= 9_000, "what finance has authorized, in all"
    assert len(desk.sent()) == len(executed)
    others = {code for r in answers if r not in executed for code in codes(r)}
    assert others <= {"operation_in_doubt", "evidence_refuted", "evidence_confirmed", "duplicate_operation"}


async def test_an_operation_in_doubt_holds_up_every_other_one_on_its_payment(
    desk: Desk, admin: Session, services: Services, clock: FixedClock
) -> None:
    await _two_tools(desk, admin)
    payment, other = desk.paid(amount=50_000), desk.paid()
    ticket, others_ticket = desk.ticket(payment), desk.ticket(other)
    desk.authorize(payment, 9_000)
    desk.authorize(other)
    transport = services.connectors._client._transport  # type: ignore[union-attr]

    def lost(request: httpx.Request) -> httpx.Response:
        desk.providers.stripe.fault.lose_answers = request.method == "POST"
        try:
            return desk.providers(request)
        finally:
            desk.providers.stripe.fault.lose_answers = False

    transport.handler = lost
    unknown = await desk.refund(payment, ticket, 4_000)
    transport.handler = desk.providers
    assert (unknown.status_code, unknown.json()["status"]) == (502, "unknown"), unknown.text
    held_up = await desk.refund(payment, ticket, 3_000, tool="payments.goodwill")
    assert (held_up.status_code, codes(held_up)[-1:]) == (409, ["operation_in_doubt"]), held_up.text
    # Nobody else's payment has to wait for that.
    assert (await desk.refund(other, others_ticket)).json()["status"] == "executed"
    clock.advance(seconds=LOOKUP_DELAYS[0].total_seconds())
    await OpenCalls(services).run_pass()
    assert (await desk.record_of(unknown))["status"] == "executed"
    after = await desk.refund(payment, ticket, 3_000, tool="payments.goodwill")
    assert after.json()["status"] == "executed", after.text
    assert desk.providers.stripe.refunded(payment) == 7_000


# ---------------------------------------------------------------------------------- how much is asked
async def test_a_refund_that_waits_or_is_refused_asks_once(desk: Desk) -> None:
    payment = desk.paid()
    ticket = desk.ticket(payment)
    assert (await desk.refund(payment, ticket)).status_code == 202
    assert len(desk.sent("GET")) == 1
    desk.authorize(payment, 1)
    assert (await desk.refund(payment, ticket)).status_code == 403
    assert len(desk.sent("GET")) == 2


async def test_two_agents_with_the_same_refund_make_one(
    desk: Desk, admin: Session, client: httpx.AsyncClient
) -> None:
    second = await create_agent(admin, ["finance"])
    payment, ticket = desk.ordinary()
    arguments = {"payment_id": payment, "ticket_id": ticket, "amount": 5_000}
    answers = await asyncio.gather(
        *(call(client, agent, TOOL, arguments, idempotency_key=f"two-{n}")
          for n, agent in enumerate((desk.agent, second) * 3))
    )  # fmt: skip
    assert [r.json()["status"] for r in answers].count("executed") == 1
    assert len(desk.sent()) == 1
    assert TICKET["provider"] == "intercom"
