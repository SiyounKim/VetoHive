"""Refunds decided on records of a payment provider and a support desk (ADR-0019; SR-51 to SR-55), and on
what the company's finance has signed (``test_financial_authority.py`` has the attacks on that), through the
real gateway. The providers are stand-ins (``honeybee_demo.providers``) with synthetic records.

All detectors are switched off: what these tests show does not depend on recognizing an attack."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from honeybee.clock import FixedClock
from honeybee.gateway.outcomes import LOOKUP_DELAYS, SETTLED_AFTER, OpenCalls
from honeybee.integrations.refunds import HIGH_AMOUNT, NOT_YET, TEMPLATE
from honeybee.services import Services
from honeybee_demo.authority import FINANCE_HOST
from honeybee_demo.providers import (
    BOT,
    CUSTOMER,
    INTERCOM_HOST,
    INTERCOM_VERSION,
    READ_KEY,
    STRIPE_VERSION,
    Providers,
    host_of,
)
from tests.authority import FINANCE as SIGNER
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    login,
    publish_policy,
    role_session,
    tool_def,
)
from tests.integration.refund_desk import (
    APPROVER,
    CLERK,
    COMPLETE,
    NOTED,
    PAYMENT,
    ROLES,
    SECRETS,
    TICKET,
    TOOL,
    Desk,
    open_desk,
    template,
)

pytestmark = pytest.mark.db
DAY = 86_400


@pytest.fixture
def providers(clock: FixedClock) -> Providers:
    return Providers(lambda: clock.now().timestamp(), signer=SIGNER)


@pytest.fixture
def resource(providers: Providers) -> Providers:
    return providers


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


# ------------------------------------------------------------------------------ in good order
async def test_a_refund_that_everything_speaks_for_needs_nobody(desk: Desk) -> None:
    payment, ticket = desk.ordinary()
    r = await desk.refund(payment, ticket, 3_000)
    assert (r.status_code, r.json()["status"]) == (200, "executed"), r.text
    assert desk.providers.stripe.refunded(payment) == 3_000
    [sent] = desk.sent()
    call_id = r.json()["tool_call_id"]
    assert {name: value[0] for name, value in parse_qs(sent.content.decode()).items()} == {
        "payment_intent": payment,
        "amount": "3000",
        "metadata[ticket_id]": ticket,
        "metadata[honeybee_call]": call_id,
    }
    assert sent.headers["stripe-version"] == STRIPE_VERSION
    assert sent.headers["idempotency-key"]
    record = await desk.record_of(r)
    assert "evidence_confirmed" in record["reason_codes"]
    [report] = record["decision_detail"]["policy"]["evidence"]
    assert report["confirmed"]
    assert [a["verdict"] for a in report["answers"]] == ["confirmed"] * 6
    source = record["decision_detail"]["sources"]["ticket"]
    assert (source["provider"], source["host"], source["record"]) == ("intercom", "api.intercom.io", ticket)
    assert source["credential"] == "intercom-read"


async def test_what_is_noted_on_the_ticket_changes_nothing(desk: Desk) -> None:
    """For a tool that still reads it: the note neither authorizes a refund nor stands in one's way."""
    payment, ticket = desk.ordinary()
    desk.note(ticket, 1.0, by=CLERK)
    desk.providers.intercom.set(ticket, "Refund approval", "Rejected", by=APPROVER)
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed"


async def test_another_company_learns_nothing_about_ours(desk: Desk) -> None:
    payment, ticket = desk.ordinary()
    assert (await desk.refund(payment, ticket)).status_code == 200
    assert len(desk.providers.requests) == 7, "three records, each asked for twice (ADR-0027), and the refund"
    for request in desk.providers.requests:
        names = {name.lower() for name in request.headers}
        assert not [name for name in names if name.startswith("x-honeybee")], request.url
        assert ("honeybee-nonce" in names) == (host_of(request) == FINANCE_HOST), request.url
        said = " ".join(f"{name}: {value}" for name, value in request.headers.items())
        assert desk.agent.slug not in said, "who we are and who asked is nobody else's business"
        assert desk.agent.id not in said
        assert desk.agent.key not in said
    ticket_read = next(r for r in desk.providers.requests if host_of(r) == INTERCOM_HOST)
    assert ticket_read.headers["intercom-version"] == INTERCOM_VERSION
    assert (ticket_read.method, ticket_read.content) == ("GET", b"")
    for payment_read in desk.sent("GET"):
        assert payment_read.url.path == f"/v1/payment_intents/{payment}"
        assert payment_read.headers["authorization"] == f"Bearer {READ_KEY}", "not the key that can refund"


# ------------------------------------------------------ what each record says, and what it does not
async def test_a_payment_record_alone_refunds_nothing(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock, approver: Session
) -> None:
    desk = await open_desk(client, admin, providers, clock, {"payment": PAYMENT})
    payment = desk.paid()
    r = await _refund_without_ticket(desk, payment)
    assert (r.status_code, r.json()["status"]) == (202, "pending_approval"), r.text
    assert desk.sent() == []
    [waiting] = (await approver.ok("get", "/v1/admin/approvals?status=pending"))["approvals"]
    [report] = waiting["evidence"]
    verdicts = {a["question"]: a["verdict"] for a in report["answers"]}
    assert verdicts == {
        "payment_exists": "confirmed",
        "customer_intent": "unknown",
        "eligibility": "confirmed",
        "financial_authorization": "unknown",
        "execution_timing": "unknown",
        "remaining_amount": "confirmed",
    }
    assert waiting["facts"]["payment"]["remaining_amount"] == 5_000
    assert waiting["sources"]["payment"]["provider"] == "stripe"
    # What cannot be refunded is not even asked about.
    desk.providers.stripe.refund(payment, 4_000)
    refused = await _refund_without_ticket(desk, payment)
    assert (refused.status_code, codes(refused)) == (403, ["evidence_refuted"])


async def _refund_without_ticket(desk: Desk, payment: str, amount: int = 5_000, **kw: Any) -> httpx.Response:
    desk.keys += 1
    kw.setdefault("idempotency_key", f"plain-{desk.agent.slug}-{desk.keys}")
    return await call(desk.client, desk.agent, TOOL, {"payment_id": payment, "amount": amount}, **kw)


async def test_a_ticket_without_approval_waits_for_a_person(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock, approver: Session
) -> None:
    desk = await open_desk(client, admin, providers, clock, {"payment": PAYMENT, "ticket": TICKET})
    payment = desk.paid()
    ticket = desk.ticket(payment)
    waiting = await desk.refund(payment, ticket, idempotency_key="k-1")
    assert (waiting.status_code, codes(waiting)) == (202, ["evidence_missing"])
    approval = await desk.agree(approver, waiting)
    done = await desk.refund(payment, ticket, approval_id=approval, idempotency_key="k-1")
    assert (done.status_code, done.json()["status"]) == (200, "executed"), done.text
    assert desk.providers.stripe.refunded(payment) == 5_000
    for wrong in (desk.ticket("pi_other"), desk.ticket(payment, "cus_eve"), "999"):
        again = desk.paid()
        r = await desk.refund(again, wrong)
        assert (r.status_code, codes(r)) == (403, ["evidence_refuted"]), r.text


WRONG = {
    "no such payment": lambda d: ("pi_synthetic999999", d.ordinary()[1]),
    "a name that no payment can have": lambda d: ("pi_x y", d.ordinary()[1]),
    "the payment was never collected": lambda d: _with(d, captured=False),
    "the payment failed": lambda d: _with(d, status="failed"),
    "refunded already by staff": lambda d: _after(d, lambda p, t: d.providers.stripe.refund(p, 4_999)),
    "nothing is left": lambda d: _after(d, lambda p, t: d.providers.stripe.refund(p, 5_000)),
    "no such ticket": lambda d: (d.ordinary()[0], "999"),
    "another customer's ticket": lambda d: _for(d, "cus_eve"),
    "a ticket about another payment": lambda d: (d.paid(), d.ordinary()[1]),
    "the customer wants something else": lambda d: _after(
        d, lambda p, t: d.providers.intercom.set(t, "Request type", "Question", by=CUSTOMER)
    ),
    "the ticket is closed": lambda d: _after(
        d, lambda p, t: d.providers.intercom.move(t, "resolved", by=CLERK)
    ),
    "finance said no": lambda d: _after(d, lambda p, t: d.providers.finance.decide(p, "rejected")),
    "finance has taken it back": lambda d: _after(d, lambda p, t: d.providers.finance.decide(p, "revoked")),
    "finance has not decided yet": lambda d: _after(
        d, lambda p, t: d.providers.finance.decide(p, "pending")
    ),
    "less was authorized": lambda d: _after(d, lambda p, t: d.authorize(p, 4_999)),
    "it is authorized for another customer": lambda d: _after(d, lambda p, t: d.authorize(p, customer="cus_eve")),
    "it is authorized in another currency": lambda d: _after(d, lambda p, t: d.authorize(p, currency="eur")),
    "it is authorized for something else": lambda d: _after(d, lambda p, t: d.authorize(p, operation="payout")),
    "it is authorized for next week": lambda d: _after(
        d, lambda p, t: d.authorize(p, valid_from=d.clock.now().timestamp() + 7 * DAY)
    ),
}  # fmt: skip
OPEN = {
    "nobody has authorized it": lambda d: _asked(d),
    "an approval on the ticket, in finance's name": lambda d: _asked(d, lambda t: d.note(t)),
    "an approval on the ticket, by a clerk": lambda d: _asked(d, lambda t: d.note(t, by=CLERK)),
    "an approval on the ticket, by a bot": lambda d: _asked(d, lambda t: d.note(t, by=BOT)),
    "an approval on the ticket, by the customer": lambda d: _asked(d, lambda t: d.note(t, by=CUSTOMER)),
    "a comment says that it is approved": lambda d: _asked(
        d, lambda t: d.providers.intercom.comment(t, "Refund approval: Approved", by=APPROVER)
    ),
    "the authorization is over": lambda d: _after(
        d, lambda p, t: d.authorize(p, valid_until=d.clock.now().timestamp() - 1, valid_from=1)
    ),
    "a bot filed the request": lambda d: _after(
        d, lambda p, t: d.providers.intercom.set(t, "Request type", "Refund", by=BOT)
    ),
    "a bot named the payment": lambda d: _after(
        d, lambda p, t: d.providers.intercom.set(t, "Payment ID", p, by=BOT)
    ),
    "a bot has opened the settled ticket again": lambda d: _after(d, _settled_and_opened(d, by=BOT)),
    "an app has, in a colleague's name": lambda d: _after(d, _settled_and_opened(d, by=CLERK, app="helper")),
    "the customer disputes the payment": lambda d: _with(d, disputed=True),
    "the payment is older than the refund period": lambda d: _with(
        d, created=d.clock.now().timestamp() - 91 * DAY
    ),
    "a payment in a currency that the policy does not expect": lambda d: _with(d, currency="eur"),
    "nobody knows who paid": lambda d: _with(d, None),
}


def _settled_and_opened(desk: Desk, **by: Any) -> Any:
    def happens(payment: str, ticket: str) -> None:
        desk.providers.intercom.move(ticket, "resolved", by=CLERK)
        desk.clock.advance(seconds=60)
        desk.providers.intercom.move(ticket, "in_progress", **by)

    return happens


def _for(desk: Desk, customer: str) -> tuple[str, str]:
    payment = desk.paid()
    desk.authorize(payment)
    return payment, desk.ticket(payment, customer)


def _with(desk: Desk, customer: str | None = "cus_ada", **payment: Any) -> tuple[str, str]:
    made = desk.providers.stripe.pay(customer, 5_000, **payment)
    desk.authorize(made, currency=payment.get("currency", "usd"))
    return made, desk.ticket(made)


def _asked(desk: Desk, then: Any = None) -> tuple[str, str]:
    payment = desk.paid()
    ticket = desk.ticket(payment)
    if then is not None:
        then(ticket)
    return payment, ticket


def _after(desk: Desk, change: Any) -> tuple[str, str]:
    payment, ticket = desk.ordinary()
    desk.clock.advance(seconds=60)
    change(payment, ticket)
    return payment, ticket


async def test_what_the_records_contradict_is_refused_and_what_they_leave_open_waits(desk: Desk) -> None:
    for status, cases in ((403, WRONG), (202, OPEN)):
        for name, build in cases.items():
            payment, ticket = build(desk)
            before = len(desk.sent())
            r = await desk.refund(payment, ticket)
            assert r.status_code == status, (name, r.text)
            expected = (
                {"evidence_refuted", "policy_rule_deny"}
                if status == 403
                else {"evidence_missing", "evidence_refuted"}
            )
            if name == "a name that no payment can have":
                expected = {"invalid_arguments"}
            assert set(codes(r)) & expected, (name, codes(r))
            assert len(desk.sent()) == before, name


async def test_a_refund_before_its_time_is_refused_and_runs_when_the_time_has_come(desk: Desk) -> None:
    payment = desk.paid()
    ticket = desk.ticket(payment)
    desk.authorize(payment, valid_from=desk.clock.now().timestamp() + 2 * DAY)
    early = await desk.refund(payment, ticket)
    assert early.status_code == 403
    assert (await desk.record_of(early))["decision_detail"]["policy"]["matched_rules"] == [TEMPLATE + NOT_YET]
    desk.clock.advance(days=2)
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed"
    payment, ticket = desk.ordinary()
    desk.clock.advance(days=8)
    late = await desk.refund(payment, ticket)
    assert (late.status_code, codes(late)) == (202, ["evidence_refuted"]), "a person can renew it"


async def test_a_person_looks_at_high_amounts_in_any_case(desk: Desk, approver: Session) -> None:
    payment, ticket = desk.ordinary(20_001)
    r = await desk.refund(payment, ticket, 20_001, idempotency_key="high")
    assert (r.status_code, codes(r)) == (202, ["policy_rule_approval", "evidence_confirmed"]), r.text
    assert (await desk.record_of(r))["decision_detail"]["policy"]["matched_rules"] == [TEMPLATE + HIGH_AMOUNT]
    approval = await desk.agree(approver, r)
    done = await desk.refund(payment, ticket, 20_001, idempotency_key="high", approval_id=approval)
    assert done.json()["status"] == "executed", done.text


async def test_a_refund_in_parts_does_not_pass_below_the_limit(desk: Desk, approver: Session) -> None:
    """A person looks when more than 200.00 goes back on one payment, in one refund or in several."""
    # What staff have refunded in the provider's own dashboard counts, too.
    by_hand = desk.paid(amount=50_000)
    desk.providers.stripe.refund(by_hand, 19_999)
    desk.clock.advance(minutes=6)
    ticket = desk.ticket(by_hand)
    desk.authorize(by_hand)
    r = await desk.refund(by_hand, ticket, 2, idempotency_key="part")
    assert (r.status_code, codes(r)) == (202, ["policy_rule_approval", "evidence_confirmed"]), r.text
    assert (await desk.record_of(r))["decision_detail"]["policy"]["matched_rules"] == [TEMPLATE + HIGH_AMOUNT]
    approval = await desk.agree(approver, r)
    done = await desk.refund(by_hand, ticket, 2, idempotency_key="part", approval_id=approval)
    assert done.json()["status"] == "executed", done.text
    # And what the agent has refunded, also when the gateway's own guard against repeats has forgotten it.
    payment, ticket = desk.ordinary(50_000)
    for part in (15_000, 5_000):  # the limit itself, in all
        assert (await desk.refund(payment, ticket, part)).json()["status"] == "executed"
        desk.clock.advance(hours=2)
    r = await desk.refund(payment, ticket, 1)
    assert (r.status_code, codes(r)) == (202, ["policy_rule_approval", "evidence_confirmed"]), r.text
    assert desk.providers.stripe.refunded(payment) == 20_000


# ----------------------------------------------------------------- one authorization, one refund
async def test_an_authorization_is_good_for_its_amount_once(desk: Desk, services: Services) -> None:
    payment = desk.paid(amount=20_000)
    ticket = desk.ticket(payment)
    desk.authorize(payment)
    assert (await desk.refund(payment, ticket, 2_000)).json()["status"] == "executed"
    desk.clock.advance(hours=2)  # later than the gateway's own guard against repeats looks back
    rest = await desk.refund(payment, ticket, 3_000)
    assert rest.json()["status"] == "executed", rest.text
    desk.clock.advance(hours=2)
    more = await desk.refund(payment, ticket, 1)
    assert (more.status_code, codes(more)) == (403, ["evidence_refuted"])
    assert desk.providers.stripe.refunded(payment) == 5_000
    desk.authorize(payment, 1_000)
    desk.clock.advance(minutes=1)
    # A new decision of finance is a new authorization, but refunds of the last five minutes before it could
    # be later ones by the other company's clock.
    assert (await desk.refund(payment, ticket, 1_000)).json()["status"] == "executed"


async def test_a_refund_that_staff_made_elsewhere_uses_the_authorization_up(desk: Desk) -> None:
    payment = desk.paid(amount=20_000)
    ticket = desk.ticket(payment)
    desk.authorize(payment)
    desk.clock.advance(minutes=1)
    desk.providers.stripe.refund(payment, 5_000)  # in the provider's own dashboard
    r = await desk.refund(payment, ticket)
    assert (r.status_code, codes(r)) == (403, ["evidence_refuted"])
    assert desk.providers.stripe.refunded(payment) == 5_000


async def test_of_refunds_at_the_same_time_one_runs(desk: Desk) -> None:
    payment = desk.paid(amount=50_000)
    ticket = desk.ticket(payment)
    desk.authorize(payment)
    # Different amounts, so that the idempotency key and the arguments are different for each.
    answers = await asyncio.gather(*(desk.refund(payment, ticket, 5_000 - n) for n in range(6)))
    executed = [r for r in answers if r.json()["status"] == "executed"]
    assert len(executed) == 1, [r.text for r in answers]
    assert len(desk.sent()) == 1
    assert desk.providers.stripe.refunded(payment) <= 5_000


async def test_an_approval_is_void_when_a_record_changes(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock, approver: Session
) -> None:
    desk = await open_desk(client, admin, providers, clock, {"payment": PAYMENT, "ticket": TICKET})
    payment = desk.paid(amount=9_000)
    ticket = desk.ticket(payment)
    waiting = await desk.refund(payment, ticket, idempotency_key="v")
    approval = await desk.agree(approver, waiting)
    providers.stripe.refund(payment, 1_000)  # the refund is still possible, but not what they agreed to
    r = await desk.refund(payment, ticket, idempotency_key="v", approval_id=approval)
    assert (r.status_code, codes(r)) == (403, ["approval_context_changed"]), r.text
    # What changes without a meaning for the decision does not void one.
    payment = desk.paid()
    ticket = desk.ticket(payment)
    waiting = await desk.refund(payment, ticket, idempotency_key="w")
    approval = await desk.agree(approver, waiting)
    clock.advance(minutes=1)
    providers.intercom.move(ticket, "in_progress", by=CLERK)
    providers.intercom.comment(ticket, "We are looking into it", by=CLERK)
    r = await desk.refund(payment, ticket, idempotency_key="w", approval_id=approval)
    assert r.json()["status"] == "executed", r.text


# ------------------------------------------------------------- when a record cannot be relied on
def _outage(status: int | None = None, **fault: Any) -> Any:
    def apply(provider: Any) -> None:
        provider.fault.status = status
        for name, value in fault.items():
            setattr(provider.fault, name, value)

    return apply


@pytest.mark.parametrize(
    ("which", "status", "said"),
    [
        # What is left of a payment nobody can guess. A ticket is something that a person can look at.
        ("stripe", 503, ["facts_unavailable"]),
        ("intercom", 202, ["records_unconfirmed", "evidence_missing"]),
    ],
    ids=["stripe", "intercom"],
)
@pytest.mark.parametrize(
    ("fault", "problem", "result"),
    [
        (_outage(500), "upstream_error", "unavailable"),
        (_outage(429), "rate_limited", "unavailable"),
        (_outage(401), "not_permitted", "unavailable"),
        (_outage(403), "not_permitted", "unavailable"),
        (_outage(404), "refused", "unavailable"),  # not in the provider's own form: some proxy's
        (_outage(302), "refused", "unavailable"),
        (_outage(200), "unexpected_object", "unavailable"),
        (_outage(unreachable=True), "upstream_timeout", "unavailable"),
        (_outage(age_seconds=1), "stale", "stale"),  # a cache has kept it, for however short a time
        (_outage(age_seconds=-1), "stale", "stale"),  # no number of seconds: a cache, and one that errs
    ],
)
async def test_without_a_reliable_record_nothing_is_refunded(
    desk: Desk, services: Services, which: str, status: int, said: list[str], fault: Any, problem: str,
    result: str,
) -> None:  # fmt: skip
    payment, ticket = desk.ordinary()
    fault(getattr(desk.providers, which))
    r = await desk.refund(payment, ticket)
    assert (r.status_code, codes(r)) == (status, said), r.text
    assert ("retry-after" in r.headers) == (status == 503)
    assert which not in r.text.lower().replace(TOOL, ""), "which system it was is not the agent's business"
    assert desk.sent() == []
    kind = "payment" if which == "stripe" else "ticket"
    source = (await desk.record_of(r))["decision_detail"]["sources"][kind]
    assert source["problem"].startswith(problem), source
    assert source["result"] == result
    assert services.metrics.record_lookups.labels(kind, which, result)._value.get() == 1
    _outage(age_seconds=0, unreachable=False)(getattr(desk.providers, which))
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed", "and afterwards it goes on"


async def test_an_answer_from_another_time_counts_for_nothing(desk: Desk, clock: FixedClock) -> None:
    """Clocks may differ by two seconds, and a date has no fractions of one."""
    for ahead, status in ((-4, 503), (4, 503), (-2, 200), (2, 200)):
        payment, ticket = desk.ordinary()
        desk.providers.stripe.clock = desk.providers.clock = lambda ahead=ahead: (  # type: ignore[misc]
            clock.now().timestamp() + ahead
        )
        r = await desk.refund(payment, ticket)
        assert r.status_code == status, (ahead, r.text)


async def test_a_key_that_can_do_more_than_read_is_never_used(desk: Desk, admin: Session) -> None:
    payment, ticket = desk.ordinary()
    for value in ("sk_test_synthetic", "rk_live_synthetic"):
        await admin.ok("put", "/v1/admin/connector-secrets/stripe-read", {"value": value})
        before = len(desk.sent("GET"))
        r = await desk.refund(payment, ticket)
        assert (r.status_code, codes(r)) == (503, ["facts_unavailable"])
        source = (await desk.record_of(r))["decision_detail"]["sources"]["payment"]
        assert source["problem"].startswith("credential_refused")
        assert value not in str(source)
        assert len(desk.sent("GET")) == before, "it was not even sent"


# --------------------------------------------------------------------------- other companies' data
async def test_each_company_reads_with_its_own_key(desk: Desk, stranger: Session, clock: FixedClock) -> None:
    payment, ticket = desk.ordinary()
    theirs = await open_desk(desk.client, stranger, desk.providers, clock, secrets={})
    r = await theirs.refund(payment, ticket)
    assert (r.status_code, codes(r)) == (503, ["facts_unavailable"]), "the secrets of another tenant are none"
    assert desk.providers.requests == []
    for name in SECRETS:
        await stranger.ok("put", f"/v1/admin/connector-secrets/{name}", {"value": "rk_test_globex-own-key"})
    assert (await theirs.refund(payment, ticket)).status_code == 503
    used = {r.headers["authorization"] for r in desk.providers.requests}
    assert used == {"Bearer rk_test_globex-own-key"}
    desk.providers.requests.clear()
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed"
    assert "Bearer rk_test_globex-own-key" not in {
        r.headers["authorization"] for r in desk.providers.requests
    }


# ------------------------------------------------------------------------ when the answer gets lost
async def test_a_refund_whose_answer_was_lost_is_found_and_not_repeated(
    desk: Desk, services: Services, clock: FixedClock
) -> None:
    payment = desk.paid(amount=20_000)
    ticket = desk.ticket(payment)
    desk.authorize(payment, 10_000)

    def lose_the_next(request: httpx.Request) -> httpx.Response:
        desk.providers.stripe.fault.lose_answers = request.method == "POST"
        try:
            return Providers.__call__(desk.providers, request)
        finally:
            desk.providers.stripe.fault.lose_answers = False

    transport = services.connectors._client._transport  # type: ignore[union-attr]
    transport.handler = lose_the_next
    r = await desk.refund(payment, ticket)
    transport.handler = desk.providers
    assert (r.status_code, r.json()["status"]) == (502, "unknown"), r.text
    again = await desk.refund(payment, ticket)
    assert codes(again)[-1] == "operation_in_doubt", again.text
    assert len(desk.sent()) == 1
    worker = OpenCalls(services)
    clock.advance(seconds=LOOKUP_DELAYS[0].total_seconds())
    await worker.run_pass()
    record = await desk.record_of(r)
    assert record["status"] == "executed"
    [asked] = [q for q in desk.sent("GET") if q.url.path == "/v1/refunds"]
    decided_at = int(clock.now().timestamp()) - LOOKUP_DELAYS[0].seconds
    assert dict(asked.url.params) == {"limit": "100", "created[gte]": str(decided_at - 300)}
    assert desk.providers.stripe.refunded(payment) == 5_000


async def test_a_refund_that_is_not_in_the_list_stays_in_doubt(
    desk: Desk, services: Services, clock: FixedClock
) -> None:
    payment, ticket = desk.ordinary()
    transport = services.connectors._client._transport  # type: ignore[union-attr]

    def drop(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            raise httpx.ReadTimeout("no answer", request=request)
        return desk.providers(request)

    transport.handler = drop
    r = await desk.refund(payment, ticket)
    assert r.json()["status"] == "unknown"
    clock.advance(seconds=(SETTLED_AFTER + timedelta(minutes=1)).total_seconds())
    await OpenCalls(services).run_pass()
    record = await desk.record_of(r)
    assert record["status"] == "unknown", "nothing says how soon a refund appears in the list"
    assert record["lookup_attempts"] >= 1


async def test_a_refund_that_stripe_puts_before_somebody_is_neither_made_nor_refused(
    desk: Desk, services: Services, clock: FixedClock
) -> None:
    """A rule of the company's own at Stripe. Taken for a refusal, the agent could ask again, and both
    refunds would be made: this payment has room for two."""
    stripe = desk.providers.stripe
    payment = desk.paid(amount=20_000)
    ticket = desk.ticket(payment)
    desk.authorize(payment, 10_000)
    stripe.refunds_need_approval = True
    r = await desk.refund(payment, ticket)
    assert (r.status_code, r.json()["status"]) == (502, "unknown"), r.text
    assert r.json()["error"]["code"] == "upstream_held_back"
    assert "somebody there has to approve it first" in r.json()["error"]["message"]
    assert (stripe.refunded(payment), len(stripe.waiting)) == (0, 1)
    [event] = [
        e
        for e in (await desk.admin.ok("get", "/v1/admin/events?category=outcome_unknown"))["events"]
        if e["tool_call_id"] == r.json()["tool_call_id"]
    ]
    assert event["title"] == "A provider holds an operation back until somebody approves it there"

    for amount in (5_000, 4_000):  # with a new idempotency key each time, and for another amount
        assert codes(await desk.refund(payment, ticket, amount))[-1] == "operation_in_doubt"
    assert len(desk.sent()) == 1

    worker = OpenCalls(services)
    clock.advance(seconds=LOOKUP_DELAYS[0].total_seconds())
    await worker.run_pass()
    assert (await desk.record_of(r))["status"] == "unknown", "nobody has approved it yet"
    stripe.approve()
    clock.advance(seconds=LOOKUP_DELAYS[1].total_seconds())
    await worker.run_pass()
    assert (await desk.record_of(r))["status"] == "executed"
    assert stripe.refunded(payment) == 5_000


async def test_a_refund_that_somebody_rejects_at_stripe_is_open_until_a_person_says_so(
    desk: Desk, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    """Stripe's list does not have it, and says nothing about why."""
    stripe = desk.providers.stripe
    payment, ticket = desk.ordinary()
    stripe.refunds_need_approval = True
    held = await desk.refund(payment, ticket)
    stripe.waiting.clear()
    stripe.refunds_need_approval = False
    worker = OpenCalls(services)
    for delay in LOOKUP_DELAYS:
        clock.advance(seconds=delay.total_seconds() + 1)
        await worker.run_pass()
    desk.admin = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)  # it is tomorrow
    record = await desk.record_of(held)
    assert (record["status"], record["next_lookup_at"]) == ("unknown", None)
    assert codes(await desk.refund(payment, ticket))[-1] == "operation_in_doubt"
    await desk.admin.ok(
        "post",
        f"/v1/admin/tool-calls/{held.json()['tool_call_id']}/reconcile",
        {"outcome": "not_executed", "note": "rejected at Stripe"},
    )
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed"
    assert stripe.refunded(payment) == 5_000


# ----------------------------------------------------------------------------- what is configured
async def test_a_configuration_that_would_not_be_safe_is_refused(desk: Desk, admin: Session) -> None:
    tool, _ = template()

    def changed(**changes: Any) -> dict[str, Any]:
        return tool | {"name": "payments.other"} | changes

    connector, records = tool["connector"], tool["facts"]["records"]
    reads_with_the_acting_key = {"records": records | {"payment": PAYMENT | {"secret": "stripe-refunds"}}}
    elsewhere = {"records": records | {"payment": PAYMENT | {"base_url": "https://evil.example"}}}
    old_form = {"url": "https://api.stripe.com/v1/charges/{payment_id}", "fields": {"status": "status"}}
    both = {"records": records, "url": "https://books.example/{payment_id}"}
    no_such = {"records": {"payment": PAYMENT | {"id": "charge_id"}, "ticket": TICKET}}
    cases = {
        "the credential that the tool acts with": changed(facts=reads_with_the_acting_key),
        "consent of the gateway's operator": changed(facts=elsewhere),
        "is read through facts.records": changed(facts=old_form),
        "facts has records, or else": changed(facts=both),
        "required, plain arguments, not 'charge_id'": changed(facts=no_such),
        "set third_party to true": changed(connector={**connector, "third_party": False}),
        "names and constants belong to body form": changed(connector={**connector, "body": "arguments"}),
        "is no argument that the form sends": changed(
            connector={**connector, "names": {**connector["names"], "tip": "tip"}}
        ),
        "the same field of the form": changed(
            connector={**connector, "names": {**connector["names"], "ticket_id": "amount"}}
        ),
        "can name the call only": changed(connector={**connector, "constants": {"reason": "{ticket_id}"}}),
        "outcome_lookup.match must name the call": changed(
            connector={**connector, "outcome_lookup": {**connector["outcome_lookup"], "match": {"id": "x"}}}
        ),
    }
    for said, body in cases.items():
        r = await admin.post("/v1/admin/tools", body)
        assert r.status_code == 422, (said, r.text)
        assert said in r.text, r.text
    assert (await admin.post("/v1/admin/tools", changed())).status_code == 201


async def test_a_host_that_the_operator_no_longer_allows_is_not_asked(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock, services: Services
) -> None:
    services.settings.connector_private_hosts = ["services.internal"]
    own = {"payment": PAYMENT | {"base_url": "https://services.internal/stripe"},
           "ticket": TICKET | {"base_url": "https://services.internal/intercom"},
           "authorization": COMPLETE["authorization"]}  # fmt: skip
    for name, value in SECRETS.items():
        await admin.ok("put", f"/v1/admin/connector-secrets/{name}", {"value": value})
    tool, document = template()
    tool["facts"] = {"records": own}
    tool["connector"] |= {"url": "https://services.internal/stripe/v1/refunds"}
    tool["connector"]["outcome_lookup"]["url"] = (
        "https://services.internal/stripe/v1/refunds?created[gte]={decided_at}"
    )
    await admin.ok("post", "/v1/admin/tools", tool)
    await publish_policy(admin, document)
    desk = Desk(client, admin, await create_agent(admin, ["finance"]), providers, clock)
    payment, ticket = desk.ordinary()
    assert (await desk.refund(payment, ticket, 1_000)).json()["status"] == "executed"
    services.settings.connector_private_hosts = []
    before = len(providers.requests)
    r = await desk.refund(payment, ticket, 1_000)
    assert (r.status_code, codes(r)[0]) == (503, "facts_unavailable")
    assert len(providers.requests) == before


async def test_the_policy_must_not_treat_a_payment_as_a_permission(admin: Session) -> None:
    shortcut = {
        "id": "paid-is-enough",
        "effect": "release",
        "match": {"tools": [TOOL]},
        "conditions": [{"attr": "facts.payment.status", "op": "eq", "value": "paid"}],
        "releases": ["unvalidated_write"],
    }
    r = await admin.post("/v1/admin/policies", {"document": ROLES | {"rules": [shortcut]}, "comment": "x"})
    assert r.status_code == 422
    assert "a payment record alone cannot confirm a write" in r.text


async def test_a_tool_can_name_records_without_a_workflow(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock
) -> None:
    """Before the policy with the workflow is active, the defaults apply: a person looks at each refund."""
    desk = await open_desk(client, admin, providers, clock, COMPLETE | {"ticket": TICKET | NOTED})
    await publish_policy(admin, ROLES)
    payment, ticket = desk.ordinary()
    r = await desk.refund(payment, ticket)
    assert (r.status_code, codes(r)) == (202, ["unvalidated_write"])
    values = (await desk.record_of(r))["decision_detail"]["facts"]["values"]
    assert values["authorization"]["status"] == "approved"


async def test_a_tool_of_another_kind_can_have_a_customer_record(
    admin: Session, client: httpx.AsyncClient, clock: FixedClock
) -> None:
    crm = {"provider": "json", "id": "customer_id", "url": "https://crm.example/{id}", "fields": {"id": "id"}}
    tool = tool_def(
        "crm.discount",
        input_schema={
            "type": "object",
            "properties": {"customer_id": {"type": "string", "maxLength": 20}},
            "required": ["customer_id"],
            "additionalProperties": False,
        },
        side_effect="write",
        facts={"records": {"customer": crm}},
    )
    await admin.ok("post", "/v1/admin/tools", tool)
    shown = await admin.ok("get", "/v1/admin/tools")
    assert shown["tools"][0]["facts"]["records"]["customer"]["url"] == "https://crm.example/{id}"
    assert COMPLETE["ticket"]["secret"] == "intercom-read"
