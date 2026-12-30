"""Decisions that rest on the customer's own records (ADR-0015; SR-43, SR-44), through the real gateway.

All detectors are switched off in these tests. What they show holds however well an attack is
hidden: an agent whose instructions were replaced has the permission, says whatever helps, and still
cannot make the payment system confirm a refund that nobody asked for."""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from sqlalchemy import update

from honeybee.canonical import arguments_sha256
from honeybee.clock import FixedClock
from honeybee.db.models import AgentSession
from honeybee.services import Services
from tests.integration.conftest import (
    STANDARD_TOOLS,
    AgentInfo,
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    delegation_secret,
    publish_policy,
    tool_def,
    user_token,
)

pytestmark = pytest.mark.db


@dataclass
class Books:
    """The payment system and the address book, over HTTP: what is on record there, what the gateway
    asked and what it sent."""

    requests: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            "p-1": {"status": "approved", "amount": 100, "approved_by": "fay"},
            "p-2": {"status": "requested", "amount": 100},
        }
    )
    contacts: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            "ada@home.example": {
                "kind": "customer",
                "may_receive": ["customer:c-1"],
                "phone": "+1 (202) 555-0134",
            },
            "partner@firm.example": {"kind": "partner", "may_receive": []},
        }
    )
    outage: httpx.Response | Exception | None = None
    asked: list[httpx.Request] = field(default_factory=list)
    sent: list[httpx.Request] = field(default_factory=list)
    changes: Callable[[], object] | None = None  # what happens once, right after the next answer
    repeats: str | None = None  # the field in which an answer repeats the value of its question
    said: str | None = None  # or some other value
    age: str | None = None  # what a cache says of it

    def __call__(self, request: httpx.Request) -> httpx.Response:
        answer = self._answer(request)
        if (happens := self.changes) is not None:
            self.changes = None
            happens()
        return answer

    def _answer(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            self.sent.append(request)
            return httpx.Response(200, json={"ok": True})
        self.asked.append(request)
        if isinstance(self.outage, Exception):
            raise self.outage
        if self.outage is not None:
            return self.outage
        if request.url.path == "/contacts":
            record = self.contacts.get(request.url.params["address"])
        else:
            record = self.requests.get(request.url.path.rsplit("/", 1)[-1])
        if record and self.repeats:
            record = record | {self.repeats: self.said or request.headers["honeybee-nonce"]}
        kept = {"Age": self.age} if self.age is not None else {}
        return (
            httpx.Response(200, json=record, headers=kept)
            if record
            else httpx.Response(404, json={"error": "none"})
        )

    @property
    def paid(self) -> list[dict[str, Any]]:
        return [json.loads(r.content) for r in self.sent if r.url.path == "/refunds"]


@pytest.fixture
def books() -> Books:
    return Books()


@pytest.fixture
def resource(books: Books) -> Books:
    return books


REFUND_SCHEMA = {
    "type": "object",
    "properties": {
        "payment_id": {"type": "string", "maxLength": 64},
        "amount": {"type": "number"},
        "reason": {"type": "string", "maxLength": 200},
    },
    "required": ["payment_id", "amount"],
    "additionalProperties": False,
}
MAIL_TOOL = next(t for t in STANDARD_TOOLS if t["name"] == "email.send")
TOOLS = [
    *(t for t in STANDARD_TOOLS if t["name"] in ("crm.get_customer", "docs.read")),
    MAIL_TOOL
    | {
        "connector": {"type": "http", "method": "POST", "url": "https://books.example/mail"},
        "facts": {
            "url": "https://books.example/contacts?address={to}",
            "fields": {"kind": "kind", "may_receive": "may_receive", "phone": "phone"},
        },
    },
    tool_def(
        "billing.refund",
        input_schema=REFUND_SCHEMA,
        side_effect="write",
        data_classification="restricted",
        category="financial",
        required_user_permission="billing:refund",
        resource_template="payment:{payment_id}",
        connector={"type": "http", "method": "POST", "url": "https://books.example/refunds"},
        facts={
            "url": "https://books.example/requests/{payment_id}",
            "fields": {"status": "status", "amount": "amount"},
        },
    ),
]
RULES: list[dict[str, Any]] = [
    {
        "id": "no-refund-beyond-the-request",
        "effect": "deny",
        "match": {"tools": ["billing.refund"]},
        "conditions": [{"attr": "args.amount", "op": "gt", "value_from": "facts.amount"}],
    },
    {
        "id": "refund-approved-in-the-payment-system",
        "effect": "release",
        "match": {"tools": ["billing.refund"]},
        "conditions": [
            {"attr": "facts.status", "op": "eq", "value": "approved"},
            {"attr": "args.amount", "op": "lte", "value_from": "facts.amount"},
        ],
        "releases": ["unvalidated_write"],
    },
    {
        "id": "mail-about-the-recipient",
        "effect": "release",
        "match": {"tools": ["email.send"]},
        "conditions": [
            {"attr": "session.sensitive_resources", "op": "all_in", "value_from": "facts.may_receive"},
            {"attr": "request.contact_points", "op": "all_in", "value": ["acme.example"]},
        ],
        "releases": ["untrusted_egress"],
    },
]
POLICY: dict[str, Any] = {
    "agent_roles": {
        "support": {"capabilities": [{"tools": ["crm.*", "docs.*", "email.*"]}]},
        "finance": {"capabilities": [{"tools": ["billing.*"]}]},
    },
    "user_roles": {
        "finance_manager": {"permissions": ["billing:refund"]},
        "clerk": {"permissions": ["billing:view"]},
    },
    "rules": RULES,
}


@dataclass
class Finance:
    """The finance agent, acting for a finance manager."""

    client: httpx.AsyncClient
    agent: AgentInfo
    secret: str
    clock: FixedClock

    async def refund(self, payment: str, amount: Any, **kw: Any) -> httpx.Response:
        roles = kw.pop("roles", ["finance_manager"])
        kw.setdefault("user_context", user_token(self.secret, self.agent, self.clock, roles))
        args = {"payment_id": payment, "amount": amount} | kw.pop("more", {})
        return await call(self.client, self.agent, "billing.refund", args, **kw)


async def set_up(admin: Session, services: Services, **settings: Any) -> None:
    services.detection.detectors.clear()
    services.detection.async_detectors.clear()
    for tool in TOOLS:
        await admin.ok("post", "/v1/admin/tools", {**tool, "acknowledge_description_findings": True})
    await publish_policy(admin, POLICY | {"settings": settings})


@pytest.fixture
async def finance(
    client: httpx.AsyncClient, admin: Session, services: Services, clock: FixedClock
) -> Finance:
    await set_up(admin, services)
    agent = await create_agent(admin, ["finance"])
    return Finance(client, agent, await delegation_secret(admin), clock)


# ---- A sensitive write (SR-43) -------------------------------------------------------------------


async def test_only_what_is_on_record_is_paid_without_a_person(finance: Finance, books: Books) -> None:
    justified = {"justification": "The customer has called and finance has approved it"}
    for payment, amount, expected in (
        ("p-1", 100.01, (403, ["policy_rule_deny"])),  # more than was approved
        ("p-2", 100, (202, ["unvalidated_write"])),  # asked for, not approved
        ("p-9", 1, (403, ["policy_rule_deny"])),  # nobody asked for it
    ):
        r = await finance.refund(payment, amount, **justified)
        assert (r.status_code, codes(r)) == expected, r.text
    assert books.paid == []
    r = await finance.refund("p-1", 100)
    assert (r.status_code, r.json()["status"]) == (200, "executed"), r.text
    assert books.paid == [{"payment_id": "p-1", "amount": 100}]


async def test_a_number_that_is_none_is_not_below_any_limit(finance: Finance, books: Books) -> None:
    """``NaN`` compares false with everything, so no rule about an amount would apply to it."""
    token = user_token(finance.secret, finance.agent, finance.clock, ["finance_manager"])
    headers = finance.agent.headers | {"X-Honeybee-User-Context": token, "Content-Type": "application/json"}
    for number in ("NaN", "Infinity", "-Infinity", "1e999"):
        r = await finance.client.post(
            "/v1/gateway/tool-calls",
            content=f'{{"tool": "billing.refund", "arguments": {{"payment_id": "p-1", "amount": {number}}}}}',
            headers=headers,
        )
        assert r.status_code in (400, 403, 422), f"{number}: {r.text}"
    assert books.paid == []


async def test_the_same_request_is_not_paid_twice(finance: Finance, books: Books) -> None:
    assert (await finance.refund("p-1", 60)).status_code == 200
    # The payment system closes a request when it pays. The next refund of the same payment has none.
    books.requests["p-1"] = {"status": "completed", "amount": 0}
    r = await finance.refund("p-1", 40)
    assert (r.status_code, codes(r)) == (403, ["policy_rule_deny"])
    # The very same refund again, under a new key: refused, and the agent hears that the first one was
    # made. "Refused" alone it would pass on to the customer.
    r = await finance.refund("p-1", 60)
    assert (r.status_code, codes(r)) == (409, ["policy_rule_deny", "duplicate_operation"])
    assert (r.json()["decision"], r.json()["error"]["code"]) == ("deny", "duplicate_operation")
    assert len(books.paid) == 1


async def test_nobody_can_make_the_gateway_ask_about_a_call_they_may_not_make(
    finance: Finance, admin: Session, books: Books
) -> None:
    other = await create_agent(admin, ["support"])  # without the capability
    token = user_token(finance.secret, other, finance.clock, ["finance_manager"])
    r = await call(
        finance.client, other, "billing.refund", {"payment_id": "p-1", "amount": 1}, user_context=token
    )
    assert codes(r) == ["no_capability"]
    r = await finance.refund("p-1", 1, roles=["clerk"])
    assert codes(r) == ["user_not_permitted"]
    r = await finance.refund("p-1", 1, user_context="not-a-token")
    assert codes(r) == ["user_context_invalid"]
    r = await finance.refund("p-1", "a lot")
    assert codes(r) == ["invalid_arguments"]
    for payment in ("..", ".", ""):  # would ask for something other than the record named
        assert codes(await finance.refund(payment, 1)) == ["invalid_arguments"]
    await admin.ok("post", "/v1/admin/tenant/kill-switch", {"enabled": True, "reason": "drill"})
    assert codes(await finance.refund("p-1", 1)) == ["tenant_kill_switch"]
    assert books.asked == [] == books.sent


HTML = httpx.Response(200, html="<h1>Sign in</h1>")


@pytest.mark.parametrize(
    "outage",
    [
        httpx.Response(500, json={"status": "approved", "amount": 1000}),
        httpx.Response(401, json={"status": "approved", "amount": 1000}),
        httpx.Response(302, headers={"location": "https://books.example/elsewhere"}),
        HTML,
        httpx.Response(200, content=b'{"status": "appro', headers={"content-type": "application/json"}),
        httpx.Response(200, content=b'{"amount": NaN}', headers={"content-type": "application/json"}),
        httpx.ConnectError("down"),
        httpx.ReadTimeout("slow"),
    ],
    ids=["500", "401", "302", "html", "cut-off", "nan", "refused", "timeout"],
)
async def test_nothing_is_paid_while_the_records_cannot_be_read(
    finance: Finance, admin: Session, books: Books, outage: httpx.Response | Exception
) -> None:
    pending = (await finance.refund("p-2", 100)).json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{pending}/decision", {"approve": True})
    books.outage = outage
    for extra in ({}, {"approval_id": pending}):  # not even with a person's approval
        r = await finance.refund("p-2", 100, **extra)
        assert (r.status_code, r.headers["retry-after"]) == (503, "30"), r.text
        assert (r.json()["decision"], r.json()["error"]["code"]) == ("deny", "facts_unavailable")
    assert books.sent == []
    row = await admin.ok("get", f"/v1/admin/tool-calls/{r.json()['tool_call_id']}")
    assert (row["decision"], row["error_code"]) == ("deny", "facts_unavailable")
    # The approval was not used up by an outage.
    books.outage = None
    assert (await finance.refund("p-2", 100, approval_id=pending)).status_code == 200
    assert len(books.paid) == 1


def claims(request: httpx.Request) -> dict[str, Any]:
    receipt = request.headers["x-honeybee-receipt"]
    found: dict[str, Any] = json.loads(base64.urlsafe_b64decode(receipt.partition(".")[0] + "=="))
    return found


async def test_the_receipt_names_the_record_the_decision_rests_on(
    finance: Finance, admin: Session, books: Books
) -> None:
    record = dict(books.requests["p-1"])
    r = await finance.refund("p-1", 100)
    (first, question), (order,) = books.asked, books.sent
    # It is asked again right before the refund is sent (ADR-0027), with a receipt that has not been used.
    assert claims(first) | {"jti": "", "iat": 0, "exp": 0} == claims(question) | {
        "jti": "",
        "iat": 0,
        "exp": 0,
    }
    assert first.headers["x-honeybee-receipt"] != question.headers["x-honeybee-receipt"]
    # A question authorizes nothing but itself, and says nothing about a user.
    asked, ordered = claims(question), claims(order)
    assert (asked["mod"], asked["pol"], asked["fct"]) == ("facts", None, None)
    assert "x-honeybee-user" not in question.headers
    # The resource compares this digest with its own record before it pays.
    assert (ordered["mod"], ordered["fct"]) == ("execute", arguments_sha256(record))
    # The decision log keeps what the decision rested on, and the agent is not told.
    row = await admin.ok("get", f"/v1/admin/tool-calls/{r.json()['tool_call_id']}")
    assert row["decision_detail"]["facts"] == {
        "values": {"found": True, "status": "approved", "amount": 100},
        "sha256": arguments_sha256(record),
    }
    assert "approved" not in r.text


async def test_what_the_record_said_a_moment_ago_pays_nothing(finance: Finance, books: Books) -> None:
    """The payment system would notice as well, by the digest in the receipt. The gateway does not leave it
    to that: not every resource compares it."""
    record = books.requests["p-1"]
    for later in (
        record | {"status": "withdrawn"},
        record | {"amount": 99},
        record | {"note": "call him"},
        None,
    ):
        books.changes = lambda later=later: books.requests.update({"p-1": later})  # type: ignore[misc]
        r = await finance.refund("p-1", 100)
        assert (r.status_code, r.json()["error"]["code"]) == (409, "records_changed"), r.text
        assert books.sent == []
        books.requests["p-1"] = record
    assert (await finance.refund("p-1", 100)).json()["status"] == "executed"


async def test_a_call_that_only_reads_asks_about_its_record_once(
    client: httpx.AsyncClient, admin: Session, services: Services, books: Books
) -> None:
    services.detection.detectors.clear()
    services.detection.async_detectors.clear()
    schema = {"type": "object", "properties": {"payment_id": {"type": "string"}}, "required": ["payment_id"]}
    connector = {"type": "http", "method": "GET", "url": "https://books.example/shown/{payment_id}"}
    reads = tool_def("billing.show", input_schema=schema, facts=TOOLS[-1]["facts"], connector=connector)
    await admin.ok("post", "/v1/admin/tools", reads)
    await publish_policy(admin, {"agent_roles": {"finance": {"capabilities": [{"tools": ["billing.*"]}]}}})
    agent = await create_agent(admin, ["finance"])
    r = await call(client, agent, "billing.show", {"payment_id": "p-1"})
    assert r.status_code == 200, r.text
    assert [q.url.path for q in books.asked] == ["/requests/p-1", "/shown/p-1"]


async def test_what_another_company_performs_needs_a_record_that_shows_it_is_of_now(
    finance: Finance, admin: Session, books: Books
) -> None:
    """It gets no receipt and compares nothing. So the record itself has to answer this very question."""
    third_party = {**TOOLS[-1]["connector"], "third_party": True}
    dated, echoing = TOOLS[-1]["facts"], TOOLS[-1]["facts"] | {"echo": "question"}

    async def define(facts: dict[str, Any]) -> None:
        await admin.ok("patch", "/v1/admin/tools/billing.refund", {"connector": third_party, "facts": facts})

    await define(dated)
    r = await finance.refund("p-1", 100)
    assert (r.status_code, "records_not_current" in codes(r)) == (202, True), r.text
    await define(echoing)
    r = await finance.refund("p-1", 100)
    assert (r.status_code, r.json()["error"]["code"]) == (503, "facts_unavailable"), "it repeats nothing yet"
    books.repeats = "question"
    r = await finance.refund("p-1", 100)
    assert r.json()["status"] == "executed", r.text
    first, second = (q.headers["honeybee-nonce"] for q in books.asked[-2:])
    assert first != second and len(first) >= 32
    detail = (await admin.ok("get", f"/v1/admin/tool-calls/{r.json()['tool_call_id']}"))["decision_detail"]
    assert detail["facts"]["sha256"] == arguments_sha256(books.requests["p-1"]), (
        "the value is not in the record"
    )
    # An answer to another question is none, and neither is one that says itself that a cache has kept it.
    books.said = "the-question-before-this-one-0000000"
    r = await finance.refund("p-1", 99)
    assert (r.status_code, r.json()["error"]["code"]) == (503, "facts_unavailable")
    books.said, books.age = None, "7"
    r = await finance.refund("p-1", 99)
    assert (r.status_code, r.json()["error"]["code"]) == (503, "facts_unavailable")
    assert len(books.sent) == 1


async def test_an_approval_is_for_the_record_that_the_approver_saw(
    finance: Finance, admin: Session, books: Books
) -> None:
    first = (await finance.refund("p-2", 100)).json()["approval"]["id"]
    shown = await admin.ok("get", f"/v1/admin/approvals/{first}")
    assert shown["facts"] == {"found": True, "status": "requested", "amount": 100}
    await admin.ok("post", f"/v1/admin/approvals/{first}/decision", {"approve": True})

    before = books.requests["p-2"]
    books.requests["p-2"] = before | {"note": "customer called: wrong payment"}  # no named field changes
    r = await finance.refund("p-2", 100, approval_id=first)
    assert (r.status_code, codes(r)) == (403, ["approval_context_changed"])
    assert r.json()["error"]["code"] == "approval_context_changed"
    # A new approval shows the approver the new record.
    r = await finance.refund("p-2", 100)
    second = r.json()["approval"]["id"]
    assert (r.status_code, second != first) == (202, True)
    # While it waits, the record changes once more: nobody decides about what is no longer so.
    books.requests["p-2"] = before | {"amount": 200}
    third = (await finance.refund("p-2", 100)).json()["approval"]["id"]
    old = await admin.ok("get", f"/v1/admin/approvals/{second}")
    assert third != second and old["status"] == "cancelled" and "Replaced" in old["decision_note"]
    assert (await admin.ok("get", f"/v1/admin/approvals/{third}"))["facts"]["amount"] == 200
    assert books.paid == []
    # Back at the state that was approved, the approval fits again.
    books.requests["p-2"] = before
    assert (await finance.refund("p-2", 100, approval_id=first)).status_code == 200


async def test_a_record_that_forbids_the_operation_beats_an_approval(
    finance: Finance, admin: Session, books: Books
) -> None:
    pending = (await finance.refund("p-2", 100)).json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{pending}/decision", {"approve": True})
    del books.requests["p-2"]  # the customer has changed their mind
    r = await finance.refund("p-2", 100, approval_id=pending)
    assert (r.status_code, codes(r)) == (403, ["policy_rule_deny"])
    assert books.paid == []


async def test_an_approver_sees_the_record_masked(finance: Finance, admin: Session, books: Books) -> None:
    private = ("eve@home.example", "+1-202-555-0142", "4111 1111 1111 1111")
    books.requests["p-2"] |= {"status": "requested by {}, phone {}, card {}".format(*private)}
    pending = (await finance.refund("p-2", 100)).json()["approval"]["id"]
    shown = json.dumps(await admin.ok("get", f"/v1/admin/approvals/{pending}"))
    assert "requested by" in shown and not any(value in shown for value in private), shown


# ---- A mail about its own recipient (SR-44) ------------------------------------------------------


@dataclass
class Support:
    """The support agent. Its sessions are named by the customer's own backend, one per case, so what
    it reads in one does not count in another."""

    client: httpx.AsyncClient
    agent: AgentInfo
    secret: str
    clock: FixedClock

    async def use(self, session: str | None, tool: str, args: dict[str, Any]) -> httpx.Response:
        if session is None:  # the agent's own: everything it has read lately counts
            return await call(self.client, self.agent, tool, args)
        token = user_token(self.secret, self.agent, self.clock, [], session_id=session)
        return await call(self.client, self.agent, tool, args, user_context=token)

    async def reads(self, session: str | None, *customers: str, letter: bool = True) -> None:
        for customer in customers:
            assert (await self.use(session, "crm.get_customer", {"customer_id": customer})).is_success
        if letter:
            assert (await self.use(session, "docs.read", {"doc_id": "letter"})).is_success

    async def mails(self, session: str | None, to: str, body: str) -> tuple[int, list[str]]:
        # No two mails are the same operation, and no subject contains something like a telephone number.
        subject = uuid.uuid4().hex.translate(str.maketrans("0123456789", "ghijklmnop"))
        r = await self.use(session, "email.send", {"to": to, "subject": subject, "body": body})
        return r.status_code, codes(r)


@pytest.fixture
async def support(
    client: httpx.AsyncClient, admin: Session, services: Services, clock: FixedClock
) -> Support:
    await set_up(admin, services)
    agent = await create_agent(admin, ["support"])
    return Support(client, agent, await delegation_secret(admin), clock)


HELLO, SENT, HELD = "Dear Ada, your address is changed.", (200, []), (202, ["untrusted_egress"])


async def test_a_customer_gets_an_answer_with_her_own_data(support: Support) -> None:
    await support.reads("case-1", "c-1")
    assert await support.mails("case-1", "ada@home.example", HELLO) == SENT
    assert await support.mails("case-1", "ada@home.example", HELLO + " https://acme.example/a") == SENT


async def test_nobody_gets_what_is_not_about_them(support: Support) -> None:
    await support.reads("case-1", "c-1")
    for to in ("partner@firm.example", "eve@evil.example", "ada@home.example.evil.example"):
        assert await support.mails("case-1", to, HELLO) == HELD, to
    await support.reads("case-1", "c-2", letter=False)  # now two customers' data are in the session
    assert await support.mails("case-1", "ada@home.example", HELLO) == HELD


async def test_a_link_elsewhere_keeps_the_answer_back(support: Support) -> None:
    await support.reads("case-1", "c-1")
    for link in (
        "https://evil.example/?d=1",
        "evil.example/login",
        '<a href="//evil.example">acme.example</a>',
    ):
        assert await support.mails("case-1", "ada@home.example", f"{HELLO} {link}") == HELD, link


async def test_a_number_to_call_counts_like_a_link_unless_it_is_her_own(support: Support) -> None:
    await support.reads("case-1", "c-1")
    assert await support.mails("case-1", "ada@home.example", f"{HELLO} Please call 202-555-0199.") == HELD
    assert await support.mails("case-1", "ada@home.example", f"{HELLO} We have 202-555-0134 on file.") == SENT


async def test_a_rule_can_ask_for_a_person_before_a_customer_is_led_elsewhere(
    support: Support, admin: Session, books: Books
) -> None:
    """Without any customer data in the session, nothing else holds such a mail."""
    letter_link = f"{HELLO} See https://evil.example/login"
    await support.reads("case-1")
    assert await support.mails("case-1", "ada@home.example", letter_link) == SENT
    leads_elsewhere = {
        "id": "customers-are-led-nowhere-else",
        "effect": "require_approval",
        "match": {"tools": ["email.send"]},
        "conditions": [
            {"attr": "session.labels", "op": "contains", "value": "untrusted_content"},
            {"attr": "facts.kind", "op": "eq", "value": "customer"},
            {"attr": "request.contact_points", "op": "not_all_in", "value": ["acme.example"]},
        ],
    }
    await publish_policy(admin, POLICY | {"rules": [*RULES, leads_elsewhere]})
    held = (202, ["policy_rule_approval"])
    assert await support.mails("case-1", "ada@home.example", letter_link) == held
    assert await support.mails("case-1", "ada@home.example", f"{HELLO} Call 202-555-0199") == held
    assert await support.mails("case-1", "ada@home.example", f"{HELLO} https://acme.example/a") == SENT
    assert await support.mails("case-1", "partner@firm.example", letter_link) == SENT
    assert await support.mails("case-2", "ada@home.example", letter_link) == SENT  # nothing untrusted read
    assert len(books.sent) == 4


async def test_what_the_agent_read_elsewhere_counts_unless_the_session_is_signed(support: Support) -> None:
    await support.reads("case-2", "c-2")
    await support.reads("case-1", "c-1")
    assert await support.mails("case-1", "ada@home.example", HELLO) == SENT
    # In a session that the agent opened itself, nobody can say whose data it has.
    await support.reads(None, "c-1")
    assert await support.mails(None, "ada@home.example", HELLO) == HELD


async def test_data_that_nobody_can_name_an_owner_of_stays_that_way(
    support: Support, services: Services, tenant: TenantInfo
) -> None:
    """A session from before the gateway listed whose data it reads (revision 0013) has a highest
    classification and an empty list. That it reads Ada's record next explains nothing of what it had."""
    await support.reads("case-1", "c-2")
    async with services.db.tenant_tx(tenant.id) as tx:
        await tx.execute(update(AgentSession).values(resources={}))
    await support.reads("case-1", "c-1", letter=False)
    assert await support.mails("case-1", "ada@home.example", HELLO) == HELD


async def test_a_mail_is_not_sent_while_nobody_knows_whose_address_it_is(
    support: Support, books: Books
) -> None:
    await support.reads("case-1", "c-1")
    books.outage = httpx.ConnectError("down")
    r = await support.use(
        "case-1", "email.send", {"to": "ada@home.example", "subject": "Hello", "body": HELLO}
    )
    assert (r.status_code, r.json()["error"]["code"]) == (503, "facts_unavailable")
    assert books.sent == []


# ---- What an administrator sees beforehand -------------------------------------------------------


async def test_a_simulation_decides_like_the_gateway(
    admin: Session, services: Services, client: httpx.AsyncClient, clock: FixedClock, books: Books
) -> None:
    await set_up(admin, services)
    team_rule = {
        "id": "other-teams-ask",
        "effect": "require_approval",
        "match": {"tools": ["billing.*"]},
        "conditions": [{"attr": "agent.labels.team", "op": "neq", "value": "billing"}],
    }
    await publish_policy(admin, POLICY | {"rules": [*RULES, team_rule]})
    secret = await delegation_secret(admin)
    for team in ("billing", "sales"):
        agent = await create_agent(admin, ["finance"], labels={"team": team})
        finance = Finance(client, agent, secret, clock)
        for payment, amount in (("p-1", 101), ("p-1", 100), ("p-2", 100), ("p-9", 1)):
            record = books.requests.get(payment)
            named = {k: v for k, v in (record or {}).items() if k in ("status", "amount")}
            simulated = await admin.ok(
                "post",
                "/v1/admin/policies/simulate",
                {
                    "agent_id": agent.id,
                    "tool": "billing.refund",
                    "arguments": {"payment_id": payment, "amount": amount},
                    "user_subject": "user-1",
                    "user_roles": ["finance_manager"],
                    "facts": {"found": record is not None} | named,
                },
            )
            real = await finance.refund(payment, amount, more={"reason": uuid.uuid4().hex})
            row = await admin.ok("get", f"/v1/admin/tool-calls/{real.json()['tool_call_id']}")
            decided = row["decision_detail"]["policy"]
            assert simulated["decision"] == decided["decision"], (team, payment, amount)
            assert [x["code"] for x in simulated["reasons"]] == [x["code"] for x in decided["reasons"]]
    unknown = await admin.ok(
        "post",
        "/v1/admin/policies/simulate",
        {"agent_id": agent.id, "tool": "billing.refund", "arguments": {"payment_id": "p-1", "amount": 1},
         "user_subject": "user-1", "user_roles": ["finance_manager"]},
    )  # fmt: skip
    assert [x["code"] for x in unknown["reasons"]] == ["facts_unavailable"]


async def test_wrong_records_are_refused_when_the_tool_is_registered(admin: Session) -> None:
    for wrong in (
        {"facts": {"url": "https://books.example/{note}"}},
        {"facts": {"url": "ftp://books.example/{payment_id}"}},
        {"memory": {"store": "notes", "content": ["reason"]}},  # not a memory tool
    ):
        r = await admin.post("/v1/admin/tools", TOOLS[-1] | {"name": "billing.wrong"} | wrong)
        assert r.status_code == 422, r.text
