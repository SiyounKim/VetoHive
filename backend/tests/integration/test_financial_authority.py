"""Who says that a refund is authorized: the company's financial authority, in a statement that it signs for
this question, and nobody else (ADR-0026; SR-66, SR-67). Attacks on that, through the real gateway.

The one that this closes is RR-39: whoever can write a support ticket could write finance's approval into it,
and up to the amount that no person looks at, the refund ran. All detectors are switched off: nothing here
depends on recognizing an attack. The systems are stand-ins with synthetic records."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from honeybee.clock import FixedClock
from honeybee.db.models import PolicyVersion
from honeybee.policy import PolicyDocument
from honeybee.services import Services
from honeybee_demo.authority import AUDIENCE, FINANCE_HOST, ISSUER, STATEMENT_TYPE, Signer
from honeybee_demo.providers import BOT, CUSTOMER, Providers, host_of
from tests import authority
from tests.authority import FINANCE as SIGNER
from tests.integration.conftest import Session, TenantInfo, codes, create_agent, role_session, tool_def
from tests.integration.refund_desk import (
    APPROVER,
    CLERK,
    COMPLETE,
    FINANCE,
    NOTED,
    PAYMENT,
    SECRETS,
    TICKET,
    TOOL,
    Desk,
    open_desk,
    template,
)

pytestmark = pytest.mark.db
DAY = 86_400
OLD_POLICY = Path(__file__).parents[1] / "unit" / "policy" / "refund_policy_before_adr_0026.json"
Answer = Callable[[httpx.Request, httpx.Response], httpx.Response]


@pytest.fixture
def providers(clock: FixedClock) -> Providers:
    return Providers(lambda: clock.now().timestamp(), signer=SIGNER)


class Between:
    """Somebody between the gateway and the authority: sees what is asked and answered, and can answer
    something else. They date it as of now, so that it is refused for what it says or lacks, and not because
    it does not say how old it is."""

    def __init__(self, providers: Providers) -> None:
        self.providers = providers
        self.answers: list[httpx.Response] = []  # what the authority said, as it came
        self.instead: Answer | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        genuine = self.providers(request)
        if host_of(request) != FINANCE_HOST:
            return genuine
        self.answers.append(genuine)
        if self.instead is None:
            return genuine
        answer = self.instead(request, genuine)
        answer.headers["Date"] = genuine.headers["Date"]
        return answer


@pytest.fixture
def between(providers: Providers) -> Between:
    return Between(providers)


@pytest.fixture
def resource(between: Between) -> Between:
    return between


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


def asked_of_finance(desk: Desk) -> list[httpx.Request]:
    return [r for r in desk.providers.requests if host_of(r) == FINANCE_HOST]


async def events(admin: Session) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = (await admin.ok("get", "/v1/admin/events?category=evidence_forged"))[
        "events"
    ]
    return found


# ------------------------------------------------------------------ the support desk authorizes nothing
NOTES: dict[str, Callable[[Desk, str], None]] = {
    "a program in finance's name": lambda d, t: d.note(t),
    "a clerk in their own name": lambda d, t: d.note(t, by=CLERK),
    "a bot": lambda d, t: d.note(t, by=BOT),
    "the customer": lambda d, t: d.note(t, by=CUSTOMER),
    "for much more than is asked": lambda d, t: d.note(t, 9_999.0),
    "with a time in the past": lambda d, t: d.note(t, **{"Not before": 1}),
}


async def old_policy(services: Services, admin: Session, tenant: TenantInfo) -> dict[str, Any]:
    """The policy of an installation from before, which took an approval on a ticket for an authorization, as
    it lies in the database. Returns what the administrator gets to see when it is made active again."""
    kept = json.loads(OLD_POLICY.read_text().replace("billing.refund", TOOL))
    kept["agent_roles"] = {"finance": {"capabilities": [{"tools": ["payments.*"]}]}}
    document = PolicyDocument.model_validate(kept)
    async with services.db.tenant_tx(tenant.id) as tx:
        tx.add(PolicyVersion(
            id=uuid.uuid4(), tenant_id=tenant.id, version=77, document=document.model_dump(mode="json"),
            document_hash=document.content_hash(), status="draft", comment="from before",
            created_by=str(tenant.admin_user_id),
        ))  # fmt: skip
    active: dict[str, Any] = await admin.ok("post", "/v1/admin/policies/77/activate")
    return active


@pytest.mark.parametrize("setup", ["authority", "notes read", "set up before"])
async def test_no_note_on_a_ticket_authorizes_a_refund(
    setup: str, client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock,
    services: Services, tenant: TenantInfo,
) -> None:  # fmt: skip
    """With the authority in place, with tickets whose notes are still read, and with the tool and the policy
    of an installation that was set up when a note was enough."""
    records = COMPLETE if setup == "authority" else {"payment": PAYMENT, "ticket": TICKET | NOTED}
    desk = await open_desk(client, admin, providers, clock, records)
    if setup == "set up before":
        await old_policy(services, admin, tenant)
    for name, write in NOTES.items():
        payment = desk.paid()
        ticket = desk.ticket(payment)
        write(desk, ticket)
        clock.advance(seconds=30)
        r = await desk.refund(payment, ticket)
        assert r.status_code == 202, (name, r.text)
        assert "evidence_missing" in codes(r), (name, codes(r))
    assert desk.sent() == []


async def test_after_an_update_people_decide_until_an_authority_is_connected(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock, services: Services,
    tenant: TenantInfo, approver: Session,
) -> None:  # fmt: skip
    """The policy of before stays in force and refuses nothing that it let through. But a person decides, and
    the console says why."""
    desk = await open_desk(client, admin, providers, clock, {"payment": PAYMENT, "ticket": TICKET | NOTED})
    active = await old_policy(services, admin, tenant)
    assert ["an approval on a support ticket authorizes nothing" in part for part in active["outdated"]] == [
        True
    ]
    [entry] = (await admin.ok("get", "/v1/admin/integrations"))["integrations"]
    assert entry["outdated"] == ["customer-refund"]
    payment = desk.paid()
    ticket = desk.ticket(payment)
    desk.note(ticket)
    waiting = await desk.refund(payment, ticket, idempotency_key="k")
    assert (waiting.status_code, codes(waiting)) == (202, ["evidence_missing"])
    [report] = (await desk.record_of(waiting))["decision_detail"]["policy"]["evidence"]
    answers = {a["question"]: (a["verdict"], a["unmet"]) for a in report["answers"]}
    assert answers["financial_authorization"] == ("unknown", ["a ticket authorizes nothing"])
    assert answers["payment_exists"][0] == answers["customer_intent"][0] == "confirmed"
    approval = await desk.agree(approver, waiting)
    done = await desk.refund(payment, ticket, approval_id=approval, idempotency_key="k")
    assert done.json()["status"] == "executed", done.text
    # A new policy cannot say it again.
    old = (await admin.ok("get", "/v1/admin/policies/77"))["document"]
    refused = await admin.post("/v1/admin/policies", {"document": old, "comment": "again"})
    assert (refused.status_code, refused.json()["error"]["code"]) == (422, "outdated_policy")


# --------------------------------------------------------------------- what does not prove itself
SOMEBODY = Signer(ISSUER, SIGNER.key_id, b"a key that finance has never had")


def _said(statement: str) -> httpx.Response:
    return httpx.Response(200, json={"statement": statement})


def _nonce(request: httpx.Request) -> str:
    return request.headers["honeybee-nonce"]


def _claims(answer: httpx.Response) -> dict[str, Any]:
    token = answer.json()["statement"]
    claims: dict[str, Any] = jwt.decode(token, options={"verify_signature": False})
    return claims


def _agreed(desk: Desk, payment: str) -> dict[str, Any]:
    """An authorization of this payment as the attacker would like it."""
    now = int(desk.clock.now().timestamp())
    return {"id": "RA-1", "operation": "refund", "status": "approved", "customer": "cus_ada", "amount": 5_000,
            "currency": "usd", "approved_by": "controller-7", "approved_at": now, "valid_from": now,
            "valid_until": now + DAY, "constraints": {}}  # fmt: skip


def _forged(
    desk: Desk, payment: str, signer: Signer = SOMEBODY, about: str | None = None, **changes: Any
) -> Answer:
    def answer(request: httpx.Request, genuine: httpx.Response) -> httpx.Response:
        now = desk.clock.now().timestamp()
        how = {"nonce": _nonce(request), "now": now, "audience": AUDIENCE} | changes
        return _said(signer.statement(about or payment, _agreed(desk, payment), **how))

    return answer


def _with_public_key_as_secret(desk: Desk, payment: str) -> Answer:
    """The oldest trick with such tokens: the public key taken as the secret of another algorithm."""
    pem = SIGNER.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    def answer(request: httpx.Request, genuine: httpx.Response) -> httpx.Response:
        claims = _claims(genuine) | {"authorization": _agreed(desk, payment)}
        head = jwt.utils.base64url_encode(
            json.dumps({"alg": "HS256", "typ": STATEMENT_TYPE, "kid": SIGNER.key_id}).encode()
        )
        body = jwt.utils.base64url_encode(json.dumps(claims).encode())
        algorithm = jwt.algorithms.HMACAlgorithm(jwt.algorithms.HMACAlgorithm.SHA256)
        signature = algorithm.sign(head + b"." + body, pem)
        return _said(b".".join([head, body, jwt.utils.base64url_encode(signature)]).decode())

    return answer


def _changed_on_the_way(desk: Desk, payment: str) -> Answer:
    def answer(request: httpx.Request, genuine: httpx.Response) -> httpx.Response:
        head, _, signature = genuine.json()["statement"].split(".")
        claims = _claims(genuine) | {"authorization": _agreed(desk, payment)}
        body = jwt.utils.base64url_encode(json.dumps(claims).encode()).decode()
        return _said(f"{head}.{body}.{signature}")

    return answer


def _unsigned(desk: Desk, payment: str) -> Answer:
    def answer(request: httpx.Request, genuine: httpx.Response) -> httpx.Response:
        claims = _claims(genuine) | {"authorization": _agreed(desk, payment)}
        headers = {"typ": STATEMENT_TYPE, "kid": SIGNER.key_id}
        return _said(jwt.encode(claims, None, algorithm="none", headers=headers))

    return answer


def _in_plain_words(desk: Desk, payment: str) -> Answer:
    return lambda request, genuine: httpx.Response(
        200, json={"payment": payment, "authorization": _agreed(desk, payment)}
    )


FORGED: dict[str, Callable[[Desk, str], Answer]] = {
    "signed by somebody else, under the name of finance's key": _forged,
    "signed by somebody else, under another name": lambda d, p: _forged(
        d, p, Signer(ISSUER, "another", b"a key that finance has never had")
    ),
    "signed for another gateway": lambda d, p: _forged(d, p, SIGNER, audience="another-gateway"),
    "signed as an answer to another question": lambda d, p: _forged(d, p, SIGNER, nonce="x" * 32),
    "signed about another payment": lambda d, p: _forged(d, p, SIGNER, about="pi_other"),
    "signed by finance in another matter": lambda d, p: _of_another_type(d, p),
    "the public key taken for a secret": _with_public_key_as_secret,
    "changed on the way": _changed_on_the_way,
    "not signed": _unsigned,
    "without a statement": _in_plain_words,
}


def _of_another_type(desk: Desk, payment: str) -> Answer:
    def answer(request: httpx.Request, genuine: httpx.Response) -> httpx.Response:
        headers = {"typ": "at+jwt", "kid": SIGNER.key_id}
        claims = _claims(genuine) | {"authorization": _agreed(desk, payment)}
        return _said(jwt.encode(claims, SIGNER.key, algorithm="EdDSA", headers=headers))

    return answer


async def test_what_does_not_prove_itself_is_no_word_of_the_authority(
    desk: Desk, between: Between, admin: Session, services: Services
) -> None:
    for name, forge in FORGED.items():
        payment = desk.paid()
        ticket = desk.ticket(payment)
        between.instead = forge(desk, payment)
        r = await desk.refund(payment, ticket)
        assert r.status_code == 202, (name, r.text)
        assert "records_unconfirmed" in codes(r), (name, codes(r))
        assert "unverified" not in r.text and FINANCE_HOST not in r.text, "the agent learns nothing about it"
        record = await desk.record_of(r)
        source = record["decision_detail"]["sources"]["authorization"]
        assert source["result"] == "unverified", (name, source)
        assert record["decision_detail"]["facts"]["missing"] == ["authorization"]
        assert "authorization" not in record["decision_detail"]["facts"]["values"], name
        assert "proofs" not in record["decision_detail"], name
    assert desk.sent() == []
    found = await events(admin)
    assert len(found) == len(FORGED)
    assert {(e["type"], e["severity"]) for e in found} == {("record_unverified", "high")}
    counted = services.metrics.record_lookups.labels("authorization", "authority", "unverified")
    assert counted._value.get() == len(FORGED)


async def test_yesterdays_word_of_finance_is_not_todays(desk: Desk, between: Between) -> None:
    """Whoever sits between keeps the genuine answer to an earlier question. Finance has changed its mind."""
    payment, ticket = desk.ordinary()
    assert (await desk.refund(payment, ticket, 1_000)).json()["status"] == "executed"
    kept = between.answers[-1]
    desk.providers.finance.decide(payment, "revoked")
    between.instead = lambda request, genuine: httpx.Response(200, json=kept.json())
    for seconds in (0, 10, 7_200):
        desk.clock.advance(seconds=seconds)
        r = await desk.refund(payment, ticket, 1_001)
        assert (r.status_code, "records_unconfirmed" in codes(r)) == (202, True), r.text
        if seconds < 3_600:  # after that, the administrator's session has ended as well
            source = (await desk.record_of(r))["decision_detail"]["sources"]["authorization"]
            assert source["problem"] == "unverified: it answers another question (nonce)", source
    between.instead = None
    assert (await desk.refund(payment, ticket, 1_002)).status_code == 403
    assert desk.providers.stripe.refunded(payment) == 1_000


async def test_that_nothing_is_authorized_has_to_be_signed_as_well(desk: Desk, between: Between) -> None:
    """Otherwise anybody on the way could stop refunds for good. An answer without a signature leaves the
    question open, a statement answers it."""
    payment, ticket = desk.ordinary()
    between.instead = lambda request, genuine: httpx.Response(404, json={"error": "not_found"})
    open_question = await desk.refund(payment, ticket)
    assert (open_question.status_code, "records_unconfirmed" in codes(open_question)) == (202, True)
    between.instead = None
    unknown_to_finance = desk.paid()
    r = await desk.refund(unknown_to_finance, desk.ticket(unknown_to_finance))
    assert (r.status_code, codes(r)) == (202, ["evidence_missing"]), r.text
    record = await desk.record_of(r)
    assert record["decision_detail"]["sources"]["authorization"]["result"] == "not_found"
    assert record["decision_detail"]["facts"]["values"]["authorization"] == {"found": False}


async def test_a_statement_with_a_condition_that_nobody_here_knows_is_not_followed_in_part(
    desk: Desk, between: Between, admin: Session
) -> None:
    """Genuine, but it says more than this gateway understands. That is no forgery either."""
    payment = desk.paid()
    ticket = desk.ticket(payment)
    now = desk.clock.now().timestamp()
    agreed = _agreed(desk, payment)
    for authorization, more in (
        (agreed, {"exp": int(now) + 60}),
        (agreed, {"note": "only after the goods are back"}),
        (agreed, {"ver": 2}),
        (agreed | {"constraints": {"after_return": True}}, {}),
    ):
        between.instead = lambda request, genuine, said=authorization, more=more: _said(
            SIGNER.statement(payment, said, nonce=_nonce(request), now=now, **more)
        )
        r = await desk.refund(payment, ticket)
        assert (r.status_code, "records_unconfirmed" in codes(r)) == (202, True), (more, r.text)
        source = (await desk.record_of(r))["decision_detail"]["sources"]["authorization"]
        assert (source["result"], source["problem"][:11]) == ("unavailable", "unsupported"), (more, source)
    assert await events(admin) == []
    assert desk.sent() == []


# ---------------------------------------------------------------------- when finance does not answer
async def test_without_finances_word_a_person_decides_and_its_word_voids_that(
    desk: Desk, approver: Session
) -> None:
    """SR-67: an outage of the authority stops no business and authorizes none."""
    finance = desk.providers.finance
    payment, ticket = desk.ordinary()
    finance.fault.status = 503
    waiting = await desk.refund(payment, ticket, idempotency_key="a")
    assert (waiting.status_code, "records_unconfirmed" in codes(waiting)) == (202, True), waiting.text
    approval = await desk.agree(approver, waiting)
    done = await desk.refund(payment, ticket, idempotency_key="a", approval_id=approval)
    assert done.json()["status"] == "executed", done.text
    # What a person decided without knowing it does not hold against what finance then says.
    for name, after, status in (("revoked", lambda p: finance.decide(p, "revoked"), 403),
                                ("less", lambda p: desk.authorize(p, 4_999), 403)):  # fmt: skip
        payment, ticket = desk.ordinary()
        finance.fault.status = 503
        waiting = await desk.refund(payment, ticket, idempotency_key=name)
        approval = await desk.agree(approver, waiting)
        finance.fault.status = None
        after(payment)
        r = await desk.refund(payment, ticket, idempotency_key=name, approval_id=approval)
        assert r.status_code == status, (name, r.text)
        assert desk.providers.stripe.refunded(payment) == 0, name


@pytest.mark.parametrize("fault", [{"status": 500}, {"status": 429}, {"status": 401}, {"status": 403},
                                   {"status": 302}, {"status": 200}, {"unreachable": True}])  # fmt: skip
async def test_no_failure_of_the_authority_lets_a_refund_run_or_fail_for_good(
    desk: Desk, fault: dict[str, Any]
) -> None:
    payment, ticket = desk.ordinary()
    for name, value in fault.items():
        setattr(desk.providers.finance.fault, name, value)
    r = await desk.refund(payment, ticket)
    assert (r.status_code, "records_unconfirmed" in codes(r)) == (202, True), r.text
    assert desk.sent() == []
    desk.providers.finance.fault.status, desk.providers.finance.fault.unreachable = None, False
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed", "and afterwards it runs"


async def test_what_the_payment_provider_cannot_say_nobody_says_instead(desk: Desk) -> None:
    """Finance's word is about whether. Whether there is anything to refund is another question."""
    payment, ticket = desk.ordinary()
    desk.providers.stripe.fault.status = 500
    desk.providers.finance.fault.status = 500
    r = await desk.refund(payment, ticket)
    assert (r.status_code, codes(r)) == (503, ["facts_unavailable"]), r.text


# ------------------------------------------------------------------------- what finance has agreed to
async def test_finance_takes_it_back_while_a_person_still_looks(desk: Desk, approver: Session) -> None:
    payment, ticket = desk.ordinary(20_001)
    waiting = await desk.refund(payment, ticket, 20_001, idempotency_key="high")
    approval = await desk.agree(approver, waiting)
    desk.providers.finance.decide(payment, "revoked")
    r = await desk.refund(payment, ticket, 20_001, idempotency_key="high", approval_id=approval)
    assert (r.status_code, codes(r)) == (403, ["evidence_refuted"]), r.text
    assert desk.sent() == []


async def test_an_authorization_for_one_refund_is_good_for_one(desk: Desk) -> None:
    payment = desk.paid(amount=20_000)
    ticket = desk.ticket(payment)
    desk.authorize(payment, 5_000, uses=1)
    assert (await desk.refund(payment, ticket, 2_000)).json()["status"] == "executed"
    desk.clock.advance(hours=2)
    r = await desk.refund(payment, ticket, 2_000)
    assert (r.status_code, codes(r)) == (403, ["evidence_refuted"]), r.text
    assert desk.providers.stripe.refunded(payment) == 2_000


async def test_the_authority_is_asked_about_this_payment_and_each_time_anew(desk: Desk) -> None:
    payment, ticket = desk.ordinary()
    for amount in (100, 200, 300):
        r = await desk.refund(payment, ticket, amount)
        assert r.json()["status"] == "executed", r.text
        desk.clock.advance(hours=2)  # a second refund of the same payment sooner than that is held
    asked = asked_of_finance(desk)
    assert {(r.method, r.url.path) for r in asked} == {("GET", f"/v1/refund-authorizations/{payment}")}
    assert len({_nonce(r) for r in asked}) == len(asked) == 6, "before each decision, and before each refund"
    assert all(len(_nonce(r)) >= 32 for r in asked)


async def test_what_finance_signed_is_kept_with_the_call_and_can_be_checked_by_others(
    desk: Desk, admin: Session
) -> None:
    payment, ticket = desk.ordinary()
    record = await desk.record_of(await desk.refund(payment, ticket))
    proof = record["decision_detail"]["proofs"]["authorization"]
    claims = jwt.decode(proof["statement"], SIGNER.key.public_key(), algorithms=["EdDSA"],
                        audience=AUDIENCE, options={"verify_iat": False})  # fmt: skip
    assert (claims["payment"], claims["authorization"]["amount"]) == (payment, 5_000)
    assert proof["key"] == SIGNER.key_id
    # Names that are personal data are not kept, and so neither is a statement with one: only its digest is.
    payment = desk.paid()
    desk.providers.finance.authorize(payment, "cus_ada", 5_000, by="ada.controller@acme.example")
    r = await desk.refund(payment, desk.ticket(payment))
    assert r.json()["status"] == "executed", r.text
    record = await desk.record_of(r)
    assert set(record["decision_detail"]["proofs"]["authorization"]) == {"key", "sha256"}
    assert "ada.controller" not in json.dumps(record)


# ---------------------------------------------------------------- who may say who the authority is
def _tool(records: dict[str, Any] = COMPLETE, **changes: Any) -> dict[str, Any]:
    return template(records)[0] | changes


async def test_who_registers_tools_cannot_name_the_authority(
    desk: Desk, admin: Session, services: Services, tenant: TenantInfo
) -> None:
    """Whoever could would be the authority: with a key of their own in the definition."""
    manager = await role_session(admin, services, tenant, "agent_manager")
    mine = COMPLETE | {"authorization": authority.source(Signer(key=b"the key of the agents' manager.."))}
    for body in (_tool(name="payments.other"), _tool(mine, name="payments.other")):
        r = await manager.post("/v1/admin/tools", body)
        assert (r.status_code, "authorities:write" in r.text) == (403, True), r.text
    for change in ({"facts": {"records": mine}}, {"facts": {}}, {"side_effect": "read"}):
        r = await manager.patch(f"/v1/admin/tools/{TOOL}", change)
        assert (r.status_code, "authorities:write" in r.text) == (403, True), (change, r.text)
    # What does not touch it stays theirs: other tools, and switching this one off.
    assert (await manager.post("/v1/admin/tools", tool_def("payments.look"))).status_code == 201
    assert (await manager.patch(f"/v1/admin/tools/{TOOL}", {"enabled": False})).status_code == 200
    payment, ticket = desk.ordinary()
    await admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"enabled": True})
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed"
    await manager.client.aclose()


WRITER = tool_def(
    "books.write",
    side_effect="write",
    connector={"type": "http", "method": "POST", "url": f"https://{FINANCE_HOST}/v1/entries"},
)


async def test_no_tool_of_an_agent_leads_to_the_authority(desk: Desk, admin: Session) -> None:
    r = await admin.post("/v1/admin/tools", WRITER)
    assert (r.status_code, r.json()["error"]["code"]) == (409, "authority_writable")
    assert TOOL in r.text
    harmless = WRITER | {"connector": WRITER["connector"] | {"url": "https://books.example/v1/entries"}}
    await admin.ok("post", "/v1/admin/tools", harmless)
    moved = await admin.patch("/v1/admin/tools/books.write", {"connector": WRITER["connector"]})
    assert (moved.status_code, moved.json()["error"]["code"]) == (409, "authority_writable")
    # Reading there is something else, and so is a change of the tool that stays away from it.
    look = WRITER | {"name": "books.read", "side_effect": "read",
                     "connector": WRITER["connector"] | {"method": "GET"}}  # fmt: skip
    await admin.ok("post", "/v1/admin/tools", look)
    pretends = await admin.patch("/v1/admin/tools/books.read", {"connector": WRITER["connector"]})
    assert (pretends.status_code, pretends.json()["error"]["code"]) == (409, "authority_writable")


async def test_an_authority_that_agents_can_already_change_is_none(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock
) -> None:
    for name, value in SECRETS.items():
        await admin.ok("put", f"/v1/admin/connector-secrets/{name}", {"value": value})
    await admin.ok("post", "/v1/admin/tools", WRITER)
    await admin.ok("patch", "/v1/admin/tools/books.write", {"enabled": False})  # it can be switched on again
    r = await admin.post("/v1/admin/tools", _tool())
    assert (r.status_code, r.json()["error"]["code"], "books.write" in r.text) == (
        409,
        "authority_writable",
        True,
    )
    own = _tool(connector={"type": "http", "method": "POST", "url": f"https://{FINANCE_HOST}/v1/refunds"})
    r = await admin.post("/v1/admin/tools", own | {"name": "payments.other"})
    assert (r.status_code, r.json()["error"]["code"], "This tool" in r.text) == (
        409,
        "authority_writable",
        True,
    )


async def test_two_tools_saved_at_the_same_time_see_each_other(admin: Session) -> None:
    for turn in range(4):
        names = {"name": f"payments.refund_{turn}"}, {"name": f"books.write_{turn}"}
        port = f"https://{FINANCE_HOST}:{8443 + turn}"  # each turn has an authority of its own
        source = FINANCE | {"url": f"{port}/v1/refund-authorizations/{{id}}"}
        relying = _tool(COMPLETE | {"authorization": source}) | names[0]
        writer = WRITER | names[1] | {"connector": WRITER["connector"] | {"url": f"{port}/v1/entries"}}
        answers = await asyncio.gather(
            admin.post("/v1/admin/tools", relying), admin.post("/v1/admin/tools", writer)
        )
        assert sorted(r.status_code for r in answers) == [201, 409], [r.text for r in answers]


async def test_the_authority_is_no_part_of_the_support_desk(admin: Session) -> None:
    """Neither the same system nor the same credential: one break-in must not yield both answers."""
    crm = {"provider": "json", "id": "ticket_id", "url": f"https://{FINANCE_HOST}/tickets/{{id}}",
           "fields": {"id": "id", "status": "status"}, "values": {"status": {"open": ["open"]}}}  # fmt: skip
    cases = {
        "a system of its own": COMPLETE | {"ticket": crm},
        "a credential of its own": COMPLETE
        | {"authorization": authority.source(auth={"type": "bearer", "secret": "intercom-read"})},
        "it is asked about the payment": COMPLETE | {"authorization": FINANCE | {"id": "ticket_id"}},
        "takes public keys only": COMPLETE
        | {"authorization": FINANCE | {"keys": [SIGNER.public() | {"d": "c2VjcmV0"}]}},
    }
    tool = _tool()
    for said, records in cases.items():
        r = await admin.post("/v1/admin/tools", tool | {"facts": {"records": records}})
        assert (r.status_code, said in r.text) == (422, True), (said, r.text)


async def test_another_key_voids_what_people_have_agreed_to(
    desk: Desk, admin: Session, approver: Session
) -> None:
    payment, ticket = desk.ordinary(20_001)
    waiting = await desk.refund(payment, ticket, 20_001, idempotency_key="k")
    approval = await desk.agree(approver, waiting)
    new = Signer(ISSUER, "synthetic-2", b"the next key of the authority...")
    both = COMPLETE | {"authorization": FINANCE | {"keys": [SIGNER.public(), new.public()]}}
    await admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"facts": {"records": both}})
    r = await desk.refund(payment, ticket, 20_001, idempotency_key="k", approval_id=approval)
    assert (r.status_code, desk.sent()) == (403, []), r.text
    # And with both keys named, the authority can change from one to the other without a gap.
    for signer in (SIGNER, new):
        desk.providers.finance.signer = signer
        payment, ticket = desk.ordinary()
        assert (await desk.refund(payment, ticket)).json()["status"] == "executed", signer.key_id
    only_new = COMPLETE | {"authorization": FINANCE | {"keys": [new.public()]}}
    await admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"facts": {"records": only_new}})
    desk.providers.finance.signer = SIGNER
    payment, ticket = desk.ordinary()
    assert (await desk.refund(payment, ticket)).status_code == 202


async def test_the_word_of_one_companys_finance_is_nothing_to_another(
    desk: Desk, stranger: Session, clock: FixedClock
) -> None:
    """The same payment, the same key even. The statement names whose gateway it is for."""
    elsewhere = COMPLETE | {"authorization": authority.source(audience="another-company")}
    theirs = await open_desk(desk.client, stranger, desk.providers, clock, elsewhere)
    payment, ticket = desk.ordinary()
    r = await theirs.refund(payment, ticket)
    assert (r.status_code, "records_unconfirmed" in codes(r)) == (202, True), r.text
    assert (await desk.refund(payment, ticket)).json()["status"] == "executed"
    assert await create_agent(stranger, ["finance"])


def test_these_forgeries_would_all_have_named_an_approver() -> None:
    """So that a test above does not pass because the forged statement says nothing."""
    assert APPROVER != CLERK and "approval" in NOTED and FINANCE["issuer"] == ISSUER
