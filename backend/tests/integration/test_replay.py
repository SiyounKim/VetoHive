"""``POST /v1/admin/policies/replay``: what a policy would have done, before anybody activates it (ADR-0019,
SR-58). The gateway decides first, with the stand-ins' records of the day. Then the replay has to come to the
same decisions from what is on record, or from what the providers say a week later."""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import AsyncIterator
from datetime import datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from honeybee.api.replay import MAX_BODY_BYTES, PATH
from honeybee.clock import FixedClock
from honeybee.db.models import Base
from honeybee.db.session import Database
from honeybee.services import Services
from honeybee_demo.providers import Providers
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
)
from tests.integration.refund_desk import APPROVER, COMPLETE, ROLES, TOOL, Desk, open_desk, template

pytestmark = pytest.mark.db
LAST_WEEK = {"calls": {"limit": 100}}


@pytest.fixture
def providers(clock: FixedClock) -> Providers:
    return Providers(lambda: clock.now().timestamp(), signer=SIGNER)


@pytest.fixture
def resource(providers: Providers) -> Providers:
    return providers


@pytest.fixture
async def desk(client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock) -> Desk:
    return await open_desk(client, admin, providers, clock)


def exported(providers: Providers, payment: str, ticket: str) -> dict[str, Any]:
    """The records as the providers' APIs give them now, and what finance's own books say. That is no signed
    statement: whoever replays a policy may assume whatever they like."""
    expand = ["latest_charge", "latest_charge.refunds"]
    paid = providers.stripe._read("payment_intents", payment, expand)
    asked = providers.intercom.tickets.get(ticket)
    return copy.deepcopy({
        "payment": paid.body if paid.status == 200 else None,
        "ticket": providers.intercom._shown(ticket) if asked is not None else None,
        "authorization": {"payment": payment, "authorization": providers.finance.authorizations.get(payment)},
    })  # fmt: skip


async def work(desk: Desk) -> list[tuple[str, str, int, datetime, httpx.Response]]:
    """Refunds of every kind, and what the gateway said to each."""
    other = desk.paid("cus_bob")
    in_order = desk.ordinary()
    unapproved = desk.paid()
    disputed, large = desk.ordinary(), desk.ordinary(amount=30_000)
    desk.providers.stripe.charge_of(disputed[0])["disputed"] = True
    twice = desk.ordinary()
    by_staff = desk.ordinary()
    desk.providers.stripe.refund(by_staff[0], 4_000)
    wanted = [
        (*in_order, 5_000),
        (unapproved, desk.ticket(unapproved), 5_000),
        (other, in_order[1], 5_000),
        (*disputed, 5_000),
        (*large, 30_000),
        (*twice, 5_000),
        (*twice, 5_000),
        (*by_staff, 5_000),
        ("pi_nothing", in_order[1], 5_000),
        (desk.ordinary()[0], "999", 5_000),
    ]
    done = []
    for payment, ticket, amount in wanted:
        desk.clock.advance(minutes=1)
        answer = await desk.refund(payment, ticket, amount)
        done.append((payment, ticket, amount, desk.clock.now(), answer))
    return done


def decided(answer: httpx.Response) -> str:
    if answer.json().get("status") == "pending_approval":
        return "require_approval"
    return "allow" if answer.status_code == 200 else "deny"


# --------------------------------------------------------------------------- the gateway and the replay
async def test_cases_from_the_books_are_decided_as_the_gateway_decided_them(
    desk: Desk, services: Services, tenant: TenantInfo
) -> None:
    done = await work(desk)
    assert {decided(answer) for *_, answer in done} == {"allow", "require_approval", "deny"}
    # A week later. Tickets were closed, money went back, and finance has decided on what was still open.
    desk.clock.advance(days=7)
    for payment, ticket, _, _, _ in done:
        if payment not in desk.providers.finance.authorizations:
            desk.authorize(payment)
        if ticket in desk.providers.intercom.tickets:
            desk.providers.intercom.move(ticket, "resolved", by=APPROVER)
    cases = [
        {"id": f"case-{n}", "at": at.isoformat(), "outcome": "approved",
         "arguments": {"payment_id": payment, "ticket_id": ticket, "amount": amount},
         "records": exported(desk.providers, payment, ticket)}
        for n, (payment, ticket, amount, at, _) in enumerate(done)
    ]  # fmt: skip
    asked = len(desk.providers.requests)
    admin = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)
    answer = await admin.ok("post", PATH, {"cases": {"tool": TOOL, "items": cases}})
    assert len(desk.providers.requests) == asked  # nobody was asked
    entries = answer["entries"]
    assert [e["id"] for e in entries] == [c["id"] for c in cases]
    for entry, (*_, response) in zip(entries, done, strict=True):
        assert entry["decision"] == decided(response), (entry, response.text)
    # A dispute of today says nothing about then, so its case waits for a person, too, for another reason.
    noted = {e["id"]: e["notes"] for e in entries if e["notes"]}
    assert {case for case, notes in noted.items() if "disputed" in notes[0]} == {"case-3"}
    assert set(noted) == {"case-1", "case-2", "case-3", "case-8"}
    assert "It was given later" in noted["case-1"][0]
    [disputed] = [e for e in entries if e["id"] == "case-3"]
    for entry, (*_, response) in zip(entries, done, strict=True):
        if entry is not disputed and response.status_code != 200:
            said = [code for code in codes(response) if code != "duplicate_operation"]  # see not_shown
            assert [r["code"] for r in entry["reasons"]] == said
    assert (answer["source"], answer["simulated"], answer["replayed"]) == ("cases", True, len(done))


async def test_calls_on_record_are_decided_by_the_policy_that_is_to_come(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock
) -> None:
    """The records are connected and looked up, but every refund still waits for a person. That is the way to
    try the workflow on real work without giving anything out of hand."""
    desk = await open_desk(client, admin, providers, clock)
    _, workflow = template()
    await publish_policy(admin, ROLES)  # as before the workflow
    done = await work(desk)
    assert {decided(answer) for *_, answer in done} == {"require_approval"}
    await desk.agree(admin, done[0][-1])  # one is approved and carried out, another is refused
    held = [answer.json()["approval"]["id"] for *_, answer in done]
    paid = await desk.refund(*done[0][:3], approval_id=held[0], idempotency_key=f"refund-{desk.agent.slug}-1")
    assert paid.json()["status"] == "executed", paid.text
    refusal = {"approve": False, "note": "no"}
    await admin.ok("post", f"/v1/admin/approvals/{held[2]}/decision", refusal)

    answer = await admin.ok("post", PATH, {"document": workflow, **LAST_WEEK})
    by_id = {e["id"]: e for e in answer["entries"]}
    now = [by_id[response.json()["tool_call_id"]] for *_, response in done]
    # One request counts once: neither when it is repeated, nor when it comes back with its approval.
    assert held[5] == held[6] and now.pop(6)["left_out"] == "same_request"
    assert by_id[paid.json()["tool_call_id"]]["left_out"] == "same_request"
    assert answer["left_out"] == {"same_request": 2} and "same_request" in answer["explained"]
    assert [e["decision"] for e in now] == [
        "allow", "require_approval", "deny", "require_approval", "require_approval", "allow", "deny", "deny", "deny",
    ]  # fmt: skip
    assert [e["before"] for e in now][:3] == ["approved", "open", "refused"]
    assert all(e["evidence"] for e in now)
    assert answer["compared"]["approved"] == {"allow": 1, "require_approval": 0, "deny": 0}
    assert {r["code"] for r in answer["remarks"]} == {"runs_approved", "runs_open"}
    # The active policy, for comparison: it holds all of them, as it did.
    same = await admin.ok("post", PATH, LAST_WEEK)
    assert same["decisions"] == {"allow": 0, "require_approval": 9, "deny": 0} and same["remarks"] == []


async def test_without_records_there_is_nothing_to_judge_by(
    client: httpx.AsyncClient, admin: Session
) -> None:
    """A company that starts from the default settings: its calls never had a record looked up."""
    tool, workflow = template()
    await admin.ok("post", "/v1/admin/tools", tool | {"facts": {}})
    await publish_policy(admin, ROLES)
    agent = await create_agent(admin, ["finance"])
    args = {"payment_id": "pi_1", "ticket_id": "1", "amount": 100}
    await call(client, agent, TOOL, args, idempotency_key="k")
    answer = await admin.ok("post", PATH, {"document": workflow, **LAST_WEEK})
    [entry] = answer["entries"]
    assert (entry["decision"], entry["left_out"]) == (None, "no_records")
    # The same after the sources are connected: they do not say what they would have said then.
    await admin.ok("patch", f"/v1/admin/tools/{TOOL}", {"facts": tool["facts"]})
    answer = await admin.ok("post", PATH, {"document": workflow, **LAST_WEEK})
    assert (answer["replayed"], answer["left_out"]) == (0, {"no_records": 1})
    assert "Import" in answer["explained"]["no_records"]


# ------------------------------------------------------------------------------------ nothing happens
async def contents(owner: Database, tenant: TenantInfo) -> dict[str, str]:
    """A digest of every table, as far as it is about the tenant."""
    found = {}
    async with owner.tenant_tx(tenant.id) as tx:
        for name in Base.metadata.tables:
            rows = await tx.execute(text(f"SELECT t::text FROM {name} t"))  # noqa: S608 - own schema
            found[name] = hashlib.sha256("\n".join(sorted(rows.scalars())).encode()).hexdigest()
    return found


async def test_a_replay_sends_nothing_and_leaves_only_a_note_that_it_was_made(
    desk: Desk, admin: Session, owner_database: Database, tenant: TenantInfo
) -> None:
    done = await work(desk)
    payment, ticket, amount, at, _ = done[0]
    arguments = {"payment_id": payment, "ticket_id": ticket, "amount": amount}
    case = {"id": "ada@people.example", "at": at.isoformat(), "arguments": arguments,
            "records": exported(desk.providers, payment, ticket)}  # fmt: skip
    asked, before = len(desk.providers.requests), await contents(owner_database, tenant)
    for body in (LAST_WEEK, {"cases": {"tool": TOOL, "items": [case]}}):
        await admin.ok("post", PATH, body)
    after = await contents(owner_database, tenant)
    assert len(desk.providers.requests) == asked
    changed = {name for name in after if after[name] != before[name]}
    assert changed <= {"audit_log", "audit_chain_heads", "user_sessions"} and "audit_log" in changed
    trail = (await admin.ok("get", "/v1/admin/audit?limit=20"))["entries"]
    notes = [e for e in trail if e["action"] == "policy.replay"]
    assert [n["details"]["source"] for n in notes] == ["cases", "calls"]
    assert set(notes[0]["details"]) == {"document_hash", "source", "entries", "decisions"}
    assert "people.example" not in json.dumps(notes) and payment not in json.dumps(notes)


# ----------------------------------------------------------------------------------- who, and how much
async def test_who_may_replay(
    desk: Desk, admin: Session, stranger: Session, services: Services, tenant: TenantInfo
) -> None:
    await desk.refund(*desk.ordinary())
    for role, status in {"policy_author": 200, "viewer": 403, "security_analyst": 403, "approver": 403,
                         "agent_manager": 403}.items():  # fmt: skip
        person = await role_session(admin, services, tenant, role)
        assert (await person.post(PATH, LAST_WEEK)).status_code == status, role
        await person.client.aclose()
    # Another company's calls, tools, agents and policies are not there.
    assert (await stranger.ok("post", PATH, LAST_WEEK))["entries"] == []
    case = {"id": "c", "at": "2026-01-01T00:00:00Z", "arguments": {}}
    for cases in ({"tool": TOOL, "items": [case]},
                  {"definition": template()[0], "agent_id": str(desk.agent.id), "items": [case]}):  # fmt: skip
        assert (await stranger.post(PATH, {"cases": cases})).status_code == 404
    assert (await stranger.post(PATH, LAST_WEEK | {"version": 2})).status_code == 404


async def test_calls_come_in_pages_and_by_name_and_time(desk: Desk, admin: Session) -> None:
    done = await work(desk)
    first = await admin.ok("post", PATH, {"calls": {"limit": 4}})
    rest = await admin.ok("post", PATH, {"calls": {"limit": 100, "before_seq": first["next_before_seq"]}})
    assert (len(first["entries"]), len(rest["entries"]), rest["next_before_seq"]) == (4, len(done) - 4, None)
    ids = [e["id"] for e in first["entries"] + rest["entries"]]
    assert ids == [response.json()["tool_call_id"] for *_, response in reversed(done)]
    since, until = done[2][3].isoformat(), done[5][3].isoformat()
    some = await admin.ok("post", PATH, {"calls": {"since": since, "until": until}})
    assert [e["id"] for e in some["entries"]] == ids[-5:-2]
    assert (await admin.ok("post", PATH, {"calls": {"tools": ["email.send"]}}))["entries"] == []


async def test_a_workflow_can_be_tried_before_the_tool_is_registered(
    client: httpx.AsyncClient, admin: Session, providers: Providers, clock: FixedClock
) -> None:
    """With the tool and the policy of a preview: nothing is saved yet, not even a draft."""
    agent = await create_agent(admin, ["finance"])
    desk = Desk(client, admin, agent, providers, clock)
    payment, ticket = desk.ordinary()
    clock.advance(minutes=1)
    tool, policy = template()
    case = {"id": "1", "at": clock.now().isoformat(), "outcome": "refused",
            "arguments": {"payment_id": payment, "ticket_id": ticket, "amount": 5_000},
            "records": exported(providers, payment, ticket)}  # fmt: skip
    body = {"document": policy, "cases": {"definition": tool, "items": [case]}}
    answer = await admin.ok("post", PATH, body)
    assert answer["decisions"]["allow"] == 1
    assert [(r["code"], r["level"]) for r in answer["remarks"]] == [("runs_refused", "warning")]
    assert any("role" in line for line in answer["not_shown"])
    body["cases"] |= {"agent_id": str(agent.id), "user_roles": []}  # type: ignore[index]
    answer = await admin.ok("post", PATH, body)
    assert answer["decisions"]["allow"] == 1 and not any("role" in line for line in answer["not_shown"])


CASE = {"id": "c-17", "at": "2026-01-01T00:00:00Z", "arguments": {"note": "jane@people.example"}}


@pytest.mark.parametrize(
    ("body", "status", "code"),
    [
        ({}, 422, "validation_error"),
        ({"calls": {}, "cases": {"tool": TOOL, "items": [CASE]}}, 422, "validation_error"),
        ({"cases": {"items": [CASE]}}, 422, "validation_error"),
        ({"cases": {"tool": TOOL, "items": []}}, 422, "validation_error"),
        ({"cases": {"tool": TOOL, "items": [CASE | {"at": "2026-01-01T00:00:00"}]}}, 422, "validation_error"),
        ({"cases": {"tool": TOOL, "items": [CASE | {"extra": "jane@people.example"}]}}, 422, "validation_error"),
        ({"cases": {"tool": "nothing", "items": [CASE]}}, 404, "not_found"),
        ({"cases": {"definition": {"name": "x"}, "items": [CASE]}}, 422, "invalid_tool_definition"),
        ({"cases": {"tool": TOOL, "items": [CASE | {"records": {"customer": None}}]}}, 422, "invalid_case"),
        ({"cases": {"tool": TOOL, "items": [CASE | {"facts": {"ticket": {"aproval": "approved"}}}]}},
         422, "invalid_case"),
        ({"cases": {"tool": TOOL, "items": [CASE | {"facts": {}, "records": {"ticket": None}}]}},
         422, "invalid_case"),
        ({"document": {"rules": "none"}, "calls": {}}, 422, "invalid_policy"),
        ({"version": 99, "calls": {}}, 404, "not_found"),
    ],
)  # fmt: skip
async def test_a_request_that_makes_no_sense(
    desk: Desk, admin: Session, body: dict[str, Any], status: int, code: str
) -> None:
    answer = await admin.post(PATH, body)
    assert (answer.status_code, answer.json()["error"]["code"]) == (status, code), answer.text
    assert "people.example" not in answer.text


async def test_nobody_without_a_session_can_have_a_large_body_read(
    admin: Session, client: httpx.AsyncClient
) -> None:
    large = {"calls": {}, "x": "x" * MAX_BODY_BYTES}
    assert (await admin.post(PATH, large)).status_code == 413
    half = {"calls": {}, "document": {"description": "x" * (MAX_BODY_BYTES // 2)}}
    assert (await admin.post(PATH, half)).status_code == 422  # read, and no policy
    elsewhere = await admin.post("/v1/admin/policies/simulate", half)
    assert elsewhere.status_code == 413  # every other route has the usual limit
    read: list[int] = []

    async def body() -> AsyncIterator[bytes]:
        for _ in range(16):
            read.append(1)
            yield b"x" * 65_536

    assert (await client.post(PATH, content=body())).status_code == 401
    assert read == []


async def test_what_the_example_company_connects(desk: Desk) -> None:
    assert set(COMPLETE) == {"payment", "ticket", "authorization"}
