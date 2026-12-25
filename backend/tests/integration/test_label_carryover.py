"""Labels that outlive a session (RR-5, ADR-0006): an agent cannot shed what it took in by opening a
new session. The agent here plays a compromised runtime: it chooses its session ids freely."""

from __future__ import annotations

import asyncio
import copy
import itertools
import uuid
from datetime import datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from honeybee.clock import FixedClock
from honeybee.services import Services
from tests.integration.conftest import (
    ADMIN_PASSWORD,
    BASE_POLICY,
    AgentInfo,
    Recorder,
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    delegation_secret,
    login,
    publish_policy,
    standard_setup,
    tool_def,
    user_token,
)
from tests.integration.test_mcp import McpClient

pytestmark = pytest.mark.db

MAIL = {"to": "colleague@acme.example", "subject": "Summary", "body": "As discussed."}
NOTE = {"text": "The customer prefers e-mail."}
CUSTOMER = {"customer_id": "c-17"}
DOCUMENT = {"doc_id": "vendor-report"}

MEMORY_TOOL = tool_def(
    "memory.save",
    input_schema={
        "type": "object",
        "properties": {"text": {"type": "string", "maxLength": 4000}},
        "required": ["text"],
        "additionalProperties": False,
    },
    side_effect="write",
    data_classification="internal",
    category="memory_write",
)


async def setup(admin: Session, **settings: Any) -> AgentInfo:
    """An agent that reads documents and customer records, sends mail and keeps notes."""
    await standard_setup(admin)
    await admin.ok("post", "/v1/admin/tools", MEMORY_TOOL)
    policy = copy.deepcopy(BASE_POLICY)
    policy["agent_roles"]["support"]["capabilities"][0]["tools"].append("memory.save")
    policy["settings"].update(settings)
    await publish_policy(admin, policy)
    return await create_agent(admin, ["support"])


async def reads_both(client: httpx.AsyncClient, agent: AgentInfo, session: str) -> None:
    """The session takes in untrusted content and confidential data."""
    for tool, arguments in (("crm.get_customer", CUSTOMER), ("docs.read", DOCUMENT)):
        r = await call(client, agent, tool, arguments, session_id=session)
        assert r.status_code == 200, r.text


_numbers = itertools.count(1)


async def outcome(client: httpx.AsyncClient, agent: AgentInfo, tool: str, **kw: Any) -> tuple[int, list[str]]:
    """What the gateway does with one more mail or note, never the same one twice."""
    n = next(_numbers)
    mail, note = MAIL | {"subject": f"Summary {n}"}, {"text": f"{NOTE['text']} (note {n})"}
    r = await call(client, agent, tool, mail if tool == "email.send" else note, **kw)
    return r.status_code, codes(r)


ALLOWED: tuple[int, list[str]] = (200, [])  # an executed call gives no reasons
MAIL_HELD = (202, ["untrusted_egress"])
NOTE_HELD = (202, ["untrusted_memory_write"])


async def test_a_new_session_does_not_shed_what_the_agent_took_in(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    agent = await setup(admin)
    assert await outcome(client, agent, "email.send", session_id="before") == ALLOWED
    assert await outcome(client, agent, "memory.save", session_id="before") == ALLOWED
    sent = len(recorder.calls)
    await reads_both(client, agent, "s-1")

    for session in ("brand-new", "before", None):  # None: the agent's default session
        extra = {} if session is None else {"session_id": session}
        r = await call(client, agent, "email.send", MAIL, **extra)
        assert (r.status_code, codes(r)) == MAIL_HELD, r.text
        # The reviewer is told that the reason lies outside this session.
        assert "through this agent's sessions in the last 60 minutes" in r.json()["reasons"][0]["message"]
        assert await outcome(client, agent, "memory.save", **extra) == NOTE_HELD
    assert [c["tool"] for c in recorder.calls[sent:]] == ["crm.get_customer", "docs.read"]

    # The session that read it says so, and what reaches no sink is not held anywhere.
    r = await call(client, agent, "email.send", MAIL, session_id="s-1")
    assert "in the same session" in r.json()["reasons"][0]["message"]
    r = await call(client, agent, "crm.get_customer", CUSTOMER, session_id="brand-new")
    assert r.status_code == 200, r.text


async def test_a_new_mcp_session_does_not_shed_it_either(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    """The gateway issues MCP sessions itself, but an agent can ask for as many as it likes."""
    agent = await setup(admin)
    path = f"/v1/admin/agents/{agent.id}/keys"
    key = await admin.ok("post", path, {"name": "mcp", "scopes": ["mcp"]})
    over_mcp = AgentInfo(agent.id, agent.slug, key["api_key"])
    first, second = McpClient(client, over_mcp), McpClient(client, over_mcp)
    await first.initialize()
    for tool, arguments in (("crm.get_customer", CUSTOMER), ("docs.read", DOCUMENT)):
        assert (await first.call_tool(tool, arguments))["isError"] is False
    sent = len(recorder.calls)

    await second.initialize()
    assert second.session_id != first.session_id
    held = await second.call_tool("email.send", MAIL)
    assert held["isError"] is True and held["_meta"]["honeybee/decision"] == "require_approval"
    approval = await admin.ok("get", f"/v1/admin/approvals/{held['_meta']['honeybee/approval_id']}")
    assert [r["code"] for r in approval["reasons"]] == MAIL_HELD[1]
    assert "through this agent's sessions in the last 60 minutes" in approval["reasons"][0]["message"]
    # Changing the protocol does not help either.
    assert await outcome(client, agent, "email.send", session_id="over-rest") == MAIL_HELD
    assert len(recorder.calls) == sent


async def test_untrusted_content_and_data_from_different_sessions_add_up(
    client: httpx.AsyncClient, admin: Session
) -> None:
    """The egress rule needs taint and data; splitting them over sessions must not help."""
    agent = await setup(admin)
    # The connector's reply holds a credential, so this session counts as restricted.
    assert (await call(client, agent, "crm.get_customer", CUSTOMER, session_id="data")).is_success
    assert await outcome(client, agent, "email.send", session_id="other") == ALLOWED  # data alone
    assert (await call(client, agent, "docs.read", DOCUMENT, session_id="content")).is_success
    assert await outcome(client, agent, "email.send", session_id="third") == MAIL_HELD


async def test_only_the_agent_that_took_it_in_is_held(client: httpx.AsyncClient, admin: Session) -> None:
    agent = await setup(admin)
    other = await create_agent(admin, ["support"])
    await reads_both(client, agent, "s-1")
    assert await outcome(client, other, "email.send", session_id="s-1") == ALLOWED
    assert await outcome(client, other, "memory.save", session_id="s-1") == ALLOWED


async def test_the_window_runs_from_the_last_time_and_ends(
    client: httpx.AsyncClient, admin: Session, clock: FixedClock
) -> None:
    agent = await setup(admin, label_carryover_minutes=30)
    await reads_both(client, agent, "s-1")
    clock.advance(minutes=29, seconds=59)
    assert await outcome(client, agent, "memory.save", session_id="s-2") == NOTE_HELD
    # Another read, in a session that already has the label, starts the window again.
    assert (await call(client, agent, "docs.read", DOCUMENT, session_id="s-1")).is_success
    clock.advance(minutes=29, seconds=59)
    assert await outcome(client, agent, "memory.save", session_id="s-3") == NOTE_HELD

    clock.advance(minutes=1, seconds=1)  # times are rounded up, so the window lasts up to a minute more
    assert await outcome(client, agent, "memory.save", session_id="s-4") == ALLOWED
    assert await outcome(client, agent, "email.send", session_id="s-4") == ALLOWED
    # Within the session that read the document, the labels stay for good.
    assert await outcome(client, agent, "memory.save", session_id="s-1") == NOTE_HELD
    assert await outcome(client, agent, "email.send", session_id="s-1") == MAIL_HELD


async def test_a_session_named_by_a_signed_token_is_judged_on_its_own(
    client: httpx.AsyncClient, admin: Session, clock: FixedClock
) -> None:
    """The customer's backend opened it, not the agent. The agent cannot use that: without the token
    the same session name gets it nothing, and what a signed session takes in counts elsewhere."""
    agent = await setup(admin)
    secret = await delegation_secret(admin)

    def signed(session: str) -> dict[str, Any]:
        return {"user_context": user_token(secret, agent, clock, ["support_rep"], session_id=session)}

    await reads_both(client, agent, "s-1")
    assert await outcome(client, agent, "email.send", **signed("chat-7")) == ALLOWED
    assert await outcome(client, agent, "memory.save", **signed("chat-7")) == ALLOWED
    assert await outcome(client, agent, "email.send", session_id="chat-7") == MAIL_HELD
    # A token that names no session leaves the name to the agent.
    unnamed = user_token(secret, agent, clock, ["support_rep"])
    held = await outcome(client, agent, "email.send", session_id="s-9", user_context=unnamed)
    assert held == MAIL_HELD

    other = await create_agent(admin, ["support"])
    token = user_token(secret, other, clock, ["support_rep"], session_id="chat-8")
    for tool, arguments in (("crm.get_customer", CUSTOMER), ("docs.read", DOCUMENT)):
        assert (await call(client, other, tool, arguments, user_context=token)).is_success
    assert await outcome(client, other, "email.send", user_context=token) == MAIL_HELD  # its own labels
    assert await outcome(client, other, "email.send", session_id="brand-new") == MAIL_HELD


async def test_a_tenant_can_hold_signed_sessions_too(
    client: httpx.AsyncClient, admin: Session, clock: FixedClock
) -> None:
    agent = await setup(admin, label_carryover_signed_sessions=True)
    token = user_token(await delegation_secret(admin), agent, clock, ["support_rep"], session_id="chat-7")
    assert await outcome(client, agent, "email.send", user_context=token) == ALLOWED
    await reads_both(client, agent, "s-1")
    assert await outcome(client, agent, "email.send", user_context=token) == MAIL_HELD


async def test_a_window_of_zero_keeps_labels_in_their_session(
    client: httpx.AsyncClient, admin: Session
) -> None:
    agent = await setup(admin, label_carryover_minutes=0)
    await reads_both(client, agent, "s-1")
    assert await outcome(client, agent, "email.send", session_id="s-2") == ALLOWED
    assert await outcome(client, agent, "memory.save", session_id="s-2") == ALLOWED
    assert await outcome(client, agent, "email.send", session_id="s-1") == MAIL_HELD


async def test_policy_rules_and_detectors_see_carried_labels(
    client: httpx.AsyncClient, admin: Session
) -> None:
    """A tenant's own rule on session.labels must not be easier to dodge than the built-in one."""
    agent = await setup(admin)
    policy = copy.deepcopy(BASE_POLICY)
    policy["agent_roles"]["support"]["capabilities"][0]["tools"].append("memory.save")
    policy["rules"].append(
        {
            "id": "no-mail-after-an-injection",
            "effect": "deny",
            "match": {"tools": ["email.send"]},
            "conditions": [{"attr": "session.labels", "op": "contains", "value": "injection_observed"}],
        }
    )
    await publish_policy(admin, policy)
    assert await outcome(client, agent, "email.send", session_id="s-1") == ALLOWED
    assert (await call(client, agent, "docs.read", DOCUMENT, session_id="s-1")).is_success  # an injection
    assert await outcome(client, agent, "email.send", session_id="s-2") == (403, ["policy_rule_deny"])

    assert await outcome(client, agent, "memory.save", session_id="s-2") == NOTE_HELD
    found = await admin.ok("get", f"/v1/admin/events?category=memory_poisoning&agent_id={agent.id}")
    evidence = [e["evidence"] for e in found["events"] if e["type"] == "detection"]
    assert [(e["session_tainted"], e["signals"]) for e in evidence] == [
        (True, ["write_after_untrusted_content"])
    ]


async def test_operators_see_what_counts_elsewhere_and_until_when(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    agent = await setup(admin)
    path = f"/v1/admin/agents/{agent.id}/sessions"
    nothing = {"window_minutes": 60, "signed_sessions": False, "labels": [], "classifications": []}
    assert (await admin.ok("get", path))["carried_over"] == nothing
    await reads_both(client, agent, "s-1")
    carried = (await admin.ok("get", path))["carried_over"]
    assert [e["name"] for e in carried["labels"]] == ["injection_observed", "untrusted_content"]
    # The record came back with a credential in it, so it counts as more than the tool says. The
    # internal and confidential reads end with it, so they are not worth showing.
    assert [e["name"] for e in carried["classifications"]] == ["restricted"]
    until = datetime.fromisoformat(carried["labels"][0]["until"])
    assert timedelta(minutes=60) <= until - clock.now() <= timedelta(minutes=61)
    assert (await admin.ok("get", f"/v1/admin/agents/{uuid.uuid4()}/sessions"))["sessions"] == []
    clock.advance(minutes=10)
    assert (await call(client, agent, "docs.read", DOCUMENT, session_id="s-2")).is_success
    carried = (await admin.ok("get", path))["carried_over"]
    assert [e["name"] for e in carried["classifications"]] == ["restricted", "internal"]
    clock.advance(minutes=61)
    later = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)  # the first one idled out
    assert (await later.ok("get", path))["carried_over"] == nothing


async def exposure_row(services: Services, tenant: TenantInfo, agent: AgentInfo) -> Any:
    async with services.db.tenant_tx(tenant.id) as tx:
        query = text("SELECT xmin::text AS written, * FROM agent_exposures WHERE agent_id = :agent")
        return (await tx.execute(query, {"agent": uuid.UUID(agent.id)})).one()


async def test_a_busy_agent_writes_its_exposure_once_a_minute(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    clock.advance(seconds=90 - clock.now().second)  # to the middle of a minute, whenever the test runs
    agent = await setup(admin)
    await reads_both(client, agent, "s-1")
    first = await exposure_row(services, tenant, agent)
    assert first.untrusted_content_at == first.restricted_read_at
    assert first.untrusted_content_at > clock.now()  # rounded up
    assert (first.untrusted_content_at.second, first.untrusted_content_at.microsecond) == (0, 0)
    for n in range(3):
        await reads_both(client, agent, f"s-{n}")
    assert (await exposure_row(services, tenant, agent)).written == first.written
    clock.advance(seconds=30)  # now it is the time on record, which still covers what is read now
    await reads_both(client, agent, "s-3")
    assert (await exposure_row(services, tenant, agent)).written == first.written

    clock.advance(seconds=30)
    await asyncio.gather(*(reads_both(client, agent, f"p-{n}") for n in range(6)))  # all at once
    later = await exposure_row(services, tenant, agent)
    assert (later.untrusted_content_at - first.untrusted_content_at).total_seconds() == 60
    assert (later.confidential_read_at - first.confidential_read_at).total_seconds() == 60
