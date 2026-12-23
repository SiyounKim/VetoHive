"""The same operation twice (RR-25): refused while the first may still run, held after it ran.

An idempotency key protects an agent's own retry (``test_idempotency.py``). These tests are about
everything else: a model that asks again under a new key or none, two agents with one ticket,
requests at the same moment, an approval that was given before the operation ran.
"""

from __future__ import annotations

import asyncio
import copy
import uuid
from typing import Any

import httpx
import pytest
from sqlalchemy.exc import IntegrityError

from honeybee.canonical import effect_sha256
from honeybee.clock import FixedClock
from honeybee.db.models import ToolCall
from honeybee.gateway.connectors import ConnectorError
from honeybee.services import Services
from tests.integration.conftest import (
    ADMIN_PASSWORD,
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
    tool_def,
    user_token,
)
from tests.integration.test_mcp import McpClient, mcp_agent

pytestmark = pytest.mark.db

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "payment_id": {"type": "string", "pattern": "^p-[0-9]{1,8}$"},
        "amount": {"type": "integer", "minimum": 1, "maximum": 100000},
        "reason": {"type": "string", "maxLength": 200},
        "note": {"type": "string", "maxLength": 600},
    },
    "required": ["payment_id", "amount"],
    "additionalProperties": False,
}
REFUND = {"payment_id": "p-1", "amount": 40}
POLICY: dict[str, Any] = {
    "agent_roles": {"finance": {"capabilities": [{"tools": ["payments.*"]}]}},
    "rules": [
        {
            "id": "large-refunds-need-approval",
            "effect": "require_approval",
            "match": {"tools": ["payments.refund"]},
            "conditions": [{"attr": "args.amount", "op": "gt", "value": 500}],
        }
    ],
}
LARGE = {"payment_id": "p-9", "amount": 900}


async def setup(admin: Session, *, settings: dict[str, Any] | None = None, **tool: Any) -> AgentInfo:
    definition = tool_def("payments.refund", input_schema=SCHEMA, side_effect="write") | tool
    await admin.ok("post", "/v1/admin/tools", definition)
    await admin.ok("post", "/v1/admin/tools", tool_def("payments.status", input_schema=SCHEMA))
    policy = copy.deepcopy(POLICY)
    policy["settings"] = settings or {}
    await publish_policy(admin, policy)
    return await create_agent(admin, ["finance"])


async def approve(admin: Session, held: httpx.Response) -> str:
    assert held.status_code == 202, held.text
    approval = str(held.json()["approval"]["id"])
    await admin.ok("post", f"/v1/admin/approvals/{approval}/decision", {"approve": True})
    return approval


def time_out(recorder: Recorder) -> None:
    """From now on the resource performs a call and its answer is lost."""

    async def lose_the_answer(ctx: Any) -> None:
        recorder.calls.append({"tool": ctx.tool_name, "args": None})
        raise ConnectorError("upstream_timeout", sent=True)

    recorder.probe = lose_the_answer


# ------------------------------------------------------------------ after it ran


async def test_a_repeated_payment_is_held_and_a_person_can_let_it_through(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent = await setup(admin)
    first = await call(client, agent, "payments.refund", REFUND)
    assert first.json()["status"] == "executed", first.text
    for extra in ({}, {"idempotency_key": "k-1"}, {"session_id": "another"}):
        r = await call(client, agent, "payments.refund", REFUND, **extra)
        assert (r.status_code, codes(r)) == (202, ["duplicate_operation"]), r.text
    assert len(recorder.calls) == 1

    # The reviewer sees which call it repeats, and may still want it: a second refund of 40.
    held = await call(client, agent, "payments.refund", REFUND)
    detail = await admin.ok("get", f"/v1/admin/approvals/{held.json()['approval']['id']}")
    assert [c["id"] for c in detail["earlier_calls"]] == [first.json()["tool_call_id"]]
    clock.advance(seconds=20)
    approval = await approve(admin, held)
    again = await call(client, agent, "payments.refund", REFUND, approval_id=approval)
    assert again.json()["status"] == "executed" and len(recorder.calls) == 2
    # That was one more, not a licence for any number.
    used = await call(client, agent, "payments.refund", REFUND, approval_id=approval)
    assert (used.status_code, codes(used)) == (403, ["approval_already_used"])
    third = await call(client, agent, "payments.refund", REFUND)
    assert third.status_code == 202 and len(recorder.calls) == 2


async def test_it_counts_whoever_asks(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent = await setup(admin)
    other = await create_agent(admin, ["finance"])
    assert (await call(client, agent, "payments.refund", REFUND)).json()["status"] == "executed"
    token = user_token(await delegation_secret(admin), other, clock, ["finance_manager"], subject="fm-2")
    for extra in ({}, {"user_context": token}, {"idempotency_key": "its-own"}):
        r = await call(client, other, "payments.refund", REFUND, **extra)
        assert (r.status_code, codes(r)) == (202, ["duplicate_operation"]), r.text
    # Another payment, another amount: other operations.
    for args in ({"payment_id": "p-2", "amount": 40}, {"payment_id": "p-1", "amount": 41}):
        assert (await call(client, other, "payments.refund", args)).json()["status"] == "executed"
    assert len(recorder.calls) == 3


async def test_a_tool_names_the_arguments_that_identify_the_operation(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    """Injected text could otherwise get a second refund by changing a remark."""
    agent = await setup(admin, identity_arguments=["payment_id", "amount"])
    assert (await call(client, agent, "payments.refund", REFUND | {"reason": "broken"})).status_code == 200
    for args in (REFUND, REFUND | {"reason": "still broken"}, REFUND | {"reason": "x", "note": "y"}):
        r = await call(client, agent, "payments.refund", args)
        assert (r.status_code, codes(r)) == (202, ["duplicate_operation"]), r.text
    assert len(recorder.calls) == 1

    for unknown in (["payment"], ["payment_id", "sum"], [""]):
        r = await admin.patch("/v1/admin/tools/payments.refund", {"identity_arguments": unknown})
        assert (r.status_code, r.json()["error"]["code"]) == (422, "invalid_tool_definition"), r.text


async def test_the_window_ends_and_can_be_switched_off(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent = await setup(admin, settings={"duplicate_operation_window_minutes": 30})
    assert (await call(client, agent, "payments.refund", REFUND)).status_code == 200
    clock.advance(minutes=29, seconds=59)
    assert (await call(client, agent, "payments.refund", REFUND)).status_code == 202
    clock.advance(seconds=1)
    assert (await call(client, agent, "payments.refund", REFUND)).status_code == 200
    await publish_policy(admin, POLICY | {"settings": {"duplicate_operation_window_minutes": 0}})
    assert (await call(client, agent, "payments.refund", REFUND)).status_code == 200
    assert len(recorder.calls) == 3
    # A window of zero is about operations that ran. One in doubt is never repeated.
    time_out(recorder)
    assert (await call(client, agent, "payments.refund", REFUND)).json()["status"] == "unknown"
    r = await call(client, agent, "payments.refund", REFUND)
    assert (r.status_code, r.json()["error"]["code"]) == (409, "operation_in_doubt")


async def test_a_policy_can_refuse_repeats_outright(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    agent = await setup(admin, settings={"duplicate_operation_action": "deny"})
    held = await call(client, agent, "payments.refund", LARGE)
    approval = await approve(admin, held)
    assert (await call(client, agent, "payments.refund", LARGE, approval_id=approval)).status_code == 200
    r = await call(client, agent, "payments.refund", LARGE)
    assert (r.status_code, r.json()["error"]["code"]) == (409, "duplicate_operation"), r.text
    assert "approval" not in r.json() and len(recorder.calls) == 1


async def test_reads_and_tools_that_opt_out_may_repeat(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    agent = await setup(admin, duplicate_protection=False)
    for tool in ("payments.refund", "payments.status"):
        for _ in range(2):
            assert (await call(client, agent, tool, REFUND)).json()["status"] == "executed"
    assert len(recorder.calls) == 4


async def test_a_rejected_call_does_not_count(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    agent = await setup(admin)

    async def refused(ctx: Any) -> None:
        raise ConnectorError("connector_unavailable", "connector secret is not configured")

    recorder.probe = refused
    assert (await call(client, agent, "payments.refund", REFUND)).json()["status"] == "failed"
    recorder.probe = None
    assert (await call(client, agent, "payments.refund", REFUND)).json()["status"] == "executed"


# ------------------------------------------------------------------ at the same moment


async def test_of_many_identical_payments_at_once_one_is_sent(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    """Nothing but the operation itself connects these requests: two agents, no keys, many sessions."""
    agents = [await setup(admin), await create_agent(admin, ["finance"])]
    running, release = asyncio.Event(), asyncio.Event()

    async def slow(ctx: Any) -> None:
        running.set()
        await release.wait()

    recorder.probe = slow
    calls = [
        asyncio.create_task(call(client, agents[n % 2], "payments.refund", REFUND, session_id=f"s-{n}"))
        for n in range(24)
    ]
    await asyncio.wait_for(running.wait(), 30)
    done, _ = await asyncio.wait(calls, timeout=30, return_when="FIRST_COMPLETED")
    while len(done) < 23:  # all but the one that the resource is still working on
        more, _ = await asyncio.wait(set(calls) - done, timeout=30, return_when="FIRST_COMPLETED")
        assert more, "the other calls wait for the first one's answer"
        done |= more
    refused = [t.result() for t in done]
    assert {(r.status_code, r.json()["error"]["code"]) for r in refused} == {(409, "operation_in_doubt")}
    release.set()
    results = [r.result().json()["status"] for r in (await asyncio.wait(calls, timeout=30))[0]]
    assert (results.count("executed"), results.count("denied")) == (1, 23)
    assert len(recorder.calls) == 1


async def test_the_database_itself_refuses_a_second_open_call(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, services: Services, recorder: Recorder
) -> None:
    """The index behind the rule: a defect in the gateway cannot let the second one through."""
    agent = await setup(admin)
    time_out(recorder)
    assert (await call(client, agent, "payments.refund", REFUND)).json()["status"] == "unknown"
    effect = effect_sha256(tenant_id=str(tenant.id), tool_name="payments.refund", identifying_args=REFUND)

    row: dict[str, Any] = {
        "tenant_id": tenant.id,
        "agent_id": uuid.UUID(agent.id),
        "tool_name": "payments.refund",
        "operation_hash": "0" * 64,
        "args_sha256": "0" * 64,
        "effect_sha256": effect,
        "decision": "allow",
        "created_at": services.clock.now(),
    }

    async def let_through(status: str) -> None:
        async with services.db.tenant_tx(tenant.id) as tx:
            tx.add(ToolCall(id=uuid.uuid4(), status=status, **row))

    with pytest.raises(IntegrityError, match="uq_tool_calls_open_operation"):
        await let_through("executing")
    await let_through("executed")  # any number of those


# ------------------------------------------------------------------ in doubt


async def test_a_payment_in_doubt_is_refused_until_it_is_settled(
    client: httpx.AsyncClient, admin: Session, tenant: TenantInfo, services: Services, recorder: Recorder,
    clock: FixedClock,
) -> None:  # fmt: skip
    agent = await setup(admin)
    other = await create_agent(admin, ["finance"])
    time_out(recorder)
    lost = await call(client, agent, "payments.refund", REFUND, idempotency_key="k-1")
    assert (lost.status_code, lost.json()["status"], lost.headers["retry-after"]) == (502, "unknown", "30")
    assert lost.json()["error"]["code"] == "upstream_timeout"
    recorder.probe = None
    for who, extra in ((agent, {}), (agent, {"idempotency_key": "k-2"}), (other, {})):
        r = await call(client, who, "payments.refund", REFUND, **extra)
        body = r.json()
        assert (r.status_code, body["decision"], body["status"]) == (409, "deny", "denied"), r.text
        assert (body["error"]["code"], codes(r)) == ("operation_in_doubt", ["operation_in_doubt"])
        assert r.headers["retry-after"] == "30"
        row = await admin.ok("get", f"/v1/admin/tool-calls/{body['tool_call_id']}")
        assert (row["status"], row["error_code"]) == ("denied", "operation_in_doubt")
    clock.advance(minutes=61)  # the window does not matter: nobody knows yet
    assert (await call(client, agent, "payments.refund", REFUND)).status_code == 409
    assert len(recorder.calls) == 1

    path = f"/v1/admin/tool-calls/{lost.json()['tool_call_id']}/reconcile"
    later = await login(services, tenant.slug, tenant.admin_email, ADMIN_PASSWORD)  # the first one idled out
    await later.ok("post", path, {"outcome": "not_executed", "note": "no refund on p-1"})
    assert (await call(client, agent, "payments.refund", REFUND)).json()["status"] == "executed"


async def test_no_approval_overrides_the_doubt(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    """Two agents were approved for the same large refund. The first one's answer is lost."""
    first = await setup(admin)
    second = await create_agent(admin, ["finance"])
    approvals = [
        await approve(admin, await call(client, a, "payments.refund", LARGE)) for a in (first, second)
    ]
    time_out(recorder)
    lost = await call(client, first, "payments.refund", LARGE, approval_id=approvals[0])
    assert lost.json()["status"] == "unknown"
    recorder.probe = None
    r = await call(client, second, "payments.refund", LARGE, approval_id=approvals[1])
    assert (r.status_code, codes(r)) == (409, ["operation_in_doubt"])
    assert len(recorder.calls) == 1
    # Nor does a new one: there is nothing to ask a person before the first question is answered.
    assert (await call(client, second, "payments.refund", LARGE)).status_code == 409


async def test_an_approval_from_before_the_operation_ran_is_not_enough(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    """Both were approved in good faith, by reviewers who could not know of each other's decision."""
    first = await setup(admin)
    second = await create_agent(admin, ["finance"])
    approvals = [
        await approve(admin, await call(client, a, "payments.refund", LARGE)) for a in (first, second)
    ]
    done = await call(client, first, "payments.refund", LARGE, approval_id=approvals[0])
    assert done.json()["status"] == "executed"
    r = await call(client, second, "payments.refund", LARGE, approval_id=approvals[1])
    assert (r.status_code, codes(r)) == (403, ["approval_outdated"]), r.text
    assert len(recorder.calls) == 1

    held = await call(client, second, "payments.refund", LARGE)  # asked again, now with that knowledge
    assert set(codes(held)) == {"policy_rule_approval", "duplicate_operation"}
    detail = await admin.ok("get", f"/v1/admin/approvals/{held.json()['approval']['id']}")
    assert [c["id"] for c in detail["earlier_calls"]] == [done.json()["tool_call_id"]]


async def test_repeating_oneself_is_not_probing_for_permissions(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    """A burst of denials restricts an agent. One that politely asks again must not trigger that."""
    agent = await setup(admin, requires_idempotency_key=True)
    for _ in range(6):
        assert (await call(client, agent, "payments.refund", REFUND)).status_code == 400
    time_out(recorder)
    assert (await call(client, agent, "payments.refund", REFUND, idempotency_key="k")).status_code == 502
    for n in range(6):
        r = await call(client, agent, "payments.refund", REFUND, idempotency_key=f"k-{n}")
        assert r.status_code == 409, r.text
    events = (await admin.ok("get", f"/v1/admin/events?agent_id={agent.id}"))["events"]
    assert [e["category"] for e in events] == ["outcome_unknown"]
    state = await admin.ok("get", f"/v1/admin/agents/{agent.id}")
    assert (state["status"], state["restricted_mode"]) == ("active", False)


# ------------------------------------------------------------------ tools that insist on a key


async def test_a_tool_can_insist_on_an_idempotency_key(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    agent = await setup(admin, requires_idempotency_key=True)
    r = await call(client, agent, "payments.refund", REFUND)
    assert (r.status_code, r.json()["error"]["code"]) == (400, "idempotency_key_required"), r.text
    assert (r.json()["decision"], codes(r)) == ("deny", ["idempotency_key_required"])
    assert recorder.calls == []
    r = await call(client, agent, "payments.refund", REFUND, idempotency_key="k-1")
    assert r.json()["status"] == "executed", r.text

    # An agent without the capability learns nothing about the tool.
    stranger = await create_agent(admin, [])
    r = await call(client, stranger, "payments.refund", REFUND)
    assert (r.status_code, codes(r)) == (403, ["no_capability"])

    mcp = McpClient(client, await mcp_agent(admin, ["finance"]))
    await mcp.initialize()
    tools = {t["name"]: t for t in (await mcp.request("tools/list")).json()["result"]["tools"]}
    assert tools["payments.refund"]["_meta"] == {"honeybee/requires_idempotency_key": True}
    listed = (await client.get("/v1/gateway/tools", headers=agent.headers)).json()["tools"]
    assert {t["name"]: t["requires_idempotency_key"] for t in listed}["payments.refund"] is True
    assert "_meta" not in tools["payments.status"]
    refused = await mcp.call_tool("payments.refund", REFUND)
    assert refused["isError"] is True and "idempotency_key_required" in refused["content"][0]["text"]
    small = {"payment_id": "p-3", "amount": 5}
    done = await mcp.call_tool("payments.refund", small, **{"honeybee/idempotency_key": "m-1"})
    assert done["_meta"]["honeybee/status"] == "executed"
    assert len(recorder.calls) == 2


async def test_a_resource_name_that_does_not_fit_its_record_is_refused(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    """It used to end in a database error, that is, in a 500 for the agent."""
    template = "r" * 112 + "{note}{reason}"  # each value may have up to 200 characters
    agent = await setup(admin, resource_template=template)
    r = await call(client, agent, "payments.refund", REFUND | {"note": "n" * 200, "reason": "r" * 200})
    assert r.status_code == 200, r.text  # 512 characters
    r = await call(client, agent, "payments.refund", LARGE | {"note": "n" * 200, "reason": "r" * 200})
    assert r.status_code == 202, r.text  # recorded on the approval, too
    await admin.ok("patch", "/v1/admin/tools/payments.refund", {"resource_template": "r" + template})
    r = await call(client, agent, "payments.refund", REFUND | {"note": "n" * 200, "reason": "s" * 200})
    assert (r.status_code, codes(r)) == (403, ["invalid_arguments"]), r.text
    assert len(recorder.calls) == 1
