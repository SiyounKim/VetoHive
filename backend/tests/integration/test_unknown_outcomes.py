"""Calls whose outcome the gateway does not know (RR-25): told apart from failed ones, found by a job,
reconciled by an operator with the resource's own records, and never sent again.

Asking the resource itself: ``test_outcome_lookups.py``. Refusing the same operation meanwhile:
``test_duplicates.py``.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import select, text

from honeybee.clock import FixedClock
from honeybee.db.models import ToolCall
from honeybee.db.session import Database, DatabaseUnavailableError
from honeybee.gateway import outcomes
from honeybee.gateway import service as gateway_service
from honeybee.gateway.connectors import ConnectorError
from honeybee.gateway.outcomes import OVERDUE_AFTER, SETTLED_AFTER, OpenCalls
from honeybee.gateway.service import GatewayService
from honeybee.services import Services
from tests.integration.conftest import (
    AgentInfo,
    Recorder,
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    publish_policy,
    role_session,
    tool_def,
)
from tests.integration.test_mcp import McpClient, mcp_agent

pytestmark = pytest.mark.db

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"text": {"type": "string", "maxLength": 200}},
    "required": ["text"],
    "additionalProperties": False,
}
NOTE = {"text": "quarterly numbers are in"}
POLICY: dict[str, Any] = {"agent_roles": {"clerk": {"capabilities": [{"tools": ["notes.*"]}]}}}


@pytest.fixture
async def clerk(admin: Session) -> AgentInfo:
    for name, side_effect in (("read", "read"), ("write", "write"), ("shred", "irreversible")):
        tool = tool_def(f"notes.{name}", input_schema=SCHEMA, side_effect=side_effect)
        await admin.ok("post", "/v1/admin/tools", tool)
    await publish_policy(admin, POLICY)
    return await create_agent(admin, ["clerk"])


def lose_outcomes(
    monkeypatch: pytest.MonkeyPatch, *, attempts: int | None = None, committed: bool = False
) -> list[str]:
    """Recording an outcome fails, always or for the first ``attempts``. With ``committed``, only the
    database's reply to the commit is lost. Returns the ids it was tried for."""
    record, tried = GatewayService._record_outcome, []

    async def unreliable(self: GatewayService, principal: Any, d: Any, tool_call_id: Any, *rest: Any) -> None:
        tried.append(str(tool_call_id))
        broken = attempts is None or len(tried) <= attempts
        if not broken or committed:
            await record(self, principal, d, tool_call_id, *rest)
        if broken:
            raise DatabaseUnavailableError(ConnectionError("the database is gone"), unconfirmed=committed)

    monkeypatch.setattr(GatewayService, "_record_outcome", unreliable)
    monkeypatch.setattr(GatewayService, "settle_retry_seconds", (0.0, 0.0, 0.0))
    return tried


def the_process_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    """What it knew and could not record is gone with it."""
    monkeypatch.setattr(OpenCalls, "record_later", lambda *args: None)


async def lose_call(
    client: httpx.AsyncClient, agent: AgentInfo, monkeypatch: pytest.MonkeyPatch, tool: str = "notes.write",
    args: dict[str, Any] = NOTE, **extra: Any,
) -> str:  # fmt: skip
    """A call that reached the resource and whose outcome was not recorded before its process
    stopped. Returns its id."""
    with monkeypatch.context() as m:
        lose_outcomes(m)
        the_process_stops(m)
        r = await call(client, agent, tool, args, **extra)
    assert r.json()["error"]["code"] == "outcome_not_recorded", r.text
    return str(r.json()["tool_call_id"])


async def overdue(services: Services, clock: FixedClock) -> None:
    """Later, a pass of the job."""
    clock.advance(seconds=OVERDUE_AFTER.total_seconds() + 1)
    await services.open_calls.run_pass()


async def audited(admin: Session, call_id: str, action: str) -> list[dict[str, Any]]:
    entries = (await admin.ok("get", f"/v1/admin/audit?action={action}&limit=200"))["entries"]
    return [e for e in entries if call_id in (e["details"].get("tool_call_id"), e["target_id"])]


async def events_of(admin: Session, category: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = (await admin.ok("get", f"/v1/admin/events?category={category}"))["events"]
    return events


def sample(services: Services, name: str, **labels: str) -> float:
    return services.metrics.registry.get_sample_value(name, labels) or 0.0


# ------------------------------------------------------------------ recording the outcome


async def test_the_agent_learns_an_outcome_that_could_not_be_recorded(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:  # fmt: skip
    tried = lose_outcomes(monkeypatch)
    r = await call(client, clerk, "notes.write", NOTE)
    body = r.json()
    assert (r.status_code, body["status"]) == (200, "executed"), r.text  # never an error for a call that ran
    assert body["error"]["code"] == "outcome_not_recorded" and "result" not in body
    assert len(tried) == 4 and len(recorder.calls) == 1  # four attempts to record it, one call
    row = await admin.ok("get", f"/v1/admin/tool-calls/{body['tool_call_id']}")
    assert row["status"] == "executing"
    # What the gateway saw is in the log, for whoever has to reconcile the call.
    assert f"the outcome of tool call {body['tool_call_id']} could not be recorded: executed" in caplog.text
    assert sample(services, "honeybee_tool_output_withheld_total", reason="not_recorded") == 1


@pytest.mark.parametrize("marked", [False, True], ids=["in_time", "after_the_job"])
async def test_what_the_gateway_saw_is_recorded_once_the_database_is_back(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    tenant: TenantInfo, clock: FixedClock, monkeypatch: pytest.MonkeyPatch, marked: bool,
) -> None:  # fmt: skip
    """An outage that outlasts the attempts made while the agent waits. The process keeps the outcome,
    and nobody has to look the call up, even if another replica has given up on it meanwhile."""
    answered = clock.now()
    lose_outcomes(monkeypatch, attempts=5)  # four in the request, one in the first pass of the job
    r = await call(client, clerk, "notes.write", NOTE, idempotency_key="k-1")
    call_id = r.json()["tool_call_id"]
    with pytest.raises(DatabaseUnavailableError):  # still away: it stays
        await services.open_calls.run_pass()
    clock.advance(seconds=OVERDUE_AFTER.total_seconds() + 1 if marked else 15)
    if marked:
        await services.open_calls.mark_overdue(tenant.id, clock.now())
        (event,) = await events_of(admin, "outcome_unknown")
        assert event["status"] == "new"
    await services.open_calls.run_pass()
    row = await admin.ok("get", f"/v1/admin/tool-calls/{call_id}")
    assert (row["status"], row["error_code"]) == ("executed", None)
    assert datetime.fromisoformat(row["completed_at"]) == answered  # when it was, not when it was recorded
    (entry,) = await audited(admin, call_id, "tool_call.execution")
    assert entry["outcome"] == "executed"
    assert datetime.fromisoformat(entry["details"]["answered_at"]) == answered
    assert entry["details"].get("late", False) is marked
    assert [e["status"] for e in await events_of(admin, "outcome_unknown")] == ["resolved"] * marked
    again = await call(client, clerk, "notes.write", NOTE, idempotency_key="k-1")
    assert (again.json()["status"], again.json()["replayed"]) == ("executed", True)
    await services.open_calls.run_pass()  # it is not recorded again
    assert len(await audited(admin, call_id, "tool_call.execution")) == 1 and len(recorder.calls) == 1
    assert (await admin.ok("get", "/v1/admin/audit/verify"))["ok"] is True


async def test_the_agent_does_not_wait_for_a_database_that_has_gone_silent(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, services: Services,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    """One attempt that ran into a time limit is enough: the rest is up to the job."""
    monkeypatch.setattr(gateway_service, "SETTLE_WITHIN_SECONDS", -1.0)
    tried = lose_outcomes(monkeypatch, attempts=1)
    r = await call(client, clerk, "notes.write", NOTE)
    assert (r.status_code, r.json()["error"]["code"]) == (200, "outcome_not_recorded"), r.text
    assert len(tried) == 1
    await services.open_calls.run_pass()
    call_row = await admin.ok("get", f"/v1/admin/tool-calls/{r.json()['tool_call_id']}")
    assert len(tried) == 2 and call_row["status"] == "executed"


async def test_a_process_that_stops_records_what_it_has_kept(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, services: Services,
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:  # fmt: skip
    """If it can. If not, the calls are at least named in the log."""
    lose_outcomes(monkeypatch, attempts=5)
    call_id = (await call(client, clerk, "notes.write", NOTE)).json()["tool_call_id"]
    assert sample(services, "honeybee_tool_call_outcomes_kept") == 1
    with caplog.at_level("ERROR", logger="honeybee.outcomes"):
        await services.open_calls.aclose()  # the database is still away
    assert call_id in caplog.text
    await services.open_calls.aclose()
    assert (await admin.ok("get", f"/v1/admin/tool-calls/{call_id}"))["status"] == "executed"
    assert sample(services, "honeybee_tool_call_outcomes_kept") == 0


async def test_a_kept_outcome_can_be_that_nobody_knows(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    tenant: TenantInfo, clock: FixedClock, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    """The job has said so already: one event asks the question, not two."""

    async def no_answer(ctx: Any) -> None:
        raise ConnectorError("upstream_timeout", sent=True)

    recorder.probe = no_answer
    lose_outcomes(monkeypatch, attempts=4)
    r = await call(client, clerk, "notes.write", NOTE)
    assert (r.status_code, r.json()["status"]) == (502, "unknown"), r.text
    clock.advance(seconds=OVERDUE_AFTER.total_seconds() + 1)
    await services.open_calls.mark_overdue(tenant.id, clock.now())
    await services.open_calls.run_pass()
    assert (await admin.ok("get", f"/v1/admin/tool-calls/{r.json()['tool_call_id']}"))["status"] == "unknown"
    assert [e["status"] for e in await events_of(admin, "outcome_unknown")] == ["new"]


@pytest.mark.parametrize("marked", [False, True], ids=["in_time", "after_the_job"])
async def test_a_decision_that_the_database_did_not_confirm_has_no_effect(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    tenant: TenantInfo, clock: FixedClock, monkeypatch: pytest.MonkeyPatch, marked: bool,
) -> None:  # fmt: skip
    """Only the reply to its COMMIT was lost. Nothing was sent, so the call gives back what it had
    taken, and the agent can repeat it."""
    held = await call(client, clerk, "notes.shred", NOTE)
    approval = held.json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval}/decision", {"approve": True, "note": "fine"})
    decide = GatewayService._decide

    async def unconfirmed(self: GatewayService, *args: Any) -> Any:
        await decide(self, *args)
        raise DatabaseUnavailableError(ConnectionError("no reply"), unconfirmed=True)

    async def shred() -> httpx.Response:
        return await call(client, clerk, "notes.shred", NOTE, idempotency_key="k-1", approval_id=approval)

    with monkeypatch.context() as m:
        m.setattr(GatewayService, "_decide", unconfirmed)
        r = await shred()
    assert (r.status_code, r.json()["error"]["code"]) == (503, "temporarily_unavailable"), r.text
    assert r.headers["retry-after"] == "5" and "no reply" not in r.text
    assert recorder.calls == []
    asked_at_once = await shred()  # before the job has seen to it
    assert asked_at_once.json()["error"]["code"] == "idempotency_key_in_progress"
    if marked:
        clock.advance(seconds=OVERDUE_AFTER.total_seconds() + 1)
        await services.open_calls.mark_overdue(tenant.id, clock.now())
    await services.open_calls.run_pass()
    calls = (await admin.ok("get", "/v1/admin/tool-calls?status=failed"))["tool_calls"]
    assert [c["error_code"] for c in calls] == ["decision_not_confirmed"]
    (entry,) = await audited(admin, calls[0]["id"], "tool_call.execution")
    assert entry["outcome"] == "failed" and entry["details"]["approval_restored"] == approval
    assert all(e["status"] == "resolved" for e in await events_of(admin, "outcome_unknown"))
    done = await shred()
    assert (done.status_code, done.json()["status"]) == (200, "executed"), done.text
    assert len(recorder.calls) == 1


async def test_a_decision_that_was_not_committed_leaves_nothing(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    async def lost(self: GatewayService, *args: Any) -> Any:
        raise DatabaseUnavailableError(ConnectionError("lost"), unconfirmed=True)

    with monkeypatch.context() as m:
        m.setattr(GatewayService, "_decide", lost)
        assert (await call(client, clerk, "notes.write", NOTE, idempotency_key="k-1")).status_code == 503
    await services.open_calls.run_pass()
    assert (await admin.ok("get", "/v1/admin/tool-calls"))["tool_calls"] == []
    done = await call(client, clerk, "notes.write", NOTE, idempotency_key="k-1")
    assert done.json()["status"] == "executed" and len(recorder.calls) == 1


async def test_what_cannot_be_recorded_does_not_hold_up_the_rest(
    services: Services, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    jobs, first, second = services.open_calls, uuid.uuid4(), uuid.uuid4()
    done: list[uuid.UUID] = []

    async def defect() -> None:
        raise RuntimeError("a defect")

    async def works() -> None:
        done.append(second)

    jobs.record_later(first, defect)
    jobs.record_later(second, works)
    await jobs.record_kept()
    assert done == [second] and not jobs._kept
    assert f"the outcome of tool call {first} cannot be recorded" in caplog.text
    monkeypatch.setattr(outcomes, "KEPT_AT_MOST", 2)  # an outage must not use up the memory
    for _ in range(5):
        jobs.record_later(uuid.uuid4(), works)
    assert len(jobs._kept) == 2


@pytest.mark.parametrize("committed", [False, True], ids=["not_committed", "reply_to_commit_lost"])
async def test_an_outcome_is_recorded_once_when_the_database_comes_back(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder,
    monkeypatch: pytest.MonkeyPatch, committed: bool,
) -> None:  # fmt: skip
    tried = lose_outcomes(monkeypatch, attempts=2, committed=committed)
    r = await call(client, clerk, "notes.write", NOTE)
    assert r.status_code == 200 and r.json()["result"]["ok"] is True, r.text
    assert len(tried) == 3 and len(recorder.calls) == 1
    call_id = r.json()["tool_call_id"]
    assert (await admin.ok("get", f"/v1/admin/tool-calls/{call_id}"))["status"] == "executed"
    assert len(await audited(admin, call_id, "tool_call.execution")) == 1


async def test_an_unexpected_error_during_a_call_is_an_outcome_too(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, services: Services, recorder: Recorder,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    """The careful one: whatever went wrong may have gone wrong after the request was sent."""

    async def explode(*args: Any) -> None:
        raise RuntimeError("a defect")

    for tool, status in (("notes.write", "unknown"), ("notes.read", "failed")):
        with monkeypatch.context() as m:
            m.setattr(services.connectors, "execute", explode)
            r = await call(client, clerk, tool, NOTE)
        assert (r.status_code, r.json()["status"]) == (502, status), r.text
        assert r.json()["error"]["code"] == "connector_error" and "defect" not in r.text
        row = await admin.ok("get", f"/v1/admin/tool-calls/{r.json()['tool_call_id']}")
        assert (row["status"], row["error_code"]) == (status, "connector_error")


@pytest.mark.parametrize(
    ("tool", "sent", "status"),
    [
        ("notes.write", True, "unknown"),
        ("notes.write", False, "failed"),
        ("notes.read", True, "failed"),
        ("notes.read", False, "failed"),
    ],
)
async def test_only_a_write_that_was_sent_has_an_unknown_outcome(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    tool: str, sent: bool, status: str,
) -> None:  # fmt: skip
    async def fail(ctx: Any) -> None:
        raise ConnectorError("upstream_timeout", "waited 10 s", sent=sent)

    recorder.probe = fail
    r = await call(client, clerk, tool, NOTE, idempotency_key="k-1")
    body = r.json()
    assert (r.status_code, body["status"], body["error"]["code"]) == (502, status, "upstream_timeout")
    assert "waited" not in r.text
    row = await admin.ok("get", f"/v1/admin/tool-calls/{body['tool_call_id']}")
    assert row["status"] == status and row["completed_at"]
    (entry,) = await audited(admin, body["tool_call_id"], "tool_call.execution")
    assert entry["outcome"] == status
    assert sample(services, "honeybee_tool_call_outcomes_total", status=status) == 1

    recorder.probe = None
    retry = await call(client, clerk, tool, NOTE, idempotency_key="k-1")
    if status == "unknown":  # the event says so, and the key stays with the call
        (event,) = row["events"]
        assert (event["category"], event["severity"]) == ("outcome_unknown", "medium")
        assert "did not answer in time" in event["description"]
        assert (retry.status_code, retry.json()["status"], retry.json()["replayed"]) == (502, "unknown", True)
        assert "refuses the same operation" in body["error"]["message"] and recorder.calls == []
    else:  # it had no effect: the agent simply repeats it, with the same key
        assert row["events"] == [] and row["idempotency_key_sha256"] is None
        assert "can be repeated" in body["error"]["message"]
        assert retry.json()["status"] == "executed" and "replayed" not in retry.json()
        assert len(recorder.calls) == 1


async def test_a_call_without_effect_gives_its_approval_back(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, clock: FixedClock
) -> None:
    """The reviewer allowed one execution. A failed connection is none, so no new review is needed,
    as long as the approval would still have been valid."""

    async def unreachable(ctx: Any) -> None:
        raise ConnectorError("upstream_unreachable")

    held = await call(client, clerk, "notes.shred", NOTE)
    approval = held.json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval}/decision", {"approve": True})
    recorder.probe = unreachable
    first = await call(client, clerk, "notes.shred", NOTE, approval_id=approval)
    assert (first.status_code, first.json()["status"]) == (502, "failed"), first.text
    (entry,) = await audited(admin, first.json()["tool_call_id"], "tool_call.execution")
    assert entry["details"]["approval_restored"] == approval
    row = await admin.ok("get", f"/v1/admin/approvals/{approval}")
    assert (row["status"], row["consumed_at"]) == ("approved", None)

    recorder.probe = None
    second = await call(client, clerk, "notes.shred", NOTE, approval_id=approval)
    assert second.json()["status"] == "executed", second.text
    third = await call(client, clerk, "notes.shred", NOTE, approval_id=approval)  # once
    assert third.status_code == 403 and len(recorder.calls) == 1

    # Another one, whose time ends while the call is under way.
    other = {"text": "another note"}
    held = await call(client, clerk, "notes.shred", other)
    approval = held.json()["approval"]["id"]
    decided = await admin.ok("post", f"/v1/admin/approvals/{approval}/decision", {"approve": True})
    assert decided["execute_before"]

    async def too_late(ctx: Any) -> None:
        clock.advance(minutes=20)
        raise ConnectorError("upstream_unreachable")

    recorder.probe = too_late
    r = await call(client, clerk, "notes.shred", other, approval_id=approval)
    assert r.json()["status"] == "failed"
    recorder.probe = None
    r = await call(client, clerk, "notes.shred", other, approval_id=approval)
    assert (r.status_code, codes(r)) == (403, ["approval_already_used"])
    assert len(recorder.calls) == 1


async def test_a_call_is_not_sent_long_after_its_decision(
    client: httpx.AsyncClient, clerk: AgentInfo, recorder: Recorder, clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    observe = GatewayService._observe_decision

    def suspended_for(seconds: int) -> None:  # e.g. a paused virtual machine, right after the decision
        def pause(self: GatewayService, *args: Any) -> None:
            observe(self, *args)
            clock.advance(seconds=seconds)

        monkeypatch.setattr(GatewayService, "_observe_decision", pause)

    suspended_for(61)
    r = await call(client, clerk, "notes.write", NOTE)
    assert (r.status_code, r.json()["error"]["code"]) == (502, "decision_expired"), r.text
    assert recorder.calls == []
    suspended_for(59)
    assert (await call(client, clerk, "notes.write", NOTE)).json()["status"] == "executed"
    assert len(recorder.calls) == 1


# ------------------------------------------------------------------ the job


async def test_a_call_without_an_outcome_becomes_unknown_and_is_never_sent_again(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    clock: FixedClock, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    call_id = await lose_call(client, clerk, monkeypatch, idempotency_key="k-1")

    clock.advance(minutes=4)  # it could still be running
    await services.open_calls.run_pass()
    early = await call(client, clerk, "notes.write", NOTE, idempotency_key="k-1")
    assert (early.status_code, early.json()["status"]) == (409, "executing"), early.text

    clock.advance(minutes=1, seconds=1)
    await services.open_calls.run_pass()
    row = await admin.ok("get", f"/v1/admin/tool-calls/{call_id}")
    assert (row["status"], row["error_code"], row["completed_at"]) == (
        "unknown",
        "outcome_not_recorded",
        None,
    )
    (event,) = row["events"]
    assert (event["category"], event["severity"], event["action_taken"]) == (
        "outcome_unknown",
        "medium",
        "observed",
    )
    (entry,) = await audited(admin, call_id, "tool_call.outcome_unknown")
    assert (entry["actor_type"], entry["outcome"]) == ("system", "unknown")

    late = await call(client, clerk, "notes.write", NOTE, idempotency_key="k-1")
    body = late.json()
    assert (late.status_code, body["status"], body["replayed"]) == (502, "unknown", True), late.text
    assert (body["error"]["code"], late.headers["retry-after"]) == ("outcome_not_recorded", "30")
    assert len(recorder.calls) == 1

    await services.open_calls.run_pass()  # nothing is marked, reported or audited twice
    row = await admin.ok("get", f"/v1/admin/tool-calls/{call_id}")
    assert len(row["events"]) == 1 and len(await audited(admin, call_id, "tool_call.outcome_unknown")) == 1


async def test_the_severity_is_that_of_what_the_call_can_change(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, services: Services, clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    read = await lose_call(client, clerk, monkeypatch, "notes.read", idempotency_key="k-read")
    held = await call(client, clerk, "notes.shred", NOTE)  # irreversible: always needs an approval
    approval = held.json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval}/decision", {"approve": True})
    shred = await lose_call(client, clerk, monkeypatch, "notes.shred", approval_id=approval)
    await overdue(services, clock)

    row = await admin.ok("get", f"/v1/admin/tool-calls/{shred}")
    assert row["status"] == "unknown" and [e["severity"] for e in row["events"]] == ["high"]
    # Nothing to find out about a call that could not change anything: it has failed.
    row = await admin.ok("get", f"/v1/admin/tool-calls/{read}")
    assert (row["status"], row["error_code"], row["events"]) == ("failed", "outcome_not_recorded", [])
    assert row["idempotency_key_sha256"] is None
    (entry,) = await audited(admin, read, "tool_call.outcome_unknown")
    assert entry["outcome"] == "failed"
    # The default response rules open an incident for a high event, and nothing restricts the
    # agent: it did nothing wrong.
    incidents = (await admin.ok("get", "/v1/admin/incidents"))["incidents"]
    assert [i["agent_id"] for i in incidents] == [clerk.id]
    agent = await admin.ok("get", f"/v1/admin/agents/{clerk.id}")
    assert (agent["status"], agent["restricted_mode"]) == ("active", False)


async def test_an_answer_that_comes_after_all_replaces_unknown(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    clock: FixedClock,
) -> None:  # fmt: skip
    seen: list[str] = []

    async def slow(ctx: Any) -> None:  # the job runs while the resource still works on the call
        await overdue(services, clock)
        row = await admin.ok("get", f"/v1/admin/tool-calls/{ctx.tool_call_id}")
        seen.append(row["status"])

    recorder.probe = slow
    r = await call(client, clerk, "notes.write", NOTE)
    assert seen == ["unknown"] and r.json()["status"] == "executed", r.text
    row = await admin.ok("get", f"/v1/admin/tool-calls/{r.json()['tool_call_id']}")
    assert (row["status"], row["error_code"]) == ("executed", None)
    (entry,) = await audited(admin, row["id"], "tool_call.execution")
    assert entry["details"]["late"] is True


async def test_the_job_skips_a_call_that_another_transaction_holds(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, services: Services, tenant: TenantInfo,
    clock: FixedClock, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    held, free = [await lose_call(client, clerk, monkeypatch, args={"text": f"note {n}"}) for n in range(2)]
    async with services.db.tenant_tx(tenant.id) as tx:  # another replica's pass, or a late answer
        await tx.execute(select(ToolCall.id).where(ToolCall.id == uuid.UUID(held)).with_for_update())
        await asyncio.wait_for(overdue(services, clock), timeout=10)
    states = {c["id"]: c["status"] for c in (await admin.ok("get", "/v1/admin/tool-calls"))["tool_calls"]}
    assert states == {held: "executing", free: "unknown"}
    await services.open_calls.run_pass()
    assert (await admin.ok("get", f"/v1/admin/tool-calls/{held}"))["status"] == "unknown"


async def test_the_job_finds_tenants_without_reading_their_calls(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, services: Services, tenant: TenantInfo,
    clock: FixedClock, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:  # fmt: skip
    calls = [await lose_call(client, clerk, monkeypatch, args={"text": f"note {n}"}) for n in range(3)]
    clock.advance(minutes=6)
    async with services.db.system_tx() as tx:  # no tenant: the count, and no rows
        found = text(
            "SELECT tenant_id, overdue, lookups FROM hb_auth.open_calls(now() + interval '1 hour', now(), 1000)"
        )
        counts = {r.tenant_id: (r.overdue, r.lookups) for r in await tx.execute(found)}
        assert counts[tenant.id] == (3, 0)
        assert (await tx.execute(text("SELECT count(*) FROM tool_calls"))).scalar_one() == 0

    job, mark = services.open_calls, services.open_calls.mark_overdue

    async def failing(tenant_id: uuid.UUID, before: Any) -> int:
        if tenant_id == tenant.id:
            raise RuntimeError("cannot mark")
        return int(await mark(tenant_id, before))

    monkeypatch.setattr(job, "mark_overdue", failing)
    await job.run_pass()  # one tenant's failure is logged, and stays visible in the gauge
    assert f"could not mark the overdue calls of tenant {tenant.id}" in caplog.text
    monkeypatch.undo()
    monkeypatch.setattr(job, "batch", 2)  # more than one batch in one pass
    await job.run_pass()
    assert sample(services, "honeybee_tool_calls_overdue") >= 3
    for call_id in calls:
        assert (await admin.ok("get", f"/v1/admin/tool-calls/{call_id}"))["status"] == "unknown"
    await job.run_pass()
    assert sample(services, "honeybee_tool_calls_overdue") == 0


async def test_the_app_runs_the_job(services: Services, monkeypatch: pytest.MonkeyPatch) -> None:
    from honeybee.app import create_app

    passes: list[int] = []

    async def run_pass() -> None:
        passes.append(1)
        if len(passes) == 1:
            raise RuntimeError("one bad pass does not end the job")

    monkeypatch.setattr(services.open_calls, "run_pass", run_pass)
    monkeypatch.setattr(services.open_calls, "interval", 0.001)
    for enabled in (False, True):
        monkeypatch.setattr(services.settings, "background_tasks_enabled", enabled)
        app = create_app(services.settings, services)
        async with app.router.lifespan_context(app):
            for _ in range(100):
                if len(passes) > 1:
                    break
                await asyncio.sleep(0.01)
        assert (len(passes) > 1) is enabled
        assert services.open_calls._task is None  # stopped with the app


# ------------------------------------------------------------------ reconciling


async def test_an_operator_records_that_a_call_ran(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    tenant: TenantInfo, clock: FixedClock, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    call_id = await lose_call(client, clerk, monkeypatch, idempotency_key="k-1")
    path = f"/v1/admin/tool-calls/{call_id}/reconcile"
    finding = {"outcome": "executed", "note": "note 118 has this tool call's id"}
    too_early = await admin.post(path, finding)  # it may still be running
    assert (too_early.status_code, too_early.json()["error"]["code"]) == (409, "outcome_not_open")
    await overdue(services, clock)

    analyst = await role_session(admin, services, tenant, "security_analyst")
    view = await analyst.ok("post", path, finding)
    assert view["status"] == "executed"
    assert view["reconciliation"]["by"] == analyst.user["email"]
    assert view["reconciliation"]["note"] == finding["note"]
    (event,) = view["events"]
    assert (await admin.ok("get", f"/v1/admin/events/{event['id']}"))["status"] == "resolved"
    (entry,) = await audited(admin, call_id, "tool_call.reconcile")
    assert entry["details"]["previous"] == {"status": "unknown", "error": "outcome_not_recorded"}
    assert entry["details"]["events_resolved"] == [event["id"]]

    retry = await call(client, clerk, "notes.write", NOTE, idempotency_key="k-1")
    assert (retry.status_code, retry.json()["status"]) == (200, "executed"), retry.text
    assert "error" not in retry.json() and "notice" in retry.json()
    assert len(recorder.calls) == 1
    again = await analyst.post(path, finding)
    assert again.status_code == 409


async def test_an_operator_records_that_a_call_did_not_run(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, services: Services,
    clock: FixedClock, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    call_id = await lose_call(client, clerk, monkeypatch, idempotency_key="k-1")
    await overdue(services, clock)
    path = f"/v1/admin/tool-calls/{call_id}/reconcile"
    view = await admin.ok("post", path, {"outcome": "not_executed", "note": "no note with this id"})
    assert (view["status"], view["error_code"]) == ("failed", "not_executed")
    assert (view["idempotency_key_sha256"], view["resource_idempotency_key"]) == (None, None)

    # It had no effect, so its key is free again and the agent's retry is carried out.
    retry = await call(client, clerk, "notes.write", NOTE, idempotency_key="k-1")
    assert (retry.status_code, retry.json()["status"]) == (200, "executed"), retry.text
    assert "replayed" not in retry.json() and len(recorder.calls) == 2


async def test_not_executed_is_only_believed_once_the_request_cannot_arrive_any_more(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder, clock: FixedClock
) -> None:
    """The resource's records show nothing yet, and the request is still held up in a proxy."""

    async def time_out(ctx: Any) -> None:
        raise ConnectorError("upstream_timeout", sent=True)

    recorder.probe = time_out
    lost = (await call(client, clerk, "notes.write", NOTE)).json()
    assert lost["status"] == "unknown"
    path = f"/v1/admin/tool-calls/{lost['tool_call_id']}/reconcile"
    clock.advance(seconds=SETTLED_AFTER.total_seconds() - 1)
    r = await admin.post(path, {"outcome": "not_executed", "note": "nothing there"})
    assert (r.status_code, r.json()["error"]["code"]) == (409, "outcome_not_settled"), r.text
    recorder.probe = None
    assert (await call(client, clerk, "notes.write", NOTE)).status_code == 409  # still in doubt
    clock.advance(seconds=1)
    view = await admin.ok("post", path, {"outcome": "not_executed", "note": "nothing there"})
    assert (view["status"], view["error_code"]) == ("failed", "not_executed")
    assert (await call(client, clerk, "notes.write", NOTE)).json()["status"] == "executed"


async def test_an_unanswered_call_can_be_reconciled_and_a_known_outcome_cannot(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, recorder: Recorder
) -> None:
    sent = True

    async def time_out(ctx: Any) -> None:
        raise ConnectorError("upstream_timeout", sent=sent)

    recorder.probe = time_out
    lost = (await call(client, clerk, "notes.write", NOTE)).json()
    finding = {"outcome": "executed", "note": "the note is there"}
    view = await admin.ok("post", f"/v1/admin/tool-calls/{lost['tool_call_id']}/reconcile", finding)
    assert (view["status"], view["error_code"]) == ("executed", "upstream_timeout")  # why it was not known

    sent = False
    failed = (await call(client, clerk, "notes.write", {"text": "never sent"})).json()
    recorder.probe = None
    executed = (await call(client, clerk, "notes.write", {"text": "another"})).json()
    denied = (await call(client, clerk, "notes.unheard_of", NOTE)).json()
    assert [b["status"] for b in (failed, executed, denied)] == ["failed", "executed", "denied"]
    for body in (failed, executed, denied):
        r = await admin.post(f"/v1/admin/tool-calls/{body['tool_call_id']}/reconcile", finding)
        assert r.status_code == 409, r.text
    assert (await admin.post(f"/v1/admin/tool-calls/{uuid.uuid4()}/reconcile", finding)).status_code == 404


async def test_reconciling_needs_the_permission_and_a_note(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, services: Services, tenant: TenantInfo,
    owner_database: Database, clock: FixedClock, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    call_id = await lose_call(client, clerk, monkeypatch)
    await overdue(services, clock)
    path = f"/v1/admin/tool-calls/{call_id}/reconcile"
    for role in ("viewer", "approver", "agent_manager", "policy_author"):
        other = await role_session(admin, services, tenant, role)
        r = await other.post(path, {"outcome": "executed", "note": "x"})
        assert r.status_code == 403, f"{role}: {r.text}"
    for body in (
        {"outcome": "executed"},
        {"outcome": "executed", "note": "   "},
        {"outcome": "unknown", "note": "x"},
        {"outcome": "executed", "note": "x" * 2001},
    ):
        assert (await admin.post(path, body)).status_code == 422, body
    assert (await admin.ok("get", f"/v1/admin/tool-calls/{call_id}"))["status"] == "unknown"


async def test_an_approver_sees_earlier_calls_of_the_same_operation(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, services: Services, recorder: Recorder,
    clock: FixedClock, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    async def hold(text_: str = NOTE["text"]) -> dict[str, Any]:
        r = await call(client, clerk, "notes.shred", {"text": text_})
        assert r.status_code == 202, r.text
        return dict(await admin.ok("get", f"/v1/admin/approvals/{r.json()['approval']['id']}"))

    first = await hold()
    assert first["earlier_calls"] == []
    await admin.ok("post", f"/v1/admin/approvals/{first['id']}/decision", {"approve": True})
    lost = await lose_call(client, clerk, monkeypatch, "notes.shred", approval_id=first["id"])
    await overdue(services, clock)
    refused = await call(client, clerk, "notes.shred", NOTE)
    assert refused.status_code == 409  # in doubt: nothing to approve yet
    finding = {"outcome": "executed", "note": "it is shredded"}
    await admin.ok("post", f"/v1/admin/tool-calls/{lost}/reconcile", finding)

    second = await hold()  # the agent asks for the same operation again
    (earlier,) = second["earlier_calls"]
    assert (earlier["id"], earlier["status"]) == (lost, "executed")
    assert earlier["reconciled_by"] == admin.user["email"]
    other = await hold("something else")
    assert other["earlier_calls"] == []
    listed = {a["id"]: a for a in (await admin.ok("get", "/v1/admin/approvals"))["approvals"]}
    assert listed[second["id"]]["earlier_calls"] == second["earlier_calls"]
    assert listed[first["id"]]["earlier_calls"] == []  # decided: nothing left to warn about


async def test_an_mcp_client_is_told_that_the_outcome_is_unknown(
    client: httpx.AsyncClient, admin: Session, clerk: AgentInfo, services: Services, clock: FixedClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    mcp = McpClient(client, await mcp_agent(admin, ["clerk"]))
    await mcp.initialize()
    meta = {"honeybee/idempotency_key": "k-mcp"}
    with monkeypatch.context() as m:
        lose_outcomes(m)
        the_process_stops(m)
        lost = await mcp.call_tool("notes.write", NOTE, **meta)
    assert lost["isError"] is False and "could not record" in lost["content"][0]["text"]
    await overdue(services, clock)
    retry = await mcp.call_tool("notes.write", NOTE, **meta)
    assert retry["isError"] is True and retry["_meta"]["honeybee/status"] == "unknown"
    assert retry["content"][0]["text"].startswith("Outcome of the tool call unknown. outcome_not_recorded:")
    again = await mcp.call_tool("notes.write", NOTE)
    assert again["isError"] is True and "operation_in_doubt" in again["content"][0]["text"]
