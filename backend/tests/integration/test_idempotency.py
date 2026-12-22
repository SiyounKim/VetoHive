"""Idempotency keys (RR-25): a retry with the same key never reaches the resource twice."""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any

import httpx
import pytest

from honeybee.gateway.service import GatewayService
from honeybee.services import Services
from tests.integration.conftest import (
    AgentInfo,
    Recorder,
    Session,
    call,
    create_agent,
    publish_policy,
    tool_def,
)
from tests.integration.test_mcp import McpClient, mcp_agent

pytestmark = pytest.mark.db

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"text": {"type": "string", "maxLength": 200}, "size": {"type": "integer", "minimum": 0}},
    "required": ["text"],
    "additionalProperties": False,
}
NOTE = {"text": "quarterly numbers are in", "size": 1}
OTHER_NOTE = {"text": "a different note", "size": 1}
BIG_NOTE = {"text": "needs a human", "size": 500}
POLICY: dict[str, Any] = {
    "agent_roles": {"writer": {"capabilities": [{"tools": ["notes.*"]}]}},
    "rules": [
        {
            "id": "big-notes-need-approval",
            "effect": "require_approval",
            "match": {"tools": ["notes.write"]},
            "conditions": [{"attr": "args.size", "op": "gt", "value": 100}],
        }
    ],
}


@pytest.fixture
async def writer(admin: Session) -> AgentInfo:
    await admin.ok(
        "post", "/v1/admin/tools", tool_def("notes.write", input_schema=SCHEMA, side_effect="write")
    )
    await admin.ok("post", "/v1/admin/tools", tool_def(
        "notes.authorize", input_schema=SCHEMA, side_effect="write", execution_mode="authorize_only", connector={}
    ))  # fmt: skip
    await admin.ok(
        "post", "/v1/admin/tools", tool_def("admin.purge", input_schema=SCHEMA, side_effect="write")
    )
    await publish_policy(admin, POLICY)
    return await create_agent(admin, ["writer"])


def replays(services: Services, outcome: str) -> float:
    return (
        services.metrics.registry.get_sample_value("honeybee_idempotent_replays_total", {"outcome": outcome})
        or 0
    )


async def test_only_a_digest_of_the_key_is_stored(
    client: httpx.AsyncClient, admin: Session, writer: AgentInfo
) -> None:
    r = await call(client, writer, "notes.write", NOTE, idempotency_key="order-7f3a")
    assert r.status_code == 200, r.text
    row = await admin.ok("get", f"/v1/admin/tool-calls/{r.json()['tool_call_id']}")
    assert row["idempotency_key_sha256"] == hashlib.sha256(b"order-7f3a").hexdigest()
    assert "order-7f3a" not in str(row)


async def test_a_retry_while_the_call_runs_is_not_sent_again(
    client: httpx.AsyncClient, writer: AgentInfo, recorder: Recorder, services: Services
) -> None:
    nested: list[httpx.Response] = []

    async def retry_meanwhile(ctx: Any) -> None:  # runs while the resource performs the call
        if not nested:
            nested.append(await call(client, writer, "notes.write", NOTE, idempotency_key="k-run"))

    recorder.probe = retry_meanwhile
    first = await call(client, writer, "notes.write", NOTE, idempotency_key="k-run")
    assert first.status_code == 200 and first.json()["status"] == "executed", first.text
    inner = nested[0]
    assert inner.status_code == 409, inner.text
    assert (inner.headers["retry-after"], inner.headers["idempotent-replayed"]) == ("5", "true")
    body = inner.json()
    assert body["error"]["code"] == "idempotency_key_in_progress"
    assert (body["tool_call_id"], body["status"], body["replayed"]) == (
        first.json()["tool_call_id"],
        "executing",
        True,
    )
    assert len(recorder.calls) == 1
    assert replays(services, "in_progress") == 1


async def test_concurrent_calls_with_one_key_are_let_through_once(
    client: httpx.AsyncClient, writer: AgentInfo, recorder: Recorder, services: Services,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    # Both calls pass the first key check before either is decided: the decision transaction's
    # lock is what lets only one through.
    inspect = services.detection.scan_full_async
    arrived, both = 0, asyncio.Event()

    async def inspect_together(*args: Any, **kwargs: Any) -> Any:
        nonlocal arrived
        arrived += 1
        if arrived == 2:
            both.set()
        await asyncio.wait_for(both.wait(), timeout=10)
        return await inspect(*args, **kwargs)

    monkeypatch.setattr(services.detection, "scan_full_async", inspect_together)
    a, b = await asyncio.gather(
        call(client, writer, "notes.write", NOTE, idempotency_key="k-race"),
        call(client, writer, "notes.write", NOTE, idempotency_key="k-race"),
    )
    responses = sorted([a, b], key=lambda r: "replayed" in r.json())
    assert responses[0].status_code == 200 and "result" in responses[0].json(), responses[0].text
    assert responses[1].status_code in (200, 409), responses[1].text  # finished, or still running
    assert responses[1].json()["replayed"] is True
    assert responses[1].json()["tool_call_id"] == responses[0].json()["tool_call_id"]
    assert len(recorder.calls) == 1


async def test_a_held_call_binds_its_key_only_once_it_is_let_through(
    client: httpx.AsyncClient, admin: Session, writer: AgentInfo, recorder: Recorder
) -> None:
    held = await call(client, writer, "notes.write", BIG_NOTE, idempotency_key="k-held")
    assert held.status_code == 202, held.text
    approval_id = held.json()["approval"]["id"]
    again = await call(client, writer, "notes.write", BIG_NOTE, idempotency_key="k-held")
    assert again.status_code == 202 and "replayed" not in again.json()  # still the same pending approval
    assert again.json()["approval"]["id"] == approval_id
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True})

    done = await call(
        client, writer, "notes.write", BIG_NOTE, approval_id=approval_id, idempotency_key="k-held"
    )
    assert done.status_code == 200 and done.json()["status"] == "executed", done.text
    retry = await call(
        client, writer, "notes.write", BIG_NOTE, approval_id=approval_id, idempotency_key="k-held"
    )
    # The retry is answered from its key: not a second use of the single-use approval.
    assert retry.status_code == 200 and retry.json()["replayed"] is True, retry.text
    assert len(recorder.calls) == 1


async def test_a_denied_call_leaves_its_key_free(
    client: httpx.AsyncClient, writer: AgentInfo, recorder: Recorder
) -> None:
    denied = await call(client, writer, "admin.purge", NOTE, idempotency_key="k-free")
    assert denied.status_code == 403, denied.text
    ok = await call(client, writer, "notes.write", NOTE, idempotency_key="k-free")
    assert ok.status_code == 200 and "replayed" not in ok.json(), ok.text
    reused = await call(client, writer, "admin.purge", NOTE, idempotency_key="k-free")
    assert reused.status_code == 422 and reused.json()["error"]["code"] == "idempotency_key_reused"
    assert len(recorder.calls) == 1


async def test_keys_belong_to_one_agent(
    client: httpx.AsyncClient, admin: Session, writer: AgentInfo, recorder: Recorder
) -> None:
    other = await create_agent(admin, ["writer"])
    first = await call(client, writer, "notes.write", NOTE, idempotency_key="shared-key")
    second = await call(client, other, "notes.write", NOTE, idempotency_key="shared-key")
    assert [r.status_code for r in (first, second)] == [200, 200]
    assert "replayed" not in second.json()
    assert len(recorder.calls) == 2


async def test_malformed_keys_are_refused_and_the_quoted_form_accepted(
    client: httpx.AsyncClient, writer: AgentInfo, recorder: Recorder
) -> None:
    for bad in ("has space", "x" * 129, "", 'a"b', "semi;colon"):
        r = await call(client, writer, "notes.write", NOTE, idempotency_key=bad)
        assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_idempotency_key", (bad, r.text)
    assert recorder.calls == []
    quoted = await call(client, writer, "notes.write", NOTE, idempotency_key='"abc-1"')
    plain = await call(client, writer, "notes.write", NOTE, idempotency_key="abc-1")
    assert quoted.status_code == 200 and plain.json()["replayed"] is True
    assert len(recorder.calls) == 1


async def test_a_stopped_agent_gets_a_denial_not_a_replay(
    client: httpx.AsyncClient, admin: Session, writer: AgentInfo, recorder: Recorder
) -> None:
    first = await call(client, writer, "notes.write", NOTE, idempotency_key="k-stop")
    assert first.status_code == 200
    await admin.ok("post", f"/v1/admin/agents/{writer.id}/suspend", {"reason": "triage"})
    stopped = await call(client, writer, "notes.write", NOTE, idempotency_key="k-stop")
    assert stopped.status_code == 403 and "replayed" not in stopped.json(), stopped.text
    await admin.ok("post", f"/v1/admin/agents/{writer.id}/reactivate", {"reason": "cleared"})
    resumed = await call(client, writer, "notes.write", NOTE, idempotency_key="k-stop")
    assert resumed.status_code == 200 and resumed.json()["replayed"] is True, resumed.text
    assert len(recorder.calls) == 1


async def test_an_authorized_call_is_not_signed_again(client: httpx.AsyncClient, writer: AgentInfo) -> None:
    first = await call(client, writer, "notes.authorize", NOTE, idempotency_key="k-auth")
    assert first.status_code == 200 and first.json()["status"] == "authorized" and first.json()["receipt"]
    again = await call(client, writer, "notes.authorize", NOTE, idempotency_key="k-auth")
    body = again.json()
    assert (again.status_code, body["status"], body["replayed"]) == (200, "authorized", True)
    assert "receipt" not in body and "receipt" in body["notice"]


async def test_mcp_clients_send_the_key_in_meta(
    admin: Session, client: httpx.AsyncClient, writer: AgentInfo, recorder: Recorder
) -> None:
    mcp = McpClient(client, await mcp_agent(admin, ["writer"]))
    await mcp.initialize()
    key = {"honeybee/idempotency_key": "m-1"}
    first = await mcp.call_tool("notes.write", NOTE, **key)
    assert first["isError"] is False and first["_meta"]["honeybee/status"] == "executed"
    again = await mcp.call_tool("notes.write", NOTE, **key)
    assert again["isError"] is False and again["_meta"]["honeybee/replayed"] is True
    assert "not kept" in again["content"][0]["text"]
    other = await mcp.call_tool("notes.write", OTHER_NOTE, **key)
    assert other["isError"] is True and "idempotency_key_reused" in other["content"][0]["text"]
    for bad in (42, "has space"):
        params = {"name": "notes.write", "arguments": NOTE, "_meta": {"honeybee/idempotency_key": bad}}
        r = await mcp.request("tools/call", params)
        assert r.json()["error"]["code"] == -32602, r.text
    assert len(recorder.calls) == 1


async def test_a_call_whose_outcome_was_not_recorded_is_never_sent_again(
    client: httpx.AsyncClient, writer: AgentInfo, recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def database_gone(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("database gone after the resource answered")

    monkeypatch.setattr(GatewayService, "_settle", database_gone)
    lost = await call(client, writer, "notes.write", NOTE, idempotency_key="k-lost")
    assert lost.status_code == 500 and len(recorder.calls) == 1
    monkeypatch.undo()
    retry = await call(client, writer, "notes.write", NOTE, idempotency_key="k-lost")
    # Whether it ran is not recorded, so it is not sent again: the resource's own records decide.
    assert retry.status_code == 409 and retry.json()["status"] == "executing", retry.text
    assert len(recorder.calls) == 1
