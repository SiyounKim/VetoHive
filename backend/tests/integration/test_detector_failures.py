"""Detectors that fail (W15, RR-26, RR-27): what waits, what goes on, and what is believed.

Whether every operation waits for every detector is decided by the policy. The guarantee is not: while
anything is missing, no sensitive operation runs without a person, and nothing that could not be
inspected counts as trusted.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest

from honeybee.detection.base import Surface
from honeybee.services import Services
from tests.integration.conftest import (
    BASE_POLICY,
    AgentInfo,
    BrokenDetector,
    Recorder,
    Session,
    call,
    codes,
    create_agent,
    publish_policy,
    standard_setup,
    tool_def,
)
from tests.integration.test_llm_proxy import ScriptedLLM, chat, error_code, llm, llm_agent, llm_policy

__all__ = ["llm"]  # the fixture

CLASSIFIER = "ml_injection_classifier"
MAIL = {"to": "colleague@acme.example", "subject": "hi", "body": "lunch?"}
TICKET = {"ticket_id": "t-1", "status": "closed"}

Break = Callable[..., None]


def advisory(document: dict[str, Any]) -> dict[str, Any]:
    names = ["llm_classifier", CLASSIFIER]
    return {**document, "settings": {**document["settings"], "advisory_detectors": names}}


@pytest.fixture
def breaks(services: Services) -> Iterator[Break]:
    """Switches in a detector that fails; without a name, takes it out again."""
    detectors = services.detection.detectors

    def switch(name: str | None = None, surface: Surface | None = None) -> None:
        detectors[:] = [d for d in detectors if not isinstance(d, BrokenDetector)]
        if name is not None:
            detectors.append(BrokenDetector(name, surface))

    yield switch
    switch()


async def failures(admin: Session) -> list[dict[str, Any]]:
    listing = await admin.ok("get", "/v1/admin/events?event_type=detector_error&limit=100")
    return [e["evidence"] | {"action": e["action_taken"]} for e in reversed(listing["events"])]


async def labels(admin: Session, agent: AgentInfo, session: str) -> list[str]:
    listing = await admin.ok("get", f"/v1/admin/agents/{agent.id}/sessions")
    (found,) = [s for s in listing["sessions"] if s["external_id"] == session]
    return list(found["labels"])


async def ticket_setup(admin: Session) -> None:
    await standard_setup(admin)
    ticket = tool_def(
        "tickets.update",
        input_schema={
            "type": "object",
            "properties": {"ticket_id": {"type": "string"}, "status": {"type": "string"}},
            "additionalProperties": False,
        },
        side_effect="write",
        data_classification="internal",
    )
    await admin.ok("post", "/v1/admin/tools", ticket)
    capabilities = [{"tools": ["tickets.update", "crm.*", "docs.read", "email.send", "payments.*"]}]
    document = {**BASE_POLICY, "agent_roles": {"support": {"capabilities": capabilities}}}
    await publish_policy(admin, advisory(document))


async def test_ordinary_work_goes_on_while_a_classifier_is_down(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, breaks: Break
) -> None:
    await ticket_setup(admin)
    agent = await create_agent(admin, ["support"])
    breaks(CLASSIFIER)
    for number in range(3):
        r = await call(client, agent, "tickets.update", {**TICKET, "ticket_id": f"t-{number}"})
        assert r.status_code == 200, r.text
        assert r.json()["content_trust"] == "untrusted"  # the classifier did not see the answer either
    assert len(recorder.calls) == 3
    # The gap is on record, with what was decided in spite of it.
    first, answer, *_ = await failures(admin)
    assert (first["surface"], first["decision"], first["action"]) == ("tool_args", "allow", "allowed")
    assert first["errors"] == [f"{CLASSIFIER}:RuntimeError"]
    assert answer["surface"] == "tool_output"
    listing = await admin.ok("get", f"/v1/admin/tool-calls?agent_id={agent.id}")
    assert all("inspection_incomplete_ordinary" in c["reason_codes"] for c in listing["tool_calls"])


async def test_sensitive_operations_wait_for_a_classifier_that_is_down(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, breaks: Break
) -> None:
    await ticket_setup(admin)
    breaks(CLASSIFIER)

    async def held(tool: str, arguments: dict[str, Any], agent: AgentInfo) -> None:
        r = await call(client, agent, tool, arguments)
        assert (r.status_code, "inspection_incomplete" in codes(r)) == (202, True), r.text

    fresh = await create_agent(admin, ["support"])
    await held("payments.delete_account", {"account_id": "a-1"}, fresh)  # it cannot be undone
    # The first mail of an agent that has read nothing goes out. After any answer that the classifier
    # did not see, mail waits: that answer may have told the agent what to write.
    r = await call(client, fresh, "email.send", MAIL)
    assert r.status_code == 200, r.text
    await held("email.send", {**MAIL, "body": "dinner?"}, fresh)
    assert [c["tool"] for c in recorder.calls] == ["email.send"]


async def test_other_detectors_still_hold_everything(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, breaks: Break
) -> None:
    await ticket_setup(admin)
    agent = await create_agent(admin, ["support"])
    breaks("dlp")
    r = await call(client, agent, "tickets.update", TICKET)
    assert (r.status_code, codes(r)) == (202, ["inspection_incomplete"])
    assert recorder.calls == []


async def test_prompts_go_on_without_a_classifier_and_the_session_counts_as_untrusted(
    client: httpx.AsyncClient, admin: Session, llm: ScriptedLLM, breaks: Break
) -> None:
    """An outage of the classifier used to stop every request to a model."""
    await standard_setup(admin)
    await publish_policy(admin, llm_policy())
    agent = await llm_agent(admin, ["support"])
    breaks(CLASSIFIER)
    r = await chat(client, agent, "Summarise the Q3 support report.", session_id="s-1")
    assert (r.status_code, error_code(r)) == (503, "inspection_incomplete")
    assert await labels(admin, agent, "s-1") == []  # no model has read it, and a retry is inspected

    await publish_policy(admin, advisory(llm_policy()))
    r = await chat(client, agent, "Summarise the Q3 support report.", session_id="s-1")
    assert r.status_code == 200, r.text
    assert await labels(admin, agent, "s-1") == ["untrusted_content"]
    refused, prompt, completion = await failures(admin)
    assert (refused["forwarded"], refused["action"]) == (False, "blocked")
    assert (prompt["forwarded"], prompt["surface"]) == (True, "llm_prompt")
    assert completion["surface"] == "llm_completion"

    breaks("honeytoken")  # a detector whose findings decide calls
    r = await chat(client, agent, "Summarise the Q2 support report.", session_id="s-2")
    assert (r.status_code, error_code(r)) == (503, "inspection_incomplete")


async def test_a_completion_that_could_not_be_inspected_is_untrusted(
    client: httpx.AsyncClient, admin: Session, llm: ScriptedLLM, breaks: Break
) -> None:
    """RR-27: the agent is told, and its session is treated as after any other unchecked text."""
    await standard_setup(admin)
    await publish_policy(admin, llm_policy())
    agent = await llm_agent(admin, ["support"])
    r = await chat(client, agent, "hello", session_id="s-1")
    assert r.json()["content_trust"] == "model_output"
    assert await labels(admin, agent, "s-1") == []

    breaks("dlp", Surface.LLM_COMPLETION)
    r = await chat(client, agent, "hello", session_id="s-1")
    assert (r.status_code, r.json()["content"]) == (200, "Sure.")
    assert r.json()["content_trust"] == "untrusted"
    assert await labels(admin, agent, "s-1") == ["untrusted_content"]
    (failure,) = await failures(admin)
    assert (failure["surface"], failure["errors"]) == ("llm_completion", ["dlp:RuntimeError"])


async def test_a_tool_whose_description_could_not_be_checked_stays_disabled(
    client: httpx.AsyncClient, admin: Session, breaks: Break
) -> None:
    """T39: descriptions reach the models. One that a detector could not look at is not a clean one."""
    breaks("broken")
    tool = await admin.ok("post", "/v1/admin/tools", tool_def("kb.search"))
    assert tool["enabled"] is False
    assert tool["description_findings"]["detector_errors"] == ["broken:RuntimeError"]
    path, reviewed = "/v1/admin/tools/kb.search", {"acknowledge_description_findings": True}
    assert (await admin.ok("patch", path, {"enabled": True}))["enabled"] is False
    assert (await admin.ok("patch", path, {"enabled": True, **reviewed}))["enabled"] is True
    breaks()
    assert (await admin.ok("patch", path, {"description": "Searches the articles"}))["enabled"] is True


async def test_a_policy_can_be_tried_with_a_detector_down(admin: Session, client: httpx.AsyncClient) -> None:
    await ticket_setup(admin)
    agent = await create_agent(admin, ["support"])
    outcomes = {}
    for failed in ([], [CLASSIFIER], ["dlp"]):
        body = {"agent_id": agent.id, "tool": "tickets.update", "arguments": TICKET}
        answer = await admin.ok("post", "/v1/admin/policies/simulate", {**body, "failed_detectors": failed})
        outcomes[tuple(failed)] = (answer["decision"], [r["code"] for r in answer["reasons"]])
    assert outcomes == {
        (): ("allow", ["allowed"]),
        (CLASSIFIER,): ("allow", ["allowed", "inspection_incomplete_ordinary"]),
        ("dlp",): ("require_approval", ["inspection_incomplete"]),
    }
