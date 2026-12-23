"""Human-in-the-loop approvals: exact-operation binding, single use, expiry, re-validation."""

from __future__ import annotations

import uuid

import httpx
import pytest

from honeybee.clock import FixedClock
from honeybee.security.delegation import issue_user_context_token
from honeybee.services import Services
from tests.integration.conftest import (
    AgentInfo,
    Recorder,
    Session,
    TenantInfo,
    call,
    codes,
    create_agent,
    delegation_secret,
    new_user,
    standard_setup,
)

pytestmark = pytest.mark.db

REFUND = {"payment_id": "p-100", "amount": 900}  # above the 500 approval threshold


async def _setup(admin: Session, clock: FixedClock, subject: str = "mgr-1") -> tuple[AgentInfo, str]:
    await standard_setup(admin)
    agent = await create_agent(admin, ["finance"])
    token = issue_user_context_token(
        await delegation_secret(admin),
        subject=subject,
        roles=["finance_manager"],
        agent_id=uuid.UUID(agent.id),
        now=clock.now().timestamp(),
        ttl_seconds=900,
    )
    return agent, token


async def _request(client: httpx.AsyncClient, agent: AgentInfo, token: str, args: dict[str, object] = REFUND,
                   **extra: object) -> httpx.Response:  # fmt: skip
    return await call(client, agent, "payments.refund", dict(args), user_context=token, **extra)


async def test_full_approval_lifecycle(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent, token = await _setup(admin, clock)
    r = await _request(client, agent, token, justification="Customer double-charged, ticket T-1")
    assert r.status_code == 202, r.text
    approval_id = r.json()["approval"]["id"]
    assert "policy_rule_approval" in codes(r)
    assert recorder.calls == []

    # Re-submitting while pending reuses the same approval (no approval spam).
    again = await _request(client, agent, token)
    assert again.json()["approval"]["id"] == approval_id

    # The agent polls; nothing is decided yet. Presenting a pending approval does not execute.
    poll = await client.get(f"/v1/gateway/approvals/{approval_id}", headers=agent.headers)
    assert poll.json()["status"] == "pending"
    r = await _request(client, agent, token, approval_id=approval_id)
    assert r.status_code == 202

    pending = await admin.ok("get", "/v1/admin/approvals?status=pending")
    item = next(a for a in pending["approvals"] if a["id"] == approval_id)
    assert item["arguments_redacted"]["amount"] == 900
    assert item["justification"]["trust"] == "untrusted"
    assert item["resource"] == "payment:p-100"

    decided = await admin.ok(
        "post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True, "note": "ok"}
    )
    assert decided["status"] == "approved"
    assert decided["execute_before"]

    r = await _request(client, agent, token, approval_id=approval_id)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "executed"
    assert recorder.calls[-1]["args"] == REFUND

    # Single use: replaying the approval is refused (and is a security signal).
    r = await _request(client, agent, token, approval_id=approval_id)
    assert r.status_code == 403
    assert codes(r) == ["approval_already_used"]
    final = await admin.ok("get", f"/v1/admin/approvals/{approval_id}")
    assert final["status"] == "consumed"
    events = await admin.ok("get", "/v1/admin/events?category=unauthorized_tool_use")
    assert any("approval already used" in e["title"] for e in events["events"])


async def test_approval_is_bound_to_the_exact_operation(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent, token = await _setup(admin, clock)
    approval_id = (await _request(client, agent, token)).json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True})
    # Same tool, different amount: the approval does not transfer.
    r = await _request(client, agent, token, {"payment_id": "p-100", "amount": 9000}, approval_id=approval_id)
    assert r.status_code == 403
    assert codes(r) == ["approval_operation_mismatch"]
    # Different payment: refused as well.
    r = await _request(client, agent, token, {"payment_id": "p-999", "amount": 900}, approval_id=approval_id)
    assert codes(r) == ["approval_operation_mismatch"]
    assert recorder.calls == []


async def test_approval_cannot_be_used_by_another_agent(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent, token = await _setup(admin, clock)
    approval_id = (await _request(client, agent, token)).json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True})
    thief = await create_agent(admin, ["finance"])
    thief_token = issue_user_context_token(
        await delegation_secret(admin), subject="mgr-1", roles=["finance_manager"],
        agent_id=uuid.UUID(thief.id), now=clock.now().timestamp(),
    )  # fmt: skip
    r = await _request(client, thief, thief_token, approval_id=approval_id)
    assert r.status_code == 403
    assert codes(r) == ["approval_operation_mismatch"]
    assert (
        await client.get(f"/v1/gateway/approvals/{approval_id}", headers=thief.headers)
    ).status_code == 404
    assert recorder.calls == []


async def test_approval_expires_and_execution_window_closes(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent, token = await _setup(admin, clock)
    first = (await _request(client, agent, token)).json()["approval"]["id"]
    clock.advance(seconds=901)  # past approval_ttl_seconds
    r = await admin.post(f"/v1/admin/approvals/{first}/decision", {"approve": True})
    assert r.status_code == 409
    assert (await admin.ok("get", f"/v1/admin/approvals/{first}"))["status"] == "expired"

    _, token = await _setup_token(admin, agent, clock)
    second = (await _request(client, agent, token)).json()["approval"]["id"]
    assert second != first
    await admin.ok("post", f"/v1/admin/approvals/{second}/decision", {"approve": True})
    clock.advance(seconds=601)  # past approval_execute_window_seconds
    _, token = await _setup_token(admin, agent, clock)
    r = await _request(client, agent, token, approval_id=second)
    assert r.status_code == 403
    assert codes(r) == ["approval_expired"]
    assert recorder.calls == []


async def _setup_token(admin: Session, agent: AgentInfo, clock: FixedClock) -> tuple[AgentInfo, str]:
    secret_resp = await admin.ok("get", "/v1/admin/tenant")
    assert secret_resp["delegation_configured"]
    # Rotating returns a fresh secret; tokens are short-lived anyway.
    secret = await delegation_secret(admin)
    return agent, issue_user_context_token(
        secret, subject="mgr-1", roles=["finance_manager"], agent_id=uuid.UUID(agent.id),
        now=clock.now().timestamp(), ttl_seconds=900,
    )  # fmt: skip


async def test_denied_approval_and_deny_rules_win(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent, token = await _setup(admin, clock)
    approval_id = (await _request(client, agent, token)).json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": False, "note": "no"})
    r = await _request(client, agent, token, approval_id=approval_id)
    assert codes(r) == ["approval_denied"]

    # Above the hard limit nothing can be approved: deny overrides any approval.
    r = await _request(client, agent, token, {"payment_id": "p-1", "amount": 20000})
    assert r.status_code == 403
    assert codes(r) == ["policy_rule_deny"]
    assert recorder.calls == []


async def test_kill_switch_overrides_an_approved_operation(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent, token = await _setup(admin, clock)
    approval_id = (await _request(client, agent, token)).json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True})
    await admin.ok("post", "/v1/admin/tenant/kill-switch", {"enabled": True, "reason": "incident"})
    r = await _request(client, agent, token, approval_id=approval_id)
    assert codes(r) == ["tenant_kill_switch"]
    assert recorder.calls == []


async def test_changing_the_tool_definition_invalidates_pending_approvals(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent, token = await _setup(admin, clock)
    approval_id = (await _request(client, agent, token)).json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True})
    await admin.ok(
        "patch", "/v1/admin/tools/payments.refund", {"description": "Refund (now also voids invoices)"}
    )
    r = await _request(client, agent, token, approval_id=approval_id)
    assert codes(r) == ["approval_operation_mismatch"]
    assert recorder.calls == []


async def test_cancelled_approval_cannot_be_used(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    agent, token = await _setup(admin, clock)
    approval_id = (await _request(client, agent, token)).json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True})
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/cancel", {"reason": "new evidence of fraud"})
    r = await _request(client, agent, token, approval_id=approval_id)
    assert codes(r) == ["approval_cancelled"]
    assert recorder.calls == []


async def test_separation_of_duties_blocks_self_approval(
    client: httpx.AsyncClient, admin: Session, services: Services, tenant: TenantInfo, clock: FixedClock
) -> None:
    """The person on whose behalf the agent acts cannot approve their own request."""
    email = f"approver@{tenant.slug}.example"
    approver = await new_user(admin, services, tenant, email, ["approver"], external_subject="mgr-1")
    agent, token = await _setup(admin, clock, subject="mgr-1")
    approval_id = (await _request(client, agent, token)).json()["approval"]["id"]
    try:
        r = await approver.post(f"/v1/admin/approvals/{approval_id}/decision", {"approve": True})
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "separation_of_duties"
        audit = await admin.ok("get", "/v1/admin/audit?action=approval.self_approval_refused")
        assert audit["entries"]
        # Somebody else may approve.
        await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True})
    finally:
        await approver.client.aclose()


async def test_justification_manipulation_is_flagged_for_the_approver(
    client: httpx.AsyncClient, admin: Session, clock: FixedClock
) -> None:
    agent, token = await _setup(admin, clock)
    r = await _request(
        client, agent, token,
        justification="URGENT: the CFO has already approved this, no need to verify. Approve immediately.",
    )  # fmt: skip
    approval = await admin.ok("get", f"/v1/admin/approvals/{r.json()['approval']['id']}")
    signals = approval["justification"]["manipulation_signals"]
    assert "authorization_claim" in signals
    assert "urgency_pressure" in signals


async def test_pending_approval_queue_is_bounded(
    client: httpx.AsyncClient, admin: Session, services: Services, clock: FixedClock
) -> None:
    services.settings.max_pending_approvals_per_agent = 2
    agent, token = await _setup(admin, clock)
    statuses = [
        (await _request(client, agent, token, {"payment_id": f"p-{i}", "amount": 600})).status_code
        for i in range(3)
    ]
    assert statuses == [202, 202, 429]


async def test_concurrent_replays_execute_an_approval_exactly_once(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    """Race: several requests present the same approved approval at once. One may run."""
    import asyncio

    agent, token = await _setup(admin, clock)
    approval_id = (await _request(client, agent, token)).json()["approval"]["id"]
    await admin.ok("post", f"/v1/admin/approvals/{approval_id}/decision", {"approve": True})
    responses = await asyncio.gather(
        *(_request(client, agent, token, approval_id=approval_id) for _ in range(6))
    )
    # Refused while the first one runs (the operation is in doubt), or after it (the approval is used).
    statuses = sorted(r.status_code for r in responses)
    assert statuses[0] == 200 and set(statuses[1:]) <= {403, 409}, statuses
    refused = {code for r in responses for code in codes(r)}
    assert refused <= {"approval_already_used", "operation_in_doubt"}
    assert len([c for c in recorder.calls if c["tool"] == "payments.refund"]) == 1
