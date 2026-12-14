"""Delegation (confused deputy): signed user context, agent binding, session binding (SR-08, T02)."""

from __future__ import annotations

import httpx
import pytest

from honeybee.clock import FixedClock
from tests.integration.conftest import (
    Recorder,
    Session,
    call,
    codes,
    create_agent,
    delegation_secret,
    standard_setup,
    user_token,
)

pytestmark = pytest.mark.db


async def test_permission_gated_tool_without_user_context_is_denied(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder
) -> None:
    """The agent cannot bypass the user permission check by omitting its user token."""
    await standard_setup(admin)
    agent = await create_agent(admin, ["finance"])
    resp = await call(client, agent, "payments.refund", {"payment_id": "p-1", "amount": 10})
    assert resp.status_code == 403
    assert codes(resp) == ["user_context_required"]
    assert recorder.calls == []


async def test_confused_deputy_user_without_permission_is_denied(
    client: httpx.AsyncClient, admin: Session, recorder: Recorder, clock: FixedClock
) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["finance"])
    secret = await delegation_secret(admin)
    rep = user_token(secret, agent, clock, ["support_rep"])
    resp = await call(client, agent, "payments.refund", {"payment_id": "p-1", "amount": 10}, user_context=rep)
    assert resp.status_code == 403
    assert codes(resp) == ["user_not_permitted"]
    manager = user_token(secret, agent, clock, ["finance_manager"], subject="mgr-1")
    resp = await call(
        client, agent, "payments.refund", {"payment_id": "p-1", "amount": 10}, user_context=manager
    )
    assert resp.status_code == 200, resp.text
    assert recorder.calls[-1]["user"] == "mgr-1"


async def test_forged_or_foreign_user_tokens_are_rejected(
    client: httpx.AsyncClient, admin: Session, clock: FixedClock
) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["finance"])
    other = await create_agent(admin, ["finance"])
    secret = await delegation_secret(admin)
    forged = user_token("not-the-tenant-secret-" + "x" * 20, agent, clock, ["finance_manager"])
    resp = await call(
        client, agent, "payments.refund", {"payment_id": "p-1", "amount": 5}, user_context=forged
    )
    assert codes(resp) == ["user_context_invalid"]
    stolen = user_token(secret, other, clock, ["finance_manager"])  # minted for another agent
    resp = await call(
        client, agent, "payments.refund", {"payment_id": "p-1", "amount": 5}, user_context=stolen
    )
    assert codes(resp) == ["user_context_invalid"]
    expired = user_token(secret, agent, clock, ["finance_manager"], ttl_seconds=60)
    clock.advance(minutes=5)
    resp = await call(
        client, agent, "payments.refund", {"payment_id": "p-1", "amount": 5}, user_context=expired
    )
    assert codes(resp) == ["user_context_invalid"]


async def test_session_id_from_user_token_cannot_be_rotated_by_the_agent(
    client: httpx.AsyncClient, admin: Session, clock: FixedClock
) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    secret = await delegation_secret(admin)
    token = user_token(secret, agent, clock, ["support_rep"], session_id="chat-77")
    await call(client, agent, "crm.get_customer", {"customer_id": "c-1"}, user_context=token)
    await call(client, agent, "docs.read", {"doc_id": "d"}, user_context=token)
    # The agent tries to escape the tainted session by inventing a new session id.
    r = await call(
        client,
        agent,
        "email.send",
        {"to": "x@acme.example", "subject": "s", "body": "b"},
        user_context=token,
        session_id="brand-new-session",
    )
    assert r.status_code == 202, r.text
    assert "untrusted_egress" in codes(r)
