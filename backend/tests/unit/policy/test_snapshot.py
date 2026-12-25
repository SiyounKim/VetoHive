"""What the record of a decision keeps is enough to make it again (ADR-0019, SR-58)."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest
from hypothesis import given

from honeybee.detection.dlp import redact_value
from honeybee.policy import CompiledPolicy, PolicyInput, TrustedFacts, UserFacts, evaluate
from honeybee.policy.facts import EarlierCallFacts
from honeybee.policy.snapshot import MASK, MAX_BYTES, OnRecord, hidden, restore, take
from tests.unit.policy.factories import NOW, inp, policy
from tests.unit.policy.test_invariants import CFG, inputs, policies


def on_record(call: PolicyInput) -> OnRecord:
    """What the row of a call has besides the snapshot."""
    return OnRecord(
        tenant_id=call.tenant.id, agent_id=call.agent.id, agent_slug=call.agent.slug, tool=call.tool,
        tool_name=call.tool_name, args=call.args, at=call.now, resource=call.resource,
        operation_hash=call.operation_hash,
        user_subject=call.user.subject if call.user else None,
        user_roles=tuple(sorted(call.user.roles)) if call.user else (),
        risk_level=call.risk.level.value, risk_score=call.risk.score,
        risk_categories=tuple(call.risk.categories), facts=call.facts,
    )  # fmt: skip


def again(call: PolicyInput) -> PolicyInput:
    kept = take(call, call.user.attributes if call.user else {})
    return restore(on_record(call), json.loads(json.dumps(kept)))


@CFG
@given(policies(), inputs())
def test_a_decision_can_be_made_again_from_what_is_kept(p: CompiledPolicy, x: PolicyInput) -> None:
    """By any policy, not only by the one of that time."""
    x = replace(x, approval=None)  # a call that came with one is not replayed
    assert again(x) == x
    assert evaluate(again(x), p) == evaluate(x, p)


def test_an_ordinary_call_keeps_next_to_nothing() -> None:
    kept = take(inp("crm.get_customer"), {})
    assert kept == {"agent": {"roles": ["support"], "environment": "production"}}


def test_a_snapshot_has_a_limit() -> None:
    call = inp("kb.search")
    call = replace(call, agent=replace(call.agent, labels={"note": "x" * (MAX_BYTES + 1)}))
    assert take(call, {}) is None


def test_what_is_masked_on_record_is_named() -> None:
    args = redact_value(
        {"to": ["jane@people.example"], "card": {"number": "4111 1111 1111 1111"}, "n": 1}, {"*"}
    )[0]
    call = replace(
        inp("email.send", args=args),
        user=UserFacts("u", frozenset(), {"mail": f"{MASK}email_address]"}),
        facts=TrustedFacts({"payment": {"customer": f"{MASK}email_address]", "status": "paid"}}),
        contact_points=frozenset({"acme.example"}),
    )
    assert hidden(call) == {
        "request.source_ip", "args", "args.to", "args.card", "args.card.number", "user.attributes",
        "user.attributes.mail", "facts", "facts.payment", "facts.payment.customer",
    }  # fmt: skip


@pytest.mark.parametrize(
    ("points", "args", "known"),
    [
        (frozenset({"acme.example"}), {}, True),
        (frozenset({"acme.example", "18005550100"}), {}, False),  # the number is not kept
        (None, {"text": "plain"}, True),  # can be found out now
        (None, {"text": f"{MASK}email_address]"}, False),
    ],
)
def test_where_a_call_leads_is_known_or_said_to_be_unknown(points: Any, args: Any, known: bool) -> None:
    call = again(replace(inp("email.send", args=args), contact_points=points))
    assert ("request.contact_points" not in hidden(call)) is known
    assert "18005550100" not in json.dumps(take(replace(call, contact_points=points), {}))


def test_the_policy_says_what_it_looks_at_for_a_tool() -> None:
    rules = [
        {"id": "mail", "effect": "deny", "match": {"tools": ["email.*"]},
         "conditions": [{"attr": "args.to", "op": "domain_not_in", "value": ["acme.example"]}]},
        {"id": "refunds", "effect": "deny", "match": {"tools": ["payments.*"]},
         "conditions": [{"attr": "args.amount", "op": "gt", "value_from": "facts.approved"}]},
    ]  # fmt: skip
    p = policy(rules=rules)
    assert p.attributes_for("email.send") == {"args.to"}
    assert p.attributes_for("payments.refund") == {"args.amount", "facts.approved"}
    assert p.attributes == {"args.to", "args.amount", "facts.approved"}


def test_an_earlier_call_is_kept_with_its_time() -> None:
    call = replace(inp("payments.refund"), earlier_call=EarlierCallFacts(outcome_open=False, at=NOW))
    assert again(call).earlier_call == call.earlier_call
