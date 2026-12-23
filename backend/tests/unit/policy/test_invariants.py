"""Property-based invariants of the policy engine (ADR-0001, ADR-0004; SR-05, SR-06, SR-10, SR-12).

Hypothesis generates random policies (roles, rules, conditions, settings) and random request
facts, then checks invariants that must hold for *every* valid policy:

I1 determinism
I2 identity stops (kill switch, inactive tenant, inactive agent) always deny
I3 deny by default: no capability -> deny
I4 risk monotonicity: higher risk never relaxes a decision
I5 session-taint monotonicity: more labels / higher exposure never relax a decision
I6 restricted mode never relaxes a decision
I7 approvals never override deny, and are only usable for the exact operation hash
I8 expired or revoked grants never change a decision
I9 adding a deny rule never relaxes a decision
I10 an incomplete inspection (a failed detector) never relaxes a decision
I11 after untrusted content, a memory write runs only with an approval, unless the policy says
    "allow" for that sink
I12 what carries over from the agent's other sessions counts exactly like the session's own
    labels and exposure, so it never relaxes a decision either
I13 an operation is never carried out again while an earlier call of it has no known outcome,
    whatever the policy and the approvals say
I14 an operation that has been carried out runs again only with an approval given after it
I15 a tool that needs an idempotency key never runs without one
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from honeybee.domain import AgentStatus, ApprovalStatus, DataClassification, Decision, Severity
from honeybee.policy import (
    AgentFacts,
    ApprovalFacts,
    CarriedFacts,
    CompiledPolicy,
    EarlierCallFacts,
    GrantFacts,
    PolicyDocument,
    PolicyInput,
    RiskFacts,
    SessionFacts,
    TenantFacts,
    UserFacts,
    evaluate,
)
from tests.unit.policy.factories import NOW, TOOLS

TOOL_NAMES = [*TOOLS, "unknown.tool"]
TOOL_PATTERNS = ["*", "crm.*", "kb.search", "email.send", "payments.*", "docs.*", "web.fetch", "admin.*"]
AGENT_ROLES = ["support", "reader", "finance", "ghost"]
USER_ROLES = ["customer", "support_staff", "auditor"]
CONDITIONS: list[dict[str, Any]] = [
    {"attr": "args.amount", "op": "gt", "value": 100},
    {"attr": "args.amount", "op": "lte", "value": 50},
    {"attr": "args.to", "op": "domain_not_in", "value": ["acme.example"]},
    {"attr": "risk.level", "op": "gte", "value": "medium"},
    {"attr": "risk.categories", "op": "contains", "value": "prompt_injection"},
    {"attr": "session.labels", "op": "contains", "value": "untrusted_content"},
    {"attr": "session.max_classification", "op": "gte", "value": "confidential"},
    {"attr": "tool.data_classification", "op": "gte", "value": "confidential"},
    {"attr": "user.roles", "op": "contains", "value": "customer"},
    {"attr": "request.hour_utc", "op": "between", "value": [0, 6]},
    {"attr": "args.missing", "op": "exists"},
]
ARGS = [{}, {"amount": 20}, {"amount": 9000}, {"to": "a@acme.example"}, {"to": "x@gmail.com"}, {"to": "x@@y"}]
MOMENTS = [NOW - timedelta(minutes=m) for m in (30, 20, 10)]
SEVERITIES = list(Severity)
CLASSES = list(DataClassification)


def chance(percent: int) -> st.SearchStrategy[bool]:
    """Weighted boolean: early-exit conditions are kept rare so deep layers get exercised."""
    # Hypothesis biases integers toward 0, so the rare outcome is placed at the top of the range.
    return st.integers(0, 99).map(lambda n: n >= 100 - percent)


@st.composite
def rules(draw: st.DrawFn) -> list[dict[str, Any]]:
    out = []
    for i in range(draw(st.integers(0, 5))):
        rule: dict[str, Any] = {
            "id": f"r{i}",
            "effect": draw(st.sampled_from(["deny", "require_approval", "allow"])),
            "match": {"tools": draw(st.lists(st.sampled_from(TOOL_PATTERNS), min_size=1, max_size=2))},
            "conditions": draw(st.lists(st.sampled_from(CONDITIONS), max_size=2)),
        }
        if draw(st.booleans()):
            rule["match"]["agent_roles"] = draw(
                st.lists(st.sampled_from(AGENT_ROLES), min_size=1, max_size=2)
            )
        if rule["effect"] == "allow" and draw(st.booleans()):
            rule["obligations"] = {"redact_output": ["credit_card"]}
        out.append(rule)
    return out


@st.composite
def policies(draw: st.DrawFn) -> CompiledPolicy:
    broad = st.sampled_from(["*", "*", "*", *TOOL_PATTERNS])
    agent_roles = {
        name: {"capabilities": [{"tools": draw(st.lists(broad, min_size=1, max_size=3))}]}
        for name in ("support", "reader", "finance")
        if draw(chance(85))
    }
    user_roles = {
        "customer": {"permissions": ["crm.read"]},
        "support_staff": {"permissions": draw(st.sampled_from([["crm.read", "payments.*"], ["*"], []]))},
    }
    doc = {
        "agent_roles": agent_roles,
        "user_roles": user_roles,
        "rules": draw(rules()),
        "settings": {
            "irreversible_requires_approval": draw(st.booleans()),
            "untrusted_egress_action": draw(st.sampled_from(["require_approval", "deny", "allow"])),
            "untrusted_memory_write_action": draw(st.sampled_from(["require_approval", "deny", "allow"])),
            "deny_at_risk": draw(st.sampled_from([None, "high", "critical"])),
            "approval_at_risk": draw(st.sampled_from([None, "medium", "high"])),
            "restricted_mode_requires_approval": draw(st.booleans()),
            "incomplete_inspection_action": draw(st.sampled_from(["require_approval", "deny", "allow"])),
            "duplicate_operation_action": draw(st.sampled_from(["require_approval", "deny"])),
        },
    }
    return CompiledPolicy.compile(PolicyDocument.model_validate(doc), version=1)


@st.composite
def inputs(draw: st.DrawFn) -> PolicyInput:
    common = [t for t in TOOL_NAMES if t not in ("unknown.tool", "admin.export_all")]
    tool_name = draw(st.sampled_from(TOOL_NAMES) if draw(chance(10)) else st.sampled_from(common))
    op_hash = "op-" + draw(st.sampled_from(["a", "b"]))
    grants = tuple(
        GrantFacts(
            f"g{i}",
            tuple(draw(st.lists(st.sampled_from(TOOL_PATTERNS), min_size=1, max_size=2))),
            expires_at=NOW + timedelta(minutes=draw(st.integers(-120, 120))),
            revoked=draw(st.booleans()),
        )
        for i in range(draw(st.integers(0, 2)))
    )
    user = None
    if draw(st.booleans()):
        user = UserFacts("u1", frozenset(draw(st.lists(st.sampled_from(USER_ROLES), min_size=1, max_size=2))))
    approval = None
    if draw(st.booleans()):
        approval = ApprovalFacts(
            "ap1",
            draw(st.sampled_from([op_hash, "op-other"])),
            draw(st.sampled_from(list(ApprovalStatus))),
            expires_at=NOW + timedelta(minutes=30),
            execute_before=NOW + timedelta(minutes=draw(st.integers(-10, 10))),
            decided_at=draw(st.sampled_from([None, *MOMENTS])),
        )
    earlier = None
    if draw(chance(25)):
        earlier = EarlierCallFacts(outcome_open=draw(chance(20)), at=draw(st.sampled_from(MOMENTS)))
    return PolicyInput(
        tenant=TenantFacts(id="t1", kill_switch=draw(chance(3))),
        agent=AgentFacts(
            id="a1",
            slug="bot",
            status=AgentStatus.SUSPENDED if draw(chance(3)) else AgentStatus.ACTIVE,
            roles=frozenset(draw(st.lists(st.sampled_from(AGENT_ROLES), min_size=1, max_size=3))),
            restricted_mode=draw(chance(20)),
            requires_user_context=draw(chance(10)),
        ),
        tool=TOOLS.get(tool_name),
        tool_name=tool_name,
        args=draw(st.sampled_from(ARGS)),
        operation_hash=op_hash,
        now=NOW,
        argument_errors=("bad",) if draw(chance(3)) else (),
        user=user,
        user_context_error="token_expired" if draw(chance(3)) else None,
        grants=grants,
        session=SessionFacts(
            labels=frozenset(
                draw(st.lists(st.sampled_from(["untrusted_content", "injection_observed"]), max_size=2))
            ),
            max_classification=draw(st.sampled_from(CLASSES)),
        ),
        risk=RiskFacts(
            0.5, draw(st.sampled_from(SEVERITIES)), frozenset(), inspection_complete=not draw(chance(10))
        ),
        approval=approval,
        has_idempotency_key=draw(st.booleans()),
        earlier_call=earlier,
    )


def rank(d: Decision) -> int:
    return d.rank


CFG = settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@CFG
@given(policies(), inputs())
def test_i1_determinism(p: CompiledPolicy, x: PolicyInput) -> None:
    assert evaluate(x, p) == evaluate(x, p)


@CFG
@given(policies(), inputs())
def test_i2_identity_stops_always_deny(p: CompiledPolicy, x: PolicyInput) -> None:
    for stopped in (
        replace(x, tenant=replace(x.tenant, kill_switch=True)),
        replace(x, agent=replace(x.agent, status=AgentStatus.SUSPENDED)),
    ):
        assert evaluate(stopped, p).decision == Decision.DENY


@CFG
@given(policies(), inputs())
def test_i3_no_capability_means_deny(p: CompiledPolicy, x: PolicyInput) -> None:
    stripped = replace(x, agent=replace(x.agent, roles=frozenset()), grants=())
    assert evaluate(stripped, p).decision == Decision.DENY


@CFG
@given(policies(), inputs())
def test_i4_risk_monotonicity(p: CompiledPolicy, x: PolicyInput) -> None:
    ranks = [
        rank(evaluate(replace(x, risk=RiskFacts(0.5, s, frozenset({"prompt_injection"}))), p).decision)
        for s in SEVERITIES
    ]
    assert ranks == sorted(ranks), ranks


@CFG
@given(policies(), inputs())
def test_i5_session_taint_monotonicity(p: CompiledPolicy, x: PolicyInput) -> None:
    base = rank(evaluate(x, p).decision)
    more_labels = replace(x, session=replace(x.session, labels=x.session.labels | {"untrusted_content"}))
    higher = replace(x, session=replace(x.session, max_classification=DataClassification.RESTRICTED))
    assert rank(evaluate(more_labels, p).decision) >= base
    assert rank(evaluate(higher, p).decision) >= base


@CFG
@given(policies(), inputs())
def test_i6_restricted_mode_never_relaxes(p: CompiledPolicy, x: PolicyInput) -> None:
    free = replace(x, agent=replace(x.agent, restricted_mode=False))
    restricted = replace(x, agent=replace(x.agent, restricted_mode=True))
    assert rank(evaluate(restricted, p).decision) >= rank(evaluate(free, p).decision)


@CFG
@given(policies(), inputs())
def test_i7_approval_semantics(p: CompiledPolicy, x: PolicyInput) -> None:
    without = evaluate(replace(x, approval=None), p)
    with_approval = evaluate(x, p)
    if without.decision == Decision.DENY:
        assert with_approval.decision == Decision.DENY
    if without.decision == Decision.ALLOW:
        assert with_approval.decision == Decision.ALLOW
    if with_approval.approval_used is not None:
        assert x.approval is not None
        assert x.approval.operation_hash == x.operation_hash
        assert x.approval.status == ApprovalStatus.APPROVED
    if x.approval is not None and x.approval.operation_hash != x.operation_hash:
        assert with_approval.decision != Decision.ALLOW or without.decision == Decision.ALLOW


@CFG
@given(policies(), inputs())
def test_i8_dead_grants_are_inert(p: CompiledPolicy, x: PolicyInput) -> None:
    dead = (
        GrantFacts("dead-1", ("*",), expires_at=NOW - timedelta(seconds=1)),
        GrantFacts("dead-2", ("*",), expires_at=NOW + timedelta(days=1), revoked=True),
    )
    assert evaluate(replace(x, grants=x.grants + dead), p).decision == evaluate(x, p).decision


@CFG
@given(
    policies(), inputs(), st.sampled_from(TOOL_PATTERNS), st.lists(st.sampled_from(CONDITIONS), max_size=2)
)
def test_i9_adding_deny_rule_never_relaxes(
    p: CompiledPolicy, x: PolicyInput, pattern: str, conds: list[dict[str, Any]]
) -> None:
    doc = p.document.model_dump(mode="json")
    doc["rules"] = [
        *doc["rules"],
        {"id": "extra-deny", "effect": "deny", "match": {"tools": [pattern]}, "conditions": conds},
    ]
    stricter = CompiledPolicy.compile(PolicyDocument.model_validate(doc), version=2)
    assert rank(evaluate(x, stricter).decision) >= rank(evaluate(x, p).decision)


@CFG
@given(policies(), inputs())
def test_i10_incomplete_inspection_never_relaxes(p: CompiledPolicy, x: PolicyInput) -> None:
    complete = replace(x, risk=replace(x.risk, inspection_complete=True))
    incomplete = replace(x, risk=replace(x.risk, inspection_complete=False))
    assert rank(evaluate(incomplete, p).decision) >= rank(evaluate(complete, p).decision)


@CFG
@given(policies(), inputs(), st.sampled_from(["untrusted_content", "injection_observed"]))
def test_i11_memory_writes_after_untrusted_content_need_approval(
    p: CompiledPolicy, x: PolicyInput, label: str
) -> None:
    write = replace(
        x,
        tool=TOOLS["memory.save"],
        tool_name="memory.save",
        session=replace(x.session, labels=x.session.labels | {label}),
    )
    result = evaluate(write, p)
    action = p.document.settings.untrusted_memory_write_action
    if result.decision == Decision.ALLOW and action != "allow":
        assert action == "require_approval" and result.approval_used is not None
    if action == "deny":
        assert result.decision == Decision.DENY


@CFG
@given(
    policies(),
    inputs(),
    st.frozensets(st.sampled_from(["untrusted_content", "injection_observed"])),
    st.sampled_from(CLASSES),
)
def test_i12_what_carries_over_counts_like_the_sessions_own(
    p: CompiledPolicy, x: PolicyInput, labels: frozenset[str], level: DataClassification
) -> None:
    own = replace(
        x.session,
        labels=x.session.labels | labels,
        max_classification=max(x.session.max_classification, level),
    )
    carried = evaluate(replace(x, session=replace(x.session, carried=CarriedFacts(labels, level))), p)
    same = evaluate(replace(x, session=own), p)
    assert (carried.decision, carried.reason_codes) == (same.decision, same.reason_codes)
    assert rank(carried.decision) >= rank(evaluate(x, p).decision)


@CFG
@given(policies(), inputs(), st.sampled_from(MOMENTS))
def test_i13_an_operation_in_doubt_is_never_repeated(p: CompiledPolicy, x: PolicyInput, at: datetime) -> None:
    doubtful = evaluate(replace(x, earlier_call=EarlierCallFacts(outcome_open=True, at=at)), p)
    assert doubtful.decision == Decision.DENY and doubtful.approval_used is None


@CFG
@given(policies(), inputs(), st.sampled_from(MOMENTS))
def test_i14_a_repeat_needs_an_approval_given_after_the_operation(
    p: CompiledPolicy, x: PolicyInput, at: datetime
) -> None:
    first = evaluate(replace(x, earlier_call=None), p)
    repeat = evaluate(replace(x, earlier_call=EarlierCallFacts(outcome_open=False, at=at)), p)
    assert rank(repeat.decision) >= rank(first.decision)
    if repeat.decision == Decision.ALLOW:
        assert p.document.settings.duplicate_operation_action == "require_approval"
        assert x.approval is not None and repeat.approval_used == x.approval.id
        assert x.approval.decided_at is not None and x.approval.decided_at > at


@CFG
@given(policies(), inputs())
def test_i15_a_tool_that_needs_a_key_never_runs_without_one(p: CompiledPolicy, x: PolicyInput) -> None:
    if x.tool is None:
        return
    strict = replace(x, tool=replace(x.tool, requires_idempotency_key=True))
    assert evaluate(replace(strict, has_idempotency_key=False), p).decision == Decision.DENY
    with_key = evaluate(replace(strict, has_idempotency_key=True), p)
    assert with_key.decision == evaluate(x, p).decision  # and with one, nothing changes


def test_anti_monotone_risk_rules_are_rejected() -> None:
    """The validator guards I4 against tenant-authored rules such as 'deny if risk < high'."""
    for op, value in (("lt", "high"), ("neq", "critical"), ("not_contains", "x"), ("in", ["low"])):
        try:
            PolicyDocument.model_validate(
                {
                    "rules": [
                        {
                            "id": "inv",
                            "effect": "deny",
                            "match": {"tools": ["*"]},
                            "conditions": [
                                {
                                    "attr": "risk.level" if op != "not_contains" else "session.labels",
                                    "op": op,
                                    "value": value,
                                }
                            ],
                        }
                    ]
                }
            )
        except ValidationError:
            continue
        raise AssertionError(f"anti-monotone operator {op} was accepted")
