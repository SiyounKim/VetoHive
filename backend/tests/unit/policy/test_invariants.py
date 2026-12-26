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
I16 a sensitive write never runs on the agent's permission alone: a release rule found it in a
    trusted record, or people approved it, unless the policy says "allow" for such writes
I17 a release rule lifts the holds it names and nothing else, and never makes a decision stricter
I18 without a trusted record, release rules change nothing, whatever the agent sends
I19 after untrusted content, a privileged write never runs without an approval, whatever the policy
    says, and an approval does not help where the policy refuses it
I20 a tool whose decision depends on trusted records never runs while they cannot be read
I21 an approval counts only with as many people as the policy wants now, and only for the records
    that they were shown
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from honeybee.domain import AgentStatus, ApprovalStatus, DataClassification, Decision, Severity, SideEffect
from honeybee.policy import (
    AgentFacts,
    ApprovalFacts,
    CarriedFacts,
    CompiledPolicy,
    DecisionResult,
    EarlierCallFacts,
    GrantFacts,
    PolicyDocument,
    PolicyInput,
    RiskFacts,
    SessionFacts,
    TenantFacts,
    TrustedFacts,
    UserFacts,
    evaluate,
)
from honeybee.policy.facts import MAX_SESSION_RESOURCES
from tests.unit.policy.factories import NOW, TOOLS

TOOL_NAMES = [*TOOLS, "unknown.tool"]
TOOL_PATTERNS = [
    "*", "crm.*", "kb.search", "email.send", "payments.*", "docs.*", "web.fetch", "admin.*",
    "billing.*", "notes.*", "prompts.*", "iam.*",
]  # fmt: skip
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
    {"attr": "args.amount", "op": "gt", "value_from": "facts.approved_amount"},
    {"attr": "facts.found", "op": "neq", "value": True},
    {"attr": "session.sensitive_resources", "op": "contains_any", "value": ["customer:c-1", "*"]},
    {"attr": "request.contact_points", "op": "contains", "value": "evil.example"},
    {"attr": "request.contact_points", "op": "not_all_in", "value": ["acme.example"]},
    {"attr": "session.sensitive_resources", "op": "not_all_in", "value": ["customer:c-1"]},
]
# A release rule needs one of the first list; the second may only narrow it further.
TRUSTED_CONDITIONS: list[dict[str, Any]] = [
    {"attr": "args.amount", "op": "lte", "value_from": "facts.approved_amount"},
    {"attr": "facts.request_status", "op": "eq", "value": "approved"},
    {"attr": "session.sensitive_resources", "op": "all_in", "value_from": "facts.may_receive"},
    {"attr": "facts.found", "op": "exists"},
    {"attr": "user.attributes.manager", "op": "eq", "value": True},
]
NARROWING_CONDITIONS: list[dict[str, Any]] = [
    {"attr": "risk.level", "op": "lt", "value": "high"},
    {"attr": "risk.categories", "op": "not_contains", "value": "prompt_injection"},
    {"attr": "session.labels", "op": "not_contains", "value": "injection_observed"},
    {"attr": "session.max_classification", "op": "lte", "value": "confidential"},
    {"attr": "request.contact_points", "op": "all_in", "value": ["acme.example"]},
    {"attr": "args.amount", "op": "lte", "value": 50},
    {"attr": "facts.disputed", "op": "not_exists"},
]
HOLDS = ("untrusted_egress", "unvalidated_write")
TAINT = ("untrusted_content", "injection_observed")
RECORDS = [
    TrustedFacts({"found": False}, "sha-none"),
    TrustedFacts({"found": True, "request_status": "approved", "approved_amount": 9000}, "sha-1"),
    TrustedFacts({"found": True, "request_status": "requested", "approved_amount": 20}, "sha-2"),
    TrustedFacts({"found": True, "may_receive": ["customer:c-1", "tool:crm.get_customer"]}, "sha-3"),
]
ARGS = [{}, {"amount": 20}, {"amount": 9000}, {"to": "a@acme.example"}, {"to": "x@gmail.com"}, {"to": "x@@y"}]
CLASSIFIERS = ["ml_injection_classifier", "llm_classifier"]
FAILED = st.frozensets(st.sampled_from([*CLASSIFIERS, "dlp", "honeytoken"]), min_size=1)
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
            "effect": draw(st.sampled_from(["deny", "require_approval", "allow", "release"])),
            "match": {"tools": draw(st.lists(st.sampled_from(TOOL_PATTERNS), min_size=1, max_size=2))},
        }
        if rule["effect"] == "release":
            rule["releases"] = draw(st.lists(st.sampled_from(HOLDS), min_size=1, max_size=2, unique=True))
            rule["conditions"] = [
                draw(st.sampled_from(TRUSTED_CONDITIONS)),
                *draw(st.lists(st.sampled_from(NARROWING_CONDITIONS), max_size=1)),
            ]
        else:
            rule["conditions"] = draw(st.lists(st.sampled_from(CONDITIONS), max_size=2))
        if rule["effect"] == "require_approval":
            rule["approvers"] = draw(st.integers(1, 3))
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
            "irreversible_approvers": draw(st.integers(1, 2)),
            "privileged_write_requires_approval": draw(st.booleans()),
            "privileged_write_approvers": draw(st.integers(1, 2)),
            "untrusted_privileged_write_action": draw(st.sampled_from(["require_approval", "deny"])),
            "unvalidated_write_action": draw(st.sampled_from(["require_approval", "deny", "allow"])),
            "unvalidated_write_min_classification": draw(st.sampled_from(["internal", "restricted"])),
            "untrusted_egress_action": draw(st.sampled_from(["require_approval", "deny", "allow"])),
            "untrusted_memory_write_action": draw(
                st.sampled_from(["require_approval", "deny", "allow", "label"])
            ),
            "deny_at_risk": draw(st.sampled_from([None, "high", "critical"])),
            "approval_at_risk": draw(st.sampled_from([None, "medium", "high"])),
            "restricted_mode_requires_approval": draw(st.booleans()),
            "incomplete_inspection_action": draw(st.sampled_from(["require_approval", "deny", "allow"])),
            "advisory_detectors": draw(st.sampled_from([[], CLASSIFIERS[:1], CLASSIFIERS])),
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
        roles = frozenset(draw(st.lists(st.sampled_from(USER_ROLES), min_size=1, max_size=2)))
        user = UserFacts("u1", roles, draw(st.sampled_from([{}, {"manager": True}, {"manager": False}])))
    approval = None
    if draw(st.booleans()):
        approval = ApprovalFacts(
            "ap1",
            draw(st.sampled_from([op_hash, "op-other"])),
            draw(st.sampled_from(list(ApprovalStatus))),
            expires_at=NOW + timedelta(minutes=30),
            execute_before=NOW + timedelta(minutes=draw(st.integers(-10, 10))),
            decided_at=draw(st.sampled_from([None, *MOMENTS])),
            approvers=draw(st.integers(1, 3)),
            facts_sha256=draw(st.sampled_from([None, *(r.sha256 for r in RECORDS)])),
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
            resources=draw(
                st.dictionaries(
                    st.sampled_from(["customer:c-1", "customer:c-2"]), st.sampled_from(CLASSES), max_size=2
                )
            ),
        ),
        risk=RiskFacts(
            0.5,
            draw(st.sampled_from(SEVERITIES)),
            failed_detectors=draw(FAILED) if draw(chance(10)) else frozenset(),
        ),
        approval=approval,
        has_idempotency_key=draw(st.booleans()),
        earlier_call=earlier,
        facts=draw(st.sampled_from([None, *RECORDS])),
        contact_points=draw(
            st.sampled_from([None, frozenset(), frozenset({"acme.example"}), frozenset({"evil.example"})])
        ),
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
    # One more customer's data in the session, or data of nobody knows whom.
    read = x.session.having_read("customer:c-9", DataClassification.CONFIDENTIAL)
    unnamed = x.session.having_read(None, DataClassification.CONFIDENTIAL)
    assert rank(evaluate(more_labels, p).decision) >= base
    assert rank(evaluate(higher, p).decision) >= base
    assert rank(evaluate(replace(x, session=read), p).decision) >= base
    assert rank(evaluate(replace(x, session=unnamed), p).decision) >= base


@CFG
@given(
    st.sampled_from(CLASSES),
    st.dictionaries(st.sampled_from(["customer:c-1", "customer:c-2", "*"]), st.sampled_from(CLASSES)),
    st.lists(st.tuples(st.sampled_from([None, "customer:c-1", "customer:c-9"]), st.sampled_from(CLASSES))),
)
def test_a_session_never_forgets_whose_data_it_has(
    highest: DataClassification,
    listed: dict[str, DataClassification],
    reads: list[tuple[str | None, DataClassification]],
) -> None:
    """Whatever state it is in, those from before there was a list included."""
    session = SessionFacts(max_classification=highest, resources=listed)
    for resource, level in reads:
        after = session.having_read(resource, level)
        for minimum in CLASSES:
            assert session.sensitive_resources(minimum) <= after.sensitive_resources(minimum)
        assert (resource or "*") in after.sensitive_resources(level)
        assert after.max_classification == max(session.max_classification, level)
        session = after


def test_a_session_lists_so_many_owners_and_no_more() -> None:
    session = SessionFacts()
    for n in range(MAX_SESSION_RESOURCES + 10):
        session = session.having_read(f"customer:c-{n}", DataClassification.CONFIDENTIAL)
    named = session.sensitive_resources(DataClassification.CONFIDENTIAL)
    assert len(named) == MAX_SESSION_RESOURCES + 1 and "*" in named and "customer:c-70" not in named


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
@given(policies(), inputs(), FAILED, FAILED)
def test_i10_incomplete_inspection_never_relaxes(
    p: CompiledPolicy, x: PolicyInput, some: frozenset[str], more: frozenset[str]
) -> None:
    ranks = [
        rank(evaluate(replace(x, risk=replace(x.risk, failed_detectors=failed)), p).decision)
        for failed in (frozenset[str](), some, some | more)
    ]
    assert ranks == sorted(ranks)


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
        # "label" as well: this store does not keep the gateway's labels.
        assert action != "deny" and result.approval_used is not None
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


SENSITIVE_WRITES = ("billing.refund", "payments.refund", "iam.grant")


def changed(p: CompiledPolicy, **parts: Any) -> CompiledPolicy:
    doc = {**p.document.model_dump(mode="json"), **parts}
    return CompiledPolicy.compile(PolicyDocument.model_validate(doc), version=1)


def without_release_rules(p: CompiledPolicy) -> CompiledPolicy:
    rules = p.document.model_dump(mode="json")["rules"]
    return changed(p, rules=[r for r in rules if r["effect"] != "release"])


def releasing(
    p: CompiledPolicy, tool: str, holds: tuple[str, ...], condition: dict[str, Any]
) -> CompiledPolicy:
    rule = {
        "id": "extra-release",
        "effect": "release",
        "match": {"tools": [tool]},
        "releases": list(holds),
        "conditions": [condition],
    }
    return changed(p, rules=[*p.document.model_dump(mode="json")["rules"], rule])


ANY_RECORD = {"attr": "facts.found", "op": "exists"}


def entitled(p: CompiledPolicy, x: PolicyInput, tool: str) -> tuple[CompiledPolicy, PolicyInput]:
    """The same case with an agent and a user who may call the tool. Random cases mostly end at the
    capability check, and would say little about the layers behind it."""
    doc = p.document.model_dump(mode="json")
    p = changed(
        p,
        agent_roles={**doc["agent_roles"], "all-tools": {"capabilities": [{"tools": ["*"]}]}},
        user_roles={**doc["user_roles"], "all-permissions": {"permissions": ["*"]}},
    )
    user = x.user or UserFacts("u1")
    x = replace(
        x,
        tool=TOOLS[tool],
        tool_name=tool,
        tenant=TenantFacts(id="t1"),
        agent=replace(x.agent, status=AgentStatus.ACTIVE, roles=x.agent.roles | {"all-tools"}),
        user=replace(user, roles=user.roles | {"all-permissions"}),
        argument_errors=(),
        user_context_error=None,
    )
    return p, x


def approved(x: PolicyInput, people: int = 3, facts_sha256: str | None = None) -> PolicyInput:
    """The case with an approval for exactly this operation and, unless named otherwise, its records."""
    current = None if x.facts is None else x.facts.sha256
    approval = ApprovalFacts(
        "ap1",
        x.operation_hash,
        ApprovalStatus.APPROVED,
        expires_at=NOW + timedelta(minutes=30),
        execute_before=NOW + timedelta(minutes=5),
        decided_at=NOW,
        approvers=people,
        facts_sha256=facts_sha256 or current,
    )
    return replace(x, approval=approval)


def held_codes(result: DecisionResult) -> set[str]:
    return {r.code for r in result.reasons if r.effect != Decision.ALLOW}


@CFG
@given(policies(), inputs(), st.sampled_from(SENSITIVE_WRITES), st.sampled_from(RECORDS), st.integers(0, 2))
def test_i16_a_sensitive_write_never_runs_on_permission_alone(
    p: CompiledPolicy, x: PolicyInput, name: str, record: TrustedFacts, help_with: int
) -> None:
    p, x = entitled(p, replace(x, facts=record), name)
    if help_with == 1:
        p = releasing(p, name, HOLDS[1:], ANY_RECORD)
    elif help_with == 2:
        x = approved(x)
    result, s = evaluate(x, p), p.document.settings
    held = TOOLS[name].data_classification >= s.unvalidated_write_min_classification
    if s.unvalidated_write_action == "allow" or not held or result.decision != Decision.ALLOW:
        return
    lifted = [r for r in result.reasons if r.code == "unvalidated_write_released"]
    assert lifted or result.approval_used is not None
    assert lifted or s.unvalidated_write_action == "require_approval"  # what is denied, nobody approves
    for reason in lifted:
        rule = next(r for r in p.document.rules if r.id == reason.rule_id)
        assert rule.effect == "release" and "unvalidated_write" in rule.releases
        assert rule.id in result.matched_rules


@CFG
@given(
    policies(),
    inputs(),
    st.sampled_from([*SENSITIVE_WRITES, "email.send", "prompts.write"]),
    st.sampled_from([HOLDS, HOLDS[:1], HOLDS[1:]]),
    st.sampled_from(RECORDS),
)
def test_i17_a_release_rule_lifts_what_it_names_and_nothing_else(
    p: CompiledPolicy, x: PolicyInput, name: str, holds: tuple[str, ...], record: TrustedFacts
) -> None:
    p, x = entitled(without_release_rules(p), replace(x, facts=record, approval=None), name)
    before, after = evaluate(x, p), evaluate(x, releasing(p, name, holds, ANY_RECORD))
    assert rank(after.decision) <= rank(before.decision)
    if before.decision == Decision.DENY:
        # Only a denial for a named hold can go away, and then whatever else holds the call shows.
        if not held_codes(before) <= set(holds):
            assert after.decision == Decision.DENY and held_codes(after) == held_codes(before)
    else:
        assert held_codes(after) == held_codes(before) - set(holds)
        others = [r.approvers for r in before.reasons if r.code not in holds]
        assert after.approvers_required == max(others, default=1)


@CFG
@given(policies(), inputs(), st.sampled_from([*TOOLS]), st.sampled_from(TRUSTED_CONDITIONS))
def test_i18_without_a_trusted_record_release_rules_change_nothing(
    p: CompiledPolicy, x: PolicyInput, name: str, condition: dict[str, Any]
) -> None:
    p, x = entitled(p, replace(x, facts=None), name)
    assert x.user is not None
    x = replace(x, user=replace(x.user, attributes={}))
    with_rules = evaluate(x, releasing(p, "*", HOLDS, condition))
    without = evaluate(x, without_release_rules(p))
    assert (with_rules.decision, with_rules.reason_codes) == (without.decision, without.reason_codes)


@CFG
@given(
    policies(),
    inputs(),
    st.sampled_from(["prompts.write", "iam.grant"]),
    st.sampled_from(TAINT),
    st.booleans(),
    st.booleans(),
)
def test_i19_a_privileged_write_after_untrusted_content_needs_a_person(
    p: CompiledPolicy, x: PolicyInput, name: str, label: str, elsewhere: bool, with_approval: bool
) -> None:
    session = (
        replace(x.session, carried=CarriedFacts(frozenset({label})))
        if elsewhere
        else replace(x.session, labels=x.session.labels | {label})
    )
    p, x = entitled(p, replace(x, session=session, facts=RECORDS[1], approval=None), name)
    # Neither a trusted record nor, where the policy refuses it, a person's approval changes this.
    result = evaluate(approved(x) if with_approval else x, releasing(p, name, HOLDS, ANY_RECORD))
    if p.document.settings.untrusted_privileged_write_action == "deny":
        assert result.decision == Decision.DENY and result.approval_used is None
    elif result.decision == Decision.ALLOW:
        assert result.approval_used is not None


@CFG
@given(policies(), inputs(), st.sampled_from([*TOOLS]))
def test_i20_no_decision_without_the_records_it_depends_on(
    p: CompiledPolicy, x: PolicyInput, name: str
) -> None:
    p, x = entitled(p, replace(x, facts=None), name)
    result = evaluate(approved(replace(x, tool=replace(TOOLS[name], needs_facts=True))), p)
    assert result.decision == Decision.DENY and result.approval_used is None


@CFG
@given(
    policies(),
    inputs(),
    st.sampled_from([*SENSITIVE_WRITES, "prompts.write"]),
    st.integers(1, 2),
    st.sampled_from(RECORDS),
    st.sampled_from([None, None, *RECORDS]),
)
def test_i21_an_approval_counts_for_its_people_and_its_records(
    p: CompiledPolicy, x: PolicyInput, name: str, people: int, now: TrustedFacts, earlier: TrustedFacts | None
) -> None:
    shown = earlier or now
    p, x = entitled(p, replace(x, facts=now, approval=None, earlier_call=None), name)
    asked, result = evaluate(x, p), evaluate(approved(x, people, shown.sha256), p)
    if asked.decision != Decision.REQUIRE_APPROVAL:
        assert result.decision == asked.decision
    elif shown.sha256 != now.sha256:
        assert (result.decision, result.reason_codes) == (Decision.DENY, ["approval_context_changed"])
    elif people < asked.approvers_required:
        assert (result.decision, result.reason_codes) == (Decision.DENY, ["approval_insufficient"])
    else:
        assert (result.decision, result.approval_used) == (Decision.ALLOW, "ap1")


@CFG
@given(policies(), inputs(), st.sampled_from(["customer:c-9", None, "elsewhere"]))
def test_i5_data_of_somebody_else_ends_the_release_of_an_egress(
    p: CompiledPolicy, x: PolicyInput, more: str | None
) -> None:
    """An answer to c-1 with her own data is let through. With the data of one more customer in the
    session, with data that nobody can name, or with data from the agent's other sessions, it is not."""
    confidential = DataClassification.CONFIDENTIAL
    own = SessionFacts(
        frozenset({"untrusted_content"}), confidential, resources={"customer:c-1": confidential}
    )
    p, x = entitled(without_release_rules(p), replace(x, session=own, facts=RECORDS[3]), "email.send")
    p = releasing(p, "email.send", HOLDS[:1], TRUSTED_CONDITIONS[2])
    if more == "elsewhere":
        session = replace(own, carried=CarriedFacts(frozenset(), confidential))
    elif more is None:
        session = replace(own, max_classification=DataClassification.RESTRICTED)
    else:
        session = replace(own, resources={**own.resources, more: confidential})
    before, after = evaluate(x, p), evaluate(replace(x, session=session), p)
    assert "untrusted_egress" not in before.reason_codes
    assert "untrusted_egress_released" not in after.reason_codes
    assert rank(after.decision) >= rank(before.decision)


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


@CFG
@given(policies(), inputs(), st.sampled_from(["tickets.update", *TOOLS]), FAILED)
def test_i22_while_a_detector_is_down_only_ordinary_work_goes_on(
    p: CompiledPolicy, x: PolicyInput, name: str, failed: frozenset[str]
) -> None:
    """RR-26. Whatever runs without a person although a detector failed changes nothing and sends
    nothing out, or it is ordinary and only classifiers failed that the policy calls advisory."""
    p, x = entitled(p, replace(x, risk=replace(x.risk, failed_detectors=failed), approval=None), name)
    result, tool, s = evaluate(x, p), TOOLS[name], p.document.settings
    writes = tool.side_effect >= SideEffect.WRITE
    if s.incomplete_inspection_action == "allow" or result.decision != Decision.ALLOW:
        return
    if not writes and not tool.egress:
        return
    assert failed <= set(s.advisory_detectors)
    assert "inspection_incomplete_ordinary" in result.reason_codes
    assert tool.side_effect != SideEffect.IRREVERSIBLE
    assert tool.category not in ("memory_write", "identity") and not tool.privileged
    assert not (writes and tool.data_classification >= s.unvalidated_write_min_classification)
    assert not (writes and x.agent.restricted_mode)
    assert x.risk.level < Severity.MEDIUM
    if tool.egress:
        assert not x.session.effective_labels & set(TAINT)
        assert x.session.effective_classification < s.untrusted_egress_min_classification
