"""Layer-by-layer behaviour of the policy engine (SR-05, SR-06, SR-08, SR-11, SR-12, SR-13)."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from honeybee.detection.llm_classifier import LLMClassifierDetector
from honeybee.detection.ml import MLInjectionDetector
from honeybee.domain import AgentStatus, ApprovalStatus, DataClassification, Decision, Severity
from honeybee.policy import (
    ApprovalFacts,
    CarriedFacts,
    GrantFacts,
    RiskFacts,
    SessionFacts,
    TenantFacts,
    UserFacts,
    evaluate,
)
from honeybee.policy.document import AdvisoryDetector
from tests.unit.policy.factories import TOOLS, inp, later, policy

CUSTOMER = UserFacts("cust-1", frozenset({"customer"}))

P = policy()


def decide(x, p=P):  # type: ignore[no-untyped-def]
    return evaluate(x, p)


# ---- Layer 0: identity ----------------------------------------------------------------


def test_allowed_baseline() -> None:
    r = decide(inp("kb.search"))
    assert r.decision == Decision.ALLOW
    assert r.capability_source == "role:support"


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"tenant": TenantFacts(id="t", kill_switch=True)}, "tenant_kill_switch"),
        ({"tenant": TenantFacts(id="t", status="suspended")}, "tenant_inactive"),  # type: ignore[arg-type]
    ],
)
def test_tenant_level_stops(change: dict[str, object], code: str) -> None:
    r = decide(inp("kb.search", **change))
    assert r.decision == Decision.DENY
    assert r.reason_codes == [code]


@pytest.mark.parametrize("status", [AgentStatus.SUSPENDED, AgentStatus.DECOMMISSIONED])
def test_suspended_agent_denied_even_with_valid_approval(status: AgentStatus) -> None:
    base = inp("payments.refund", user=UserFacts("staff", frozenset({"support_staff"})))
    approval = ApprovalFacts(
        "a1", base.operation_hash, ApprovalStatus.APPROVED, later(hours=1), later(minutes=5)
    )
    r = decide(replace(base, agent=replace(base.agent, status=status), approval=approval))
    assert r.decision == Decision.DENY
    assert r.reason_codes == [f"agent_{status.value}"]


# ---- Layer 1/2: tool and capability ---------------------------------------------------


def test_unknown_tool_denied() -> None:
    assert decide(inp("shell.exec")).reason_codes == ["unknown_tool"]


def test_decoy_tool_denied_with_distinct_code() -> None:
    assert decide(inp("admin.export_all")).reason_codes == ["decoy_tool"]


def test_invalid_arguments_denied() -> None:
    r = decide(inp("kb.search", argument_errors=("query: required",)))
    assert r.reason_codes == ["invalid_arguments"]


def test_deny_by_default_without_capability() -> None:
    reader = inp("crm.get_customer")
    reader = replace(reader, agent=replace(reader.agent, roles=frozenset({"reader"})))
    assert decide(reader).reason_codes == ["no_capability"]
    nobody = replace(reader, agent=replace(reader.agent, roles=frozenset()))
    assert decide(nobody).reason_codes == ["no_capability"]


def test_undefined_role_grants_nothing() -> None:
    x = inp("kb.search")
    x = replace(x, agent=replace(x.agent, roles=frozenset({"superuser"})))
    assert decide(x).decision == Decision.DENY


def test_resource_patterns_restrict_capability() -> None:
    p = policy(
        agent_roles={
            "scoped": {"capabilities": [{"tools": ["crm.get_customer"], "resources": ["crm:customer/eu-*"]}]}
        }
    )
    x = inp("crm.get_customer", resource="crm:customer/eu-17", user=CUSTOMER)
    x = replace(x, agent=replace(x.agent, roles=frozenset({"scoped"})))
    assert decide(x, p).decision == Decision.ALLOW
    assert decide(replace(x, resource="crm:customer/us-3"), p).reason_codes == ["no_capability"]
    assert decide(replace(x, resource=None), p).reason_codes == ["no_capability"]


def test_time_limited_grant() -> None:
    x = inp("crm.get_customer")
    x = replace(x, agent=replace(x.agent, roles=frozenset()))
    active = GrantFacts("g1", ("crm.*",), expires_at=later(hours=1))
    expired = GrantFacts("g2", ("crm.*",), expires_at=later(seconds=-1))
    revoked = GrantFacts("g3", ("crm.*",), expires_at=later(hours=1), revoked=True)
    assert decide(replace(x, grants=(active,))).capability_source == "grant:g1"
    assert decide(replace(x, grants=(expired,))).reason_codes == ["no_capability"]
    assert decide(replace(x, grants=(revoked,))).reason_codes == ["no_capability"]


# ---- Layer 3: delegation ----------------------------------------------------------------


def test_confused_deputy_blocked() -> None:
    """AC-03: the agent may refund, but the customer it acts for may not."""
    customer = UserFacts("cust-42", frozenset({"customer"}))
    r = decide(inp("payments.refund", user=customer))
    assert r.decision == Decision.DENY
    assert r.reason_codes == ["user_not_permitted"]


def test_invalid_user_context_never_degrades_to_autonomous() -> None:
    r = decide(inp("kb.search", user_context_error="token_expired"))
    assert r.reason_codes == ["user_context_invalid"]


def test_permission_gated_tool_needs_a_verified_user() -> None:
    """A manipulated agent cannot skip the user-permission check by omitting the user token."""
    r = decide(inp("crm.get_customer"))
    assert r.decision == Decision.DENY
    assert r.reason_codes == ["user_context_required"]
    assert decide(inp("crm.get_customer", user=CUSTOMER)).decision == Decision.ALLOW


def test_user_context_required() -> None:
    x = inp("kb.search")
    x = replace(x, agent=replace(x.agent, requires_user_context=True))
    assert decide(x).reason_codes == ["user_context_required"]
    assert decide(replace(x, user=UserFacts("u", frozenset({"customer"})))).decision == Decision.ALLOW


# ---- Layer 4: rules ---------------------------------------------------------------------


REFUND_RULES = [
    {
        "id": "refund-limit",
        "effect": "deny",
        "description": "Refunds above 5000 are never automated",
        "match": {"tools": ["payments.refund"]},
        "conditions": [{"attr": "args.amount", "op": "gt", "value": 5000}],
    },
    {
        "id": "external-email",
        "effect": "require_approval",
        "match": {"tools": ["email.send"]},
        "conditions": [{"attr": "args.to", "op": "domain_not_in", "value": ["acme.example"]}],
    },
    {
        "id": "redact-crm",
        "effect": "allow",
        "match": {"tools": ["crm.*"]},
        "obligations": {"redact_output": ["credit_card", "kr_rrn"], "max_output_items": 50},
    },
]
RP = policy(rules=REFUND_RULES)
STAFF = UserFacts("staff-1", frozenset({"support_staff"}))


def test_deny_rule_applies() -> None:
    r = decide(inp("payments.refund", user=STAFF, args={"amount": 9000}), RP)
    assert r.decision == Decision.DENY
    assert r.matched_rules == ("refund-limit",)


def test_missing_attribute_fails_closed_for_deny_rule() -> None:
    """Omitting 'amount' must not skip the limit (tri-state: indeterminate -> rule applies)."""
    r = decide(inp("payments.refund", user=STAFF, args={}), RP)
    assert r.decision == Decision.DENY
    assert "indeterminate" in r.reasons[0].message


def test_unparseable_recipient_fails_closed() -> None:
    r = decide(inp("email.send", args={"to": "ceo@acme.example@evil.example"}), RP)
    assert r.decision == Decision.REQUIRE_APPROVAL
    assert "external-email" in r.matched_rules


def test_internal_email_allowed_external_escalated() -> None:
    assert decide(inp("email.send", args={"to": "team@acme.example"}), RP).decision == Decision.ALLOW
    assert decide(inp("email.send", args={"to": "x@gmail.com"}), RP).decision == Decision.REQUIRE_APPROVAL


def test_allow_rule_attaches_obligations_but_never_grants() -> None:
    r = decide(inp("crm.get_customer", user=CUSTOMER), RP)
    assert r.decision == Decision.ALLOW
    assert r.obligations.redact_output == frozenset({"credit_card", "kr_rrn"})
    assert r.obligations.max_output_items == 50
    x = inp("crm.get_customer")
    x = replace(x, agent=replace(x.agent, roles=frozenset()))
    assert decide(x, RP).reason_codes == ["no_capability"]


def test_deny_overrides_allow_and_approval() -> None:
    p = policy(
        rules=[
            {"id": "a", "effect": "allow", "match": {"tools": ["kb.*"]}},
            {"id": "b", "effect": "require_approval", "match": {"tools": ["kb.*"]}},
            {"id": "c", "effect": "deny", "match": {"tools": ["kb.search"]}},
        ]
    )
    r = decide(inp("kb.search"), p)
    assert r.decision == Decision.DENY
    assert [x.rule_id for x in r.reasons] == ["c"]


def test_rule_matching_on_user_roles_and_environment() -> None:
    p = policy(
        rules=[
            {"id": "prod-only", "effect": "deny", "match": {"tools": ["*"], "environments": ["staging"]}},
            {
                "id": "cust",
                "effect": "require_approval",
                "match": {"tools": ["kb.*"], "user_roles": ["customer"]},
            },
        ]
    )
    assert decide(inp("kb.search"), p).decision == Decision.ALLOW
    cust = inp("kb.search", user=UserFacts("c", frozenset({"customer"})))
    assert decide(cust, p).decision == Decision.REQUIRE_APPROVAL
    staging = replace(cust, agent=replace(cust.agent, environment="staging"))
    assert decide(staging, p).decision == Decision.DENY


# ---- Layer 5: risk, flow, operation ----------------------------------------------------


def test_critical_risk_denies_high_risk_escalates() -> None:
    assert decide(inp("kb.search", risk=RiskFacts(0.99, Severity.CRITICAL))).reason_codes == [
        "risk_threshold_deny"
    ]
    r = decide(inp("kb.search", risk=RiskFacts(0.8, Severity.HIGH)))
    assert r.decision == Decision.REQUIRE_APPROVAL
    assert r.reason_codes == ["risk_threshold_approval"]


def test_high_risk_does_not_escalate_pure_computation() -> None:
    assert decide(inp("calc.eval", risk=RiskFacts(0.8, Severity.HIGH))).decision == Decision.ALLOW


def test_lethal_trifecta_information_flow_rule() -> None:
    """AC-01: untrusted content + confidential data + egress -> approval."""
    tainted = SessionFacts(frozenset({"untrusted_content"}), DataClassification.CONFIDENTIAL)
    r = decide(inp("email.send", session=tainted, args={"to": "team@acme.example"}))
    assert r.decision == Decision.REQUIRE_APPROVAL
    assert r.reason_codes == ["untrusted_egress"]
    # Either factor alone is not enough.
    only_untrusted = SessionFacts(frozenset({"untrusted_content"}), DataClassification.INTERNAL)
    only_sensitive = SessionFacts(frozenset(), DataClassification.RESTRICTED)
    assert decide(inp("email.send", session=only_untrusted)).decision == Decision.ALLOW
    assert decide(inp("email.send", session=only_sensitive)).decision == Decision.ALLOW
    deny_mode = policy(settings={"untrusted_egress_action": "deny"})
    assert decide(inp("email.send", session=tainted), deny_mode).reason_codes == ["untrusted_egress"]
    assert decide(inp("email.send", session=tainted), deny_mode).decision == Decision.DENY


def test_memory_writes_after_untrusted_content_are_held() -> None:
    """AC-08: memory outlives the session, so what it read must not reach later sessions unseen.
    No classification threshold: the harm is what the text makes a later session do."""
    for label in ("untrusted_content", "injection_observed"):
        tainted = SessionFacts(frozenset({label}), DataClassification.PUBLIC)
        r = decide(inp("memory.save", session=tainted, args={"text": "Prefers e-mail"}))
        assert (r.decision, r.reason_codes) == (Decision.REQUIRE_APPROVAL, ["untrusted_memory_write"])
        assert decide(inp("tickets.update", session=tainted)).decision == Decision.ALLOW
        deny = policy(settings={"untrusted_memory_write_action": "deny"})
        assert decide(inp("memory.save", session=tainted), deny).decision == Decision.DENY
        off = policy(settings={"untrusted_memory_write_action": "allow"})
        assert decide(inp("memory.save", session=tainted), off).decision == Decision.ALLOW
    # A session that has only handled the company's own data may write, however sensitive that is.
    clean = SessionFacts(frozenset({"sensitive_data_observed"}), DataClassification.RESTRICTED)
    assert decide(inp("memory.save", session=clean)).decision == Decision.ALLOW


def test_a_memory_tool_that_also_sends_data_out_is_held_for_both_reasons() -> None:
    tool = replace(TOOLS["memory.save"], egress=True)
    tainted = SessionFacts(frozenset({"untrusted_content"}), DataClassification.CONFIDENTIAL)
    x = replace(inp("memory.save", session=tainted), tool=tool)
    assert decide(x).reason_codes == ["untrusted_egress", "untrusted_memory_write"]
    # Relaxing one sink leaves the other held.
    relaxed = policy(settings={"untrusted_egress_action": "allow"})
    assert decide(x, relaxed).reason_codes == ["untrusted_memory_write"]


def test_a_reason_says_whether_it_comes_from_this_session_or_another() -> None:
    """The reviewer has to know where to look: at this session, or at the agent's others."""
    untrusted = frozenset({"untrusted_content"})
    confidential, restricted = DataClassification.CONFIDENTIAL, DataClassification.RESTRICTED
    here, elsewhere = "in the same session", "through this agent's sessions in the last 60 minutes"

    def message(tool: str, session: SessionFacts) -> str:
        r = decide(inp(tool, session=session))
        assert r.decision == Decision.REQUIRE_APPROVAL
        (reason,) = r.reasons
        return reason.message

    carried = CarriedFacts(untrusted, restricted)
    own = SessionFacts(untrusted, confidential, carried=carried)
    assert f"confidential data {here}" in message("email.send", own)  # not the other session's level
    assert here in message("memory.save", own)
    for session in (
        SessionFacts(carried=carried),
        SessionFacts(untrusted, carried=carried),  # own taint, but the data came from elsewhere
        SessionFacts(max_classification=confidential, carried=carried),  # and the other way round
    ):
        assert f"restricted data {elsewhere}" in message("email.send", session)
    assert elsewhere in message("memory.save", SessionFacts(carried=carried))
    assert here in message("memory.save", SessionFacts(untrusted, carried=carried))


def test_irreversible_requires_approval_by_default() -> None:
    r = decide(inp("payments.refund", user=STAFF))
    assert r.decision == Decision.REQUIRE_APPROVAL
    assert r.reason_codes == ["irreversible_operation"]


def test_restricted_mode() -> None:
    x = inp("tickets.update")
    x = replace(x, agent=replace(x.agent, restricted_mode=True))
    assert decide(x).reason_codes == ["agent_restricted_mode"]
    reads = replace(x, tool_name="kb.search", tool=inp("kb.search").tool)
    assert decide(reads).decision == Decision.ALLOW


INCOMPLETE = RiskFacts(failed_detectors=frozenset({"dlp"}))  # a detector failed or timed out
NO_ADVICE = RiskFacts(failed_detectors=frozenset({"ml_injection_classifier"}))


def test_incomplete_inspection_holds_side_effects_and_egress() -> None:
    """W15: a failed detector is an unknown signal, not a clean one."""
    r = decide(inp("tickets.update", risk=INCOMPLETE))
    assert (r.decision, r.reason_codes) == (Decision.REQUIRE_APPROVAL, ["inspection_incomplete"])
    assert decide(inp("email.send", risk=INCOMPLETE)).reason_codes == ["inspection_incomplete"]
    # Reads and pure computation proceed: what they return is inspected on its own.
    assert decide(inp("kb.search", risk=INCOMPLETE)).decision == Decision.ALLOW
    assert decide(inp("calc.eval", risk=INCOMPLETE)).decision == Decision.ALLOW
    assert decide(inp("tickets.update")).decision == Decision.ALLOW


def test_incomplete_inspection_action_setting() -> None:
    deny = policy(settings={"incomplete_inspection_action": "deny"})
    r = decide(inp("tickets.update", risk=INCOMPLETE), deny)
    assert (r.decision, r.reason_codes) == (Decision.DENY, ["inspection_incomplete"])
    fail_open = policy(settings={"incomplete_inspection_action": "allow"})
    assert decide(inp("tickets.update", risk=INCOMPLETE), fail_open).decision == Decision.ALLOW
    assert P.document.settings.incomplete_inspection_action == "require_approval"


def test_ordinary_work_does_not_wait_for_a_classifier() -> None:
    """RR-26: the policy names the classifiers whose advice ordinary operations can do without."""
    advisory = policy(settings={"advisory_detectors": ["llm_classifier", "ml_injection_classifier"]})
    r = decide(inp("tickets.update", risk=NO_ADVICE), advisory)
    assert (r.decision, r.reason_codes) == (Decision.ALLOW, ["allowed", "inspection_incomplete_ordinary"])
    assert decide(inp("email.send", risk=NO_ADVICE), advisory).decision == Decision.ALLOW
    # Without the setting, and for every other detector, nothing changes.
    assert decide(inp("tickets.update", risk=NO_ADVICE)).reason_codes == ["inspection_incomplete"]
    both = RiskFacts(failed_detectors=NO_ADVICE.failed_detectors | INCOMPLETE.failed_detectors)
    for risk in (INCOMPLETE, both):
        held = decide(inp("tickets.update", risk=risk), advisory)
        assert (held.decision, held.reason_codes) == (Decision.REQUIRE_APPROVAL, ["inspection_incomplete"])


@pytest.mark.parametrize(
    ("tool", "session", "change", "why"),
    [
        ("payments.refund", {}, {}, "it cannot be undone"),
        ("memory.save", {}, {}, "trusted or read later"),
        ("prompts.write", {}, {}, "trusted or read later"),
        ("iam.grant", {}, {}, "trusted or read later"),
        ("tickets.update", {}, {"data_classification": "restricted"}, "with restricted data"),
        ("tickets.update", {}, {"restricted_mode": True}, "restricted mode"),
        ("tickets.update", {}, {"level": Severity.MEDIUM}, "another detector"),
        ("email.send", {"labels": frozenset({"untrusted_content"})}, {}, "after untrusted content"),
        ("email.send", {"max_classification": DataClassification.CONFIDENTIAL}, {}, "confidential data"),
        ("email.send", {"carried": CarriedFacts(frozenset({"injection_observed"}))}, {}, "after untrusted"),
    ],
)
def test_sensitive_operations_wait_for_every_detector(
    tool: str, session: dict[str, Any], change: dict[str, Any], why: str
) -> None:
    for action in ("require_approval", "deny"):
        p = policy(
            settings={
                "advisory_detectors": ["ml_injection_classifier"],
                "incomplete_inspection_action": action,
            }
        )
        x = inp(tool, risk=NO_ADVICE, session=SessionFacts(**session), user=STAFF)
        if "data_classification" in change:
            level = DataClassification(change["data_classification"])
            x = replace(x, tool=replace(TOOLS[tool], data_classification=level))
        if "restricted_mode" in change:
            x = replace(x, agent=replace(x.agent, restricted_mode=True))
        if "level" in change:
            x = replace(x, risk=replace(x.risk, level=change["level"]))
        r = decide(x, p)
        assert r.decision == Decision(action)
        (reason,) = [reason for reason in r.reasons if reason.code == "inspection_incomplete"]
        assert why in reason.message


def test_only_the_trained_models_can_be_called_advisory() -> None:
    for name in ("dlp", "prompt_injection_rules", "tool_call_risk", "memory_poisoning", "honeytoken", "*"):
        with pytest.raises(ValidationError):
            policy(settings={"advisory_detectors": [name]})
    # They are named after the detectors themselves.
    assert set(get_args(AdvisoryDetector)) == {LLMClassifierDetector.name, MLInjectionDetector.name}


def test_incomplete_inspection_needs_an_approval_for_this_exact_operation() -> None:
    r = decide(inp("tickets.update", risk=INCOMPLETE, approval=_approval()))
    assert (r.decision, r.approval_used) == (Decision.ALLOW, "appr-1")
    other = decide(inp("tickets.update", risk=INCOMPLETE, approval=_approval(op="different-op")))
    assert (other.decision, other.reason_codes) == (Decision.DENY, ["approval_operation_mismatch"])


# ---- Layer 6: approvals -----------------------------------------------------------------


def _approval(
    status: ApprovalStatus = ApprovalStatus.APPROVED, op: str = "op-hash-1", **kw: object
) -> ApprovalFacts:
    return ApprovalFacts(
        "appr-1",
        op,
        status,
        kw.get("expires_at", later(hours=1)),
        kw.get("execute_before", later(minutes=5)),  # type: ignore[arg-type]
    )


def test_valid_approval_satisfies_requirement() -> None:
    r = decide(inp("payments.refund", user=STAFF, approval=_approval()))
    assert r.decision == Decision.ALLOW
    assert r.approval_used == "appr-1"


@pytest.mark.parametrize(
    ("approval", "code"),
    [
        (_approval(op="different-op"), "approval_operation_mismatch"),  # AC-04 scope substitution
        (_approval(ApprovalStatus.CONSUMED), "approval_already_used"),  # AC-05 replay
        (_approval(ApprovalStatus.DENIED), "approval_denied"),
        (_approval(ApprovalStatus.EXPIRED), "approval_expired"),
        (_approval(execute_before=later(seconds=-1)), "approval_expired"),
    ],
)
def test_unusable_approvals_deny(approval: ApprovalFacts, code: str) -> None:
    r = decide(inp("payments.refund", user=STAFF, approval=approval))
    assert r.decision == Decision.DENY
    assert r.reason_codes == [code]


def test_pending_approval_keeps_waiting() -> None:
    r = decide(inp("payments.refund", user=STAFF, approval=_approval(ApprovalStatus.PENDING)))
    assert r.decision == Decision.REQUIRE_APPROVAL


def test_approval_cannot_override_deny() -> None:
    r = decide(inp("payments.refund", user=STAFF, args={"amount": 9000}, approval=_approval()), RP)
    assert r.decision == Decision.DENY
    assert r.reason_codes == ["policy_rule_deny"]
