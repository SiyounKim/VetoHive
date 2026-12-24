"""Trusted records, release rules, privileged writes and approval by several people
(ADR-0015, ADR-0016, ADR-0017; SR-43 to SR-47), rule by rule. What must hold for every policy is in
``test_invariants.py``."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from honeybee.domain import ApprovalStatus, DataClassification, Decision, Severity, SideEffect
from honeybee.policy import (
    ApprovalFacts,
    CarriedFacts,
    CompiledPolicy,
    DecisionResult,
    EarlierCallFacts,
    PolicyInput,
    RiskFacts,
    SessionFacts,
    TrustedFacts,
    UserFacts,
    evaluate,
)
from tests.unit.policy.factories import TOOLS, inp, later, policy

CONFIDENTIAL, RESTRICTED = DataClassification.CONFIDENTIAL, DataClassification.RESTRICTED
UNTRUSTED = frozenset({"untrusted_content"})


def rule(effect: str, tool: str, *conditions: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return {
        "id": kw.pop("id", f"{effect}-{tool}".replace("_", "-")),
        "effect": effect,
        "match": {"tools": [tool]},
        "conditions": list(conditions),
        **kw,
    }


APPROVED_AMOUNT = rule(
    "release",
    "billing.refund",
    {"attr": "facts.status", "op": "eq", "value": "approved"},
    {"attr": "args.amount", "op": "lte", "value_from": "facts.amount"},
    releases=["unvalidated_write"],
)
MORE_THAN_ASKED = rule(
    "deny", "billing.refund", {"attr": "args.amount", "op": "gt", "value_from": "facts.amount"}
)
REFUNDS = policy(rules=[MORE_THAN_ASKED, APPROVED_AMOUNT])
APPROVED = TrustedFacts({"found": True, "status": "approved", "amount": 100}, "sha-1")
REQUESTED = TrustedFacts({"found": True, "status": "requested", "amount": 100}, "sha-2")


def refund(amount: Any, facts: TrustedFacts | None = APPROVED, **kw: Any) -> PolicyInput:
    return inp("billing.refund", args={"payment_id": "p-1", "amount": amount}, facts=facts, **kw)


def outcome(x: PolicyInput, p: CompiledPolicy = REFUNDS) -> tuple[Decision, list[str]]:
    r = evaluate(x, p)
    return r.decision, r.reason_codes


# ---- Sensitive writes (SR-43) --------------------------------------------------------------------


def test_a_sensitive_write_that_is_on_record_runs() -> None:
    r = evaluate(refund(100), REFUNDS)
    assert (r.decision, r.reason_codes) == (Decision.ALLOW, ["allowed", "unvalidated_write_released"])
    assert r.matched_rules == ("release-billing.refund",)
    assert "rule release-billing.refund" in r.reasons[1].message


@pytest.mark.parametrize(
    ("amount", "facts", "expected"),
    [
        (100, REQUESTED, (Decision.REQUIRE_APPROVAL, ["unvalidated_write"])),  # nobody has confirmed it
        (100.01, APPROVED, (Decision.DENY, ["policy_rule_deny"])),
        # No record, or one that states no amount: a comparison with nothing is never in favour.
        (1, TrustedFacts({"found": False}, "s"), (Decision.DENY, ["policy_rule_deny"])),
        (1, TrustedFacts({"found": True, "status": "approved"}, "s"), (Decision.DENY, ["policy_rule_deny"])),
        (
            1,
            TrustedFacts({"status": "approved", "amount": "100"}, "s"),
            (Decision.DENY, ["policy_rule_deny"]),
        ),
        # The records could not be read: nothing is decided on what was known before.
        (1, None, (Decision.DENY, ["facts_unavailable"])),
    ],
)
def test_what_the_record_does_not_confirm_does_not_run(
    amount: float, facts: TrustedFacts | None, expected: tuple[Decision, list[str]]
) -> None:
    assert outcome(refund(amount, facts)) == expected


@pytest.mark.parametrize(
    ("outcome_open", "code"), [(False, "duplicate_operation"), (True, "operation_in_doubt")]
)
def test_whoever_repeats_an_operation_hears_what_became_of_it(outcome_open: bool, code: str) -> None:
    """The record has no open amount any more because the refund was made. Without that reason, an agent
    would take the refusal for an answer about its first call."""
    earlier = EarlierCallFacts(outcome_open=outcome_open, at=later(minutes=-5))
    again = replace(refund(100.01), earlier_call=earlier)
    r = evaluate(again, REFUNDS)
    assert (r.decision, r.reason_codes) == (Decision.DENY, ["policy_rule_deny", code])
    assert {reason.effect for reason in r.reasons} == {Decision.DENY}
    # Nothing was done before: the rule alone answers, also for a call that lacks its key.
    keyed = replace(TOOLS["billing.refund"], requires_idempotency_key=True)
    first = replace(refund(100.01), tool=keyed, has_idempotency_key=False)
    assert outcome(first) == (Decision.DENY, ["policy_rule_deny"])


def test_the_agents_own_words_release_nothing() -> None:
    """The record says what counts, not an argument that looks like it."""
    x = inp("billing.refund", args={"amount": 100, "status": "approved"}, facts=REQUESTED)
    assert outcome(x) == (Decision.REQUIRE_APPROVAL, ["unvalidated_write"])


def test_without_a_rule_every_sensitive_write_waits_for_a_person() -> None:
    p = policy()
    assert outcome(refund(1), p) == (Decision.REQUIRE_APPROVAL, ["unvalidated_write"])
    deny = policy(settings={"unvalidated_write_action": "deny"})
    assert outcome(refund(1), deny) == (Decision.DENY, ["unvalidated_write"])
    allow = policy(settings={"unvalidated_write_action": "allow"})
    assert outcome(refund(1), allow) == (Decision.ALLOW, ["allowed"])
    # From which classification on: payments.refund handles confidential data, tickets.update internal.
    from_confidential = policy(settings={"unvalidated_write_min_classification": "confidential"})
    staff = UserFacts("s", frozenset({"support_staff"}))
    assert "unvalidated_write" in outcome(inp("payments.refund", user=staff), from_confidential)[1]
    assert "unvalidated_write" not in outcome(inp("payments.refund", user=staff), p)[1]
    assert outcome(inp("tickets.update"), from_confidential)[0] == Decision.ALLOW
    # Reading is not writing, however sensitive.
    read = replace(TOOLS["kb.search"], data_classification=RESTRICTED)
    assert outcome(replace(inp("kb.search"), tool=read), p)[0] == Decision.ALLOW


def test_a_denied_sensitive_write_can_still_be_released_by_its_record() -> None:
    p = policy(rules=[APPROVED_AMOUNT], settings={"unvalidated_write_action": "deny"})
    assert outcome(refund(100), p)[0] == Decision.ALLOW
    assert outcome(refund(100, REQUESTED), p) == (Decision.DENY, ["unvalidated_write"])


def test_a_release_leaves_every_other_hold_in_place() -> None:
    risky = RiskFacts(0.8, Severity.HIGH)
    unknown = RiskFacts(failed_detectors=frozenset({"dlp"}))
    codes = ["{}", "unvalidated_write_released"]
    for change, code in (
        ({"risk": risky}, "risk_threshold_approval"),
        ({"risk": unknown}, "inspection_incomplete"),
    ):
        assert outcome(refund(100, **change)) == (
            Decision.REQUIRE_APPROVAL,
            [codes[0].format(code), codes[1]],
        )
    x = refund(100)
    restricted = replace(x, agent=replace(x.agent, restricted_mode=True))
    assert outcome(restricted)[1] == ["agent_restricted_mode", "unvalidated_write_released"]
    final = replace(x, tool=replace(TOOLS["billing.refund"], side_effect=SideEffect.IRREVERSIBLE))
    assert outcome(final) == (
        Decision.REQUIRE_APPROVAL,
        ["irreversible_operation", "unvalidated_write_released"],
    )


def test_what_the_customers_backend_signed_about_the_user_can_release_a_write() -> None:
    by_manager = rule(
        "release",
        "billing.refund",
        {"attr": "args.amount", "op": "lte", "value_from": "user.attributes.refund_limit"},
        releases=["unvalidated_write"],
    )
    p = policy(rules=[by_manager])

    def of(user: UserFacts | None) -> Decision:
        return evaluate(refund(50, REQUESTED, user=user), p).decision

    assert of(UserFacts("m", frozenset(), {"refund_limit": 50})) == Decision.ALLOW
    assert of(UserFacts("m", frozenset(), {"refund_limit": 49})) == Decision.REQUIRE_APPROVAL
    assert of(UserFacts("m")) == of(None) == Decision.REQUIRE_APPROVAL


# ---- Mail about its own recipient (SR-44) --------------------------------------------------------

OWN_DATA = rule(
    "release",
    "email.send",
    {"attr": "session.sensitive_resources", "op": "all_in", "value_from": "facts.may_receive"},
    {"attr": "request.contact_points", "op": "all_in", "value": ["acme.example"]},
    {"attr": "session.labels", "op": "not_contains", "value": "injection_observed"},
    releases=["untrusted_egress"],
)
MAIL = policy(rules=[OWN_DATA])
ADA = TrustedFacts({"found": True, "may_receive": ["customer:c-1"]}, "sha-ada")
HAS_READ_ADA = SessionFacts(UNTRUSTED, CONFIDENTIAL, resources={"customer:c-1": CONFIDENTIAL})


def mail(session: SessionFacts = HAS_READ_ADA, facts: TrustedFacts | None = ADA, **kw: Any) -> DecisionResult:
    x = inp("email.send", args={"to": "ada@example.com"}, session=session, facts=facts)
    return evaluate(replace(x, **{"contact_points": frozenset({"acme.example"}), **kw}), MAIL)


def test_an_answer_with_the_recipients_own_data_is_released() -> None:
    r = mail()
    assert (r.decision, r.reason_codes) == (Decision.ALLOW, ["allowed", "untrusted_egress_released"])


HELD = (Decision.REQUIRE_APPROVAL, ["untrusted_egress"])


@pytest.mark.parametrize(
    "session",
    [
        replace(HAS_READ_ADA, resources={"customer:c-1": CONFIDENTIAL, "customer:c-2": CONFIDENTIAL}),
        replace(HAS_READ_ADA, resources={"customer:c-2": CONFIDENTIAL}),
        # Data that nobody can name: more sensitive than anything listed, or read elsewhere.
        replace(HAS_READ_ADA, max_classification=RESTRICTED),
        replace(HAS_READ_ADA, resources={}),
        replace(HAS_READ_ADA, carried=CarriedFacts(frozenset(), CONFIDENTIAL)),
        replace(HAS_READ_ADA, labels=UNTRUSTED | {"injection_observed"}),
    ],
)
def test_a_session_with_anybody_elses_data_is_not_released(session: SessionFacts) -> None:
    r = mail(session)
    assert (r.decision, r.reason_codes) == HELD


def test_what_is_not_sensitive_does_not_count_as_somebody_elses_data() -> None:
    more = {**HAS_READ_ADA.resources, "ticket:t-9": DataClassification.INTERNAL}
    assert mail(replace(HAS_READ_ADA, resources=more)).decision == Decision.ALLOW


ELSEWHERE = [frozenset({"acme.example", "evil.example"}), frozenset({"12025550199"}), frozenset({"?"}), None]


@pytest.mark.parametrize("points", ELSEWHERE, ids=str)
def test_mail_that_leads_elsewhere_or_was_not_read_is_kept_back(points: frozenset[str] | None) -> None:
    r = mail(contact_points=points)
    assert (r.decision, r.reason_codes) == HELD
    assert mail(contact_points=frozenset()).decision == Decision.ALLOW


@pytest.mark.parametrize("points", ELSEWHERE, ids=str)
def test_a_rule_asks_for_a_person_where_mail_leads_elsewhere(points: frozenset[str] | None) -> None:
    """Also without any data in the session that has to be kept."""
    leads_elsewhere = rule(
        "require_approval",
        "email.send",
        {"attr": "session.labels", "op": "contains", "value": "untrusted_content"},
        {"attr": "request.contact_points", "op": "not_all_in", "value": ["acme.example"]},
    )
    p = policy(rules=[leads_elsewhere])
    x = inp("email.send", args={"to": "ada@example.com"}, session=SessionFacts(UNTRUSTED))
    assert evaluate(replace(x, contact_points=points), p).decision == Decision.REQUIRE_APPROVAL
    assert evaluate(replace(x, contact_points=frozenset({"acme.example"})), p).decision == Decision.ALLOW
    assert evaluate(replace(x, contact_points=points, session=SessionFacts()), p).decision == Decision.ALLOW


def test_a_recipient_without_a_record_receives_nothing() -> None:
    for facts in (TrustedFacts({"found": False}, "s"), TrustedFacts({"may_receive": []}, "s"), None):
        r = mail(facts=facts)
        assert (r.decision, r.reason_codes) == HELD


def test_data_that_the_mail_tool_itself_handles_counts_too() -> None:
    tool = replace(TOOLS["email.send"], data_classification=CONFIDENTIAL)
    assert mail(tool=tool).reason_codes == ["untrusted_egress"]
    vouched = replace(ADA, values={"may_receive": ["customer:c-1", tool.data_name]})
    assert mail(facts=vouched, tool=tool).decision == Decision.ALLOW


# ---- Privileged writes and memory (SR-45, SR-46) -------------------------------------------------


@pytest.mark.parametrize("name", ["prompts.write", "iam.grant"])
def test_a_privileged_write_waits_for_a_person_and_is_refused_after_untrusted_content(name: str) -> None:
    p = policy()
    assert outcome(inp(name), p) == (Decision.REQUIRE_APPROVAL, ["privileged_write"])
    for session in (SessionFacts(UNTRUSTED), SessionFacts(carried=CarriedFacts(UNTRUSTED))):
        assert outcome(inp(name, session=session), p) == (Decision.DENY, ["untrusted_privileged_write"])
        held = policy(settings={"untrusted_privileged_write_action": "require_approval"})
        assert outcome(inp(name, session=session), held)[1] == [
            "untrusted_privileged_write",
            "privileged_write",
        ]
        # Switching the ordinary confirmation off does not switch this one off.
        relaxed = policy(settings={"privileged_write_requires_approval": False})
        assert outcome(inp(name, session=session), relaxed)[0] == Decision.DENY
        assert outcome(inp(name), relaxed)[0] == Decision.ALLOW


def test_only_writes_are_privileged_writes() -> None:
    reading = replace(TOOLS["iam.grant"], side_effect=SideEffect.READ)
    x = replace(inp("iam.grant", session=SessionFacts(UNTRUSTED)), tool=reading)
    assert outcome(x, policy())[0] == Decision.ALLOW


def test_a_labelled_memory_entry_needs_no_approval() -> None:
    """With "label" the entry itself says where it came from, if the store keeps that."""
    p = policy(settings={"untrusted_memory_write_action": "label"})
    tainted = SessionFacts(UNTRUSTED)
    assert outcome(inp("notes.save", session=tainted), p) == (Decision.ALLOW, ["allowed"])
    # A store that would lose the label, and a store of standing instructions, are treated as before.
    assert outcome(inp("memory.save", session=tainted), p)[1] == ["untrusted_memory_write"]
    assert outcome(inp("prompts.write", session=tainted), p) == (
        Decision.DENY,
        ["untrusted_privileged_write"],
    )


# ---- Several people (SR-47) ----------------------------------------------------------------------


def approval(people: int, facts_sha256: str | None = None, **kw: Any) -> ApprovalFacts:
    return ApprovalFacts(
        "a-1",
        "op-hash-1",
        kw.pop("status", ApprovalStatus.APPROVED),
        expires_at=later(hours=1),
        execute_before=later(minutes=5),
        approvers=people,
        facts_sha256=facts_sha256,
    )


def test_the_strictest_reason_says_how_many_people_are_needed() -> None:
    large = {"attr": "args.amount", "op": "gt", "value": 1000}
    p = policy(
        rules=[
            rule("require_approval", "tickets.*", id="one"),
            rule("require_approval", "tickets.*", large, id="three", approvers=3),
        ]
    )
    small, big = (evaluate(inp("tickets.update", args={"amount": a}), p) for a in (10, 5000))
    assert (small.approvers_required, big.approvers_required) == (1, 3)
    assert [r["approvers"] for r in big.as_dict()["reasons"]] == [1, 3]


@pytest.mark.parametrize(
    ("setting", "name"),
    [("irreversible_approvers", "payments.refund"), ("privileged_write_approvers", "iam.grant")],
)
def test_two_people_for_irreversible_and_privileged_operations(setting: str, name: str) -> None:
    p = policy(settings={setting: 2})
    staff = UserFacts("s", frozenset({"support_staff"}))
    x = inp(name, user=staff)
    assert evaluate(x, p).approvers_required == 2
    one, two = (evaluate(replace(x, approval=approval(n)), p) for n in (1, 2))
    assert (one.decision, one.reason_codes) == (Decision.DENY, ["approval_insufficient"])
    assert (two.decision, two.approval_used) == (Decision.ALLOW, "a-1")


def test_an_approval_ends_when_the_record_changes() -> None:
    x = refund(100, REQUESTED, approval=approval(1, REQUESTED.sha256))
    assert evaluate(x, REFUNDS).decision == Decision.ALLOW
    # The customer changed the request in the meantime, or the approver was shown no record at all.
    newer = TrustedFacts({"found": True, "status": "requested", "amount": 200}, "sha-3")
    for stale in (
        replace(x, facts=newer),
        replace(x, approval=approval(1)),
    ):
        assert outcome(stale) == (Decision.DENY, ["approval_context_changed"])
    # A record that forbids the operation wins over any number of approvals.
    less = TrustedFacts({"found": True, "status": "requested", "amount": 50}, "sha-4")
    withdrawn = replace(x, facts=less, approval=approval(5, less.sha256))
    assert outcome(withdrawn) == (Decision.DENY, ["policy_rule_deny"])
