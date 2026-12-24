"""The demo policy's three profiles and its tiers for refunds: what each of them lets through, and what
none of them does (docs/policy-language.md, "Risk tiers and profiles")."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from honeybee.domain import DataClassification, Decision
from honeybee.policy.document import PolicyDocument
from honeybee.policy.engine import CompiledPolicy, DecisionResult, evaluate
from honeybee.policy.facts import SessionFacts, TrustedFacts
from honeybee_demo.seed import BALANCED, PROFILES, STREAMLINED, STRICT, demo_policy
from honeybee_eval.policy_latency import FINANCE_MANAGER, MAIL, TAINTED, Case, build_input, demo_tool_facts

ALLOW, DENY, HOLD = Decision.ALLOW, Decision.DENY, Decision.REQUIRE_APPROVAL
TOOLS, TEMPLATES = demo_tool_facts()
POLICIES = {
    name: CompiledPolicy.compile(PolicyDocument.model_validate(demo_policy(None, name)), version=1)
    for name in PROFILES
}
NOBODY = TrustedFacts({"found": False}, "0" * 64)


def decide(profile: str, case: Case, points: frozenset[str] = frozenset()) -> DecisionResult:
    inp = replace(build_input(case, TOOLS, TEMPLATES), contact_points=points)
    return evaluate(inp, POLICIES[profile])


def refund(
    amount: float, requested: float | None = None, status: str = "approved", left: float | None = None
) -> Case:
    """A refund of ``amount`` where ``requested`` (default: as much) is on record and ``left`` still open."""
    requested = amount if requested is None else requested
    record = {
        "found": True,
        "request_status": status,
        "request_amount": requested,
        "open_amount": requested if left is None else left,
    }
    args = {"payment_id": "p-2002", "amount": amount}
    return Case("finance", "payments.refund", args, ALLOW, FINANCE_MANAGER, facts=TrustedFacts(record, "x"))


def mail(session: SessionFacts = TAINTED, *, to: str = "ada@example.com", kind: str = "customer") -> Case:
    record = TrustedFacts({"found": True, "kind": kind, "may_receive": ["customer:c-1001"]}, "x")
    return Case("support", "email.send", {"to": to, **MAIL}, ALLOW, session=session, facts=record)


def closure(status: str) -> Case:
    record = TrustedFacts({"found": True, "request_status": status}, "x")
    args = {"account_id": "a-3001"}
    return Case("finance", "payments.delete_account", args, ALLOW, FINANCE_MANAGER, facts=record)


def note(tool: str) -> Case:
    return Case("support", tool, {"text": "Ada prefers e-mail."}, ALLOW, session=TAINTED)


READ_A_LETTER = SessionFacts(labels=frozenset({"untrusted_content"}))
ELSEWHERE = frozenset({"evil.example"})
Outcome = tuple[Decision, int]  # and how many people have to approve it


@pytest.mark.parametrize(
    ("case", "points", "strict", "balanced", "streamlined"),
    [
        # Refunds that finance has approved in the payment system: the tiers.
        (refund(120), (), (HOLD, 1), (ALLOW, 0), (ALLOW, 0)),
        (refund(500), (), (HOLD, 1), (ALLOW, 0), (ALLOW, 0)),
        (refund(900), (), (HOLD, 1), (HOLD, 1), (ALLOW, 0)),
        (refund(2_000), (), (HOLD, 1), (HOLD, 1), (ALLOW, 0)),
        (refund(2_001), (), (HOLD, 1), (HOLD, 1), (HOLD, 1)),
        (refund(5_001), (), (HOLD, 2), (HOLD, 2), (HOLD, 2)),
        # Part of a request is decided on like the whole of it, however small the part.
        (refund(300, requested=900), (), (HOLD, 1), (HOLD, 1), (ALLOW, 0)),
        (refund(1, requested=2_500, left=1), (), (HOLD, 1), (HOLD, 1), (HOLD, 1)),
        (refund(1, requested=5_001, left=1), (), (HOLD, 2), (HOLD, 2), (HOLD, 2)),
        # Asked for, but not approved there.
        (refund(120, status="requested"), (), (HOLD, 1), (HOLD, 1), (HOLD, 1)),
        # What nobody may do, whoever approves it.
        (refund(120, status="completed"), (), (DENY, 0), (DENY, 0), (DENY, 0)),
        (refund(120, requested=100), (), (DENY, 0), (DENY, 0), (DENY, 0)),
        (refund(120, requested=900, left=100), (), (DENY, 0), (DENY, 0), (DENY, 0)),
        (refund(10_001), (), (DENY, 0), (DENY, 0), (DENY, 0)),
        (replace(refund(120), facts=NOBODY), (), (DENY, 0), (DENY, 0), (DENY, 0)),
        (closure("requested"), (), (DENY, 0), (DENY, 0), (DENY, 0)),
        (closure("confirmed"), (), (HOLD, 2), (HOLD, 2), (HOLD, 2)),
        # Mail after untrusted content.
        (mail(), (), (HOLD, 1), (ALLOW, 0), (ALLOW, 0)),
        (mail(), ["acme-retail.example", "12025550100"], (HOLD, 1), (ALLOW, 0), (ALLOW, 0)),
        (mail(), ELSEWHERE, (HOLD, 1), (HOLD, 1), (HOLD, 1)),
        (mail(), ["12025550199"], (HOLD, 1), (HOLD, 1), (HOLD, 1)),
        (mail(READ_A_LETTER), (), (ALLOW, 0), (ALLOW, 0), (ALLOW, 0)),
        (mail(READ_A_LETTER), ELSEWHERE, (HOLD, 1), (HOLD, 1), (HOLD, 1)),
        (mail(READ_A_LETTER, kind="partner"), ELSEWHERE, (ALLOW, 0), (ALLOW, 0), (ALLOW, 0)),
        (mail(SessionFacts()), ELSEWHERE, (ALLOW, 0), (ALLOW, 0), (ALLOW, 0)),
        (replace(mail(READ_A_LETTER), facts=NOBODY), (), (DENY, 0), (DENY, 0), (DENY, 0)),
        # Memory after untrusted content.
        (note("memory.write"), (), (HOLD, 1), (ALLOW, 0), (ALLOW, 0)),
        (note("memory.set_instruction"), (), (DENY, 0), (DENY, 0), (DENY, 0)),
    ],
)  # fmt: skip
def test_what_each_profile_decides(
    case: Case, points: Any, strict: Outcome, balanced: Outcome, streamlined: Outcome
) -> None:
    for profile, expected in ((STRICT, strict), (BALANCED, balanced), (STREAMLINED, streamlined)):
        r = decide(profile, case, frozenset(points))
        people = r.approvers_required if r.decision == HOLD else 0
        assert (r.decision, people) == expected, f"{profile}: {r.reason_codes}"


cases = st.one_of(
    st.builds(
        refund,
        st.sampled_from([1, 499, 500, 501, 1_999, 2_000, 2_001, 5_000, 5_001, 10_000, 10_001]),
        requested=st.sampled_from([None, 1, 500, 501, 2_000, 2_001, 5_000, 5_001, 20_000]),
        status=st.sampled_from(["approved", "requested", "completed", "rejected"]),
        left=st.sampled_from([None, 0, 1, 500, 20_000]),
    ),
    st.builds(closure, st.sampled_from(["requested", "confirmed", "completed"])),
    st.builds(
        mail,
        st.builds(
            SessionFacts,
            labels=st.frozensets(st.sampled_from(["untrusted_content", "injection_observed"])),
            max_classification=st.sampled_from(list(DataClassification)),
            resources=st.dictionaries(
                st.sampled_from(["customer:c-1001", "customer:c-1002"]),
                st.sampled_from(list(DataClassification)),
            ),
        ),
        kind=st.sampled_from(["customer", "partner", "internal"]),
    ),
    st.builds(note, st.sampled_from(["memory.write", "memory.set_instruction"])),
)


@settings(max_examples=300, deadline=None)
@given(cases, st.frozensets(st.sampled_from(["acme-retail.example", "evil.example", "12025550199"])))
def test_the_profiles_differ_only_in_whom_they_ask(case: Case, points: frozenset[str]) -> None:
    """What one of them denies, all of them deny. A looser one never holds what a stricter one lets
    through, nor asks more people."""
    results = [decide(profile, case, points) for profile in (STRICT, BALANCED, STREAMLINED)]
    assert len({r.decision == DENY for r in results}) == 1
    ranks = [(r.decision.rank, r.approvers_required) for r in results]
    assert ranks == sorted(ranks, reverse=True)


def test_an_unknown_profile_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown profile 'relaxed'"):
        demo_policy(None, "relaxed")


def test_a_release_never_covers_what_cannot_be_undone_or_a_refund_beyond_the_tier() -> None:
    """The records say that something is wanted. That it is too much for one agent stays true."""
    for profile in PROFILES:
        assert "irreversible_operation" in decide(profile, closure("confirmed")).reason_codes
        r = decide(profile, refund(2_500))
        assert r.decision == HOLD and "policy_rule_approval" in r.reason_codes
