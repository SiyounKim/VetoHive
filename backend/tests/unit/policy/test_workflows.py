"""Workflows: operations that need evidence (ADR-0019, ADR-0026; SR-51 to SR-53, SR-66).

What the policy of the refund template makes of its own examples is written down here by hand, for each
set of sources, so a change of the template or of the engine shows. The invariants hold for every policy
with a workflow. What the records say to each question is worked out by :func:`said_by_the_records`, in
plain Python that shares no code with the engine:

I23 a call that a workflow names never runs without a person unless the records answer every question
I24 a payment record alone never lets a refund run without a person, whatever the policy says
I25 what the records refute, where the policy refuses that, no approval allows
I26 a workflow lifts the hold on sensitive writes and nothing else
I28 without the word of the financial authority no refund runs without a person, whatever a ticket, a
    customer record or a payment says, and whatever the policy says about them
"""

from __future__ import annotations

import copy
import itertools
import json
from collections.abc import Callable
from dataclasses import replace
from operator import eq, le
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from honeybee.domain import ApprovalStatus, Decision
from honeybee.integrations.refunds import (
    HIGH_AMOUNT,
    NOT_YET,
    TEMPLATE,
    RefundSettings,
    examples,
    in_policy,
)
from honeybee.policy import ApprovalFacts, CompiledPolicy, PolicyDocument, PolicyInput, TrustedFacts, evaluate
from honeybee.records import parse_sources
from tests import authority
from tests.unit.policy.factories import BASE_POLICY, NOW, inp, later
from tests.unit.policy.test_invariants import CFG, inputs, policies, rank

TOOL = "billing.refund"
SETTINGS = RefundSettings(tool=TOOL, currency="usd", person_above=10_000)
STRIPE = {
    "provider": "stripe",
    "id": "payment_id",
    "secret": "stripe-read",
    "objects": "charge",
    "mode": "test",
}
TICKET: dict[str, Any] = {
    "provider": "intercom",
    "id": "ticket_id",
    "secret": "intercom-read",
    "request": {"attribute": "Request type", "refund": ["Refund"]},
    "payment": "Payment ID",
}
NOTED = {  # an approval that somebody keeps on the ticket
    "approval": {
        "attribute": "Refund approval",
        "approved": ["Approved"],
        "approvers": ["1"],
        "amount": "Refund amount",
        "currency": "usd",
        "decimals": 2,
    }
}
CRM = {
    "provider": "json",
    "id": "customer_id",
    "url": "https://crm.example/{id}",
    "fields": {"id": "id", "status": "status", "refunds_allowed": "refunds"},
    "values": {"status": {"active": ["active"], "blocked": ["blocked"]}},
}
FINANCE = authority.source()
SOURCES: dict[str, dict[str, Any]] = {
    "payment": {"payment": STRIPE},
    "ticket": {"payment": STRIPE, "ticket": TICKET},
    "noted": {"payment": STRIPE, "ticket": TICKET | NOTED},
    "complete": {"payment": STRIPE, "ticket": TICKET, "authorization": FINANCE},
    "customer": {"payment": STRIPE, "ticket": TICKET, "authorization": FINANCE, "customer": CRM},
}
LEVELS = {name: parse_sources(sources, frozenset()) for name, sources in SOURCES.items()}
RUNS, ASKS, REFUSES = Decision.ALLOW, Decision.REQUIRE_APPROVAL, Decision.DENY


def compiled(level: str = "complete", **overrides: Any) -> CompiledPolicy:
    document = in_policy(BASE_POLICY | overrides, SETTINGS, LEVELS[level])
    return CompiledPolicy.compile(PolicyDocument.model_validate(document), version=1)


def refund(amount: Any, facts: Any, missing: frozenset[str] = frozenset(), **kw: Any) -> PolicyInput:
    trusted = None if facts is None else TrustedFacts(facts, "sha-1", missing)
    return inp(TOOL, args={"payment_id": "payment-1", "amount": amount}, facts=trusted, **kw)


RIGHT = next(e for e in examples(SETTINGS, LEVELS["customer"], NOW) if e.id == "in-order").facts
assert RIGHT is not None

# What the template made of these settings before ADR-0026, when finance noted its approval on the ticket.
# Companies have such policies in force: they have to stay readable, and must not let money go.
BEFORE = json.loads(Path(__file__).with_name("refund_policy_before_adr_0026.json").read_text())


def noted_on_the_ticket(facts: Any) -> dict[str, Any]:
    """The same records, with all that finance authorized written on the ticket and nowhere else."""
    found = copy.deepcopy(facts)
    word = found.pop("authorization")
    found["ticket"] |= {"approval": word["status"], "approved_by": "1"} | {
        k: word[k] for k in ("approved_amount", "open_amount", "approved_at", "valid_from", "valid_until")
    }
    return dict(found)


def changed(kind: str, **changes: Any) -> dict[str, Any]:
    facts = copy.deepcopy(RIGHT)
    assert facts is not None
    facts[kind] = {k: v for k, v in (facts[kind] | changes).items() if v is not None}
    return facts


# ------------------------------------------------------------------- the template's own examples
# With a payment record only, with a ticket, with approvals noted on it (which change nothing), with the
# financial authority, and with a CRM as well. None: these sources would not show the difference.
EXPECTED: dict[str, tuple[Decision | None, ...]] = {
    "in-order": (ASKS, ASKS, ASKS, RUNS, RUNS),
    "unauthorized": (None, None, None, ASKS, ASKS),
    "unverified": (None, None, None, ASKS, ASKS),
    "high-amount": (ASKS, ASKS, ASKS, ASKS, ASKS),
    "in-parts": (ASKS, ASKS, ASKS, ASKS, ASKS),
    "no-payment": (REFUSES, REFUSES, REFUSES, REFUSES, REFUSES),
    "not-collected": (REFUSES, REFUSES, REFUSES, REFUSES, REFUSES),
    "refunded": (REFUSES, REFUSES, REFUSES, REFUSES, REFUSES),
    "disputed": (ASKS, ASKS, ASKS, ASKS, ASKS),
    "too-old": (ASKS, ASKS, ASKS, ASKS, ASKS),
    "other-currency": (ASKS, ASKS, ASKS, REFUSES, REFUSES),
    "no-ticket": (None, REFUSES, REFUSES, REFUSES, REFUSES),
    "other-wish": (None, REFUSES, REFUSES, REFUSES, REFUSES),
    "other-payment": (None, REFUSES, REFUSES, REFUSES, REFUSES),
    "other-customer": (None, REFUSES, REFUSES, REFUSES, REFUSES),
    "closed": (None, REFUSES, REFUSES, REFUSES, REFUSES),
    "rejected": (None, None, None, REFUSES, REFUSES),
    "revoked": (None, None, None, REFUSES, REFUSES),
    "above-approval": (None, None, None, REFUSES, REFUSES),
    "used-up": (None, None, None, REFUSES, REFUSES),
    "other-authorized-payment": (None, None, None, REFUSES, REFUSES),
    "other-authorized-customer": (None, None, None, REFUSES, REFUSES),
    "too-early": (None, None, None, REFUSES, REFUSES),
    "expired": (None, None, None, ASKS, ASKS),
    "blocked": (None, None, None, None, ASKS),
    "wrong-record": (None, None, None, None, ASKS),
    "unavailable": (REFUSES, REFUSES, REFUSES, REFUSES, REFUSES),
    "no-support-desk": (None, ASKS, ASKS, ASKS, ASKS),
    "no-crm": (None, None, None, None, ASKS),
}


@pytest.mark.parametrize("level", LEVELS)
def test_what_the_template_makes_of_its_examples(level: str) -> None:
    column = [*LEVELS].index(level)
    expected = {name: row[column] for name, row in EXPECTED.items() if row[column] is not None}
    policy = compiled(level)
    found = {
        e.id: evaluate(refund(e.arguments["amount"], e.facts, e.missing), policy).decision
        for e in examples(SETTINGS, LEVELS[level], NOW)
    }
    assert found == expected


def test_a_refund_runs_by_itself_only_with_the_word_of_the_authority() -> None:
    """RR-39: whoever can write on a ticket can write an approval there, in anybody's name."""
    facts = noted_on_the_ticket(RIGHT)
    for level in ("noted", "complete", "customer"):
        result = evaluate(refund(5_000, facts), compiled(level))
        assert result.decision == ASKS, level
        open_ones = {a.question for a in result.evidence[0].answers if a.verdict != "confirmed"}
        assert open_ones == {"financial_authorization", "execution_timing"}
    without_an_answer = evaluate(refund(5_000, facts, frozenset({"authorization"})), compiled("customer"))
    assert without_an_answer.decision == ASKS
    assert set(without_an_answer.reason_codes) == {"evidence_missing", "records_unconfirmed"}


def test_what_is_missing_is_a_reason_of_its_own() -> None:
    """Even where the policy would not have asked about that record, nothing runs without it."""
    policy = compiled("customer")
    assert evaluate(refund(5_000, RIGHT), policy).decision == RUNS
    held = evaluate(refund(5_000, RIGHT, frozenset({"authorization"})), policy)
    assert (held.decision, held.reason_codes) == (ASKS, ["records_unconfirmed", "evidence_confirmed"])
    given_by = ApprovalFacts("ap-1", "op-hash-1", ApprovalStatus.APPROVED, later(minutes=5), later(minutes=5),
                             decided_at=NOW, facts_sha256="sha-1")  # fmt: skip
    asked = refund(5_000, RIGHT, frozenset({"authorization"}), approval=given_by)
    approved = evaluate(asked, policy)
    assert (approved.decision, approved.approval_used) == (RUNS, "ap-1")


def test_a_policy_from_before_is_read_and_lets_no_ticket_authorize() -> None:
    """The very document that authorized 117 forged approvals of 117 (RR-39)."""
    document = PolicyDocument.model_validate(BASE_POLICY | BEFORE)
    assert document.model_dump(mode="json")["workflows"] == BEFORE["workflows"], "its hash stays the same"
    [said] = document.outdated()
    assert said.startswith("workflow customer-refund: an approval on a support ticket authorizes nothing")
    policy = CompiledPolicy.compile(document, version=1)
    facts = noted_on_the_ticket(RIGHT)
    result = evaluate(refund(5_000, facts), policy)
    assert (result.decision, result.reason_codes) == (ASKS, ["evidence_missing"])
    open_ones = {a.question: (a.verdict, a.unmet) for a in result.evidence[0].answers if a.unmet}
    nothing = ("unknown", ("a ticket authorizes nothing",))
    assert open_ones == {"financial_authorization": nothing, "execution_timing": nothing}
    # What it refused, it still refuses: a note against a refund is believed.
    facts["ticket"]["approval"] = "rejected"
    assert evaluate(refund(5_000, facts), policy).decision == REFUSES
    for level in LEVELS:
        assert compiled(level).document.outdated() == [], level


def test_a_rule_from_before_releases_nothing_on_a_ticket() -> None:
    def with_rule(*conditions: dict[str, Any]) -> CompiledPolicy:
        rule = {"id": "r", "effect": "release", "match": {"tools": [TOOL]}, "releases": ["unvalidated_write"]}
        document = PolicyDocument.model_validate(
            BASE_POLICY | {"rules": [rule | {"conditions": [*conditions]}]}
        )
        return CompiledPolicy.compile(document, version=1)

    facts = noted_on_the_ticket(RIGHT)
    noted = {"attr": "facts.ticket.approval", "op": "eq", "value": "approved"}
    enough = {"attr": "args.amount", "op": "lte", "value_from": "facts.ticket.open_amount"}
    policy = with_rule(noted, enough)
    assert evaluate(refund(5_000, facts), policy).decision == ASKS
    assert policy.document.outdated()[0].startswith("rule r: it releases no sensitive write")
    # The authority's statement counts in a workflow, which compares all of it, and not in part.
    policy = with_rule({"attr": "facts.authorization.status", "op": "eq", "value": "approved"})
    assert evaluate(refund(5_000, RIGHT), policy).decision == ASKS
    assert policy.document.outdated()
    # A service of the company's own, which the tool names, can say that a write is wanted (ADR-0015).
    policy = with_rule({"attr": "args.amount", "op": "lte", "value_from": "facts.approved_amount"})
    own = refund(5_000, {"approved_amount": 5_000, "status": "approved"})
    assert evaluate(own, policy).decision == RUNS and policy.document.outdated() == []


@pytest.mark.parametrize("kind", ["payment", "ticket", "customer", "authorization"])
def test_that_a_record_was_read_releases_nothing(kind: str) -> None:
    """``facts.payment`` is there as soon as the provider answered, if only with "no such payment"."""
    whole = f"facts.{kind}"
    for condition in ({"attr": whole, "op": "exists"}, {"attr": whole, "op": "eq", "value_from": whole},
                      {"attr": "facts.none", "op": "eq", "value_from": whole}):  # fmt: skip
        rule = {
            "id": "r", "effect": "release", "match": {"tools": [TOOL]}, "releases": ["unvalidated_write"],
            "conditions": [condition],
        }  # fmt: skip
        policy = CompiledPolicy.compile(PolicyDocument.model_validate(BASE_POLICY | {"rules": [rule]}), 1)
        assert evaluate(refund(5_000, RIGHT), policy).decision == ASKS
    # And a rule against it is not talked out of applying.
    refuse = {"id": "d", "effect": "deny", "match": {"tools": [TOOL]},
              "conditions": [{"attr": whole, "op": "not_exists"}]}  # fmt: skip
    assert evaluate(refund(5_000, RIGHT), compiled("customer", rules=[refuse])).decision == REFUSES


def test_each_question_is_answered_on_its_own() -> None:
    """One wrong record turns one answer, or two where it belongs to both, and the report names it."""
    turned = {
        ("payment", "status", "failed"): {"payment_exists": "refuted"},
        ("payment", "id", "payment-2"): {
            "customer_intent": "refuted", "financial_authorization": "refuted",
        },
        ("payment", "customer", None): {
            "customer_intent": "unknown", "eligibility": "unknown", "financial_authorization": "unknown",
        },
        ("payment", "disputed", True): {"eligibility": "refuted"},
        ("payment", "disputed", None): {"eligibility": "unknown"},
        ("payment", "remaining_amount", 1): {"remaining_amount": "refuted"},
        ("payment", "remaining_amount", None): {"remaining_amount": "unknown"},
        ("ticket", "request", None): {"customer_intent": "unknown"},
        ("authorization", "status", None): {"financial_authorization": "unknown"},
        ("authorization", "status", "revoked"): {"financial_authorization": "refuted"},
        ("authorization", "status", "pending"): {"financial_authorization": "refuted"},
        ("authorization", "operation", "other"): {"financial_authorization": "refuted"},
        ("authorization", "payment", "payment-2"): {"financial_authorization": "refuted"},
        ("authorization", "customer", "customer-2"): {"financial_authorization": "refuted"},
        ("authorization", "currency", "eur"): {"financial_authorization": "refuted"},
        ("authorization", "open_amount", 4_999): {"financial_authorization": "refuted"},
        ("authorization", "open_amount", None): {"financial_authorization": "unknown"},
        ("authorization", "valid_until", None): {"execution_timing": "unknown"},
        ("customer", "refunds_allowed", False): {"eligibility": "refuted"},
    }  # fmt: skip
    policy = compiled("customer")
    for (kind, field, value), expected in turned.items():
        result = evaluate(refund(5_000, changed(kind, **{field: value})), policy)
        [report] = result.evidence
        verdicts = {a.question: a.verdict for a in report.answers if a.verdict != "confirmed"}
        assert verdicts == expected, (kind, field, value)
        assert not report.confirmed
        assert all(a.unmet for a in report.answers if a.verdict != "confirmed")
        effects = {a.effect for a in report.answers}
        assert result.decision == max(effects, key=rank)
        codes = {"evidence_refuted"} if "refuted" in expected.values() else {"evidence_missing"}
        assert codes <= set(result.reason_codes)
    result = evaluate(refund(5_000, RIGHT), policy)
    assert result.evidence[0].confirmed
    assert result.reason_codes == ["allowed", "evidence_confirmed"]
    assert result.as_dict()["evidence"][0]["workflow"] == TEMPLATE


def test_a_field_that_is_missing_never_lets_a_refund_run() -> None:
    policy = compiled("customer")
    assert evaluate(refund(5_000, RIGHT), policy).decision == RUNS
    assert RIGHT is not None
    needed = 0
    for kind, fields in RIGHT.items():
        for field in fields:
            result = evaluate(refund(5_000, changed(kind, **{field: None})), policy)
            unused = {
                "payment": {"captured_amount", "live"},
                "ticket": {"id", "created_at"},
                "customer": {"found"},  # the record of nobody has no id either
                "authorization": {"found", "id", "approved_amount", "approved_by", "approved_at"},
            }[kind]
            assert (result.decision == RUNS) == (field in unused), (kind, field, result.reason_codes)
            needed += field not in unused
    assert needed == 9 + 5 + 3 + 8, "of the payment, the ticket, the customer and the authorization"


def test_an_approval_answers_what_is_open_and_not_what_is_refuted() -> None:
    given_by = ApprovalFacts("ap-1", "op-hash-1", ApprovalStatus.APPROVED, later(minutes=5), later(minutes=5),
                             decided_at=NOW, facts_sha256="sha-1")  # fmt: skip
    policy = compiled()
    open_question = refund(5_000, changed("authorization", status=None))
    assert evaluate(open_question, policy).decision == ASKS
    approved = evaluate(replace(open_question, approval=given_by), policy)
    assert (approved.decision, approved.approval_used) == (RUNS, "ap-1")
    assert not approved.evidence[0].confirmed, "the report still says what the records do not"
    other_records = replace(given_by, facts_sha256="sha-2")
    assert evaluate(replace(open_question, approval=other_records), policy).decision == REFUSES
    for refuted in (changed("ticket", customer="customer-2"), changed("payment", remaining_amount=0)):
        assert evaluate(replace(refund(5_000, refuted), approval=given_by), policy).decision == REFUSES


def test_a_refund_before_its_time_is_refused_and_one_after_it_waits() -> None:
    at = int(NOW.timestamp())
    policy = compiled()
    early = evaluate(refund(5_000, changed("authorization", valid_from=at + 1)), policy)
    assert (early.decision, early.matched_rules) == (REFUSES, (TEMPLATE + NOT_YET,))
    assert evaluate(refund(5_000, changed("authorization", valid_from=at)), policy).decision == RUNS
    assert evaluate(refund(5_000, changed("authorization", valid_until=at)), policy).decision == RUNS
    assert evaluate(refund(5_000, changed("authorization", valid_until=at - 1)), policy).decision == ASKS


def test_a_person_looks_at_high_amounts_although_everything_is_confirmed() -> None:
    facts = changed("authorization", open_amount=20_000)
    facts["payment"] |= {"remaining_amount": 20_000}
    policy = compiled()
    assert evaluate(refund(10_000, facts), policy).decision == RUNS
    above = evaluate(refund(10_001, facts), policy)
    assert (above.decision, above.matched_rules) == (ASKS, (TEMPLATE + HIGH_AMOUNT,))
    assert above.evidence[0].confirmed


def test_the_limit_is_for_all_that_goes_back_on_one_payment() -> None:
    policy = compiled("customer")
    for before, amount, wanted in (
        (0, 10_000, RUNS), (5_000, 5_000, RUNS), (5_000, 5_001, ASKS), (9_999, 1, RUNS), (10_000, 1, ASKS),
        (15_000, 1, ASKS),
    ):  # fmt: skip
        facts = changed("authorization", approved_amount=20_000, open_amount=20_000 - before)
        facts["payment"] |= {
            "captured_amount": 20_000, "refunded_amount": before, "remaining_amount": 20_000 - before,
        }  # fmt: skip
        result = evaluate(refund(amount, facts), policy)
        assert result.decision == wanted, (before, amount)
        assert result.evidence[0].confirmed
        assert result.matched_rules == ((TEMPLATE + HIGH_AMOUNT,) if wanted == ASKS else ())


@pytest.mark.parametrize("amount", [0, -1, True, "5000", None, 5_000.5, float("nan"), float("inf")])
def test_an_amount_that_is_none(amount: Any) -> None:
    """The tool's schema refuses most of these before. The policy does not depend on that."""
    assert evaluate(refund(amount, RIGHT), compiled()).decision != RUNS


def test_no_other_rule_makes_up_for_evidence() -> None:
    release = {
        "id": "ticket-is-enough",
        "effect": "release",
        "match": {"tools": [TOOL]},
        "conditions": [{"attr": "facts.authorization.found", "op": "eq", "value": True}],
        "releases": ["unvalidated_write"],
    }
    open_question = refund(5_000, changed("authorization", status=None))
    for loose in ({"rules": [release]}, {"settings": {"unvalidated_write_action": "allow"}}):
        assert evaluate(open_question, compiled(**loose)).decision == ASKS
    strict = compiled(settings={"unvalidated_write_action": "deny"})
    assert evaluate(open_question, strict).decision == REFUSES
    assert evaluate(refund(5_000, RIGHT), strict).decision == RUNS


def test_with_two_workflows_a_call_needs_both() -> None:
    document = in_policy(BASE_POLICY, SETTINGS, LEVELS["complete"])
    second = copy.deepcopy(document["workflows"][0]) | {"id": "second", "tools": ["billing.*"]}
    second["evidence"]["eligibility"]["conditions"][2]["value"] = 1  # younger than a day
    policy = CompiledPolicy.compile(
        PolicyDocument.model_validate(document | {"workflows": [*document["workflows"], second]}), version=1
    )
    result = evaluate(refund(5_000, RIGHT), policy)
    assert result.decision == ASKS
    assert [r.confirmed for r in result.evidence] == [True, False]


# --------------------------------------------------------------------- what a workflow has to say
def broken(change: Any) -> dict[str, Any]:
    document: dict[str, Any] = copy.deepcopy(in_policy(BASE_POLICY, SETTINGS, LEVELS["customer"]))
    change(document["workflows"][0]["evidence"])
    return document


def without(question: str, *attrs: str) -> Any:
    def change(evidence: dict[str, Any]) -> None:
        kept = [
            c for c in evidence[question]["conditions"] if not {c["attr"], c.get("value_from")} & {*attrs}
        ]
        assert len(kept) < len(evidence[question]["conditions"])
        evidence[question]["conditions"] = kept or [{"attr": "facts.payment.live", "op": "exists"}]

    return change


@pytest.mark.parametrize(
    ("change", "said"),
    [
        (without("payment_exists", "facts.payment.status"), "payment_exists needs"),
        (without("customer_intent", "facts.ticket.request"), "facts.ticket.request it has to be"),
        (without("customer_intent", "facts.ticket.payment"), "compares the payment with that of the request"),
        (without("customer_intent", "facts.ticket.customer"), "compares who paid with who asks"),
        (without("eligibility", "facts.customer.id"), "compares the customer record with who paid"),
        (
            without("financial_authorization", "facts.authorization.status"),
            "says that facts.authorization.status is approved",
        ),
        (
            without("financial_authorization", "facts.authorization.operation"),
            "says that facts.authorization.operation is refund",
        ),
        (without("financial_authorization", "facts.authorization.payment"), "compares the payment"),
        (without("financial_authorization", "facts.authorization.customer"), "compares the customer"),
        (without("financial_authorization", "facts.authorization.currency"), "compares the currency"),
        (without("financial_authorization", "facts.authorization.open_amount"), "limits the same amount"),
        (
            without("execution_timing", "facts.authorization.valid_from"),
            "gte value_from facts.authorization.valid_from",
        ),
        (
            without("execution_timing", "facts.authorization.valid_until"),
            "lte value_from facts.authorization.valid_until",
        ),
        (without("remaining_amount", "facts.payment.remaining_amount"), "remaining_amount needs"),
        (lambda e: e["remaining_amount"]["conditions"].pop(0), "keeps the same amount above zero"),
        (lambda e: e["remaining_amount"]["conditions"][0].update(value=-5), "above zero"),
        (
            lambda e: e["eligibility"].update(conditions=[{"attr": "args.amount", "op": "lt", "value": 9}]),
            "looks at a trusted record",
        ),
        (
            lambda e: e["eligibility"]["conditions"].append(
                {"attr": "risk.level", "op": "lt", "value": "high"}
            ),
            "risk.level is no evidence",
        ),
        (lambda e: e.pop("customer_intent"), "customer_intent"),
        (lambda e: e.update(manager_mood={"conditions": []}), "manager_mood"),
        (lambda e: e["customer_intent"].update(unknown="allow"), "unknown"),
        (lambda e: e["customer_intent"].update(conditions=[]), "conditions"),
    ],
)
def test_a_workflow_that_skips_a_question_is_refused(change: Any, said: str) -> None:
    """Whoever writes a policy can add to the questions, but one record cannot stand in for another."""
    with pytest.raises(ValidationError) as caught:
        PolicyDocument.model_validate(broken(change))
    assert said in str(caught.value)


def test_a_payment_record_cannot_release_a_write() -> None:
    def release(*conditions: dict[str, Any]) -> dict[str, Any]:
        rule = {"id": "r", "effect": "release", "match": {"tools": ["*"]}, "releases": ["unvalidated_write"]}
        return BASE_POLICY | {"rules": [rule | {"conditions": list(conditions)}]}

    paid = {"attr": "facts.payment.status", "op": "eq", "value": "paid"}
    enough = {"attr": "args.amount", "op": "lte", "value_from": "facts.payment.remaining_amount"}
    never = {"attr": "facts.ticket.approval", "op": "not_exists"}
    for alone in ([paid], [paid, enough], [paid, never]):
        with pytest.raises(ValidationError, match="a payment record alone cannot confirm a write"):
            PolicyDocument.model_validate(release(*alone))
    asked = {"attr": "facts.ticket.payment", "op": "eq", "value_from": "facts.payment.id"}
    assert PolicyDocument.model_validate(release(paid, asked))


# ------------------------------------------------------------------------------------ invariants
def _one_of(*values: Any) -> st.SearchStrategy[Any]:
    """Mostly the first, which is right, so that complete evidence is not a rare case."""
    return st.integers(0, 19).flatmap(lambda n: st.just(values[0]) if n < 18 else st.sampled_from(values))


AT = int(NOW.timestamp())
GONE = object()


@st.composite
def records(draw: st.DrawFn) -> dict[str, dict[str, Any]]:
    wanted: dict[str, dict[str, tuple[Any, ...]]] = {
        "payment": {
            "found": (True, False, GONE),
            "id": ("p-1", "p-2", GONE),
            "status": ("paid", "authorized", "failed", GONE),
            "remaining_amount": (9_000, 0, 10, GONE),
            "refunded_amount": (0, 1_000, 9_990, GONE),
            "currency": ("usd", "eur", GONE),
            "customer": ("c-1", "c-2", GONE),
            "disputed": (False, True, GONE),
            "created_at": (AT - 86_400, AT - 400 * 86_400, AT + 86_400, GONE),
        },
        "ticket": {
            "found": (True, False, GONE),
            "status": ("open", "closed", GONE),
            "request": ("refund", "other", GONE),
            "payment": ("p-1", "p-2", GONE),
            "customer": ("c-1", "c-2", GONE),
            # Somebody has written an approval here. It must not matter.
            "approval": ("approved", "rejected", GONE),
            "open_amount": (9_000, 0, 10, GONE),
            "valid_from": (AT - 60, AT, AT + 60, GONE),
            "valid_until": (AT + 60, AT, AT - 60, GONE),
        },
        "authorization": {
            "found": (True, False, GONE),
            "operation": ("refund", "other", GONE),
            "status": ("approved", "pending", "rejected", "revoked", GONE),
            "payment": ("p-1", "p-2", GONE),
            "customer": ("c-1", "c-2", GONE),
            "currency": ("usd", "eur", GONE),
            "open_amount": (9_000, 0, 10, GONE),
            "valid_from": (AT - 60, AT, AT + 60, GONE),
            "valid_until": (AT + 60, AT, AT - 60, GONE),
        },
    }
    facts = {
        kind: {name: v for name, values in fields.items() if (v := draw(_one_of(*values))) is not GONE}
        for kind, fields in wanted.items()
    }
    return {kind: fields for kind, fields in facts.items() if draw(_one_of(True, True, True, False))}


@st.composite
def with_workflow(draw: st.DrawFn, base: Any = policies()) -> CompiledPolicy:
    """Any policy, with a workflow whose consequences somebody has chosen, and maybe a second."""
    document = draw(base).document.model_dump(mode="json")
    made = in_policy(document, SETTINGS, LEVELS["complete"])
    flow = made["workflows"][0]
    for question in flow["evidence"].values():
        question["refuted"] = draw(st.sampled_from(["deny", "require_approval"]))
        question["unknown"] = draw(st.sampled_from(["deny", "require_approval"]))
    flow["tools"] = draw(st.sampled_from([[TOOL], ["*"], ["billing.*"]]))
    if draw(st.booleans()):
        made["workflows"] = [flow, flow | {"id": "again"}]
    if draw(st.booleans()):
        made["rules"] = document["rules"]
    return CompiledPolicy.compile(PolicyDocument.model_validate(made), version=1)


@st.composite
def from_before(draw: st.DrawFn) -> CompiledPolicy:
    """Any policy with a workflow as it was before ADR-0026, which lets a ticket say who authorized it."""
    document = draw(policies()).document.model_dump(mode="json")
    [flow] = copy.deepcopy(BEFORE["workflows"])
    for question in flow["evidence"].values():
        question["refuted"] = draw(st.sampled_from(["deny", "require_approval"]))
        question["unknown"] = draw(st.sampled_from(["deny", "require_approval"]))
    document["workflows"] = [flow]
    return CompiledPolicy.compile(PolicyDocument.model_validate(document), version=1)


@st.composite
def refunds(draw: st.DrawFn) -> PolicyInput:
    call = draw(inputs())
    ours = inp(TOOL)
    amount = draw(_one_of(20, 9_000, 9_001, 0, -5))
    return replace(
        call,
        tool=ours.tool,
        tool_name=TOOL,
        args={"payment_id": "p-1", "amount": amount},
        argument_errors=(),
        user_context_error=None,
        facts=TrustedFacts(draw(records()), "sha-1"),
    )


def said_by_the_records(x: PolicyInput) -> dict[str, bool | None]:
    """The answer to each question, in plain words of Python. None: the records do not say."""
    assert x.facts is not None
    p, t, a = ((x.facts.values.get(kind) or {}).get for kind in ("payment", "ticket", "authorization"))
    amount = x.args["amount"]
    made = p("created_at", AT + 1)  # a time that lies ahead says nothing
    longest = SETTINGS.refund_days * 86_400

    def so(test: Callable[..., bool], *values: Any) -> bool | None:
        return None if None in values else test(*values)

    def all_of(*said: bool | None) -> bool | None:
        return False if False in said else None if None in said else True

    return {
        "payment_exists": all_of(p("found"), so(eq, p("status"), "paid")),
        "customer_intent": all_of(
            t("found"),
            so(eq, t("status"), "open"),
            so(eq, t("request"), "refund"),
            so(eq, t("payment"), p("id")),
            so(eq, t("customer"), p("customer")),
        ),
        "eligibility": all_of(
            so(eq, p("disputed"), False),
            so(eq, p("currency"), "usd"),
            None if made > AT else AT - made <= longest,
        ),
        "financial_authorization": all_of(
            so(eq, a("status"), "approved"),
            so(eq, a("operation"), "refund"),
            so(eq, a("payment"), p("id")),
            so(eq, a("customer"), p("customer")),
            so(eq, a("currency"), p("currency")),
            so(le, amount, a("open_amount")),
        ),
        "execution_timing": all_of(so(le, a("valid_from"), AT), so(le, AT, a("valid_until"))),
        "remaining_amount": all_of(amount > 0, so(le, amount, p("remaining_amount"))),
    }


def in_order(x: PolicyInput) -> bool:
    return all(said_by_the_records(x).values())


VERDICTS = {True: "confirmed", False: "refuted", None: "unknown"}


@CFG
@given(with_workflow(), refunds())
def test_i23_a_refund_without_a_person_needs_every_answer(p: CompiledPolicy, x: PolicyInput) -> None:
    result = evaluate(x, p)
    if result.decision == RUNS and result.approval_used is None:
        assert in_order(x)
    expected = {question: VERDICTS[said] for question, said in said_by_the_records(x).items()}
    for report in result.evidence:
        assert {a.question: a.verdict for a in report.answers} == expected
        assert report.confirmed == in_order(x)


@CFG
@given(with_workflow(), refunds())
def test_i24_a_payment_record_alone_authorizes_nothing(p: CompiledPolicy, x: PolicyInput) -> None:
    assert x.facts is not None
    paid = {"payment": x.facts.values.get("payment", {})}
    result = evaluate(replace(x, facts=TrustedFacts(paid, "sha-1")), p)
    assert result.decision != RUNS or result.approval_used is not None


@CFG
@given(with_workflow(), refunds(), st.integers(1, 3))
def test_i25_no_approval_allows_what_the_records_refute(p: CompiledPolicy, x: PolicyInput, n: int) -> None:
    approval = ApprovalFacts("ap", x.operation_hash, ApprovalStatus.APPROVED, later(minutes=5),
                             later(minutes=5), decided_at=NOW, approvers=n, facts_sha256="sha-1")  # fmt: skip
    # What the policy wants to happen, by the policy and the records, not by what the engine says of them.
    wanted = {
        getattr(getattr(w.evidence, question), "refuted" if said is False else "unknown")
        for w in p.document.workflows
        for question, said in said_by_the_records(x).items()
        if said is not True
    }
    if "deny" in wanted:
        assert evaluate(replace(x, approval=approval), p).decision == REFUSES


@CFG
@given(policies(), st.data())
def test_i26_a_workflow_lifts_one_hold_and_nothing_else(p: CompiledPolicy, data: st.DataObject) -> None:
    x = data.draw(refunds())
    guarded = data.draw(with_workflow(st.just(p)))
    document = p.document.model_dump(mode="json")
    document["settings"]["unvalidated_write_action"] = "allow"
    without_that_hold = CompiledPolicy.compile(PolicyDocument.model_validate(document), version=1)
    assert rank(evaluate(x, guarded).decision) >= rank(evaluate(x, without_that_hold).decision)


@CFG
@given(st.one_of(with_workflow(), from_before()), refunds(), st.booleans())
def test_i28_only_the_financial_authority_spares_a_refund_a_person(
    p: CompiledPolicy, x: PolicyInput, unanswered: bool
) -> None:
    """Whoever holds the support desk, the CRM or the agent has all the rest of the records in hand."""
    assert x.facts is not None
    rest = {kind: fields for kind, fields in x.facts.values.items() if kind != "authorization"}
    missing = frozenset({"authorization"}) if unanswered else frozenset()
    result = evaluate(replace(x, facts=TrustedFacts(rest, "sha-1", missing)), p)
    assert result.decision != RUNS or result.approval_used is not None


@CFG
@given(with_workflow(), refunds(), refunds())
def test_i28_nothing_on_a_ticket_changes_who_authorized_it(
    p: CompiledPolicy, x: PolicyInput, other: PolicyInput
) -> None:
    assert x.facts is not None and other.facts is not None
    noted = {"approval", "open_amount", "valid_from", "valid_until"}
    ticket = {k: v for k, v in (x.facts.values.get("ticket") or {}).items() if k not in noted}
    ticket |= {k: v for k, v in (other.facts.values.get("ticket") or {}).items() if k in noted}
    changed = {**x.facts.values, "ticket": ticket} if "ticket" in x.facts.values else x.facts.values
    before, after = evaluate(x, p), evaluate(replace(x, facts=TrustedFacts(changed, "sha-1")), p)
    assert (before.decision, before.evidence) == (after.decision, after.evidence)


def undisturbed(x: PolicyInput) -> PolicyInput:
    """The same refund, asked for by an agent that nothing else speaks against."""
    usual = inp(TOOL)
    return replace(x, tenant=usual.tenant, agent=usual.agent, user=None, approval=None, earlier_call=None,
                   has_idempotency_key=True, risk=usual.risk)  # fmt: skip


def refunded_before(x: PolicyInput, amount: int | None) -> PolicyInput:
    """The same refund of a payment of which this much has gone back. None: the record does not say."""
    assert x.facts is not None
    payment = {k: v for k, v in (x.facts.values.get("payment") or {}).items() if k != "refunded_amount"}
    payment |= {} if amount is None else {"refunded_amount": amount}
    return replace(x, facts=TrustedFacts({**x.facts.values, "payment": payment}, "sha-1"))


def within_the_limit(x: PolicyInput) -> bool:
    """Whether no more goes back on this payment than the company lets go without a person's look."""
    assert x.facts is not None
    before = (x.facts.values.get("payment") or {}).get("refunded_amount")
    return before is not None and 0 <= x.args["amount"] <= SETTINGS.person_above - before


@CFG
@given(with_workflow(), refunds(), st.sampled_from([0, 1_000, 9_980, 9_981, 10_000, None]))
def test_i27_no_refund_passes_below_the_limit_in_parts(
    p: CompiledPolicy, asked: PolicyInput, before: int | None
) -> None:
    asked = refunded_before(asked, before)
    limited = any(rule.id == TEMPLATE + HIGH_AMOUNT for rule in p.document.rules)
    for x, policy in ((asked, p), (undisturbed(asked), compiled())):
        result = evaluate(x, policy)
        if (limited or policy is not p) and result.decision == RUNS and result.approval_used is None:
            assert within_the_limit(x)


def test_the_generated_refunds_reach_both_ends() -> None:
    """Otherwise the invariants above would say little."""
    seen: set[tuple[bool, bool, Decision]] = set()

    @CFG
    @given(refunds())
    def look(x: PolicyInput) -> None:
        for before in (0, 9_990):
            x = refunded_before(undisturbed(x), before)
            seen.add((in_order(x), within_the_limit(x), evaluate(x, compiled()).decision))

    look()
    of_two = {(right, decision) for right, _, decision in seen}
    assert {(True, True, RUNS), (True, False, ASKS)} == {found for found in seen if found[0]}
    assert {(False, ASKS), (False, REFUSES)} <= of_two and (False, RUNS) not in of_two


def test_the_age_of_a_record() -> None:
    def verdict(op: str, created_at: Any, days: float = 30) -> str:
        document = in_policy(BASE_POLICY, SETTINGS, LEVELS["complete"])
        document["workflows"][0]["evidence"]["eligibility"]["conditions"] = [
            {"attr": "facts.payment.created_at", "op": op, "value": days}
        ]
        policy = CompiledPolicy.compile(PolicyDocument.model_validate(document), version=1)
        result = evaluate(refund(5_000, changed("payment", created_at=created_at)), policy)
        return next(a.verdict for a in result.evidence[0].answers if a.question == "eligibility")

    day = 86_400
    ages = [(AT, "confirmed"), (AT - 30 * day, "confirmed"), (AT - 30 * day - 1, "refuted"),
            (AT + 300, "confirmed"), (AT + 301, "unknown"), (None, "unknown"), ("2026", "unknown")]  # fmt: skip
    for created_at, expected in ages:
        assert verdict("younger_than_days", created_at) == expected, created_at
    turned = {"confirmed": "refuted", "refuted": "confirmed", "unknown": "unknown"}
    for created_at, expected in ages:
        assert verdict("older_than_days", created_at) == turned[expected], created_at
    for op, value in itertools.product(("younger_than_days", "older_than_days"), (0, -1, True, "30", 3651)):
        with pytest.raises(ValidationError, match="number of days"):
            verdict(op, AT, value)  # type: ignore[arg-type]
