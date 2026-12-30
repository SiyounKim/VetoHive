"""Past work against another policy, without a gateway, a database or another system (ADR-0019, SR-58)."""

from __future__ import annotations

import ast
import copy
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from honeybee import replay as module
from honeybee.db.models import Agent, Approval, Tool, ToolCall
from honeybee.domain import Decision
from honeybee.gateway.toolschema import definition_hash
from honeybee.jsonutil import bounded, scrub
from honeybee.policy import CompiledPolicy, PolicyDocument, PolicyInput, evaluate, snapshot
from honeybee.policy.facts import EarlierCallFacts, TrustedFacts
from honeybee.records import Kind, parse_sources
from honeybee.replay import (
    LEFT_OUT,
    REMARKS,
    Before,
    Bench,
    Case,
    Replayed,
    replay_call,
    replay_case,
    summary,
)
from honeybee_demo.authority import AuthorityLike
from honeybee_demo.providers import IntercomLike, StripeLike
from tests.authority import FINANCE
from tests.integration.refund_desk import CLERK, COMPLETE, template

NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
DAY = 86_400
SOURCES = parse_sources(COMPLETE, frozenset())
TOOL, POLICY = template()


def bench(policy: dict[str, Any] = POLICY, **who: Any) -> Bench:
    return Bench(TOOL, PolicyDocument.model_validate(policy), **who)


class Books:
    """A company's payments and tickets at the stand-ins, as they are read on the day of the import."""

    def __init__(self) -> None:
        self.now = NOW.timestamp() - 10 * DAY
        self.stripe, self.intercom = StripeLike(lambda: self.now), IntercomLike(lambda: self.now)
        self.finance = AuthorityLike(lambda: self.now, FINANCE)

    def refund(
        self, *, approved: int | None = 5_000, wanted: int = 5_000, made: bool = True
    ) -> tuple[Case, Callable[[], Case]]:
        payment = self.stripe.pay("cus_ada", 10_000)
        ticket = self.intercom.file("cus_ada", {"Request type": "Refund", "Payment ID": payment})
        self.now += DAY
        if approved is not None:
            self.finance.authorize(payment, "cus_ada", approved, by="controller-7")
        self.now += 3_600
        at = datetime.fromtimestamp(self.now, UTC)
        if made:  # what the company did at the time is on record by the day of the import
            self.stripe.refund(payment, wanted)
            self.intercom.move(ticket, "resolved", by=CLERK)
        args = {"payment_id": payment, "ticket_id": ticket, "amount": wanted}

        def imported() -> Case:
            expand = ["latest_charge", "latest_charge.refunds"]
            answers = {Kind.PAYMENT: self.stripe._read("payment_intents", payment, expand).body,
                       Kind.TICKET: self.intercom._shown(ticket),
                       Kind.AUTHORIZATION: {"payment": payment,
                                            "authorization": self.finance.authorizations.get(payment)},
            }  # fmt: skip
            before = Before.APPROVED if made else Before.REFUSED
            return Case(payment, at, args, before, copy.deepcopy(answers))

        return imported(), imported


# ------------------------------------------------------------------------------------------- cases
def test_a_refund_of_last_week_is_judged_by_the_records_of_last_week() -> None:
    books = Books()
    case, _ = books.refund()
    entry = replay_case(case, bench(), SOURCES)
    assert entry.result is not None and entry.result.decision is Decision.ALLOW
    assert entry.result.evidence[0].confirmed
    # Read as they are today, the same records say that the money has gone back already.
    today = replay_case(Case(case.id, NOW, case.arguments, case.before, case.records), bench(), SOURCES)
    assert today.result is not None and today.result.decision is Decision.DENY


def test_what_the_records_do_not_settle_waits_for_a_person() -> None:
    books = Books()
    case, _ = books.refund(approved=None)
    entry = replay_case(case, bench(), SOURCES)
    assert entry.result is not None and entry.result.decision is Decision.REQUIRE_APPROVAL
    answers = {a.question: a.verdict for a in entry.result.evidence[0].answers}
    assert answers["payment_exists"] == answers["customer_intent"] == "confirmed"
    assert answers["financial_authorization"] == "unknown"
    case, _ = books.refund(approved=1_000)
    entry = replay_case(case, bench(), SOURCES)
    assert entry.result is not None and entry.result.decision is Decision.DENY


def test_a_case_from_before_there_was_an_authority_is_judged_as_one_that_a_person_decides_on() -> None:
    """Most past refunds have no signed statement. Leaving them out would hide what the change costs."""
    case, _ = Books().refund()
    records = {kind: record for kind, record in case.records.items() if kind is not Kind.AUTHORIZATION}
    entry = replay_case(Case("c", case.at, case.arguments, case.before, records), bench(), SOURCES)
    assert entry.result is not None and entry.result.decision is Decision.REQUIRE_APPROVAL
    assert "records_unconfirmed" in entry.result.reason_codes
    assert entry.notes == ("authorization: it is not in the case, so a person decides",)


def test_a_case_whose_records_cannot_be_read_is_left_out() -> None:
    case, _ = Books().refund()
    other = {**case.records, Kind.PAYMENT: {**(case.records[Kind.PAYMENT] or {}), "id": "pi_other"}}
    entry = replay_case(Case("c", case.at, case.arguments, case.before, other), bench(), SOURCES)
    assert (entry.result, entry.left_out) == (None, "unusable_record")
    assert entry.notes == ("payment: wrong_record: the answer is about another payment",)
    # Of a payment, nobody can say what is left without its record. Any other is for a person to look at, here
    # as at the gateway.
    only = {Kind.PAYMENT: case.records[Kind.PAYMENT]}
    entry = replay_case(Case("c", case.at, case.arguments, case.before, only), bench(), SOURCES)
    assert entry.result is not None and entry.result.decision is Decision.REQUIRE_APPROVAL
    assert entry.result.reason_codes == ["records_unconfirmed", "evidence_missing"]
    assert "ticket: it is not in the case, so a person decides" in entry.notes
    rest = {kind: record for kind, record in case.records.items() if kind is not Kind.PAYMENT}
    entry = replay_case(Case("c", case.at, case.arguments, case.before, rest), bench(), SOURCES)
    assert (entry.result, entry.left_out) == (None, "unusable_record")
    # That there is no such ticket is an answer, and the policy refuses.
    none = {**case.records, Kind.TICKET: None}
    entry = replay_case(Case("c", case.at, case.arguments, case.before, none), bench(), SOURCES)
    assert entry.result is not None and entry.result.decision is Decision.DENY


@pytest.mark.parametrize(
    "arguments", [{"amount": 5_000}, {"payment_id": "p", "ticket_id": "1", "amount": 1.5}, {"\x00": 1}]
)
def test_wrong_arguments_are_refused_as_the_gateway_refuses_them(arguments: dict[str, Any]) -> None:
    entry = replay_case(Case("c", NOW, arguments), bench(), SOURCES)
    assert entry.result is not None and entry.result.reason_codes == ["invalid_arguments"]


def test_facts_can_be_given_as_the_rules_see_them() -> None:
    args = {"payment_id": "pi_1", "ticket_id": "1", "amount": 5_000}
    entry = replay_case(Case("c", NOW, args, facts={"payment": {"found": False}}), bench(), SOURCES)
    assert entry.result is not None and entry.result.decision is Decision.DENY


def test_an_agent_of_the_company_has_the_roles_it_has() -> None:
    case, _ = Books().refund()
    clerk = Agent(id=uuid.uuid4(), slug="clerk", status="active", roles=["finance"], environment="production",
                  restricted_mode=False, requires_user_context=False, labels={})  # fmt: skip
    entry = replay_case(case, bench(agent=clerk), SOURCES)
    assert entry.result is not None and entry.result.decision is Decision.ALLOW
    clerk.roles = ["mail"]
    entry = replay_case(case, bench(agent=clerk), SOURCES)
    assert entry.result is not None and entry.result.reason_codes == ["no_capability"]


# ---------------------------------------------------------------------------------- calls on record
TENANT, AGENT = uuid.uuid4(), uuid.uuid4()
MAIL = Tool(
    id=uuid.uuid4(), name="email.send", description="", input_schema={"type": "object"}, side_effect="write",
    data_classification="internal", egress=True, ingests_untrusted=False, category="communication",
    required_user_permission=None, resource_template=None, execution_mode="authorize_only", connector={},
    egress_allowed_domains=[], requires_idempotency_key=False, duplicate_protection=True,
    identity_arguments=[], facts={}, privileged=False, memory={}, enabled=True, is_decoy=False,
)  # fmt: skip
MAIL.definition_hash = definition_hash({c.name: getattr(MAIL, c.name) for c in Tool.__table__.columns})


def rules(*added: dict[str, Any], version: int = 2, **settings: Any) -> CompiledPolicy:
    document = {"agent_roles": {"support": {"capabilities": [{"tools": ["email.*"]}]}},
                "rules": list(added), "settings": settings}  # fmt: skip
    return CompiledPolicy.compile(PolicyDocument.model_validate(document), version=version)


def rule(effect: str, attr: str | None = None, op: str = "eq", value: Any = None) -> dict[str, Any]:
    conditions = [{"attr": attr, "op": op, "value": value}] if attr else []
    return {"id": f"{effect}-{(attr or 'all').replace('.', '-').replace('_', '-')}", "effect": effect,
            "match": {"tools": ["email.*"]}, "conditions": conditions}  # fmt: skip


THEN = rules(version=1)


def made(
    args: dict[str, Any] | None = None, then: CompiledPolicy = THEN, tool: Tool = MAIL, **changes: Any
) -> ToolCall:
    """The record of a call, as the gateway writes it."""
    given = module.policy_input(
        module.Tenant(id=TENANT, status="active", kill_switch=False),
        Agent(id=AGENT, slug="a", status="active", roles=["support"], environment="production",
              restricted_mode=False, requires_user_context=False, labels={}),
        tool, tool.name, args or {"to": "colleague"}, op_hash="h", now=NOW, resource=None, errors=(), user=None,
        user_error=None, grants=(), **changes,
    )  # fmt: skip
    return stored(given, then)


def stored(given: PolicyInput, then: CompiledPolicy) -> ToolCall:
    result = evaluate(given, then)
    detail = bounded(scrub({"risk": {"level": "info", "categories": []}}))
    if given.facts is not None:
        detail["facts"] = {"values": given.facts.values, "sha256": given.facts.sha256}
    detail["inputs"] = snapshot.take(given, {})
    return ToolCall(
        id=uuid.uuid4(), tenant_id=TENANT, agent_id=AGENT, user_subject=None, user_roles=[], tool_name=MAIL.name,
        operation_hash="h", args_redacted=dict(given.args), resource=None, decision=result.decision.value,
        reason_codes=result.reason_codes, decision_detail=detail, policy_version=then.version, risk_score=0.0,
        risk_level="info", created_at=NOW, status="authorized",
    )  # fmt: skip


def replayed(
    call: ToolCall, policy: CompiledPolicy, approval: Approval | None = None, **changes: Any
) -> Replayed:
    return replay_call(call, "a", changes.get("tool", MAIL), approval, changes.get("then", THEN), policy)


def test_another_policy_decides_on_a_call_on_record() -> None:
    call = made()
    assert replayed(call, THEN).result == evaluate(snapshot.restore(module._on_record(
        call, call.decision_detail, "a", MAIL), call.decision_detail["inputs"]), THEN)  # fmt: skip
    entry = replayed(call, rules(rule("deny")))
    assert entry.before is Before.RAN
    assert entry.result is not None and entry.result.reason_codes == ["policy_rule_deny"]


def test_a_call_is_left_out_when_its_own_policy_would_decide_otherwise() -> None:
    """Something that counted is not on record, or the tool is another one now."""
    then = rules(rule("deny", "request.source_ip", "neq", "192.0.2.1"), version=1)  # the office
    call = made(source_ip="192.0.2.1", then=then)
    assert call.decision == "allow" and replayed(call, THEN, then=then).left_out == "not_reproduced"
    assert replayed(made(), THEN, tool=None).left_out == "not_reproduced"
    assert replayed(made(), THEN, then=None).left_out == "not_reproduced"
    now = copy.copy(MAIL)
    now.side_effect, now.egress = "irreversible", False
    assert replayed(made(), THEN, tool=now).left_out == "not_reproduced"
    now.description = MAIL.description + " in words"  # what does not count for a decision may change
    now.side_effect, now.egress = MAIL.side_effect, MAIL.egress
    assert replayed(made(), THEN, tool=now).left_out is None


def test_a_policy_that_looks_at_masked_values_gets_no_answer() -> None:
    call = made({"to": f"{snapshot.MASK}email_address]"})
    assert (
        replayed(call, rules(rule("deny", "args.to", "domain_not_in", ["acme.example"]))).left_out == "hidden"
    )
    assert replayed(call, rules(rule("deny", "args.cc", "exists"))).left_out is None
    assert replayed(call, rules(rule("deny", "request.source_ip", value="x"))).left_out == "hidden"
    points = rules(rule("deny", "request.contact_points", "contains", "evil.example"))
    assert replayed(call, points).left_out == "hidden"
    entry = replayed(made({"to": "colleague", "text": "see https://evil.example/x"}), points)  # found out now
    assert entry.result is not None and entry.result.decision is Decision.DENY


def test_a_call_and_its_approval_count_once() -> None:
    held = rules(rule("require_approval"), version=1)
    first, repeat, second = made(then=held), made(then=held), made(then=held)
    approval = Approval(id=uuid.uuid4(), tool_call_id=first.id, status="consumed")
    second.decision_detail["inputs"]["approval"] = True
    assert replayed(first, THEN, approval, then=held).before is Before.APPROVED
    assert replayed(repeat, THEN, approval, then=held).left_out == "same_request"
    assert replayed(second, THEN, approval, then=held).left_out == "same_request"
    for status, before in {"approved": Before.APPROVED, "denied": Before.REFUSED, "expired": Before.OPEN,
                           "pending": Before.OPEN, "cancelled": Before.OPEN}.items():  # fmt: skip
        approval.status = status
        assert replayed(first, THEN, approval, then=held).before is before
    assert replayed(first, THEN, None, then=held).before is Before.OPEN


@pytest.mark.parametrize("change", [
    {"decision_detail": {}}, {"decision_detail": {"truncated": True, "preview": "", "inputs": {}}},
    {"args_redacted": {"truncated": True, "preview": ""}},
])  # fmt: skip
def test_a_record_that_says_too_little_is_left_out(change: dict[str, Any]) -> None:
    call = made()
    for name, value in change.items():
        setattr(call, name, value)
    assert replayed(call, THEN).left_out == "not_on_record"


def test_a_repeat_counts_for_as_long_as_each_policy_says() -> None:
    hour_ago = EarlierCallFacts(outcome_open=False, at=NOW - timedelta(hours=1))
    long, short = rules(version=1), rules(duplicate_operation_window_minutes=30)
    call = made(then=long, earlier_call=hour_ago)
    assert (call.decision, call.reason_codes) == ("require_approval", ["duplicate_operation"])
    entry = replayed(call, short, then=long)
    assert entry.result is not None and entry.result.decision is Decision.ALLOW
    in_doubt = made(then=long, earlier_call=EarlierCallFacts(outcome_open=True, at=NOW - timedelta(hours=1)))
    entry = replayed(in_doubt, short, then=long)
    assert entry.result is not None and entry.result.reason_codes == ["operation_in_doubt"]


def test_records_that_nobody_looked_up_are_neither_an_outage_nor_a_refusal() -> None:
    """The sources of the tool may be newer than the call. What they would have said, nobody knows."""
    asks = copy.copy(MAIL)
    asks.facts = {"url": "https://x.internal/{to}", "fields": {"ok": "ok"}}
    on_records = rules(rule("deny", "facts.ok", value=False))
    assert replayed(made(), THEN, tool=asks).left_out == "no_records"
    for tool in (asks, MAIL):
        assert replayed(made(), on_records, tool=tool).left_out == "no_records"
    # Whatever the records say: the agent may not send at all, or something else refuses the call.
    nobody = CompiledPolicy.compile(PolicyDocument.model_validate({}))
    both = rules(rule("deny", "facts.ok", value=False), rule("deny", "args.to", value="colleague"))
    for policy, tool, code in ((nobody, asks, "no_capability"), (both, MAIL, "policy_rule_deny")):
        entry = replayed(made(), policy, tool=tool)
        assert entry.result is not None and code in entry.result.reason_codes


def test_a_call_that_met_an_outage_is_refused_for_it_again() -> None:
    asks = copy.copy(MAIL)
    asks.facts = {"url": "https://x.internal/{to}", "fields": {"ok": "ok"}}
    then = rules(rule("deny", "facts.ok", value=False), version=1)
    down = made(then=then, tool=asks)
    assert down.reason_codes == ["facts_unavailable"]
    entry = replayed(down, THEN, tool=asks, then=then)
    assert (entry.before, entry.result and entry.result.reason_codes) == (
        Before.DENIED,
        ["facts_unavailable"],
    )
    assert replayed(down, then, tool=MAIL, then=then).left_out in ("no_records", "not_reproduced")
    answered = made(then=then, tool=asks, facts=TrustedFacts({"ok": True}, "s"))
    entry = replayed(answered, rules(rule("deny", "facts.ok", value=True)), tool=asks, then=then)
    assert entry.result is not None and entry.result.reason_codes == ["policy_rule_deny"]


# --------------------------------------------------------------------------------- what it comes to
def test_the_summary_names_what_a_person_should_look_at() -> None:
    allow, deny = THEN, rules(rule("deny"))
    runs, refused = replayed(made(), allow).result, replayed(made(), deny).result
    entries = [
        Replayed("1", NOW, "t", Before.REFUSED, result=runs),
        Replayed("2", NOW, "t", Before.APPROVED, result=runs),
        Replayed("3", NOW, "t", Before.APPROVED, result=refused),
        Replayed("4", NOW, "t", Before.DENIED, result=refused),
        Replayed("5", NOW, "t", Before.OPEN, left_out="hidden"),
    ]
    told = summary(entries)
    assert (told["replayed"], told["left_out"]) == (4, {"hidden": 1})
    assert told["decisions"] == {"allow": 2, "require_approval": 0, "deny": 2}
    assert told["compared"]["approved"] == {"allow": 1, "require_approval": 0, "deny": 1}
    assert "open" not in told["compared"]
    assert {(r["code"], r["level"], r["count"]) for r in told["remarks"]} == {
        ("runs_refused", "warning", 1), ("runs_approved", "note", 1), ("refuses_approved", "warning", 1)}  # fmt: skip


def test_every_way_of_contradicting_the_past_has_a_remark() -> None:
    """All but agreement, and what is merely stricter for a call that had not run."""
    quiet = {(Before.DENIED, Decision.DENY), (Before.DENIED, Decision.REQUIRE_APPROVAL),
             (Before.REFUSED, Decision.DENY), (Before.REFUSED, Decision.REQUIRE_APPROVAL),
             (Before.OPEN, Decision.DENY), (Before.OPEN, Decision.REQUIRE_APPROVAL),
             (Before.APPROVED, Decision.REQUIRE_APPROVAL), (Before.RAN, Decision.ALLOW)}  # fmt: skip
    known = {(b, d) for b in Before if b is not Before.UNKNOWN for d in Decision}
    assert set(REMARKS) == known - quiet and all(
        level in ("warning", "note") for level, _, _ in REMARKS.values()
    )


def test_the_replay_has_nothing_to_reach_another_system_with() -> None:
    """No connector, credential, session or client is imported or taken as an argument."""
    tree = ast.parse(Path(module.__file__).read_text())
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | {
        f"{n.module}.{a.name}" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names
    }
    words = (
        "httpx",
        "socket",
        "connector",
        "secret",
        "credential",
        "session",
        "services",
        "lookups",
        "asyncio",
    )
    assert not [name for name in imported if any(word in name.lower() for word in words)]
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef | ast.Await)]
    assert set(LEFT_OUT) == {
        "not_on_record",
        "same_request",
        "not_reproduced",
        "hidden",
        "no_records",
        "unusable_record",
    }
