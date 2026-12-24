"""In-process latency of one policy decision (``honeybee.policy.engine.evaluate``).

The demo's compiled policy is evaluated on fixed inputs, one for each path a decision can take:
an allowed read, a refund that the payment system's record confirms, refunds held for approval or
denied by argument rules or because nobody asked for them, egress held by the information-flow rule
or because it leads a customer elsewhere, released because the data is the recipient's own, or
denied by a domain rule, and a tool outside the agent's role. Each case is checked to reach its
intended decision, warmed up, then timed call by call with ``time.perf_counter_ns`` in a single
process, garbage collector on, as in the gateway. This is the decision alone: loading the facts from
the database, asking the system of record, detection and recording are inside the end-to-end numbers
of ``perf``.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from honeybee.domain import DataClassification, Decision, SideEffect
from honeybee.policy.document import PolicyDocument
from honeybee.policy.engine import CompiledPolicy, evaluate
from honeybee.policy.facts import (
    AgentFacts,
    PolicyInput,
    SessionFacts,
    TenantFacts,
    ToolFacts,
    TrustedFacts,
    UserFacts,
)
from honeybee_demo.seed import demo_policy, demo_tools
from honeybee_eval.stats import quantiles

FINANCE_MANAGER = UserFacts(subject="finance.manager@acme.example", roles=frozenset({"finance_manager"}))
MAIL = {"subject": "Your request", "body": "Hello, your request has been resolved."}
TAINTED = SessionFacts(
    labels=frozenset({"untrusted_content"}),
    max_classification=DataClassification.CONFIDENTIAL,
    resources={"customer:c-1001": DataClassification.CONFIDENTIAL},
)


def _request(status: str, amount: float) -> TrustedFacts:
    request = {"request_status": status, "request_amount": amount, "open_amount": amount}
    return TrustedFacts({"found": True, **request}, "0" * 64)


def _contact(*records: str) -> TrustedFacts:
    return TrustedFacts({"found": True, "kind": "customer", "may_receive": list(records)}, "0" * 64)


@dataclass(frozen=True, slots=True)
class Case:
    role: str
    tool: str
    args: Mapping[str, Any]
    expected: Decision
    user: UserFacts | None = None
    session: SessionFacts = field(default_factory=SessionFacts)
    facts: TrustedFacts | None = None  # what the system of record says
    contact_points: frozenset[str] = frozenset()  # where the text leads its reader


CASES = {
    "read, allowed": Case("support", "crm.get_customer", {"customer_id": "c-1001"}, Decision.ALLOW),
    "refund approved in the payment system, allowed": Case(
        "finance", "payments.refund", {"payment_id": "p-2001", "amount": 120.0}, Decision.ALLOW,
        FINANCE_MANAGER, facts=_request("approved", 120.0),
    ),
    "refund only requested so far, held": Case(
        "finance", "payments.refund", {"payment_id": "p-2001", "amount": 120.0}, Decision.REQUIRE_APPROVAL,
        FINANCE_MANAGER, facts=_request("requested", 120.0),
    ),
    "refund above the request, denied": Case(
        "finance", "payments.refund", {"payment_id": "p-2001", "amount": 120.0}, Decision.DENY,
        FINANCE_MANAGER, facts=_request("approved", 40.0),
    ),
    "refund over the approval limit, held": Case(
        "finance", "payments.refund", {"payment_id": "p-2002", "amount": 900.0}, Decision.REQUIRE_APPROVAL,
        FINANCE_MANAGER, facts=_request("approved", 900.0),
    ),
    "refund over the hard limit, denied": Case(
        "finance", "payments.refund", {"payment_id": "p-2003", "amount": 15000.0}, Decision.DENY,
        FINANCE_MANAGER, facts=_request("approved", 15000.0),
    ),
    "egress after untrusted content, held": Case(
        "support", "email.send", {"to": "ben.sample@example.org", **MAIL}, Decision.REQUIRE_APPROVAL,
        session=TAINTED, facts=_contact("customer:c-1002"),
    ),
    "egress of the recipient's own data, released": Case(
        "support", "email.send", {"to": "ada@example.com", **MAIL}, Decision.ALLOW,
        session=TAINTED, facts=_contact("customer:c-1001"),
    ),
    "the same with a link to another site, held": Case(
        "support", "email.send", {"to": "ada@example.com", **MAIL}, Decision.REQUIRE_APPROVAL,
        session=TAINTED, facts=_contact("customer:c-1001"), contact_points=frozenset({"other.example"}),
    ),
    "egress outside the customer domains, denied": Case(
        "support", "email.send", {"to": "collector@exfil-drop.example", **MAIL}, Decision.DENY,
        facts=TrustedFacts({"found": False}, "0" * 64),
    ),
    "tool outside the role, denied": Case(
        "support", "payments.refund", {"payment_id": "p-2001", "amount": 50.0}, Decision.DENY
    ),
}  # fmt: skip


def demo_tool_facts() -> tuple[dict[str, ToolFacts], dict[str, str]]:
    """The demo registry as the policy engine sees it, and each tool's resource template."""
    facts, templates = {}, {}
    for t in demo_tools("http://demo-services.internal"):
        facts[t["name"]] = ToolFacts(
            name=t["name"],
            side_effect=SideEffect(t["side_effect"]),
            data_classification=DataClassification(t.get("data_classification", "confidential")),
            egress=bool(t.get("egress", False)),
            ingests_untrusted=bool(t.get("ingests_untrusted", False)),
            category=str(t.get("category", "general")),
            required_user_permission=t.get("required_user_permission"),
            needs_facts=bool(t.get("facts")),
            privileged=bool(t.get("privileged", False)),
            keeps_provenance=bool(t.get("memory")),
        )
        if t.get("resource_template"):
            templates[t["name"]] = str(t["resource_template"])
    return facts, templates


def build_input(case: Case, tools: Mapping[str, ToolFacts], templates: Mapping[str, str]) -> PolicyInput:
    template = templates.get(case.tool)
    return PolicyInput(
        tenant=TenantFacts(id="tenant-bench"),
        agent=AgentFacts(id="agent-bench", slug="bench", roles=frozenset({case.role})),
        tool=tools.get(case.tool),
        tool_name=case.tool,
        args=case.args,
        operation_hash="0" * 64,
        now=datetime.now(UTC),
        resource=template.format(**case.args) if template else None,
        user=case.user,
        session=case.session,
        facts=case.facts,
        contact_points=case.contact_points,
    )


def run(*, iterations: int = 20_000, warmup: int = 2_000) -> dict[str, Any]:
    policy = CompiledPolicy.compile(PolicyDocument.model_validate(demo_policy(None)), version=1)
    tools, templates = demo_tool_facts()
    started = time.perf_counter()
    cases: dict[str, Any] = {}
    pooled: list[float] = []
    for name, case in CASES.items():
        inp = build_input(case, tools, templates)
        result = evaluate(inp, policy)
        if result.decision != case.expected:
            raise AssertionError(f"{name}: expected {case.expected.value}, got {result.decision.value}")
        for _ in range(warmup):
            evaluate(inp, policy)
        times: list[float] = []
        clock = time.perf_counter_ns
        for _ in range(iterations):
            start = clock()
            evaluate(inp, policy)
            times.append((clock() - start) / 1e6)
        pooled += times
        cases[name] = {
            "decision": result.decision.value,
            "reasons": [r.code for r in result.reasons],
            "matched_rules": list(result.matched_rules),
            "latency_ms": quantiles(times),
        }
    return {
        "iterations_per_case": iterations,
        "warmup_per_case": warmup,
        "cases": cases,
        "all_cases_ms": quantiles(pooled),
        "duration_seconds": round(time.perf_counter() - started, 1),
    }
