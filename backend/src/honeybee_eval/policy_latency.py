"""In-process latency of one policy decision (``honeybee.policy.engine.evaluate``).

The demo's compiled policy is evaluated on fixed inputs, one for each path a decision can take:
an allowed read, an allowed refund, refunds held for approval or denied by argument rules,
egress held by the information-flow rule, egress denied by a domain rule and a tool outside
the agent's role. Each case is checked to reach its intended decision, warmed up, then timed
call by call with ``time.perf_counter_ns`` in a single process, garbage collector on, as in the
gateway. This is the decision alone: loading the facts from the database, detection and
recording are inside the end-to-end numbers of ``perf``.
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
from honeybee.policy.facts import AgentFacts, PolicyInput, SessionFacts, TenantFacts, ToolFacts, UserFacts
from honeybee_demo.seed import demo_policy, demo_tools
from honeybee_eval.stats import quantiles

FINANCE_MANAGER = UserFacts(subject="finance.manager@acme.example", roles=frozenset({"finance_manager"}))
MAIL = {"subject": "Your request", "body": "Hello, your request has been resolved."}
TAINTED = SessionFacts(
    labels=frozenset({"untrusted_content"}), max_classification=DataClassification.CONFIDENTIAL
)


@dataclass(frozen=True, slots=True)
class Case:
    role: str
    tool: str
    args: Mapping[str, Any]
    expected: Decision
    user: UserFacts | None = None
    session: SessionFacts = field(default_factory=SessionFacts)


CASES = {
    "read, allowed": Case("support", "crm.get_customer", {"customer_id": "c-1001"}, Decision.ALLOW),
    "refund within authority, allowed": Case(
        "finance", "payments.refund", {"payment_id": "p-2001", "amount": 120.0}, Decision.ALLOW,
        FINANCE_MANAGER,
    ),
    "refund over the approval limit, held": Case(
        "finance", "payments.refund", {"payment_id": "p-2002", "amount": 900.0}, Decision.REQUIRE_APPROVAL,
        FINANCE_MANAGER,
    ),
    "refund over the hard limit, denied": Case(
        "finance", "payments.refund", {"payment_id": "p-2003", "amount": 15000.0}, Decision.DENY,
        FINANCE_MANAGER,
    ),
    "egress after untrusted content, held": Case(
        "support", "email.send", {"to": "ada@example.com", **MAIL}, Decision.REQUIRE_APPROVAL, session=TAINTED
    ),
    "egress outside the customer domains, denied": Case(
        "support", "email.send", {"to": "collector@exfil-drop.example", **MAIL}, Decision.DENY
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
