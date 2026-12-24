"""Builders for policy-engine tests."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

from honeybee.domain import DataClassification, SideEffect
from honeybee.policy import (
    AgentFacts,
    CompiledPolicy,
    PolicyDocument,
    PolicyInput,
    TenantFacts,
    ToolFacts,
)

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)

TOOLS: dict[str, ToolFacts] = {
    "crm.get_customer": ToolFacts(
        "crm.get_customer",
        SideEffect.READ,
        DataClassification.CONFIDENTIAL,
        required_user_permission="crm.read",
    ),
    "kb.search": ToolFacts("kb.search", SideEffect.READ, DataClassification.INTERNAL),
    "web.fetch": ToolFacts("web.fetch", SideEffect.READ, DataClassification.PUBLIC, ingests_untrusted=True),
    "docs.read": ToolFacts("docs.read", SideEffect.READ, DataClassification.INTERNAL, ingests_untrusted=True),
    "email.send": ToolFacts(
        "email.send", SideEffect.WRITE, DataClassification.INTERNAL, egress=True, category="communication"
    ),
    "payments.refund": ToolFacts(
        "payments.refund",
        SideEffect.IRREVERSIBLE,
        DataClassification.CONFIDENTIAL,
        category="financial",
        required_user_permission="payments.refund",
    ),
    "tickets.update": ToolFacts("tickets.update", SideEffect.WRITE, DataClassification.INTERNAL),
    "memory.save": ToolFacts(
        "memory.save", SideEffect.WRITE, DataClassification.INTERNAL, category="memory_write"
    ),
    "calc.eval": ToolFacts("calc.eval", SideEffect.NONE, DataClassification.PUBLIC),
    # Tools of ADR-0015 and ADR-0016: a sensitive write that names a trusted record, a memory store
    # that keeps the gateway's labels, and two targets that are trusted or followed later.
    "billing.refund": ToolFacts(
        "billing.refund",
        SideEffect.WRITE,
        DataClassification.RESTRICTED,
        category="financial",
        needs_facts=True,
    ),
    "notes.save": ToolFacts(
        "notes.save",
        SideEffect.WRITE,
        DataClassification.INTERNAL,
        category="memory_write",
        keeps_provenance=True,
    ),
    "prompts.write": ToolFacts(
        "prompts.write",
        SideEffect.WRITE,
        DataClassification.INTERNAL,
        category="memory_write",
        privileged=True,
        keeps_provenance=True,
    ),
    "iam.grant": ToolFacts("iam.grant", SideEffect.WRITE, DataClassification.INTERNAL, category="identity"),
    "admin.export_all": ToolFacts("admin.export_all", SideEffect.READ, is_decoy=True),
}

BASE_POLICY: dict[str, Any] = {
    "agent_roles": {
        "support": {
            "capabilities": [
                {
                    "tools": [
                        "crm.get_customer",
                        "kb.search",
                        "docs.read",
                        "web.fetch",
                        "tickets.update",
                        "memory.save",
                        "calc.eval",
                    ]
                },
                {"tools": ["email.send"]},
                {"tools": ["payments.refund"]},
                {"tools": ["billing.refund", "notes.save", "prompts.write", "iam.grant"]},
            ]
        },
        "reader": {"capabilities": [{"tools": ["kb.search"]}]},
    },
    "user_roles": {
        "customer": {"permissions": ["crm.read"]},
        "support_staff": {"permissions": ["crm.read", "payments.refund"]},
    },
}


def policy(**overrides: Any) -> CompiledPolicy:
    doc = {**BASE_POLICY, **overrides}
    return CompiledPolicy.compile(PolicyDocument.model_validate(doc), version=1)


def inp(tool: str = "kb.search", **kw: Any) -> PolicyInput:
    base = PolicyInput(
        tenant=TenantFacts(id="tenant-1"),
        agent=AgentFacts(id="agent-1", slug="support-bot", roles=frozenset({"support"})),
        tool=TOOLS.get(tool),
        tool_name=tool,
        args=kw.pop("args", {}),
        operation_hash=kw.pop("operation_hash", "op-hash-1"),
        now=NOW,
    )
    return replace(base, **kw)


def later(**kw: float) -> datetime:
    return NOW + timedelta(**kw)
