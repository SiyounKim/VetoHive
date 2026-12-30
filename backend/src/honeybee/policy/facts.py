"""Immutable facts the policy engine decides on.

The gateway loads these from the database, the delegation token and the detection engine;
the engine itself performs no I/O and reads no clock (``now`` is a fact). This is what makes
decisions reproducible and property-testable.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from honeybee.domain import (
    AgentStatus,
    ApprovalStatus,
    DataClassification,
    Severity,
    SideEffect,
    TenantStatus,
)


@dataclass(frozen=True, slots=True)
class TenantFacts:
    id: str
    status: TenantStatus = TenantStatus.ACTIVE
    kill_switch: bool = False


@dataclass(frozen=True, slots=True)
class AgentFacts:
    id: str
    slug: str
    status: AgentStatus = AgentStatus.ACTIVE
    roles: frozenset[str] = frozenset()
    environment: str = "production"
    restricted_mode: bool = False
    requires_user_context: bool = False
    labels: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class GrantFacts:
    id: str
    tools: tuple[str, ...]
    resources: tuple[str, ...] = ("*",)
    expires_at: datetime | None = None
    revoked: bool = False


@dataclass(frozen=True, slots=True)
class UserFacts:
    subject: str
    roles: frozenset[str] = frozenset()
    attributes: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ToolFacts:
    name: str
    side_effect: SideEffect
    data_classification: DataClassification = DataClassification.CONFIDENTIAL
    egress: bool = False
    ingests_untrusted: bool = False
    category: str = "general"
    required_user_permission: str | None = None
    enabled: bool = True
    is_decoy: bool = False
    definition_hash: str = ""
    requires_idempotency_key: bool = False
    needs_facts: bool = False  # it names trusted records that a decision about it depends on
    privileged: bool = False  # what it writes is trusted or followed later
    keeps_provenance: bool = False  # a memory store that returns the gateway's labels with its entries

    @property
    def data_name(self) -> str:
        """What a session's record calls data of this tool that belongs to no named resource."""
        return f"tool:{self.name}"


@dataclass(frozen=True, slots=True)
class EarlierCallFacts:
    """An earlier call of the same operation, by any agent of the tenant (honeybee.gateway.duplicates)."""

    outcome_open: bool  # it is running, or nobody knows whether it had its effect
    at: datetime  # when it became known that it ran; for one with an open outcome, when it was made
    # It is another operation on the same payment. Only one with an open outcome matters: what the ones before
    # it have changed is in the payment's record.
    of_payment: bool = False


# Stands for sensitive data of an unnamed owner: read through another session of the agent, given to
# it in a prompt, or read from more resources than a session lists. No trusted record names it, so
# no egress is released for a session that has it.
UNLISTED = "*"
MAX_SESSION_RESOURCES = 64


@dataclass(frozen=True, slots=True)
class CarriedFacts:
    """What the agent took in through any of its sessions, as far as it counts for this one
    (``honeybee.policy.flow.carried_over``)."""

    labels: frozenset[str] = frozenset()
    max_classification: DataClassification = DataClassification.PUBLIC


@dataclass(frozen=True, slots=True)
class SessionFacts:
    """A session's own labels, highest classification and the resources it read (each with the highest
    classification of what it gave), and what carries over to it. Decisions use the ``effective_``
    values; the session's own only say where a reason comes from."""

    labels: frozenset[str] = frozenset()
    max_classification: DataClassification = DataClassification.PUBLIC
    tool_call_count: int = 0
    denied_count: int = 0
    carried: CarriedFacts = field(default_factory=CarriedFacts)
    resources: Mapping[str, DataClassification] = field(default_factory=dict)

    @property
    def effective_labels(self) -> frozenset[str]:
        return self.labels | self.carried.labels

    @property
    def effective_classification(self) -> DataClassification:
        return max(self.max_classification, self.carried.max_classification)

    def sensitive_resources(self, minimum: DataClassification) -> frozenset[str]:
        """Whose data of this classification or above counts for the session. Whatever cannot be
        named is :data:`UNLISTED`: what carries over from other sessions, and a highest
        classification that none of the listed resources explains."""
        names = {name for name, cls in self.resources.items() if cls >= minimum}
        listed = max(self.resources.values(), default=DataClassification.PUBLIC)
        unexplained = self.max_classification >= minimum and self.max_classification > listed
        if unexplained or self.carried.max_classification >= minimum:
            names.add(UNLISTED)
        return frozenset(names)

    def having_read(self, resource: str | None, level: DataClassification) -> SessionFacts:
        """The session with data of ``resource`` in it as well, None if nobody can say whose it is.

        What it had stays, data that no entry explained included: a session from before there was a list
        has such data. It gets an entry first, or else the next resource of the same classification would
        seem to explain it."""
        listed = dict(self.resources)
        if self.max_classification > max(listed.values(), default=DataClassification.PUBLIC):
            listed[UNLISTED] = self.max_classification
        name = resource or UNLISTED
        if name not in listed and len(listed) >= MAX_SESSION_RESOURCES:
            name = UNLISTED
        listed[name] = max(level, listed.get(name, level))
        return replace(self, max_classification=max(self.max_classification, level), resources=listed)


@dataclass(frozen=True, slots=True)
class RiskFacts:
    score: float = 0.0
    level: Severity = Severity.INFO
    categories: frozenset[str] = frozenset()
    # Detectors that failed or timed out: what they would have said is unknown, not "no risk".
    failed_detectors: frozenset[str] = frozenset()

    @property
    def inspection_complete(self) -> bool:
        return not self.failed_detectors


@dataclass(frozen=True, slots=True)
class ApprovalFacts:
    id: str
    operation_hash: str
    status: ApprovalStatus
    expires_at: datetime
    execute_before: datetime | None = None
    decided_at: datetime | None = None  # when the first person approved: the oldest judgement in it
    approvers: int = 1  # different people who approved
    facts_sha256: str | None = None  # the trusted records they were shown (TrustedFacts.sha256)


@dataclass(frozen=True, slots=True)
class TrustedFacts:
    """What the customer's own records say about this call, as the gateway looked them up for it
    (honeybee.gateway.trusted). The agent supplies only the arguments that name the record."""

    # By the names the tool's definition gives; for records of a known kind, {kind: {field: value}}.
    values: Mapping[str, Any] = field(default_factory=dict)
    sha256: str = ""  # of what the decision may rest on: void approvals are recognized by it
    # The kinds of records without an answer that can be relied on. Nothing runs on the others alone: a
    # person decides, and is told.
    missing: frozenset[str] = frozenset()
    # Where each record comes from and as of when, for people. No rule sees it.
    provenance: Mapping[str, Any] = field(default_factory=dict)
    # The kinds of records whose answers do not show that they were made for this question (ADR-0027). What
    # they say counts against a call. Nothing is changed on their word without a person.
    unproven: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class PolicyInput:
    tenant: TenantFacts
    agent: AgentFacts
    tool: ToolFacts | None
    tool_name: str
    args: Mapping[str, Any]
    operation_hash: str
    now: datetime
    resource: str | None = None
    argument_errors: tuple[str, ...] = ()
    user: UserFacts | None = None
    user_context_error: str | None = None
    grants: tuple[GrantFacts, ...] = ()
    session: SessionFacts = field(default_factory=SessionFacts)
    risk: RiskFacts = field(default_factory=RiskFacts)
    approval: ApprovalFacts | None = None
    has_idempotency_key: bool = False
    earlier_call: EarlierCallFacts | None = None  # within the policy's window, or without an outcome
    facts: TrustedFacts | None = None  # None: the tool names no records, or they could not be read
    # Where the arguments lead their reader: links, addresses, long numbers (honeybee.gateway.links).
    # None: not read, because no rule asked for them.
    contact_points: frozenset[str] | None = None
    source_ip: str | None = None
