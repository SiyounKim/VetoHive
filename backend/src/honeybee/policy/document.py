"""Policy document schema (policy-as-code).

A tenant's authorization policy is a single versioned JSON document with:

* ``agent_roles``: RBAC for agents. Roles grant *capabilities* (tool patterns x resource patterns).
* ``user_roles``: RBAC for delegated end users. Roles grant *permissions* that tools require.
* ``rules``: ABAC guardrails with effect ``deny`` | ``require_approval`` | ``allow`` | ``release``.
  ``allow`` rules attach obligations (e.g. output redaction) but can never grant a capability:
  capability comes only from roles and time-limited grants (deny by default). ``release`` rules
  lift the holds they name, and only on what trusted records say (ADR-0015).
* ``workflows``: operations that need evidence. Each question about a refund (does the payment exist,
  did the customer ask, is it eligible, who authorized it, for when, how much is left) is answered by
  the records on its own, and only all the answers together stand for a person's look (ADR-0019). Who
  authorized it, only the company's financial authority can say, never a support ticket (ADR-0026).
* ``settings``: built-in safety invariants (irreversible operations, information flow, risk).
* ``response_rules``: incident-response playbooks (consumed by the response engine).
* ``llm``: which models agents may reach through the LLM proxy, token budgets, redaction.

Validation enforces hard limits (document size, rule count, pattern length) so that a policy
cannot degrade evaluation performance, and there are no regular expressions anywhere.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from honeybee.canonical import sha256_canonical
from honeybee.domain import DataClassification, Severity

MAX_RULES = 500
MAX_ROLES = 200
MAX_PATTERNS = 64
MAX_PATTERN_LEN = 256
MAX_CONDITIONS = 16
MAX_WORKFLOWS = 50
MAX_AGE_DAYS = 3650

# Operators that are monotone non-decreasing in "how risky" an attribute is. Restrictive rules
# may only use these on risk/session attributes, so higher risk or more session taint can never
# make a decision MORE permissive (ADR-0004). Without this, a rule such as
# ``deny if risk.level < high`` would invert the guarantee. A release rule relaxes a decision, so it
# may only use operators that become false as the risk rises.
MONOTONE_OPS = frozenset({"gt", "gte", "contains", "contains_any", "not_all_in", "exists"})
ANTI_MONOTONE_OPS = frozenset({"lt", "lte", "not_contains", "all_in", "not_exists"})
MONOTONE_ROOTS = ("risk.", "session.")

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_ROLE_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")
_PATTERN_RE = re.compile(r"^[A-Za-z0-9_.:/*@-]{1,256}$")
ATTRIBUTE_ROOTS = ("agent", "user", "tool", "resource", "args", "session", "risk", "request", "facts")
_ATTR_RE = re.compile(r"^[a-z_]+(\.[A-Za-z0-9_-]{1,64}){0,8}$")
# What no agent can influence: the records that the gateway looked up itself, and what the
# customer's backend signed about the delegated user.
TRUSTED_ROOTS = ("facts.", "user.attributes.")
# A payment record says what was paid, never that anybody wants it back.
PAYMENT_ROOT = "facts.payment."
# The statement of the company's financial authority (honeybee.records.authority).
AUTHORITY_ROOT = "facts.authorization."


def may_authorize(path: str) -> bool:
    """Whether a ``release`` rule may take an attribute's word that a write is wanted: that of the company's
    own service, which the tool names (``facts.<name>``), or of its backend about the user that it signed in.
    A support desk, a CRM and a payment provider may not say so: whoever can write there would authorize
    (ADR-0026). What the financial authority states counts in a workflow, which compares all of it."""
    return path.startswith("user.attributes.") or (path.startswith("facts.") and path.count(".") == 1)


ConditionOp = Literal[
    "eq",
    "neq",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "contains_any",
    "all_in",
    "not_all_in",
    "gt",
    "gte",
    "lt",
    "lte",
    "between",
    "not_between",
    "glob",
    "not_glob",
    "exists",
    "not_exists",
    "domain_in",
    "domain_not_in",
    "younger_than_days",
    "older_than_days",
]


def _check_patterns(values: list[str]) -> list[str]:
    if len(values) > MAX_PATTERNS:
        raise ValueError(f"at most {MAX_PATTERNS} patterns")
    for v in values:
        if not _PATTERN_RE.fullmatch(v):
            raise ValueError(f"invalid pattern {v!r} (allowed: letters, digits, _ . : / @ - and '*')")
    return values


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# Operators that compare with a list.
LIST_OPS = frozenset({"in", "not_in", "contains_any", "all_in", "not_all_in", "domain_in", "domain_not_in"})
# Operators that compare a time (seconds since 1970) with the time of the call.
AGE_OPS = frozenset({"younger_than_days", "older_than_days"})
# Operators that compare amounts, so that the first may be a total of two.
TOTAL_OPS = frozenset({"gt", "gte", "lt", "lte"})
# Operators that compare two values, so the second may come from another attribute.
COMPARING_OPS = frozenset(
    {
        "eq", "neq", "in", "not_in", "contains", "not_contains", "contains_any", "all_in", "not_all_in",
        "gt", "gte", "lt", "lte", "domain_in", "domain_not_in",
    }
)  # fmt: skip


class Condition(_Strict):
    attr: str
    op: ConditionOp
    value: Any = None
    # Another attribute to compare with, instead of a constant:
    # {"attr": "args.amount", "op": "gt", "value_from": "facts.approved_amount"}
    value_from: str | None = None
    # A second amount, added to the first before it is compared. So a limit holds for a total, and not for
    # each of its parts: {"attr": "args.amount", "plus": "facts.refunded_amount", "op": "gt", "value": 500}
    # Left out where it is not used, so that the hash of a policy without it stays as it was.
    plus: str | None = Field(default=None, exclude_if=lambda path: path is None)

    @field_validator("attr", "value_from", "plus")
    @classmethod
    def _attr_path(cls, v: str | None) -> str | None:
        if v is not None and (not _ATTR_RE.fullmatch(v) or v.split(".", 1)[0] not in ATTRIBUTE_ROOTS):
            raise ValueError(f"attribute must start with one of {ATTRIBUTE_ROOTS}")
        return v

    @property
    def paths(self) -> tuple[str, ...]:
        """The attributes that it looks at."""
        return tuple(path for path in (self.attr, self.plus, self.value_from) if path is not None)

    @property
    def trusted(self) -> bool:
        """Whether the condition looks at something that no agent can influence."""
        return any(path.startswith(TRUSTED_ROOTS) for path in self.paths)

    @property
    def beyond_payment(self) -> bool:
        """Whether it cannot be true without a trusted attribute that is not of a payment record. An
        attribute that is missing makes every condition but ``not_exists`` indeterminate."""
        others = (p for p in self.paths if p.startswith(TRUSTED_ROOTS) and not p.startswith(PAYMENT_ROOT))
        return self.op != "not_exists" and any(others)

    @property
    def authorizes(self) -> bool:
        """Whether it cannot be true without the word of somebody who may say that a write is wanted
        (:func:`may_authorize`)."""
        return self.op != "not_exists" and any(may_authorize(p) for p in self.paths)

    @model_validator(mode="after")
    def _value_shape(self) -> Condition:
        op, value = self.op, self.value
        if self.plus is not None:
            if op not in TOTAL_OPS or isinstance(value, str):
                raise ValueError("plus adds two amounts, to compare them with another (gt, gte, lt, lte)")
            if self.attr.startswith(MONOTONE_ROOTS) or self.plus.startswith(MONOTONE_ROOTS):
                raise ValueError("plus cannot add a risk or session attribute")
        if self.value_from is not None:
            if value is not None:
                raise ValueError("a condition has a value or a value_from, not both")
            if op not in COMPARING_OPS:
                raise ValueError(f"{op} cannot compare with another attribute")
            if self.value_from.startswith(MONOTONE_ROOTS):
                # More risk would then move the bar the attribute is measured against.
                raise ValueError("value_from cannot name a risk or session attribute")
            return self
        if op in ("exists", "not_exists"):
            if value is not None:
                raise ValueError(f"{op} takes no value")
        elif op in ("between", "not_between"):
            if (
                not isinstance(value, list)
                or len(value) != 2
                or not all(isinstance(x, int | float) and not isinstance(x, bool) for x in value)
                or value[0] > value[1]
            ):
                raise ValueError(f"{op} requires [low, high] numbers")
        elif op in AGE_OPS:
            if isinstance(value, bool) or not isinstance(value, int | float) or not 0 < value <= MAX_AGE_DAYS:
                raise ValueError(f"{op} requires a number of days, at most {MAX_AGE_DAYS}")
        elif op in LIST_OPS:
            if not isinstance(value, list) or not value or len(value) > 256:
                raise ValueError(f"{op} requires a non-empty list (max 256)")
        elif op in ("gt", "gte", "lt", "lte"):
            if isinstance(value, bool) or not isinstance(value, int | float | str):
                raise ValueError(f"{op} requires a number or an ordered level name")
        elif op in ("glob", "not_glob"):
            patterns = value if isinstance(value, list) else [value]
            if not all(isinstance(p, str) and 0 < len(p) <= MAX_PATTERN_LEN for p in patterns):
                raise ValueError(f"{op} requires pattern string(s)")
        elif value is None:
            raise ValueError(f"{op} requires a value")
        return self


class RuleMatch(_Strict):
    tools: list[str] = Field(min_length=1)
    agents: list[str] = Field(default_factory=lambda: ["*"])
    agent_roles: list[str] = Field(default_factory=list)
    user_roles: list[str] = Field(default_factory=list)
    environments: list[str] = Field(default_factory=list)

    _v_tools = field_validator("tools", "agents")(_check_patterns)


def _known_data_types(v: list[str]) -> list[str]:
    # A misspelled type would silently redact nothing, so unknown names are rejected.
    from honeybee.detection.dlp import DATA_TYPE_NAMES  # lazy: detection imports policy facts

    unknown = sorted(set(v) - DATA_TYPE_NAMES - {"*"})
    if unknown:
        raise ValueError(f"unknown data types {unknown}; known types: {sorted(DATA_TYPE_NAMES)}")
    return v


class Obligations(_Strict):
    # DLP data types to redact from tool output before it reaches the agent ("*" = all).
    redact_output: list[str] = Field(default_factory=list)
    max_output_items: int | None = Field(default=None, ge=1, le=10_000)
    quarantine_output_at: Severity | None = None

    _v_types = field_validator("redact_output")(_known_data_types)


def _check_id(v: str) -> str:
    if not _ID_RE.fullmatch(v):
        raise ValueError("id must match ^[a-z0-9][a-z0-9_.-]{0,63}$")
    return v


MAX_APPROVERS = 5
# The holds that a rule may lift, because a trusted record can answer the question behind them: may
# this recipient have this data, and does the business want this operation? Not among them:
# irreversible operations, privileged writes, detected risk, incomplete inspection, restricted mode
# and repeats, which only a person can release.
ReleasableHold = Literal["untrusted_egress", "unvalidated_write"]


class Rule(_Strict):
    id: str
    description: str = Field(default="", max_length=500)
    effect: Literal["deny", "require_approval", "allow", "release"]
    match: RuleMatch
    conditions: list[Condition] = Field(default_factory=list, max_length=MAX_CONDITIONS)
    obligations: Obligations | None = None
    # effect "require_approval": how many different people have to approve.
    approvers: int = Field(default=1, ge=1, le=MAX_APPROVERS)
    # effect "release": the holds that the rule lifts when all its conditions are true.
    releases: list[ReleasableHold] = Field(default_factory=list, max_length=8)

    _v_id = field_validator("id")(_check_id)

    def may_release(self, hold: str) -> bool:
        """Whether the rule lifts this hold when all its conditions are true. One that would confirm a
        sensitive write on the word of a support ticket or a CRM lifts nothing (ADR-0026). Such a rule can be
        in a policy from before that, so it can still be read (:meth:`PolicyDocument.outdated`)."""
        return hold in self.releases and (
            hold != "unvalidated_write" or any(c.authorizes for c in self.conditions)
        )

    @model_validator(mode="after")
    def _monotone_risk_conditions(self) -> Rule:
        if self.effect == "allow":
            return self
        allowed = ANTI_MONOTONE_OPS if self.effect == "release" else MONOTONE_OPS
        for cond in self.conditions:
            if cond.attr.startswith(MONOTONE_ROOTS) and cond.op not in allowed:
                kind = "release" if self.effect == "release" else "restrictive"
                raise ValueError(
                    f"rule {self.id}: {kind} rules may only use {sorted(allowed)} on "
                    f"risk/session attributes (got {cond.op} on {cond.attr}); otherwise higher risk "
                    "could relax a decision"
                )
        return self

    @model_validator(mode="after")
    def _effect_fields(self) -> Rule:
        if self.approvers != 1 and self.effect != "require_approval":
            raise ValueError(f"rule {self.id}: approvers belongs to effect require_approval")
        if bool(self.releases) != (self.effect == "release"):
            raise ValueError(f"rule {self.id}: effect release, and only that, names what it releases")
        if self.effect == "release":
            if not any(c.trusted and c.op != "not_exists" for c in self.conditions):
                raise ValueError(
                    f"rule {self.id}: a release rule needs a condition on trusted records (facts.*) or on "
                    "what the customer's backend signed (user.attributes.*)"
                )
            if "unvalidated_write" in self.releases and not any(c.beyond_payment for c in self.conditions):
                raise ValueError(
                    f"rule {self.id}: a payment record alone cannot confirm a write: it says what was paid, "
                    "not that anybody wants it back"
                )
            if self.obligations is not None:
                raise ValueError(f"rule {self.id}: a release rule has no obligations")
        return self


Unconfirmed = Literal["deny", "require_approval"]


class Evidence(_Strict):
    """One question about an operation: the conditions that answer it with yes, and what happens when
    the records say no (``refuted``) or do not say (``unknown``)."""

    conditions: list[Condition] = Field(min_length=1, max_length=MAX_CONDITIONS)
    refuted: Unconfirmed = "deny"
    unknown: Unconfirmed = "require_approval"


class RefundEvidence(_Strict):
    """The six questions about a refund. None of them answers another."""

    payment_exists: Evidence
    customer_intent: Evidence
    eligibility: Evidence
    financial_authorization: Evidence
    execution_timing: Evidence
    remaining_amount: Evidence

    def questions(self) -> tuple[tuple[str, Evidence], ...]:
        return tuple((name, getattr(self, name)) for name in type(self).model_fields)


# The questions that only somebody who may let the money go can answer with yes.
AUTHORIZING = frozenset({"financial_authorization", "execution_timing"})


class Workflow(_Strict):
    """An operation that needs evidence. A call of one of its tools is held or refused until every
    question is answered, whoever makes it and whatever the settings say about sensitive writes; and only
    that, no ``release`` rule, spares it a person's look. When several workflows name a tool, a call needs
    the evidence of each.

    ``financial_authorization`` and ``execution_timing`` rest on the statement of the company's financial
    authority (``facts.authorization.*``). Policies from before ADR-0026 let an approval on a ticket answer
    them. Such a policy can still be read, and refuses what it refused, but these answers of it never count as
    a yes (:attr:`independent`): a person decides."""

    id: str
    description: str = Field(default="", max_length=500)
    kind: Literal["refund"] = "refund"
    tools: list[str] = Field(min_length=1)
    evidence: RefundEvidence

    _v_id = field_validator("id")(_check_id)
    _v_tools = field_validator("tools")(_check_patterns)

    @property
    def independent(self) -> bool:
        """Whether the word of the financial authority, and not that of a ticket, answers who authorized the
        operation. It is then compared in full: the validation below sees to that."""
        asked = self.evidence.financial_authorization.conditions
        return any(path.startswith(AUTHORITY_ROOT) for c in asked for path in c.paths)

    @model_validator(mode="after")
    def _each_record_answers_for_itself(self) -> Workflow:
        """Conditions can be added to a question, but these cannot be left out: without them, one record
        would stand in for another, or what is on record about one payment would let another be refunded."""
        e = self.evidence
        conditions = [c for _, evidence in e.questions() for c in evidence.conditions]

        def need(ok: bool, question: str, what: str) -> None:
            if not ok:
                raise ValueError(f"workflow {self.id}: {question} needs a condition that {what}")

        def limited(evidence: Evidence, field: str) -> set[str]:
            """The arguments of the call that must not exceed this field of a record."""
            return {
                c.attr
                for c in evidence.conditions
                if c.op == "lte" and c.value_from == field and c.attr.startswith("args.") and c.plus is None
            }

        def equal(evidence: Evidence, one: str, other: str) -> bool:
            """Whether two fields have to be the same."""
            return any(c.op == "eq" and {c.attr, c.value_from} == {one, other} for c in evidence.conditions)

        def has_to_be(evidence: Evidence, field: str, value: str) -> bool:
            return any(c.attr == field and c.op == "eq" and c.value == value for c in evidence.conditions)

        for c in conditions:
            if c.attr.startswith(MONOTONE_ROOTS):
                raise ValueError(f"workflow {self.id}: {c.attr} is no evidence, use a rule for it")
        need(
            any(c.attr == "facts.payment.status" and c.op == "eq" for c in e.payment_exists.conditions),
            "payment_exists",
            "says which facts.payment.status it has to have (eq)",
        )
        amounts = limited(e.remaining_amount, "facts.payment.remaining_amount")
        need(
            bool(amounts),
            "remaining_amount",
            "limits the amount (lte value_from facts.payment.remaining_amount)",
        )
        positive = {
            c.attr
            for c in e.remaining_amount.conditions
            if c.op in ("gt", "gte")
            and c.plus is None
            and isinstance(c.value, int | float)
            and c.value >= (c.op == "gte")
        }
        need(amounts <= positive, "remaining_amount", "keeps the same amount above zero (gt 0)")
        need(
            any(
                c.attr == "facts.ticket.request" and c.op in ("eq", "in")
                for c in e.customer_intent.conditions
            ),
            "customer_intent",
            "says which facts.ticket.request it has to be (eq, in)",
        )
        need(
            equal(e.customer_intent, "facts.payment.id", "facts.ticket.payment"),
            "customer_intent",
            "compares the payment with that of the request (facts.payment.id eq value_from "
            "facts.ticket.payment)",
        )
        need(
            equal(e.customer_intent, "facts.payment.customer", "facts.ticket.customer"),
            "customer_intent",
            "compares who paid with who asks (facts.payment.customer eq value_from facts.ticket.customer)",
        )
        need(
            any(c.trusted and c.op != "not_exists" for c in e.eligibility.conditions),
            "eligibility",
            "looks at a trusted record (facts.*)",
        )
        who = (AUTHORITY_ROOT,) if self.independent else (AUTHORITY_ROOT, "facts.ticket.")
        if self.independent or not amounts <= limited(e.financial_authorization, "facts.ticket.open_amount"):
            for name, value in (("status", "approved"), ("operation", "refund")):
                need(
                    has_to_be(e.financial_authorization, AUTHORITY_ROOT + name, value),
                    "financial_authorization",
                    f"says that {AUTHORITY_ROOT}{name} is {value} (eq)",
                )
            for ours, theirs in (("payment", "id"), ("customer", "customer"), ("currency", "currency")):
                need(
                    equal(e.financial_authorization, AUTHORITY_ROOT + ours, PAYMENT_ROOT + theirs),
                    "financial_authorization",
                    f"compares the {ours} ({AUTHORITY_ROOT}{ours} eq value_from {PAYMENT_ROOT}{theirs})",
                )
            need(
                amounts <= limited(e.financial_authorization, AUTHORITY_ROOT + "open_amount"),
                "financial_authorization",
                f"limits the same amount (lte value_from {AUTHORITY_ROOT}open_amount)",
            )
        for op, end in (("gte", "valid_from"), ("lte", "valid_until")):
            need(
                any(
                    c.attr == "request.time"
                    and c.plus is None
                    and c.op == op
                    and c.value_from in [root + end for root in who]
                    for c in e.execution_timing.conditions
                ),
                "execution_timing",
                f"compares request.time with the authorization ({op} value_from {AUTHORITY_ROOT}{end})",
            )
        if any(path.startswith("facts.customer.") for c in conditions for path in c.paths):
            # The agent names the customer record, so it has to be the record of whoever paid.
            need(
                equal(e.eligibility, "facts.customer.id", "facts.payment.customer"),
                "eligibility",
                "compares the customer record with who paid (facts.customer.id eq value_from "
                "facts.payment.customer)",
            )
        return self


class Capability(_Strict):
    tools: list[str] = Field(min_length=1)
    resources: list[str] = Field(default_factory=lambda: ["*"])

    _v = field_validator("tools", "resources")(_check_patterns)


class AgentRole(_Strict):
    description: str = Field(default="", max_length=500)
    capabilities: list[Capability] = Field(default_factory=list, max_length=MAX_PATTERNS)


class UserRole(_Strict):
    description: str = Field(default="", max_length=500)
    permissions: list[str] = Field(default_factory=list)

    _v = field_validator("permissions")(_check_patterns)


IncompleteInspectionAction = Literal["require_approval", "deny", "allow"]
# The trained models among the detectors. They miss attacks even when they work, so no guarantee
# rests on them, and only they can be named as advisory. The other detectors find what decides calls:
# credentials, decoys, destructive arguments.
AdvisoryDetector = Literal["llm_classifier", "ml_injection_classifier"]


class PolicySettings(_Strict):
    irreversible_requires_approval: bool = True
    irreversible_approvers: int = Field(default=1, ge=1, le=MAX_APPROVERS)  # different people
    # A tool marked privileged writes what is trusted or followed later: standing instructions,
    # configuration, security policies, permissions. A person confirms every such write, and after
    # untrusted content it is refused: nobody should have to spot the attack in the text.
    privileged_write_requires_approval: bool = True
    privileged_write_approvers: int = Field(default=1, ge=1, le=MAX_APPROVERS)
    untrusted_privileged_write_action: Literal["deny", "require_approval"] = "deny"
    # A write to a system of this classification or above. The agent's permission alone does not show
    # that anybody wants the operation: it is held until a ``release`` rule finds it confirmed by a
    # trusted record, or a person confirms it (ADR-0015).
    unvalidated_write_action: Literal["require_approval", "deny", "allow"] = "require_approval"
    unvalidated_write_min_classification: DataClassification = DataClassification.RESTRICTED
    # Information-flow rule (ADR-0006): egress after untrusted content + sensitive data.
    untrusted_egress_action: Literal["require_approval", "deny", "allow"] = "require_approval"
    untrusted_egress_min_classification: DataClassification = DataClassification.CONFIDENTIAL
    # The rule's other sink: memory outlives the session, so a write to it after untrusted content
    # would carry that content into later, untainted sessions. Whatever the data's classification.
    # "label": the write runs, and its entry is marked untrusted for every later reader
    # (honeybee.gateway.provenance); a tool whose store keeps no labels waits for approval instead.
    untrusted_memory_write_action: Literal["require_approval", "deny", "allow", "label"] = "require_approval"
    # What an agent took in through any of its sessions counts in the others for this long, so that
    # opening a new session does not shed it (honeybee.policy.flow). 0: labels stay in their session.
    label_carryover_minutes: int = Field(default=60, ge=0, le=7 * 24 * 60)
    # A session named by a signed user token (``sid``) is judged on its own, because the agent cannot
    # open one. True: what the agent took in elsewhere counts there too.
    label_carryover_signed_sessions: bool = False
    # The same operation again, whichever agent asks (honeybee.gateway.duplicates): this long after it
    # ran, a repeat needs a person, or is refused. 0: repeats of finished operations are not held.
    # While an operation's outcome is open or unknown, a second one is always refused.
    duplicate_operation_action: Literal["require_approval", "deny"] = "require_approval"
    duplicate_operation_window_minutes: int = Field(default=60, ge=0, le=7 * 24 * 60)
    # Monotonic risk escalation (ADR-0004). None disables the respective escalation.
    deny_at_risk: Severity | None = Severity.CRITICAL
    approval_at_risk: Severity | None = Severity.HIGH
    restricted_mode_requires_approval: bool = True
    # A detector failed or timed out (W15): tool calls with side effects or egress are held for
    # approval by default, and LLM prompts are not forwarded. "allow" restores fail-open detection.
    incomplete_inspection_action: IncompleteInspectionAction = "require_approval"
    # Classifiers that ordinary work does not wait for (RR-26). While only these fail, the action
    # above still applies to every sensitive operation (honeybee.policy.engine.sensitive_because),
    # but ordinary ones go on and prompts are forwarded. Whatever such a classifier could not look at
    # counts as untrusted content. Empty: every failure holds every side effect.
    advisory_detectors: list[AdvisoryDetector] = Field(default_factory=list, max_length=2)
    quarantine_output_at: Severity | None = Severity.HIGH
    approval_ttl_seconds: int = Field(default=900, ge=60, le=86_400)
    approval_execute_window_seconds: int = Field(default=600, ge=30, le=86_400)
    max_grant_duration_hours: int = Field(default=168, ge=1, le=24 * 90)
    allow_self_approval: bool = False
    # Automated-response circuit breaker (W9): beyond this many automatic suspensions within the
    # window, further suspensions become proposals for a human and an alert is raised.
    auto_suspension_limit: int = Field(default=3, ge=0, le=1000)
    auto_suspension_window_minutes: int = Field(default=60, ge=1, le=24 * 60)

    def only_advice_is_missing(self, failed_detectors: Collection[str]) -> bool:
        """Whether everything that failed is a classifier that this policy calls advisory."""
        return set(failed_detectors) <= set(self.advisory_detectors)


# Characters allowed in "provider:model" names and patterns (Ollama tags use ":", Hugging Face
# names use "/").
_MODEL_PATTERN_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}:[A-Za-z0-9*][A-Za-z0-9._:/*@-]{0,127}$")


class ModelPrice(_Strict):
    """Tenant-supplied price for cost reporting (no vendor prices are built in: they change)."""

    model: str  # "provider:model" pattern, first match wins
    input_usd_per_mtok: float = Field(ge=0, le=10_000)
    output_usd_per_mtok: float = Field(ge=0, le=10_000)

    @field_validator("model")
    @classmethod
    def _pattern(cls, v: str) -> str:
        if not _MODEL_PATTERN_RE.fullmatch(v):
            raise ValueError(f"invalid model pattern {v!r} (expected provider:model)")
        return v


class LLMPolicy(_Strict):
    """Proxied model access (``POST /v1/llm/chat``). Disabled, and deny-by-default, until set."""

    enabled: bool = False
    # "provider:model" patterns, e.g. "anthropic:example-model", "local:*". Empty = none.
    allowed_models: list[str] = Field(default_factory=list, max_length=MAX_PATTERNS)
    # Agent roles that may use the proxy; empty = any agent whose API key holds ``llm:proxy``.
    agent_roles: list[str] = Field(default_factory=list, max_length=MAX_PATTERNS)
    max_tokens_cap: int = Field(default=4096, ge=1, le=128_000)
    max_prompt_chars: int = Field(default=100_000, ge=1_000, le=2_000_000)
    max_messages: int = Field(default=100, ge=1, le=1_000)
    # Daily token budget for agents without their own ``daily_token_budget``; None = unlimited.
    agent_daily_token_budget: int | None = Field(default=200_000, ge=1)
    tenant_daily_token_budget: int | None = Field(default=None, ge=1)
    # Data types redacted from prompts before they leave the gateway. Credentials always are.
    redact_prompt: list[str] = Field(default_factory=list)
    redact_completion: list[str] = Field(default_factory=list)
    # Attack risk (injection, jailbreak, exfiltration lures; not sensitive data, which is
    # redacted) at or above which the prompt is not sent. None = never block.
    block_prompt_at: Severity | None = Severity.CRITICAL
    # Attack risk at or above which the completion is withheld from the agent.
    quarantine_completion_at: Severity | None = Severity.HIGH
    # Highest session classification (ADR-0006) whose context may go to each provider, e.g.
    # {"openai": "internal"} keeps sessions that read confidential data on other providers.
    provider_max_classification: dict[str, DataClassification] = Field(default_factory=dict)
    pricing: list[ModelPrice] = Field(default_factory=list, max_length=MAX_PATTERNS)

    @field_validator("allowed_models")
    @classmethod
    def _models(cls, v: list[str]) -> list[str]:
        for item in v:
            if not _MODEL_PATTERN_RE.fullmatch(item):
                raise ValueError(f"invalid model pattern {item!r} (expected provider:model)")
        return v

    @field_validator("agent_roles")
    @classmethod
    def _roles(cls, v: list[str]) -> list[str]:
        for name in v:
            if not _ROLE_RE.fullmatch(name):
                raise ValueError(f"invalid role name {name!r}")
        return v

    _v_types = field_validator("redact_prompt", "redact_completion")(_known_data_types)


ResponseActionName = Literal[
    "create_incident", "notify", "restrict_agent", "propose_suspension", "suspend_agent", "revoke_grants"
]


class ResponseTrigger(_Strict):
    min_severity: Severity = Severity.HIGH
    categories: list[str] = Field(default_factory=list, max_length=64)
    event_types: list[str] = Field(default_factory=list, max_length=64)
    detectors: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("categories")
    @classmethod
    def _known_categories(cls, v: list[str]) -> list[str]:
        # A misspelled category would silently never trigger, so unknown names are rejected.
        from honeybee.detection.taxonomy import CATEGORIES  # lazy: detection imports policy facts

        unknown = sorted(set(v) - set(CATEGORIES))
        if unknown:
            raise ValueError(f"unknown event categories {unknown}")
        return v


class ResponseRule(_Strict):
    id: str
    description: str = Field(default="", max_length=500)
    when: ResponseTrigger
    actions: list[ResponseActionName] = Field(min_length=1)

    _v_id = field_validator("id")(_check_id)


class PolicyDocument(_Strict):
    schema_version: Literal["1.0"] = "1.0"
    description: str = Field(default="", max_length=2000)
    settings: PolicySettings = Field(default_factory=PolicySettings)
    agent_roles: dict[str, AgentRole] = Field(default_factory=dict)
    user_roles: dict[str, UserRole] = Field(default_factory=dict)
    rules: list[Rule] = Field(default_factory=list, max_length=MAX_RULES)
    workflows: list[Workflow] = Field(default_factory=list, max_length=MAX_WORKFLOWS)
    # None = the built-in defaults below; [] = no automated response at all (explicit opt-out).
    response_rules: list[ResponseRule] | None = Field(default=None, max_length=100)
    llm: LLMPolicy = Field(default_factory=LLMPolicy)

    @field_validator("agent_roles", "user_roles")
    @classmethod
    def _role_names(cls, v: dict[str, Any]) -> dict[str, Any]:
        if len(v) > MAX_ROLES:
            raise ValueError(f"at most {MAX_ROLES} roles")
        for name in v:
            if not _ROLE_RE.fullmatch(name):
                raise ValueError(f"invalid role name {name!r}")
        return v

    @model_validator(mode="after")
    def _unique_ids(self) -> PolicyDocument:
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule ids must be unique")
        rids = [r.id for r in self.response_rules or ()]
        if len(rids) != len(set(rids)):
            raise ValueError("response rule ids must be unique")
        wids = [w.id for w in self.workflows]
        if len(wids) != len(set(wids)):
            raise ValueError("workflow ids must be unique")
        return self

    def outdated(self) -> list[str]:
        """What in this policy does not have the effect that it seems to have, in words for people. A policy
        from before ADR-0026 can have such parts, and works without them: more waits for a person. A new one
        is not saved with them."""
        found = [
            f"workflow {w.id}: an approval on a support ticket authorizes nothing, so a person decides on "
            "every such refund. Let financial_authorization and execution_timing rest on "
            f"{AUTHORITY_ROOT}*, the statement of your financial authority"
            for w in self.workflows
            if not w.independent
        ]
        found += [
            f"rule {r.id}: it releases no sensitive write, because nothing that it rests on can say that the "
            "write is wanted. A support ticket, a customer record and a payment cannot, and the statement of "
            "your financial authority counts in a workflow, which compares all of it"
            for r in self.rules
            if "unvalidated_write" in r.releases and not r.may_release("unvalidated_write")
        ]
        return found

    def effective_response_rules(self) -> tuple[ResponseRule, ...]:
        return DEFAULT_RESPONSE_RULES if self.response_rules is None else tuple(self.response_rules)

    def content_hash(self) -> str:
        return sha256_canonical(self.model_dump(mode="json"))


# Conservative defaults (W9/W10): incidents for serious events; deception triggers alert and
# restrict the agent (side effects need approval). Nothing suspends automatically by default.
DEFAULT_RESPONSE_RULES: tuple[ResponseRule, ...] = (
    ResponseRule(
        id="incident-on-high",
        description="Open or extend an incident for high and critical events",
        when=ResponseTrigger(min_severity=Severity.HIGH),
        actions=["create_incident"],
    ),
    ResponseRule(
        id="deception-contain",
        description="Honeytoken use or decoy interaction: alert and restrict, never auto-suspend",
        when=ResponseTrigger(
            min_severity=Severity.MEDIUM, categories=["honeytoken_use", "decoy_interaction"]
        ),
        actions=["create_incident", "notify", "restrict_agent"],
    ),
)


DEFAULT_POLICY = PolicyDocument(
    description="Default deny-by-default policy. No agent can call any tool until a role grants it.",
)
