"""Deterministic, side-effect-free authorization engine (ADR-0001).

``evaluate(PolicyInput, CompiledPolicy) -> DecisionResult``

Layers are evaluated in a fixed order. The first layer that produces DENY ends
evaluation; escalations to REQUIRE_APPROVAL accumulate:

0. **identity**: tenant active, kill switch off, agent active
1. **tool**: registered, enabled, not a decoy, arguments valid
2. **capability**: deny by default; agent roles or an unexpired grant must cover (tool, resource)
3. **delegation**: confused-deputy check; the delegated user must hold the tool's permission
4. **context, evidence and rules**: a tool whose decision depends on trusted records is denied while
   they cannot be read; ABAC guardrails over arguments, records and the rest, and the questions of the
   ``workflows`` that match, each answered by the records on its own (ADR-0019); deny-overrides,
   tri-state conditions (fail-closed). Who authorized a refund, only the financial authority can say:
   a support ticket never answers that with yes (ADR-0026), and without a statement of the authority that
   can be verified, a person decides
5. **operation / risk / flow**: no operation twice (a missing idempotency key, an earlier call of
   the same operation), monotonic risk escalation, incomplete inspection (a failed detector) for
   side effects and egress, information-flow rule (egress, memory writes and privileged writes
   after untrusted content, in this session or recently in another), sensitive writes that no
   trusted record confirms, irreversible operations, restricted mode. A ``release`` rule lifts the
   holds it names, of the two kinds that a trusted record can answer. For a call that a workflow
   matches, only complete evidence lifts the one about sensitive writes
6. **approval**: a valid approval by enough people, bound to this exact operation hash and to the
   trusted records they were shown, satisfies REQUIRE_APPROVAL. It can never override DENY.

The model may *recommend*; only this function decides.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import cached_property
from typing import Any

from honeybee.domain import (
    TAINT_LABELS,
    AgentStatus,
    ApprovalStatus,
    DataClassification,
    Decision,
    Severity,
    SideEffect,
    TenantStatus,
    ToolCategory,
)
from honeybee.policy.conditions import Tri, evaluate_all, evaluate_condition
from honeybee.policy.document import (
    AUTHORIZING,
    Condition,
    Obligations,
    PolicyDocument,
    PolicySettings,
    Rule,
    RuleMatch,
    Workflow,
)
from honeybee.policy.facts import PolicyInput, ToolFacts
from honeybee.policy.glob import any_match


@dataclass(frozen=True, slots=True)
class Reason:
    layer: str
    code: str
    message: str
    effect: Decision
    rule_id: str | None = None
    approvers: int = 1  # how many people have to approve, for effect REQUIRE_APPROVAL

    def as_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "code": self.code,
            "message": self.message,
            "effect": self.effect.value,
            "rule_id": self.rule_id,
            "approvers": self.approvers,
        }


@dataclass(frozen=True, slots=True)
class ObligationSet:
    redact_output: frozenset[str] = frozenset()
    max_output_items: int | None = None
    quarantine_output_at: Severity | None = None

    def merge(self, other: Obligations) -> ObligationSet:
        max_items = self.max_output_items
        if other.max_output_items is not None:
            max_items = (
                other.max_output_items if max_items is None else min(max_items, other.max_output_items)
            )
        quarantine = self.quarantine_output_at
        if other.quarantine_output_at is not None:
            quarantine = (
                other.quarantine_output_at
                if quarantine is None
                else min(quarantine, other.quarantine_output_at)
            )
        return ObligationSet(
            redact_output=self.redact_output | frozenset(other.redact_output),
            max_output_items=max_items,
            quarantine_output_at=quarantine,
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "redact_output": sorted(self.redact_output),
            "max_output_items": self.max_output_items,
            "quarantine_output_at": self.quarantine_output_at.value if self.quarantine_output_at else None,
        }


CONFIRMED, REFUTED, UNKNOWN = "confirmed", "refuted", "unknown"
REFUTES = "evidence_refuted"  # the reason code for it


@dataclass(frozen=True, slots=True)
class EvidenceAnswer:
    """What the records say to one question of a workflow."""

    question: str
    verdict: str  # confirmed | refuted | unknown
    effect: Decision  # what that means for the call
    unmet: tuple[str, ...] = ()  # the conditions that are not met, without values

    def as_dict(self) -> dict[str, Any]:
        return {
            "question": self.question,
            "verdict": self.verdict,
            "effect": self.effect.value,
            "unmet": list(self.unmet),
        }


@dataclass(frozen=True, slots=True)
class EvidenceReport:
    workflow: str
    answers: tuple[EvidenceAnswer, ...]

    @property
    def confirmed(self) -> bool:
        return all(a.verdict == CONFIRMED for a in self.answers)

    def as_dict(self) -> dict[str, Any]:
        return {
            "workflow": self.workflow,
            "confirmed": self.confirmed,
            "answers": [a.as_dict() for a in self.answers],
        }


@dataclass(frozen=True, slots=True)
class DecisionResult:
    decision: Decision
    reasons: tuple[Reason, ...]
    obligations: ObligationSet = field(default_factory=ObligationSet)
    matched_rules: tuple[str, ...] = ()
    capability_source: str | None = None
    approval_used: str | None = None
    policy_version: int | None = None
    evidence: tuple[EvidenceReport, ...] = ()

    @property
    def reason_codes(self) -> list[str]:
        return [r.code for r in self.reasons]

    @property
    def approvers_required(self) -> int:
        """How many different people have to approve before the call may run."""
        return max((r.approvers for r in self.reasons if r.effect == Decision.REQUIRE_APPROVAL), default=1)

    def as_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "reasons": [r.as_dict() for r in self.reasons],
            "obligations": self.obligations.as_dict(),
            "matched_rules": list(self.matched_rules),
            "capability_source": self.capability_source,
            "approval_used": self.approval_used,
            "policy_version": self.policy_version,
            "evidence": [r.as_dict() for r in self.evidence],
        }


@dataclass(frozen=True)
class CompiledPolicy:
    document: PolicyDocument
    version: int | None = None
    content_hash: str = ""

    @classmethod
    def compile(cls, document: PolicyDocument, version: int | None = None) -> CompiledPolicy:
        return cls(document=document, version=version, content_hash=document.content_hash())

    @cached_property
    def attributes(self) -> frozenset[str]:
        """What the rules' conditions look at: an attribute that costs something is found out only
        when it is among them."""
        return looked_at(self.document.rules, self.document.workflows)

    def attributes_for(self, tool: str) -> frozenset[str]:
        """The same, for the calls of one tool."""
        return looked_at(
            (r for r in self.document.rules if any_match(r.match.tools, tool)),
            (w for w in self.document.workflows if any_match(w.tools, tool)),
        )


def looked_at(rules: Iterable[Rule], workflows: Iterable[Workflow] = ()) -> frozenset[str]:
    """The attributes that the conditions of these rules and workflows compare."""
    conditions = [c for rule in rules for c in rule.conditions]
    for workflow in workflows:
        conditions += [c for _, evidence in workflow.evidence.questions() for c in evidence.conditions]
    return frozenset(path for c in conditions for path in c.paths)


# --------------------------------------------------------------------------------------


def _sensitive_resources(inp: PolicyInput, minimum: DataClassification) -> frozenset[str]:
    """Whose sensitive data an egress by this call could carry: what counts for the session, and
    what the tool itself handles."""
    names = inp.session.sensitive_resources(minimum)
    if inp.tool is not None and _read_classification(inp.tool) >= minimum:
        names |= {inp.resource or inp.tool.data_name}
    return names


def build_context(inp: PolicyInput, settings: PolicySettings | None = None) -> dict[str, Any]:
    """Attribute namespace visible to rule conditions."""
    tool = inp.tool
    minimum = (settings or PolicySettings()).untrusted_egress_min_classification
    return {
        "agent": {
            "id": inp.agent.id,
            "slug": inp.agent.slug,
            "roles": sorted(inp.agent.roles),
            "environment": inp.agent.environment,
            "restricted_mode": inp.agent.restricted_mode,
            "labels": dict(inp.agent.labels),
        },
        "user": None
        if inp.user is None
        else {
            "subject": inp.user.subject,
            "roles": sorted(inp.user.roles),
            "attributes": dict(inp.user.attributes),
        },
        "tool": None
        if tool is None
        else {
            "name": tool.name,
            "side_effect": tool.side_effect.value,
            "data_classification": tool.data_classification.value,
            "egress": tool.egress,
            "ingests_untrusted": tool.ingests_untrusted,
            "category": tool.category,
        },
        "resource": {"id": inp.resource},
        "args": dict(inp.args),
        "session": {
            "labels": sorted(inp.session.effective_labels),
            "max_classification": inp.session.effective_classification.value,
            "sensitive_resources": sorted(_sensitive_resources(inp, minimum)),
            "tool_call_count": inp.session.tool_call_count,
            "denied_count": inp.session.denied_count,
        },
        "risk": {
            "score": inp.risk.score,
            "level": inp.risk.level.value,
            "categories": sorted(inp.risk.categories),
        },
        "request": {
            "time": int(inp.now.timestamp()),  # seconds since 1970, as records state times
            "hour_utc": inp.now.hour,
            "weekday": inp.now.isoweekday(),
            "source_ip": inp.source_ip,
            "contact_points": None if inp.contact_points is None else sorted(inp.contact_points),
        },
        "facts": None if inp.facts is None else dict(inp.facts.values),
    }


def _deny(layer: str, code: str, message: str, policy: CompiledPolicy, **kw: Any) -> DecisionResult:
    return DecisionResult(
        decision=Decision.DENY,
        reasons=(Reason(layer, code, message, Decision.DENY, kw.pop("rule_id", None)),),
        policy_version=policy.version,
        **kw,
    )


def _resource_ok(patterns: tuple[str, ...] | list[str], resource: str | None) -> bool:
    return any_match(patterns, resource if resource is not None else "")


def _find_capability(inp: PolicyInput, policy: CompiledPolicy) -> str | None:
    assert inp.tool is not None
    name = inp.tool.name
    for role_name in sorted(inp.agent.roles):
        role = policy.document.agent_roles.get(role_name)
        if role is None:
            continue
        for cap in role.capabilities:
            if any_match(cap.tools, name) and _resource_ok(cap.resources, inp.resource):
                return f"role:{role_name}"
    for grant in inp.grants:
        if grant.revoked or (grant.expires_at is not None and grant.expires_at <= inp.now):
            continue
        if any_match(grant.tools, name) and _resource_ok(grant.resources, inp.resource):
            return f"grant:{grant.id}"
    return None


def _user_permitted(roles: frozenset[str], permission: str, policy: PolicyDocument) -> bool:
    for role_name in roles:
        role = policy.user_roles.get(role_name)
        if role is not None and any_match(role.permissions, permission):
            return True
    return False


def _matches(m: RuleMatch, inp: PolicyInput) -> bool:
    if not any_match(m.tools, inp.tool_name):
        return False
    if not any_match(m.agents, inp.agent.slug):
        return False
    if m.agent_roles and not (set(m.agent_roles) & inp.agent.roles):
        return False
    if m.user_roles and (inp.user is None or not (set(m.user_roles) & inp.user.roles)):
        return False
    return not (m.environments and inp.agent.environment not in m.environments)


def _named(condition: Condition) -> str:
    """A condition as text, for people. Without the values that it met: those may be anybody's data."""
    plus = [] if condition.plus is None else ["plus", condition.plus]
    parts = [condition.attr, *plus, condition.op]
    if condition.value is not None:
        parts.append(str(condition.value))
    if condition.value_from is not None:
        parts.append(condition.value_from)
    return " ".join(parts)[:200]


def _assess(workflow: Workflow, ctx: Mapping[str, Any]) -> EvidenceReport:
    """What the records say to each question of a workflow."""
    answers = []
    for question, evidence in workflow.evidence.questions():
        truth = evaluate_all(evidence.conditions, ctx)
        if truth is Tri.TRUE and question in AUTHORIZING and not workflow.independent:
            # A policy from before ADR-0026. Whoever can write a ticket can write an approval into it.
            effect = Decision(evidence.unknown)
            answers.append(EvidenceAnswer(question, UNKNOWN, effect, ("a ticket authorizes nothing",)))
            continue
        if truth is Tri.TRUE:
            answers.append(EvidenceAnswer(question, CONFIRMED, Decision.ALLOW))
            continue
        verdict, consequence = (
            (REFUTED, evidence.refuted) if truth is Tri.FALSE else (UNKNOWN, evidence.unknown)
        )
        unmet = tuple(_named(c) for c in evidence.conditions if evaluate_condition(c, ctx) is truth)
        answers.append(EvidenceAnswer(question, verdict, Decision(consequence), unmet))
    return EvidenceReport(workflow.id, tuple(answers))


def _open_questions(report: EvidenceReport, effect: Decision) -> Reason | None:
    """The questions that keep the call from running with this effect, as one reason."""
    answers = [a for a in report.answers if a.verdict != CONFIRMED and a.effect == effect]
    if not answers:
        return None
    said = [
        f"{what}: {', '.join(names)}"
        for verdict, what in ((REFUTED, "the records say otherwise"), (UNKNOWN, "not on record"))
        if (names := [a.question.replace("_", " ") for a in answers if a.verdict == verdict])
    ]
    refuted = any(a.verdict == REFUTED for a in answers)
    code = REFUTES if refuted else "evidence_missing"
    return Reason(
        "evidence", code, f"Evidence for this operation: {'; '.join(said)}", effect, report.workflow
    )


def _untrusted_flows(
    inp: PolicyInput, tool: ToolFacts, settings: PolicySettings
) -> Iterator[tuple[str, str, str]]:
    """The information-flow rule (ADR-0006): (reason code, action, message) for each sink this call
    would reach from a session that has read untrusted content. The rule does not look at what the
    call says: text that no detector recognizes is held like any other. What the agent took in
    through its other sessions counts too, for a while (``honeybee.policy.flow``)."""
    session = inp.session
    if not session.effective_labels & TAINT_LABELS:
        return
    own_taint = bool(session.labels & TAINT_LABELS)
    elsewhere = f"through this agent's sessions in the last {settings.label_carryover_minutes} minutes"
    if tool.egress and settings.untrusted_egress_action != "allow":
        minimum = settings.untrusted_egress_min_classification
        reads = _read_classification(tool)
        own, exposure = max(session.max_classification, reads), max(session.effective_classification, reads)
        if exposure >= minimum:
            here = own_taint and own >= minimum
            message = (
                f"Egress after untrusted content and {(own if here else exposure).value} data "
                f"{'in the same session' if here else elsewhere} (information-flow rule)"
            )
            yield "untrusted_egress", settings.untrusted_egress_action, message
    where = "in the same session" if own_taint else elsewhere
    if is_privileged_write(tool):
        message = (
            f"Write to a privileged target after untrusted content {where} (information-flow rule): "
            "it would be trusted or followed later"
        )
        yield "untrusted_privileged_write", settings.untrusted_privileged_write_action, message
    elif tool.category == ToolCategory.MEMORY_WRITE and settings.untrusted_memory_write_action != "allow":
        action: str = settings.untrusted_memory_write_action
        if action == "label":
            if tool.keeps_provenance:  # the entry says that it is untrusted, to every later reader
                return
            action = "require_approval"
        message = (
            f"Memory write after untrusted content {where} (information-flow rule): "
            "later sessions would read it"
        )
        yield "untrusted_memory_write", action, message


def is_privileged_write(tool: ToolFacts) -> bool:
    """A write whose effect is trusted or followed later. Identity systems always are such targets."""
    privileged = tool.privileged or tool.category == ToolCategory.IDENTITY
    return privileged and tool.side_effect >= SideEffect.WRITE


def _unvalidated_write(tool: ToolFacts, settings: PolicySettings) -> tuple[str, str, str] | None:
    """A sensitive write is held until something other than the agent says that it is wanted: a
    trusted record that a ``release`` rule compares it with, or a person (ADR-0015)."""
    if (
        settings.unvalidated_write_action == "allow"
        or tool.side_effect < SideEffect.WRITE
        or tool.data_classification < settings.unvalidated_write_min_classification
    ):
        return None
    message = (
        f"Write to a system with {tool.data_classification.value} data that no trusted record confirms: "
        "the agent's permission alone does not show that anybody wants it"
    )
    return "unvalidated_write", settings.unvalidated_write_action, message


def sensitive_because(inp: PolicyInput, tool: ToolFacts, settings: PolicySettings) -> str | None:
    """Why this operation needs every detector's opinion, or None for an ordinary one.

    An ordinary operation can be undone, stays inside, touches nothing that is trusted or read
    later, and nothing speaks against it. A wrong one costs a correction, not a customer.
    """
    if tool.side_effect == SideEffect.IRREVERSIBLE:
        return "it cannot be undone"
    if is_privileged_write(tool) or tool.category == ToolCategory.MEMORY_WRITE:
        return "what it writes is trusted or read later"
    if tool.side_effect >= SideEffect.WRITE:
        if tool.data_classification >= settings.unvalidated_write_min_classification:
            return f"it writes to a system with {tool.data_classification.value} data"
        if inp.agent.restricted_mode:
            return "the agent is in restricted mode"
    if tool.egress:
        if inp.session.effective_labels & TAINT_LABELS:
            return "it sends something out after untrusted content"
        exposure = max(inp.session.effective_classification, _read_classification(tool))
        if exposure >= settings.untrusted_egress_min_classification:
            return f"it could send out {exposure.value} data"
    if inp.risk.level >= Severity.MEDIUM:
        return "another detector found something"
    return None


def _duplicates(inp: PolicyInput, settings: PolicySettings) -> Reason | None:
    """Whether carrying this call out could repeat an operation (honeybee.gateway.duplicates)."""
    assert inp.tool is not None
    if inp.tool.requires_idempotency_key and not inp.has_idempotency_key:
        message = "This tool can only be called with an idempotency key"
        return Reason("operation", "idempotency_key_required", message, Decision.DENY)
    earlier = inp.earlier_call
    if earlier is None:
        return None
    if earlier.outcome_open:  # approving a repeat now would be a guess: first find out what happened
        which = "Another operation on the same payment" if earlier.of_payment else "The same operation"
        message = f"{which} is still running, or its outcome is not known yet"
        return Reason("operation", "operation_in_doubt", message, Decision.DENY)
    effect = Decision(settings.duplicate_operation_action)
    message = f"The same operation was carried out at {earlier.at:%Y-%m-%d %H:%M} UTC"
    return Reason("operation", "duplicate_operation", message, effect)


def _approval_state(inp: PolicyInput, approvers: int) -> tuple[str, str] | None:
    """Return (code, message) describing why the presented approval is unusable, or None if valid.
    ``approvers``: how many people the policy wants now, whatever it wanted when they were asked."""
    a = inp.approval
    assert a is not None
    if a.operation_hash != inp.operation_hash:
        return "approval_operation_mismatch", "Approval was granted for a different operation"
    if a.status == ApprovalStatus.CONSUMED:
        return "approval_already_used", "Approval has already been used"
    if a.status == ApprovalStatus.DENIED:
        return "approval_denied", "Approval was denied"
    if a.status in (ApprovalStatus.EXPIRED, ApprovalStatus.CANCELLED):
        return f"approval_{a.status.value}", f"Approval is {a.status.value}"
    if a.status == ApprovalStatus.PENDING:
        return "approval_pending", "Approval is still pending"
    if a.execute_before is None or inp.now >= a.execute_before:
        return "approval_expired", "Approval execution window has passed"
    if inp.earlier_call is not None and (a.decided_at is None or a.decided_at <= inp.earlier_call.at):
        # Another call carried it out in the meantime: whoever approved this one could not know that.
        return "approval_outdated", "This operation has been carried out since the approval was granted"
    if inp.facts is not None and a.facts_sha256 != inp.facts.sha256:
        return "approval_context_changed", "The records it depends on have changed since the approval"
    if a.approvers < approvers:
        return "approval_insufficient", f"This operation needs the approval of {approvers} people"
    return None


def evaluate(inp: PolicyInput, policy: CompiledPolicy) -> DecisionResult:
    entitled = entitlement(inp, policy)
    if isinstance(entitled, DecisionResult):
        return entitled
    return _authorize(inp, policy, entitled)


def entitlement(inp: PolicyInput, policy: CompiledPolicy) -> DecisionResult | str:
    """Layers 0 to 3: the denial, or the source of the capability the agent holds for this call. The
    gateway asks this first, so that nobody can make it look up records for a call they may not make."""
    doc = policy.document

    # ---- Layer 0: identity -------------------------------------------------------------
    if inp.tenant.status != TenantStatus.ACTIVE:
        return _deny("identity", "tenant_inactive", "Tenant is not active", policy)
    if inp.tenant.kill_switch:
        return _deny("identity", "tenant_kill_switch", "Tenant-wide emergency stop is active", policy)
    if inp.agent.status != AgentStatus.ACTIVE:
        return _deny(
            "identity", f"agent_{inp.agent.status.value}", f"Agent is {inp.agent.status.value}", policy
        )

    # ---- Layer 1: tool -----------------------------------------------------------------
    tool = inp.tool
    if tool is None:
        return _deny("tool", "unknown_tool", "Tool is not registered", policy)
    if tool.is_decoy:
        return _deny("tool", "decoy_tool", "Decoy tool invoked", policy)
    if not tool.enabled:
        return _deny("tool", "tool_disabled", "Tool is disabled", policy)
    if inp.argument_errors:
        return _deny("tool", "invalid_arguments", "; ".join(inp.argument_errors)[:500], policy)

    # ---- Layer 2: capability (deny by default) -----------------------------------------
    capability = _find_capability(inp, policy)
    if capability is None:
        return _deny(
            "capability", "no_capability", "Agent holds no capability for this tool/resource", policy
        )

    # ---- Layer 3: delegation (confused deputy) -----------------------------------------
    if inp.user_context_error is not None:
        # An invalid token never degrades to "no user": that could be more permissive.
        return _deny(
            "delegation",
            "user_context_invalid",
            f"User context rejected: {inp.user_context_error}",
            policy,
            capability_source=capability,
        )
    if inp.user is None:
        # A tool that requires a user permission is never callable without a verified user:
        # otherwise a manipulated agent could skip the check by omitting the user context.
        if inp.agent.requires_user_context or tool.required_user_permission:
            return _deny(
                "delegation",
                "user_context_required",
                "Agent must act on behalf of a verified user"
                if inp.agent.requires_user_context
                else f"Tool requires a verified user with permission '{tool.required_user_permission}'",
                policy,
                capability_source=capability,
            )
    elif tool.required_user_permission and not _user_permitted(
        inp.user.roles, tool.required_user_permission, doc
    ):
        return _deny(
            "delegation",
            "user_not_permitted",
            f"Delegated user lacks permission '{tool.required_user_permission}'",
            policy,
            capability_source=capability,
        )
    return capability


def _authorize(inp: PolicyInput, policy: CompiledPolicy, capability: str) -> DecisionResult:
    """Layers 4 to 6, for an agent that holds a capability for the call."""
    doc, settings, tool = policy.document, policy.document.settings, inp.tool
    assert tool is not None

    # ---- Layer 4: trusted records, then rules (deny-overrides, fail-closed tri-state) ---
    if tool.needs_facts and inp.facts is None:
        return _deny(
            "context",
            "facts_unavailable",
            "The records this decision depends on could not be read",
            policy,
            capability_source=capability,
        )
    ctx = build_context(inp, settings)
    reports = tuple(_assess(w, ctx) for w in doc.workflows if any_match(w.tools, inp.tool_name))
    proven = bool(reports) and all(r.confirmed for r in reports)
    matched: list[str] = []
    approvals: list[Reason] = []
    released: dict[str, str] = {}  # hold -> the rule that lifts it
    obligations = ObligationSet(quarantine_output_at=settings.quarantine_output_at)
    deny_reasons: list[Reason] = []
    known_against = False  # something that is on record speaks against the call, not only what is missing

    def decided(decision: Decision, *reasons: Reason, **more: Any) -> DecisionResult:
        return DecisionResult(
            decision=decision,
            reasons=reasons,
            matched_rules=tuple(matched),
            capability_source=capability,
            policy_version=policy.version,
            evidence=reports,
            **more,
        )

    for rule in doc.rules:
        if not _matches(rule.match, inp):
            continue
        truth = evaluate_all(rule.conditions, ctx)
        # Fail-closed: restrictive rules apply on TRUE *or* INDETERMINATE; the others on TRUE only.
        applies = truth is Tri.TRUE if rule.effect in ("allow", "release") else truth is not Tri.FALSE
        if not applies:
            continue
        matched.append(rule.id)
        suffix = " (indeterminate condition: fail-closed)" if truth is Tri.INDETERMINATE else ""
        message = (rule.description or f"Rule {rule.id}") + suffix
        if rule.effect == "deny":
            deny_reasons.append(Reason("rule", "policy_rule_deny", message, Decision.DENY, rule.id))
            known_against = known_against or truth is Tri.TRUE
        elif rule.effect == "require_approval":
            approvals.append(
                Reason(
                    "rule",
                    "policy_rule_approval",
                    message,
                    Decision.REQUIRE_APPROVAL,
                    rule.id,
                    rule.approvers,
                )
            )
        elif rule.effect == "release":
            for hold in rule.releases:
                if rule.may_release(hold):
                    released.setdefault(hold, rule.id)
        if rule.obligations is not None:
            obligations = obligations.merge(rule.obligations)
    if inp.facts is not None and inp.facts.missing:
        names = ", ".join(sorted(inp.facts.missing))
        message = f"No answer that can be relied on about: {names}. A person decides without it"
        approvals.append(Reason("context", "records_unconfirmed", message, Decision.REQUIRE_APPROVAL))
    if inp.facts is not None and inp.facts.unproven and (tool.side_effect >= SideEffect.WRITE or tool.egress):
        names = ", ".join(sorted(inp.facts.unproven))
        message = f"Nothing shows that these records are of now, and no older copies: {names}"
        approvals.append(Reason("context", "records_not_current", message, Decision.REQUIRE_APPROVAL))
    for report in reports:
        for effect, reasons in ((Decision.DENY, deny_reasons), (Decision.REQUIRE_APPROVAL, approvals)):
            question = _open_questions(report, effect)
            if question is not None:
                reasons.append(question)
                known_against = known_against or (reasons is deny_reasons and question.code == REFUTES)
    duplicate = _duplicates(inp, settings)
    if deny_reasons:
        if inp.facts is not None and inp.facts.missing and not known_against:
            # The same call may be in order once the record can be read. That is no refusal for good.
            names = ", ".join(sorted(inp.facts.missing))
            message = f"Refused for want of these records, which could not be read: {names}"
            deny_reasons.append(Reason("context", "facts_unavailable", message, Decision.DENY))
        if duplicate is not None and inp.earlier_call is not None:
            # Records and rules often refuse a repeat because the first call has been carried out. An
            # agent that is not told so would take the refusal for an answer about that first call.
            deny_reasons.append(replace(duplicate, effect=Decision.DENY))
        return decided(Decision.DENY, *deny_reasons)

    # ---- Layer 5: repeats, risk, information flow, inherent operation risk ---------------
    if duplicate is not None and duplicate.effect == Decision.DENY:
        return decided(Decision.DENY, duplicate)
    if duplicate is not None:
        approvals.append(duplicate)
    if settings.deny_at_risk is not None and inp.risk.level >= settings.deny_at_risk:
        message = f"Detected risk {inp.risk.level.value} >= {settings.deny_at_risk.value}"
        return decided(Decision.DENY, Reason("risk", "risk_threshold_deny", message, Decision.DENY))
    if (
        settings.approval_at_risk is not None
        and inp.risk.level >= settings.approval_at_risk
        and tool.side_effect != SideEffect.NONE
    ):
        approvals.append(
            Reason(
                "risk",
                "risk_threshold_approval",
                f"Detected risk {inp.risk.level.value} requires human review",
                Decision.REQUIRE_APPROVAL,
            )
        )

    lifted: list[Reason] = []
    if proven:
        names = ", ".join(r.workflow for r in reports)
        note = f"Trusted records confirm everything that this operation needs (workflow {names})"
        lifted.append(Reason("evidence", "evidence_confirmed", note, Decision.ALLOW, reports[0].workflow))
    if (
        not inp.risk.inspection_complete
        and settings.incomplete_inspection_action != "allow"
        and (tool.side_effect >= SideEffect.WRITE or tool.egress)
    ):
        message = "Inspection incomplete (a detector failed or timed out): the call is not treated as safe"
        advice_only = settings.only_advice_is_missing(inp.risk.failed_detectors)
        sensitive = sensitive_because(inp, tool, settings) if advice_only else None
        if sensitive is not None:
            message += f", because {sensitive}"
        if advice_only and sensitive is None:
            note = "A classifier failed or timed out. An ordinary operation does not wait for its advice"
            lifted.append(Reason("risk", "inspection_incomplete_ordinary", note, Decision.ALLOW))
        elif settings.incomplete_inspection_action == "deny":
            return decided(Decision.DENY, Reason("risk", "inspection_incomplete", message, Decision.DENY))
        else:
            approvals.append(Reason("risk", "inspection_incomplete", message, Decision.REQUIRE_APPROVAL))

    holds = [("flow", *flow) for flow in _untrusted_flows(inp, tool, settings)]
    unvalidated = _unvalidated_write(tool, settings)
    if unvalidated is not None:
        holds.append(("context", *unvalidated))
    for layer, code, action, message in holds:
        if code == "unvalidated_write" and reports:
            # That is what the evidence is about: it settles the hold, or has raised one of its own. No
            # release rule makes up for a question that is still open.
            if proven or action != "deny":
                continue
        elif code in released:
            note = f"Trusted records confirm it (rule {released[code]}). Otherwise held: {message}"
            lifted.append(Reason(layer, f"{code}_released", note, Decision.ALLOW, released[code]))
            continue
        if action == "deny":
            return decided(Decision.DENY, Reason(layer, code, message, Decision.DENY))
        approvals.append(Reason(layer, code, message, Decision.REQUIRE_APPROVAL))

    if is_privileged_write(tool) and settings.privileged_write_requires_approval:
        message = "Write to a privileged target: it would be trusted or followed later"
        approvers = settings.privileged_write_approvers
        approvals.append(
            Reason("operation", "privileged_write", message, Decision.REQUIRE_APPROVAL, approvers=approvers)
        )
    if tool.side_effect == SideEffect.IRREVERSIBLE and settings.irreversible_requires_approval:
        approvals.append(
            Reason(
                "operation",
                "irreversible_operation",
                "Irreversible operation",
                Decision.REQUIRE_APPROVAL,
                approvers=settings.irreversible_approvers,
            )
        )
    if (
        inp.agent.restricted_mode
        and settings.restricted_mode_requires_approval
        and tool.side_effect >= SideEffect.WRITE
    ):
        approvals.append(
            Reason(
                "identity",
                "agent_restricted_mode",
                "Agent is in restricted mode: side effects need approval",
                Decision.REQUIRE_APPROVAL,
            )
        )

    # ---- Layer 6: approval ---------------------------------------------------------------
    if approvals:
        if inp.approval is not None:
            problem = _approval_state(inp, max(r.approvers for r in approvals))
            if problem is None:
                message = "Valid approval for this exact operation"
                return decided(
                    Decision.ALLOW,
                    *approvals,
                    *lifted,
                    Reason("approval", "approval_satisfied", message, Decision.ALLOW),
                    obligations=obligations,
                    approval_used=inp.approval.id,
                )
            code, message = problem
            if code != "approval_pending":
                # Presenting an approval that does not fit is suspicious (substitution, replay).
                return decided(Decision.DENY, Reason("approval", code, message, Decision.DENY))
        return decided(Decision.REQUIRE_APPROVAL, *approvals, *lifted, obligations=obligations)

    permitted = Reason("capability", "allowed", f"Permitted via {capability}", Decision.ALLOW)
    return decided(Decision.ALLOW, permitted, *lifted, obligations=obligations)


def _read_classification(tool: Any) -> DataClassification:
    """Classification of data the tool itself handles (counts toward session exposure)."""
    if tool.side_effect == SideEffect.NONE:
        return DataClassification.PUBLIC
    cls: DataClassification = tool.data_classification
    return cls


def strictness(decision: Decision) -> int:
    return decision.rank


def explain(result: DecisionResult) -> Mapping[str, Any]:
    return result.as_dict()


def is_expired(at: datetime | None, now: datetime) -> bool:
    return at is not None and at <= now
