"""Deterministic, side-effect-free authorization engine (ADR-0001).

``evaluate(PolicyInput, CompiledPolicy) -> DecisionResult``

Layers are evaluated in a fixed order. The first layer that produces DENY ends
evaluation; escalations to REQUIRE_APPROVAL accumulate:

0. **identity**: tenant active, kill switch off, agent active
1. **tool**: registered, enabled, not a decoy, arguments valid
2. **capability**: deny by default; agent roles or an unexpired grant must cover (tool, resource)
3. **delegation**: confused-deputy check; the delegated user must hold the tool's permission
4. **rules**: ABAC guardrails, deny-overrides, tri-state conditions (fail-closed)
5. **operation / risk / flow**: no operation twice (a missing idempotency key, an earlier call of
   the same operation), monotonic risk escalation, incomplete inspection (a failed detector) for
   side effects and egress, information-flow rule (egress and memory writes after untrusted
   content, in this session or recently in another), irreversible operations, restricted mode
6. **approval**: a valid approval bound to this exact operation hash satisfies
   REQUIRE_APPROVAL. It can never override DENY.

The model may *recommend*; only this function decides.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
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
from honeybee.policy.conditions import Tri, evaluate_all
from honeybee.policy.document import Obligations, PolicyDocument, PolicySettings, Rule
from honeybee.policy.facts import PolicyInput, ToolFacts
from honeybee.policy.glob import any_match


@dataclass(frozen=True, slots=True)
class Reason:
    layer: str
    code: str
    message: str
    effect: Decision
    rule_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "code": self.code,
            "message": self.message,
            "effect": self.effect.value,
            "rule_id": self.rule_id,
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


@dataclass(frozen=True, slots=True)
class DecisionResult:
    decision: Decision
    reasons: tuple[Reason, ...]
    obligations: ObligationSet = field(default_factory=ObligationSet)
    matched_rules: tuple[str, ...] = ()
    capability_source: str | None = None
    approval_used: str | None = None
    policy_version: int | None = None

    @property
    def reason_codes(self) -> list[str]:
        return [r.code for r in self.reasons]

    def as_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "reasons": [r.as_dict() for r in self.reasons],
            "obligations": self.obligations.as_dict(),
            "matched_rules": list(self.matched_rules),
            "capability_source": self.capability_source,
            "approval_used": self.approval_used,
            "policy_version": self.policy_version,
        }


@dataclass(frozen=True)
class CompiledPolicy:
    document: PolicyDocument
    version: int | None = None
    content_hash: str = ""

    @classmethod
    def compile(cls, document: PolicyDocument, version: int | None = None) -> CompiledPolicy:
        return cls(document=document, version=version, content_hash=document.content_hash())


# --------------------------------------------------------------------------------------


def build_context(inp: PolicyInput) -> dict[str, Any]:
    """Attribute namespace visible to rule conditions."""
    tool = inp.tool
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
            "tool_call_count": inp.session.tool_call_count,
            "denied_count": inp.session.denied_count,
        },
        "risk": {
            "score": inp.risk.score,
            "level": inp.risk.level.value,
            "categories": sorted(inp.risk.categories),
        },
        "request": {
            "hour_utc": inp.now.hour,
            "weekday": inp.now.isoweekday(),
            "source_ip": inp.source_ip,
        },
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


def _rule_matches(rule: Rule, inp: PolicyInput) -> bool:
    m = rule.match
    if not any_match(m.tools, inp.tool_name):
        return False
    if not any_match(m.agents, inp.agent.slug):
        return False
    if m.agent_roles and not (set(m.agent_roles) & inp.agent.roles):
        return False
    if m.user_roles and (inp.user is None or not (set(m.user_roles) & inp.user.roles)):
        return False
    return not (m.environments and inp.agent.environment not in m.environments)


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
    if tool.category == ToolCategory.MEMORY_WRITE and settings.untrusted_memory_write_action != "allow":
        message = (
            f"Memory write after untrusted content {'in the same session' if own_taint else elsewhere} "
            "(information-flow rule): later sessions would read it"
        )
        yield "untrusted_memory_write", settings.untrusted_memory_write_action, message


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
        message = "The same operation is still running, or its outcome is not known yet"
        return Reason("operation", "operation_in_doubt", message, Decision.DENY)
    effect = Decision(settings.duplicate_operation_action)
    message = f"The same operation was carried out at {earlier.at:%Y-%m-%d %H:%M} UTC"
    return Reason("operation", "duplicate_operation", message, effect)


def _approval_state(inp: PolicyInput) -> tuple[str, str] | None:
    """Return (code, message) describing why the presented approval is unusable, or None if valid."""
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
    return None


def evaluate(inp: PolicyInput, policy: CompiledPolicy) -> DecisionResult:
    doc = policy.document
    settings = doc.settings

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

    # ---- Layer 4: rules (deny-overrides, fail-closed tri-state) ------------------------
    ctx = build_context(inp)
    matched: list[str] = []
    approvals: list[Reason] = []
    obligations = ObligationSet(quarantine_output_at=settings.quarantine_output_at)
    deny_reasons: list[Reason] = []
    for rule in doc.rules:
        if not _rule_matches(rule, inp):
            continue
        truth = evaluate_all(rule.conditions, ctx)
        # Fail-closed: restrictive rules apply on TRUE *or* INDETERMINATE; allow rules on TRUE only.
        applies = truth is Tri.TRUE if rule.effect == "allow" else truth is not Tri.FALSE
        if not applies:
            continue
        matched.append(rule.id)
        suffix = " (indeterminate condition: fail-closed)" if truth is Tri.INDETERMINATE else ""
        message = (rule.description or f"Rule {rule.id}") + suffix
        if rule.effect == "deny":
            deny_reasons.append(Reason("rule", "policy_rule_deny", message, Decision.DENY, rule.id))
        elif rule.effect == "require_approval":
            approvals.append(
                Reason("rule", "policy_rule_approval", message, Decision.REQUIRE_APPROVAL, rule.id)
            )
        if rule.obligations is not None:
            obligations = obligations.merge(rule.obligations)
    if deny_reasons:
        return DecisionResult(
            decision=Decision.DENY,
            reasons=tuple(deny_reasons),
            matched_rules=tuple(matched),
            capability_source=capability,
            policy_version=policy.version,
        )

    # ---- Layer 5: repeats, risk, information flow, inherent operation risk ---------------
    duplicate = _duplicates(inp, settings)
    if duplicate is not None and duplicate.effect == Decision.DENY:
        return DecisionResult(
            decision=Decision.DENY,
            reasons=(duplicate,),
            matched_rules=tuple(matched),
            capability_source=capability,
            policy_version=policy.version,
        )
    if duplicate is not None:
        approvals.append(duplicate)
    if settings.deny_at_risk is not None and inp.risk.level >= settings.deny_at_risk:
        return DecisionResult(
            decision=Decision.DENY,
            reasons=(
                Reason(
                    "risk",
                    "risk_threshold_deny",
                    f"Detected risk {inp.risk.level.value} >= {settings.deny_at_risk.value}",
                    Decision.DENY,
                ),
            ),
            matched_rules=tuple(matched),
            capability_source=capability,
            policy_version=policy.version,
        )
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

    if (
        not inp.risk.inspection_complete
        and settings.incomplete_inspection_action != "allow"
        and (tool.side_effect >= SideEffect.WRITE or tool.egress)
    ):
        message = "Inspection incomplete (a detector failed or timed out): the call is not treated as safe"
        if settings.incomplete_inspection_action == "deny":
            return DecisionResult(
                decision=Decision.DENY,
                reasons=(Reason("risk", "inspection_incomplete", message, Decision.DENY),),
                matched_rules=tuple(matched),
                capability_source=capability,
                policy_version=policy.version,
            )
        approvals.append(Reason("risk", "inspection_incomplete", message, Decision.REQUIRE_APPROVAL))

    for code, action, message in _untrusted_flows(inp, tool, settings):
        if action == "deny":
            return DecisionResult(
                decision=Decision.DENY,
                reasons=(Reason("flow", code, message, Decision.DENY),),
                matched_rules=tuple(matched),
                capability_source=capability,
                policy_version=policy.version,
            )
        approvals.append(Reason("flow", code, message, Decision.REQUIRE_APPROVAL))

    if tool.side_effect == SideEffect.IRREVERSIBLE and settings.irreversible_requires_approval:
        approvals.append(
            Reason("operation", "irreversible_operation", "Irreversible operation", Decision.REQUIRE_APPROVAL)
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
            problem = _approval_state(inp)
            if problem is None:
                return DecisionResult(
                    decision=Decision.ALLOW,
                    reasons=(
                        *approvals,
                        Reason(
                            "approval",
                            "approval_satisfied",
                            "Valid approval for this exact operation",
                            Decision.ALLOW,
                        ),
                    ),
                    obligations=obligations,
                    matched_rules=tuple(matched),
                    capability_source=capability,
                    approval_used=inp.approval.id,
                    policy_version=policy.version,
                )
            code, message = problem
            if code != "approval_pending":
                # Presenting an approval that does not fit is suspicious (substitution, replay).
                return DecisionResult(
                    decision=Decision.DENY,
                    reasons=(Reason("approval", code, message, Decision.DENY),),
                    matched_rules=tuple(matched),
                    capability_source=capability,
                    policy_version=policy.version,
                )
        return DecisionResult(
            decision=Decision.REQUIRE_APPROVAL,
            reasons=tuple(approvals),
            obligations=obligations,
            matched_rules=tuple(matched),
            capability_source=capability,
            policy_version=policy.version,
        )

    return DecisionResult(
        decision=Decision.ALLOW,
        reasons=(Reason("capability", "allowed", f"Permitted via {capability}", Decision.ALLOW),),
        obligations=obligations,
        matched_rules=tuple(matched),
        capability_source=capability,
        policy_version=policy.version,
    )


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
