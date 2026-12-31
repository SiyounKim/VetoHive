"""The tool-call pipeline: every agent action on a protected resource passes through here.

Phases (each database phase is a short tenant-scoped transaction):

A. **Load** (read-only): tenant, agent, tool definition, session labels - inputs for detection.
B. **Inspect** (no transaction): canonicalize and validate arguments, verify the user-context
   token, run detectors (including the optional, slower LLM classifier). At the same time, for a
   call that the agent may make at all, ask the customer's records what they say about it, if the
   tool names them (:mod:`honeybee.gateway.trusted`).
C. **Decide** (write): reload state with row locks (session, approval) so the decision uses
   current facts, add behavioural signals, evaluate the deterministic policy, then persist the
   decision, events, approval request, usage and an audit entry atomically.
C2. **Confirm** (no transaction, then a short write): only for a call that is let through, can change
   something, and rests on records. They are asked for a second time, and the policy decides a second
   time, with the agent, its grants and the time of now (:meth:`GatewayService._confirm`, ADR-0027).
   When anything is different, nothing is sent, and the agent may call again.
D. **Execute** (no transaction): only for ALLOW in ``execute`` mode. The gateway calls the
   resource with credentials the agent never sees, and with a receipt that binds the decision to
   the request (:mod:`honeybee.security.receipts`). A write to a memory store carries the label that
   says where its content came from (:mod:`honeybee.gateway.provenance`).
D2. **Settle** (write): record the outcome (executed, rejected, failed or unknown, as defined in
   :mod:`honeybee.gateway.outcomes`) and audit it, before any post-processing can fail (RR-25). A
   401 or 403 from the resource raises an event (RR-24), and so does an unknown outcome. A call
   that never gets here is found and marked ``unknown`` later.
E. **Record** (write): check the labels of what a memory store returned, scan and sanitize the
   output, update session labels, raise events.

Failure handling is fail-closed: an exception before the decision is committed yields no
execution; detector failures are recorded and never treated as "safe"; a decision that depends on
records which cannot be read is a denial. After the resource
answered, a failure to inspect its answer withholds the answer, and the agent is still told
what happened, never HTTP 500 for a call that ran. No operation is sent twice: an idempotency key
makes a retry safe (:mod:`honeybee.gateway.idempotency`), and the gateway recognizes a repeated
operation without one (:mod:`honeybee.gateway.duplicates`).
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from functools import partial
from secrets import token_urlsafe
from typing import Any, NamedTuple

from opentelemetry.trace import Span
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.canonical import CanonicalizationError, arguments_sha256, canonicalize, operation_hash
from honeybee.db.models import Agent, AgentSession, Approval, Tenant, Tool, ToolCall
from honeybee.db.session import DatabaseUnavailableError
from honeybee.detection.base import DetectionContext, RiskAssessment, Surface
from honeybee.detection.dlp import SECRET_TYPES, redact_text, redact_value
from honeybee.detection.memory import manipulation_signals
from honeybee.detection.taxonomy import DECEPTION_CATEGORIES
from honeybee.domain import (
    TAINT_LABELS,
    AgentStatus,
    ApprovalStatus,
    DataClassification,
    Decision,
    ExecutionMode,
    Severity,
    SideEffect,
    TenantStatus,
    ToolCategory,
)
from honeybee.events import (
    EventContext,
    event_from_denial,
    events_from_findings,
    inspection_incomplete,
    make_event,
    record_unverified,
    store,
)
from honeybee.gateway import duplicates, idempotency, provenance, trusted
from honeybee.gateway.connectors import (
    Answer,
    ConnectorError,
    ExecutionContext,
    gets_receipt,
    unsendable_arguments,
)
from honeybee.gateway.credentials import secret_resolver
from honeybee.gateway.idempotency import BoundCall
from honeybee.gateway.links import contact_points
from honeybee.gateway.lookups import NONCE_BYTES, Lookup, ask_all, one_name, proofs, trusted_facts
from honeybee.gateway.outcomes import (
    NOT_CONFIRMED,
    NOT_RECORDED,
    SEND_WITHIN,
    give_back,
    resolve_events,
    schedule_lookup,
    unknown_outcome,
)
from honeybee.gateway.output import output_digest, process_output, scan_output
from honeybee.gateway.state import (
    DEFAULT_SESSION,
    active_grants,
    approval_facts,
    behavior_snapshot,
    effective_status,
    find_reusable_approval,
    load_agent,
    lock_session,
    meter_usage,
    pending_count,
    session_by_id,
    session_facts,
    take_in,
)
from honeybee.gateway.toolschema import render_resource, validate_arguments
from honeybee.jsonutil import bounded, scrub
from honeybee.metrics import label
from honeybee.policy import snapshot
from honeybee.policy.engine import DecisionResult, entitlement, evaluate
from honeybee.policy.facts import (
    AgentFacts,
    ApprovalFacts,
    GrantFacts,
    PolicyInput,
    TenantFacts,
    ToolFacts,
    TrustedFacts,
    UserFacts,
)
from honeybee.policy.flow import Exposure, carried_over
from honeybee.records import HELD_BACK, SourceConfigError, parse_sources
from honeybee.security.crypto import DecryptionError
from honeybee.security.delegation import DelegationError, verify_user_context_token
from honeybee.security.receipts import Authorization, RequestBinding
from honeybee.services import Services
from honeybee.telemetry import mark_error, phase, span

log = logging.getLogger("honeybee.gateway")

INJECTION_CATEGORIES = frozenset(
    {
        "prompt_injection_direct",
        "prompt_injection_indirect",
        "jailbreak",
        "prompt_obfuscation",
        "tool_poisoning",
        "memory_poisoning",
        "context_poisoning",
        "response_rendering_exfiltration",
    }
)


# What an agent is told when it calls a decoy: the same as for any tool outside its role, so a
# compromised agent cannot tell bait from a real but forbidden tool.
_DECOY_DISGUISE = {"code": "no_capability", "message": "Agent holds no capability for this tool/resource"}


def _agent_reason(code: str, message: str) -> dict[str, str]:
    return dict(_DECOY_DISGUISE) if code == "decoy_tool" else {"code": code, "message": message}


@dataclass(slots=True)
class ToolCallInput:
    tool: str
    arguments: Any
    session_id: str | None = None
    user_context: str | None = None
    approval_id: uuid.UUID | None = None
    justification: str | None = None
    idempotency_key: str | None = None  # checked by the API layer (idempotency.parse_key)


@dataclass(slots=True)
class GatewayResult:
    http_status: int
    body: dict[str, Any]
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _Question:
    """The customer's records to ask about a call before it is decided (honeybee.gateway.trusted)."""

    config: dict[str, Any]
    resource: str | None
    # Whoever performs the operation compares the record with its own (honeybee.gateway.connectors).
    compared: bool


@dataclass(slots=True)
class _Loaded:
    arg_errors: list[str]
    tool_hash: str | None
    tool_facts: ToolFacts | None
    allowed_domains: frozenset[str]
    labels: frozenset[str]
    user: UserFacts | None
    user_error: str | None
    session_external_id: str
    session_signed: bool  # named by the user token's ``sid``, not by the agent
    bound: BoundCall | None = None  # the call this request's idempotency key is bound to
    question: _Question | None = None
    reads_contacts: bool = False  # some rule asks where the arguments lead their reader
    vouched: frozenset[str] = frozenset()  # the arguments that name the trusted record


@dataclass(frozen=True, slots=True)
class _Inspected:
    """What phase B found out about a call."""

    risk: RiskAssessment
    det_ctx: DetectionContext
    facts: TrustedFacts | None  # None: the tool names no records, or they could not be read
    lookups: tuple[Lookup, ...]  # what came of asking each source, for a tool with several
    contact_points: frozenset[str] | None  # None: no rule asks


@dataclass(frozen=True, slots=True)
class _Settled:
    """What phase D2 recorded: the call's outcome and what the resource answered."""

    status: str  # executed | rejected | failed | unknown (see honeybee.gateway.outcomes)
    error_code: str | None
    upstream_status: int | None
    output_sha256: str | None
    at: datetime  # when the gateway learned it


@dataclass(frozen=True, slots=True)
class _Basis:
    """What the decision about a call rests on that has to be confirmed before anything is sent."""

    inp: PolicyInput
    question: _Question
    lookups: tuple[Lookup, ...]


# A confirmed call leaves within this time after the last answer that could confirm it, or not at all. The
# longest time limit of a record comes on top, so with three seconds, none that it rests on was asked for
# more than five seconds ago.
LEAVES_WITHIN_SECONDS = 2.0
RECORDS_CHANGED = "records_changed"  # error code: not sent, the records say something else than a moment ago
OUTDATED = "decision_outdated"  # error code: not sent, the policy would not let the call through any more

# An outcome recorded later than this after the answer: the audit entry then names both times.
KEPT_BACK = timedelta(seconds=5)
# The gateway starts no further attempt to record an outcome after this, while the agent waits for its
# answer: one attempt at a database that has gone silent takes some twenty seconds.
SETTLE_WITHIN_SECONDS = 5.0


def _operation_hash(
    tenant_id: uuid.UUID, agent_id: uuid.UUID, user: UserFacts | None, tool_name: str,
    tool_hash: str | None, args: dict[str, Any],
) -> str:  # fmt: skip
    return operation_hash(
        tenant_id=str(tenant_id),
        agent_id=str(agent_id),
        user_subject=user.subject if user else None,
        tool_name=tool_name,
        tool_definition_hash=tool_hash or "",
        canonical_args=args,
    )


def _may_replay(tenant: Tenant, agent: Agent) -> bool:
    """Whether a retry may be answered from its idempotency key. Not while the agent or its tenant
    is stopped: the call then goes through the policy as a new one and is denied, so a stopped
    agent learns nothing it would not learn from a denial."""
    return (
        tenant.status == TenantStatus.ACTIVE.value
        and not tenant.kill_switch
        and agent.status == AgentStatus.ACTIVE.value
    )


def tool_facts(tool: Tool) -> ToolFacts:
    labelled = bool(tool.memory) and tool.execution_mode == ExecutionMode.EXECUTE.value
    return ToolFacts(
        name=tool.name,
        side_effect=SideEffect(tool.side_effect),
        data_classification=DataClassification(tool.data_classification),
        egress=tool.egress,
        # Without the gateway's labels nobody can say who wrote what a memory store returns.
        ingests_untrusted=tool.ingests_untrusted
        or (tool.category == ToolCategory.MEMORY_READ and not labelled),
        category=tool.category,
        required_user_permission=tool.required_user_permission,
        enabled=tool.enabled,
        is_decoy=tool.is_decoy,
        definition_hash=tool.definition_hash,
        requires_idempotency_key=tool.requires_idempotency_key,
        needs_facts=bool(tool.facts),
        privileged=tool.privileged,
        keeps_provenance=tool.category == ToolCategory.MEMORY_WRITE and labelled,
    )


def argument_errors(tool: Tool, args: dict[str, Any]) -> list[str]:
    """What is wrong with a call's arguments, without their values: by the tool's schema, and for the
    request they go into, which has to carry all of them. A call with such arguments is denied, so it uses
    up no approval, and nobody approves a call that would leave without one of its arguments."""
    errors = validate_arguments(tool.input_schema, args)
    if not errors:
        problems = dict.fromkeys(
            trusted.unusable_arguments(tool.facts or {}, args), "cannot be used in a URL"
        )
        if tool.execution_mode == ExecutionMode.EXECUTE.value:  # otherwise the agent's runtime performs it
            problems |= unsendable_arguments(tool.connector or {}, args)
        errors = [f"$.{name}: {problem}" for name, problem in sorted(problems.items())]
    return [redact_text(error, SECRET_TYPES)[0] for error in errors]  # names can be anything, too


def _who(tenant: Tenant, agent: Agent, tool: Tool | None) -> dict[str, Any]:
    return {
        "tenant": TenantFacts(
            id=str(tenant.id), status=TenantStatus(tenant.status), kill_switch=tenant.kill_switch
        ),
        "agent": AgentFacts(
            id=str(agent.id),
            slug=agent.slug,
            status=AgentStatus(agent.status),
            roles=frozenset(agent.roles or []),
            environment=agent.environment,
            restricted_mode=agent.restricted_mode,
            requires_user_context=agent.requires_user_context,
            labels=agent.labels or {},
        ),
        "tool": tool_facts(tool) if tool else None,
    }


def policy_input(
    tenant: Tenant,
    agent: Agent,
    tool: Tool | None,
    tool_name: str,
    args: dict[str, Any],
    *,
    op_hash: str,
    now: datetime,
    resource: str | None,
    errors: Sequence[str],
    user: UserFacts | None,
    user_error: str | None,
    grants: tuple[GrantFacts, ...],
    **seen: Any,
) -> PolicyInput:
    """The facts about who calls what. ``seen``: the rest of :class:`PolicyInput`, as far as known."""
    return PolicyInput(
        **_who(tenant, agent, tool),
        tool_name=tool_name,
        args=args,
        operation_hash=op_hash,
        now=now,
        resource=resource,
        argument_errors=tuple(errors),
        user=user,
        user_context_error=user_error,
        grants=grants,
        **seen,
    )


def _changed(before: TrustedFacts, now: TrustedFacts) -> list[str]:
    """Which records say something else than before, by their names. No values: this goes into logs."""
    names = sorted(before.values.keys() | now.values.keys() | before.missing | now.missing)
    return [n for n in names if before.values.get(n) != now.values.get(n)] or ["the record"]


def _read_classification(tool: Tool) -> DataClassification:
    if tool.side_effect == SideEffect.NONE.value:
        return DataClassification.PUBLIC
    return DataClassification(tool.data_classification)


def _injection_seen(risk: RiskAssessment) -> bool:
    return any(
        f.category in INJECTION_CATEGORIES and f.effective_severity >= Severity.MEDIUM for f in risk.findings
    )


def _exposure_from_findings(risk: RiskAssessment) -> DataClassification | None:
    cats = {f.category for f in risk.findings if f.severity > Severity.INFO}
    if "credential_exposure" in cats:
        return DataClassification.RESTRICTED
    if "sensitive_data_exposure" in cats:
        return DataClassification.CONFIDENTIAL
    return None


class PrincipalGoneError(Exception):
    """The authenticated agent or tenant disappeared while the request was in flight."""


class GatewayService:
    # Before each further attempt to record an outcome: a database that restarts or fails over
    # takes new connections again within seconds.
    settle_retry_seconds: tuple[float, ...] = (0.0, 0.5, 2.0)

    def __init__(self, services: Services):
        self.s = services
        self._rate_event_seen: dict[str, float] = {}

    # ------------------------------------------------------------------ public entry point
    async def call_tool(
        self, principal: Any, call: ToolCallInput, *, source_ip: str | None, request_id: str
    ) -> GatewayResult:
        # Span attributes are identifiers and decisions only (honeybee.telemetry): never the
        # arguments, the output, the user's identity or a tool name the agent made up.
        attributes = {
            "honeybee.request_id": request_id,
            "honeybee.tenant.id": str(principal.tenant_id),
            "honeybee.agent.id": str(principal.agent_id),
        }
        with span(self.s.tracer, "gateway.tool_call", attributes) as current:
            result = await self._call_tool(principal, call, source_ip, current)
            current.set_attribute("honeybee.gateway.status", result.http_status)
            final = result.body.get("status")  # executed, rejected or failed, once the resource answered
            if isinstance(final, str):
                current.set_attribute("honeybee.tool_call.status", label(final))
            return result

    async def _call_tool(
        self, principal: Any, call: ToolCallInput, source_ip: str | None, current: Span
    ) -> GatewayResult:
        s = self.s
        started = time.perf_counter()
        with phase(s.tracer, s.metrics, "tool_call", "rate_limit"):
            limited = await self.rate_limit(principal)
        if limited is not None:
            current.set_attribute("honeybee.decision", "rate_limited")
            return limited

        tool_call_id = uuid.uuid4()
        current.set_attribute("honeybee.tool_call.id", str(tool_call_id))
        with phase(s.tracer, s.metrics, "tool_call", "load"):  # phase A
            arg_errors: list[str] = []
            try:
                args = canonicalize(call.arguments)
            except CanonicalizationError as exc:
                args, arg_errors = {}, [f"arguments rejected: {exc.code}"]
            if not isinstance(args, dict):
                args, arg_errors = {}, ["$: arguments must be an object"]
            loaded = await self._load(principal, call, None if arg_errors else args)
            if loaded.arg_errors:
                arg_errors = loaded.arg_errors
        if loaded.tool_facts is not None:  # registered tools only: an unknown name is agent text
            current.set_attribute("honeybee.tool.name", loaded.tool_facts.name)
            current.set_attribute("honeybee.tool.side_effect", loaded.tool_facts.side_effect.value)
        if loaded.bound is not None:  # a retry: nothing is inspected, decided or sent again
            op_hash = _operation_hash(
                principal.tenant_id, principal.agent_id, loaded.user, call.tool, loaded.tool_hash, args
            )
            return self._replayed(current, loaded.bound, op_hash, started)

        with phase(s.tracer, s.metrics, "tool_call", "inspect") as inspect_span:  # phase B
            det_ctx = DetectionContext(
                surface=Surface.TOOL_ARGS,
                tool=loaded.tool_facts,
                session_labels=loaded.labels,
                agent_id=str(principal.agent_id),
                tenant_id=str(principal.tenant_id),
                allowed_domains=loaded.allowed_domains,
            )
            asked = None
            if loaded.question is not None:  # at the same time: the records may take as long as a model
                asked = asyncio.create_task(
                    self._ask_records(principal, loaded.question, loaded.tool_facts, loaded.user, args,
                                      tool_call_id)
                )  # fmt: skip
            try:
                risk = await s.detection.scan_full_async(args, det_ctx)
                facts, lookups = await asked if asked is not None else (None, ())
            finally:
                if asked is not None:
                    asked.cancel()  # without effect once it has answered
            s.metrics.count_detector_failures(risk.failed_detectors)
            inspect_span.set_attribute("honeybee.detector_errors", len(risk.detector_errors))
            points = None
            if loaded.reads_contacts:
                record = facts.values if facts is not None else None
                points = contact_points(args, vouched=loaded.vouched, record=record)
            inspected = _Inspected(risk, det_ctx, facts, lookups, points)

        with phase(s.tracer, s.metrics, "tool_call", "decide"):  # phase C
            try:
                decided = await self._decide(
                    principal, call, args, arg_errors, loaded, inspected, tool_call_id, source_ip, started
                )
            except DatabaseUnavailableError as exc:
                if exc.unconfirmed:  # the decision may be on record, but nothing has been sent
                    s.open_calls.record_later(
                        tool_call_id, partial(s.open_calls.settle_unsent, principal.tenant_id, tool_call_id)
                    )
                raise
        if isinstance(decided, tuple):  # the key was bound while this call was inspected
            bound, op_hash = decided
            return self._replayed(current, bound, op_hash, started)
        self._observe_decision(current, decided)
        if decided.response is not None:
            s.metrics.gateway_latency.observe(time.perf_counter() - started)
            return decided.response

        answer: Answer | None = None
        error: ConnectorError | None = None
        upstream = 0.0
        if decided.basis is not None:
            with phase(s.tracer, s.metrics, "tool_call", "confirm") as confirm_span:  # phase C2
                try:
                    await self._confirm(principal, decided, decided.basis, tool_call_id)
                except ConnectorError as exc:
                    error = exc
                    mark_error(confirm_span, label(error.code))
                except DatabaseUnavailableError:  # nothing has been sent, and nothing will be
                    s.open_calls.record_later(
                        tool_call_id, partial(s.open_calls.settle_unsent, principal.tenant_id, tool_call_id)
                    )
                    raise
                except Exception as exc:  # what is not confirmed is not sent
                    log.exception("confirming tool call %s failed", tool_call_id)
                    error = ConnectorError(NOT_CONFIRMED, type(exc).__name__)
                    mark_error(confirm_span, label(error.code))
        overhead = time.perf_counter() - started
        if error is None and decided.status == "authorized":  # the agent's own runtime performs it
            s.metrics.gateway_latency.observe(overhead)
            return self._authorized(principal, decided, tool_call_id)
        if error is None:
            with phase(s.tracer, s.metrics, "tool_call", "execute") as execute_span:  # phase D
                upstream_start = time.perf_counter()
                try:
                    answer = await self._execute(principal, decided, tool_call_id)
                except ConnectorError as exc:
                    error = exc
                except Exception as exc:  # unexpected: the call still gets an outcome, the careful one
                    log.exception("executing tool call %s failed", tool_call_id)
                    error = ConnectorError("connector_error", type(exc).__name__, sent=True)
                if error is not None:
                    mark_error(execute_span, f"connector.{label(error.code)}")
                upstream = time.perf_counter() - upstream_start
            s.metrics.upstream_latency.observe(upstream)
        assert decided.tool is not None
        changes = duplicates.can_change_something(decided.tool.side_effect)
        settled = _outcome(answer, error, changes, s.clock.now())
        s.metrics.tool_call_outcomes.labels(settled.status).inc()
        with phase(s.tracer, s.metrics, "tool_call", "settle") as settle_span:  # D2, before post-processing
            settle_start = time.perf_counter()
            try:
                await self._settle(
                    principal, decided, tool_call_id, settled, answer, error, upstream, overhead
                )
            except Exception:
                # The call stays ``executing``, so nothing repeats it, until this process can record what
                # it saw. That goes to the log as well: should the process stop before, an operator needs
                # it. The agent learns the status, without the answer.
                log.exception(
                    "the outcome of tool call %s could not be recorded: %s, HTTP status %s, error %s",
                    tool_call_id, settled.status, settled.upstream_status, settled.error_code,
                )  # fmt: skip
                s.open_calls.record_later(
                    tool_call_id,
                    partial(
                        self._record_outcome,
                        principal,
                        replace(decided, args={}, memory={}, basis=None),
                        tool_call_id,
                        settled,
                        replace(answer, payload=None) if answer is not None else None,
                        error,
                        upstream,
                        overhead,
                    ),
                )
                mark_error(settle_span, "outcome_not_recorded")
                s.metrics.gateway_latency.observe(overhead + time.perf_counter() - settle_start)
                if answer is not None:
                    s.metrics.output_withheld.labels("not_recorded").inc()
                    settled = replace(settled, error_code=NOT_RECORDED)
                return self._unanswered(tool_call_id, settled, error)
            overhead += time.perf_counter() - settle_start
        if answer is None or answer.refused_authorization or answer.unreadable:  # nothing to read
            s.metrics.gateway_latency.observe(overhead)
            return self._unanswered(tool_call_id, settled, error)
        with phase(s.tracer, s.metrics, "tool_call", "record") as record_span:  # phase E
            record_start = time.perf_counter()
            try:
                result = await self._record(
                    principal, decided, tool_call_id, answer, settled, overhead, record_start
                )
            except Exception as exc:  # the call ran: say so, and withhold what was not inspected
                log.exception("inspecting the answer to tool call %s failed: answer withheld", tool_call_id)
                mark_error(record_span, f"output.{label(type(exc).__name__)}")
                result = await self._withhold(principal, decided, tool_call_id, settled, exc)
        s.metrics.gateway_latency.observe(overhead + time.perf_counter() - record_start)
        return result

    def _replayed(self, current: Span, bound: BoundCall, op_hash: str, started: float) -> GatewayResult:
        current.set_attribute("honeybee.tool_call.id", str(bound.id))
        current.set_attribute("honeybee.idempotency.replayed", True)
        self.s.metrics.gateway_latency.observe(time.perf_counter() - started)
        return self._replay(bound, op_hash)

    def _replay(self, bound: BoundCall, op_hash: str) -> GatewayResult:
        """The answer to a call whose idempotency key is bound to an earlier call (see idempotency)."""
        replays = self.s.metrics.idempotent_replays
        if bound.operation_hash != op_hash:
            replays.labels("key_reused").inc()
            reused = {
                "code": "idempotency_key_reused",
                "message": "This idempotency key belongs to another call: use a new key for a new call.",
            }
            return GatewayResult(422, {"error": reused})
        body: dict[str, Any] = {
            "tool_call_id": str(bound.id),
            "decision": "allow",
            "status": bound.status,
            "replayed": True,
        }
        headers = {"Idempotent-Replayed": "true"}
        if bound.status == "executing":
            replays.labels("in_progress").inc()
            body["error"] = {
                "code": "idempotency_key_in_progress",
                "message": "The call with this idempotency key has not finished, or the resource's answer "
                "to it was never recorded. It is not sent again.",
            }
            return GatewayResult(409, body, headers | {"Retry-After": "5"})
        replays.labels("replayed").inc()
        if bound.status in ("rejected", "unknown"):
            body["error"] = _error_body(bound.status, bound.error_code, bound.upstream_status, replay=True)
            if bound.status == "rejected":
                return GatewayResult(200, body, headers)
            return GatewayResult(502, body, headers | {"Retry-After": "30"})
        kept = "receipt" if bound.status == "authorized" else "output"
        body["notice"] = (
            f"This idempotency key belongs to a call that was {bound.status} (tool_call_id {bound.id}). "
            f"Its {kept} is not kept, so it is not returned again."
        )
        return GatewayResult(200, body, headers)

    def _observe_decision(self, current: Span, decided: _Decided) -> None:
        decision = decided.decision.value
        codes = sorted({label(code) for code in decided.result.reason_codes})
        for code in codes:
            self.s.metrics.decision_reasons.labels(decision, code).inc()
        if not current.is_recording():
            return
        risk = decided.risk
        current.set_attributes(
            {
                "honeybee.decision": decision,
                "honeybee.decision.reasons": codes,
                "honeybee.policy.version": decided.result.policy_version or 0,
                "honeybee.risk.level": risk.level.value,
                "honeybee.risk.score": float(risk.score),
                "honeybee.findings.count": len(risk.findings),
                "honeybee.findings.categories": sorted(label(c) for c in risk.categories),
                "honeybee.tool_call.status": decided.status,
            }
        )

    # ------------------------------------------------------------------ phase helpers
    async def rate_limit(self, principal: Any, *, prefix: str = "") -> GatewayResult | None:
        """Per-agent and per-tenant request buckets. ``prefix`` gives a surface its own buckets
        (the LLM proxy uses ``"llm-"``), so model calls do not consume the tool-call budget."""
        settings = self.s.settings
        checks = (
            (f"{prefix}agent", f"{prefix}agent:{principal.agent_id}", principal.rate_limit_per_minute
             or settings.default_agent_rate_per_minute),
            (f"{prefix}tenant", f"{prefix}tenant:{principal.tenant_id}",
             settings.default_tenant_rate_per_minute),
        )  # fmt: skip
        for scope, key, per_minute in checks:
            decision = await self.s.limiter.hit(key, per_minute=per_minute)
            if decision.allowed:
                continue
            self.s.metrics.rate_limited.labels(scope).inc()
            await self._rate_limit_event(principal, scope, per_minute)
            retry = max(1, int(decision.retry_after + 0.999))
            return GatewayResult(
                429,
                {
                    "error": {
                        "code": "rate_limited",
                        "message": f"{scope} rate limit exceeded",
                        "scope": scope,
                    }
                },
                {"Retry-After": str(retry)},
            )
        return None

    async def _rate_limit_event(self, principal: Any, scope: str, per_minute: int) -> None:
        key = f"{principal.agent_id}:{scope}"
        now_m = time.monotonic()
        if now_m - self._rate_event_seen.get(key, -1e9) < 60:
            return
        if len(self._rate_event_seen) > 50_000:
            self._rate_event_seen.clear()
        self._rate_event_seen[key] = now_m
        now = self.s.clock.now()
        async with self.s.db.tenant_tx(principal.tenant_id) as tx:
            ctx = EventContext(tenant_id=principal.tenant_id, occurred_at=now, agent_id=principal.agent_id)
            await store(
                tx,
                [
                    make_event(
                        ctx,
                        event_type="rate_limit",
                        category="resource_exhaustion",
                        severity=Severity.LOW,
                        title=f"{scope.capitalize()} rate limit exceeded",
                        evidence={"limit_per_minute": per_minute, "scope": scope},
                        action_taken="throttled",
                    )
                ],
            )

    async def _load(self, principal: Any, call: ToolCallInput, args: dict[str, Any] | None) -> _Loaded:
        now = self.s.clock.now()
        async with self.s.db.tenant_tx(principal.tenant_id) as tx:
            found = await load_agent(tx, tenant_id=principal.tenant_id, agent_id=principal.agent_id)
            if found is None:
                raise PrincipalGoneError
            tenant, agent, exposure = found
            tool = (await tx.execute(select(Tool).where(Tool.name == call.tool))).scalar_one_or_none()
            policy = await self.s.policies.active(tx, principal.tenant_id)
            user, user_error, sid = self.user_context(tenant, agent, call.user_context)
            external = sid or call.session_id or DEFAULT_SESSION
            carried = carried_over(exposure, policy.document.settings, signed=sid is not None, now=now)
            labels_row = (
                await tx.execute(
                    select(AgentSession.labels).where(
                        AgentSession.agent_id == agent.id, AgentSession.external_id == external
                    )
                )
            ).scalar_one_or_none()
            key = call.idempotency_key
            replay = key is not None and _may_replay(tenant, agent)
            bound = await idempotency.bound_call(tx, agent.id, key) if replay and key else None
            errors = argument_errors(tool, args) if tool and args is not None else []
            question = None
            if tool is not None and tool.facts and args is not None and not errors and bound is None:
                resource, problem = render_resource(tool.resource_template, args)
                grants = await active_grants(tx, agent.id, now)
                inp = policy_input(
                    tenant, agent, tool, call.tool, args, op_hash="", now=now, resource=resource,
                    errors=[problem] if problem else [], user=user, user_error=user_error, grants=grants,
                )  # fmt: skip
                if isinstance(entitlement(inp, policy), str):  # otherwise the call is denied anyway
                    question = _Question(dict(tool.facts), resource, gets_receipt(tool.connector))
        return _Loaded(
            arg_errors=errors,
            tool_hash=tool.definition_hash if tool else None,
            tool_facts=tool_facts(tool) if tool else None,
            allowed_domains=frozenset(tool.egress_allowed_domains or []) if tool else frozenset(),
            labels=frozenset(labels_row or []) | carried.labels,
            user=user,
            user_error=user_error,
            session_external_id=external,
            session_signed=sid is not None,
            bound=bound,
            question=question,
            reads_contacts="request.contact_points" in policy.attributes,
            vouched=trusted.arguments_of(tool.facts) if tool else frozenset(),
        )

    async def _ask_records(
        self,
        principal: Any,
        question: _Question,
        tool: ToolFacts | None,
        user: UserFacts | None,
        args: dict[str, Any],
        tool_call_id: uuid.UUID,
        earlier: tuple[Lookup, ...] = (),
    ) -> tuple[TrustedFacts | None, tuple[Lookup, ...]]:
        """What the customer's records say about this call, None when that cannot be found out. The
        question names no user: what a record says does not depend on who asks. ``earlier``: what came of
        asking the first time, when this is the second."""
        s = self.s
        assert tool is not None
        tid, agent_id = principal.tenant_id, principal.agent_id
        if trusted.RECORDS in question.config:
            return await self._ask_sources(tid, tool.name, question.config, args, earlier)
        authorization = Authorization(
            tenant_id=str(tid),
            agent_id=str(agent_id),
            user_subject=None,
            tool=tool.name,
            operation_hash=_operation_hash(tid, agent_id, user, tool.name, tool.definition_hash, args),
            tool_call_id=str(tool_call_id),
            resource=question.resource,
            arguments_sha256=arguments_sha256(args),
        )

        def sign_receipt(request: RequestBinding, ttl_seconds: float) -> str:
            return s.receipts.sign(authorization, request, question="facts", ttl_seconds=ttl_seconds)

        ctx = ExecutionContext(
            tenant_id=tid,
            agent_id=agent_id,
            tool_call_id=tool_call_id,
            tool_name=tool.name,
            user_subject=None,
            sign_receipt=sign_receipt,
        )
        seconds = trusted.time_limit(question.config)
        nonce = token_urlsafe(NONCE_BYTES) if "echo" in question.config else None
        facts = None
        with phase(s.tracer, s.metrics, "tool_call", "facts") as current:
            try:
                answer = await s.connectors.ask(
                    question.config, args, ctx, secret_resolver(s, tid), seconds, nonce
                )
                facts = trusted.read_answer(question.config, answer, nonce, compared=question.compared)
                problem = f"unusable answer (HTTP {answer.status})"
            except ConnectorError as exc:
                problem = str(exc)
            except Exception as exc:
                log.exception("asking the records of tool %s failed", tool.name)
                problem = type(exc).__name__
            if facts is None:
                log.warning("the records of tool %s could not be read: %s", tool.name, problem)
                mark_error(current, trusted.UNAVAILABLE)
        found = "unavailable" if facts is None else "found" if facts.values[trusted.FOUND] else "not_found"
        s.metrics.facts_lookups.labels(found).inc()
        return facts, ()

    async def _ask_sources(
        self,
        tid: uuid.UUID,
        tool_name: str,
        config: dict[str, Any],
        args: dict[str, Any],
        earlier: tuple[Lookup, ...],
    ) -> tuple[TrustedFacts | None, tuple[Lookup, ...]]:
        """The same for the records of a payment provider, a support desk or a CRM."""
        s = self.s
        with phase(s.tracer, s.metrics, "tool_call", "facts") as current:
            try:
                sources = parse_sources(
                    config[trusted.RECORDS], frozenset(s.settings.connector_private_hosts)
                )
            except SourceConfigError as exc:  # the operator has withdrawn the consent to a host, say
                log.error("the records of tool %s cannot be asked for: %s", tool_name, exc)
                s.metrics.facts_lookups.labels("unavailable").inc()
                mark_error(current, trusted.UNAVAILABLE)
                return None, ()
            found = await ask_all(
                sources, args, s.connectors, secret_resolver(s, tid), s.clock.now(), earlier
            )
            facts = trusted_facts(found)
            for lookup in found:
                provider = lookup.configured.adapter.provider
                s.metrics.record_lookups.labels(lookup.configured.kind.value, provider, lookup.result).inc()
                if lookup.problem is not None:
                    log.warning("no usable %s from %s for tool %s: %s", lookup.configured.kind, provider,
                                tool_name, lookup.problem)  # fmt: skip
            if facts is None:
                mark_error(current, trusted.UNAVAILABLE)
        absent = any(lookup.result == "not_found" for lookup in found)
        s.metrics.facts_lookups.labels(
            "unavailable"
            if facts is None
            else "incomplete"
            if facts.missing
            else "not_found"
            if absent
            else "found"
        ).inc()
        return facts, found

    def user_context(
        self, tenant: Tenant, agent: Agent, token: str | None
    ) -> tuple[UserFacts | None, str | None, str | None]:
        """The user a signed token names, why the token was rejected, and the session it names."""
        if not token:
            return None, None, None
        if not tenant.delegation_secret_enc:
            return None, "delegation_not_configured", None
        try:
            secret = self.s.keyring.decrypt(
                tenant.delegation_secret_enc, context=self.s.delegation_secret_context(tenant.id)
            )
        except DecryptionError:
            log.error("cannot decrypt delegation secret of tenant %s", tenant.id)
            return None, "delegation_secret_unavailable", None
        try:
            delegated = verify_user_context_token(
                token, secret=secret, agent_id=agent.id, now=self.s.clock.now().timestamp()
            )
        except DelegationError as exc:
            return None, exc.code, None
        user = UserFacts(subject=delegated.subject, roles=delegated.roles, attributes=delegated.attributes)
        return user, None, delegated.session_id

    async def _decide(
        self,
        principal: Any,
        call: ToolCallInput,
        args: dict[str, Any],
        arg_errors: list[str],
        loaded: _Loaded,
        inspected: _Inspected,
        tool_call_id: uuid.UUID,
        source_ip: str | None,
        started: float,
    ) -> _Decided | tuple[BoundCall, str]:
        """The decision, or (bound call, operation hash) if the call's idempotency key is taken."""
        s, risk, facts = self.s, inspected.risk, inspected.facts
        now = s.clock.now()
        tid = principal.tenant_id
        async with s.db.tenant_tx(tid) as tx:
            found = await load_agent(tx, tenant_id=tid, agent_id=principal.agent_id)
            if found is None:
                raise PrincipalGoneError
            tenant, agent, exposure = found
            tool = (await tx.execute(select(Tool).where(Tool.name == call.tool))).scalar_one_or_none()
            user = loaded.user
            op_hash = _operation_hash(
                tid, agent.id, user, call.tool, tool.definition_hash if tool else None, args
            )
            if call.idempotency_key is not None and _may_replay(tenant, agent):  # one decision at a time
                await idempotency.lock(tx, agent.id, call.idempotency_key)
                bound = await idempotency.bound_call(tx, agent.id, call.idempotency_key)
                if bound is not None:
                    return bound, op_hash
            errors = list(arg_errors)
            if tool is not None and tool.definition_hash != loaded.tool_hash:
                errors.append("tool definition changed during the request; retry")
            resource: str | None = None
            if tool is not None and not errors:
                resource, problem = render_resource(tool.resource_template, args)
                if problem:
                    errors.append(problem)
            policy = await s.policies.active(tx, tid)
            effect, earlier = None, None
            if tool is not None and not errors:
                effect = duplicates.effect_of(tool, args)
            if effect is not None:  # one decision at a time about an operation, too
                await duplicates.lock(tx, effect)
                window = policy.document.settings.duplicate_operation_window_minutes
                earlier = await duplicates.earlier_call(tx, effect, window_minutes=window, now=now)
            subject, payment = None, one_name(inspected.lookups)
            if tool is not None and payment and duplicates.can_change_something(tool.side_effect):
                subject = duplicates.subject_of(str(tid), payment)
                await duplicates.lock(tx, subject)  # and about a payment
                if earlier is None or not earlier.outcome_open:
                    earlier = await duplicates.under_way(tx, subject) or earlier
            grants = await active_grants(tx, agent.id, now)
            session = await lock_session(
                tx, tenant_id=tid, agent_id=agent.id, external_id=loaded.session_external_id, now=now
            )
            carried = carried_over(exposure, policy.document.settings, signed=loaded.session_signed, now=now)
            approval_row: Approval | None = None
            approval_input = None
            if call.approval_id is not None:
                approval_row = (
                    await tx.execute(
                        select(Approval)
                        .where(Approval.id == call.approval_id, Approval.agent_id == agent.id)
                        .with_for_update()
                    )
                ).scalar_one_or_none()
                if approval_row is not None:
                    approval_input = await approval_facts(tx, approval_row, now)
                else:  # unknown or another agent's approval: present it as a mismatch
                    approval_input = ApprovalFacts(
                        id=str(call.approval_id),
                        operation_hash="",
                        status=ApprovalStatus.DENIED,
                        expires_at=now,
                    )

            behavior = await behavior_snapshot(tx, agent_id=agent.id, tool_name=call.tool, now=now)
            full_risk = risk.merged(s.detection.scan_behavior(behavior, inspected.det_ctx))
            inp = policy_input(
                tenant,
                agent,
                tool,
                call.tool,
                args,
                op_hash=op_hash,
                now=now,
                resource=resource,
                errors=errors,
                user=user,
                user_error=loaded.user_error,
                grants=grants,
                session=session_facts(session, carried),
                risk=full_risk.to_facts(),
                approval=approval_input,
                has_idempotency_key=call.idempotency_key is not None,
                earlier_call=earlier,
                facts=facts,
                contact_points=inspected.contact_points,
                source_ip=source_ip,
            )
            result = evaluate(inp, policy)
            decision = result.decision
            s.metrics.tool_calls.labels(decision.value).inc()
            for f in full_risk.findings:
                s.metrics.findings.labels(f.category, f.effective_severity.value).inc()

            # ---- approvals bookkeeping
            approval_out: Approval | None = None
            replaced: uuid.UUID | None = None
            new_approval = False
            approval_limited = False
            facts_digest = facts.sha256 if facts is not None else None
            facts_redacted = redact_value(dict(facts.values), {"*"})[0] if facts is not None else {}
            sources = redact_value(
                {s.configured.kind.value: s.provenance() for s in inspected.lookups}, {"*"}
            )[0]
            if decision == Decision.REQUIRE_APPROVAL:
                approval_out, replaced = await find_reusable_approval(
                    tx,
                    agent_id=agent.id,
                    operation_hash=op_hash,
                    facts_sha256=facts_digest,
                    approvers=result.approvers_required,
                    now=now,
                )
                if replaced is not None:
                    s.metrics.approvals.labels("replaced").inc()
                if approval_out is None:
                    if (
                        await pending_count(tx, agent_id=agent.id, now=now)
                        >= s.settings.max_pending_approvals_per_agent
                    ):
                        approval_limited = True
                    else:
                        approval_out = self._new_approval(
                            tid, agent.id, session.id, tool_call_id, op_hash, call, args, resource,
                            user, result, sources, full_risk, policy.document.settings.approval_ttl_seconds,
                            now,
                        )  # fmt: skip
                        approval_out.facts = bounded(scrub(facts_redacted))
                        approval_out.facts_sha256 = facts_digest
                        approval_out.approvers_required = result.approvers_required
                        new_approval = True  # inserted after the tool-call row it references
                        s.metrics.approvals.labels("requested").inc()
            if decision == Decision.ALLOW and result.approval_used and approval_row is not None:
                approval_row.status = "consumed"
                approval_row.consumed_at = now
                approval_row.consumed_by_tool_call_id = tool_call_id
                s.metrics.approvals.labels("consumed").inc()

            execution_mode = tool.execution_mode if tool else ExecutionMode.EXECUTE.value
            if decision == Decision.DENY:
                status = "denied"
            elif decision == Decision.REQUIRE_APPROVAL:
                status = "pending_approval"
            elif execution_mode == ExecutionMode.AUTHORIZE_ONLY.value:
                status = "authorized"
            else:
                status = "executing"

            args_redacted, _ = redact_value(args, {"*"})
            attributes_redacted = redact_value(dict(user.attributes), {"*"})[0] if user else {}
            kept = snapshot.take(inp, attributes_redacted)
            detail: dict[str, Any] = {"policy": result.as_dict(), "risk": full_risk.summary()}
            if facts is not None:
                detail["facts"] = {"values": facts_redacted, "sha256": facts_digest}
                if facts.missing:
                    detail["facts"]["missing"] = sorted(facts.missing)
                if facts.unproven:
                    detail["facts"]["unproven"] = sorted(facts.unproven)
            if sources:  # whether or not there were facts in the end
                detail["sources"] = sources
            detail = bounded(scrub(detail))
            if kept is not None:  # beside the limit: it must not push out why the call was decided so
                detail["inputs"] = scrub(kept)
            if signed := proofs(inspected.lookups):  # likewise, and as it came
                detail["proofs"] = signed
            row = ToolCall(
                id=tool_call_id,
                tenant_id=tid,
                agent_id=agent.id,
                session_id=session.id,
                api_key_id=principal.key_id,
                user_subject=user.subject if user else None,
                user_roles=sorted(user.roles) if user else [],
                tool_name=call.tool[:128],
                tool_id=tool.id if tool else None,
                operation_hash=op_hash,
                args_redacted=bounded(scrub(args_redacted)),
                args_sha256=arguments_sha256(args),
                effect_sha256=effect,
                subject_sha256=subject,
                resource=resource,
                decision=decision.value,
                reason_codes=result.reason_codes,
                decision_detail=detail,
                policy_version=result.policy_version,
                risk_score=full_risk.score,
                risk_level=full_risk.level.value,
                findings_count=len(full_risk.findings),
                approval_id=(
                    approval_out.id if approval_out else (approval_row.id if approval_row else None)
                ),
                status=status,
                error_code=next((c for c in result.reason_codes if c in _CORRECTIONS), None)
                if decision == Decision.DENY
                else None,
                # bound only to a call let through: a denied or held call may be repeated with its key
                idempotency_key_sha256=(
                    idempotency.digest(call.idempotency_key)
                    if call.idempotency_key is not None and decision == Decision.ALLOW
                    else None
                ),
                created_at=now,
                completed_at=now if status in ("denied", "pending_approval", "authorized") else None,
                # decision overhead so far; executed calls overwrite it with the full overhead
                gateway_latency_ms=round((time.perf_counter() - started) * 1000, 3),
            )
            tx.add(row)
            await tx.flush()
            if new_approval and approval_out is not None:
                tx.add(approval_out)
                await tx.flush()

            # ---- session information flow (pessimistic: labels added at decision time)
            session.tool_call_count += 1
            session.last_seen_at = now
            if decision == Decision.DENY:
                session.denied_count += 1
            taken_in = {"injection_observed"} if _injection_seen(full_risk) else set()
            reads: DataClassification | None = None
            if decision == Decision.ALLOW and tool is not None:
                reads = _read_classification(tool)
                if inp.tool is not None and inp.tool.ingests_untrusted:  # as the policy sees the tool
                    taken_in.add("untrusted_content")
            whose = resource or f"tool:{call.tool}"
            await take_in(
                tx, session, exposure, labels=taken_in, classification=reads, resource=whose, now=now
            )

            # ---- events
            ectx = EventContext(
                tenant_id=tid,
                occurred_at=now,
                agent_id=agent.id,
                session_id=session.id,
                tool_call_id=tool_call_id,
                user_subject=user.subject if user else None,
                extra={"tool": call.tool[:128]},
            )
            action = {"deny": "blocked", "require_approval": "held_for_approval"}.get(
                decision.value, "allowed"
            )
            events = events_from_findings(ectx, full_risk.findings, surface="tool_args", action_taken=action)
            if decision == Decision.DENY:
                denial = event_from_denial(
                    ectx, result.reason_codes, "; ".join(r.message for r in result.reasons)
                )
                if denial is not None:
                    events.append(denial)
            if risk.detector_errors:
                events.append(
                    inspection_incomplete(
                        ectx,
                        risk.detector_errors,
                        surface="tool_args",
                        consequence="the call is not treated as safe",
                        action_taken=action,
                        decision=decision.value,
                    )
                )
            events += [
                record_unverified(ectx, lookup.configured.kind.value, lookup.problem or "", action)
                for lookup in inspected.lookups
                if lookup.unverified
            ]
            await store(tx, events)

            if new_approval and approval_out is not None and s.webhooks is not None:
                await s.webhooks.announce_approval(
                    tx, approval_out, agent=agent.slug, reasons=result.reason_codes
                )
            await meter_usage(
                tx,
                tenant_id=tid,
                agent_id=agent.id,
                day=now.date(),
                tool_calls=1,
                allowed=int(decision == Decision.ALLOW),
                denied=int(decision == Decision.DENY),
                approvals_requested=int(
                    approval_out is not None and approval_out.tool_call_id == tool_call_id
                ),
            )
            await s.audit.append(
                tx,
                tenant_id=tid,
                actor_type="agent",
                actor_id=f"agent:{agent.id}",
                action="tool_call.decision",
                target_type="tool",
                target_id=call.tool[:128],
                outcome=decision.value,
                occurred_at=now,
                details={
                    "tool_call_id": str(tool_call_id),
                    "operation_hash": op_hash,
                    "reasons": result.reason_codes,
                    "policy_version": result.policy_version,
                    "risk_level": full_risk.level.value,
                    "user": user.subject if user else None,
                    "approval_used": result.approval_used,
                    "source_ip": source_ip,
                    "key_id": principal.key_id,
                }
                | ({"facts_sha256": facts_digest} if facts_digest else {})
                | ({"approval_replaced": str(replaced)} if replaced else {}),
            )
            idempotency_key = idempotency.key_for_resource(row)
            connector = dict(tool.connector or {}) if tool else {}
            memory = dict(tool.memory or {}) if tool else {}
            labels_after = frozenset(session.labels or []) | carried.labels
            session_id = session.id
            tool_snapshot = tool_facts(tool) if tool else None
            basis = None
            if decision == Decision.ALLOW and facts is not None and loaded.question is not None:
                assert tool is not None
                if tool.egress or duplicates.can_change_something(tool.side_effect):
                    basis = _Basis(inp, loaded.question, inspected.lookups)

        decided = _Decided(
            decision=decision,
            result=result,
            risk=full_risk,
            status=status,
            op_hash=op_hash,
            tool=tool_snapshot,
            connector=connector,
            args=args,
            resource=resource,
            policy_hash=policy.content_hash,
            idempotency_key=idempotency_key,
            user=user,
            session_id=session_id,
            labels=labels_after,
            exposure=exposure,
            decided_at=now,
            facts_sha256=facts_digest,
            memory=memory,
            basis=basis,
        )
        decided.response = self._decision_response(decided, tool_call_id, approval_out, approval_limited)
        return decided

    async def _confirm(self, principal: Any, d: _Decided, basis: _Basis, tool_call_id: uuid.UUID) -> None:
        """Phase C2: is everything still so that this call may be sent? Raises :class:`ConnectorError` when
        it is not, or nobody can say.

        The decision is on record by now, and so is that this call is under way: another one about the same
        operation or payment waits, or is refused. So nothing that passes through this gateway can change
        the records any more. For everybody else, they are asked for again. An authorization that finance
        has withdrawn, a payment that somebody has refunded elsewhere, a customer who has been blocked:
        whatever is different from what the decision rests on, or cannot be read any more, stops the call.

        Then the policy decides again, with the tenant, the agent and its grants as they are, and the time.
        What this leaves open is how long the request itself takes (:data:`LEAVES_WITHIN_SECONDS` at most
        until it leaves). There, the provider's own limits have the last word."""
        s, tid, before = self.s, principal.tenant_id, basis.inp.facts
        assert before is not None
        assert d.tool is not None
        # From when the questions leave, however long the answers take.
        d.send_before = time.monotonic() + trusted.time_limit(basis.question.config) + LEAVES_WITHIN_SECONDS
        facts, lookups = await self._ask_records(
            principal, basis.question, d.tool, d.user, d.args, tool_call_id, basis.lookups
        )
        now = s.clock.now()
        problem: tuple[str, str] | None = None
        if facts is None or facts.missing - before.missing:
            problem = trusted.UNAVAILABLE, "they could be read a moment ago"
        elif facts.sha256 != before.sha256:
            problem = RECORDS_CHANGED, ", ".join(_changed(before, facts))
        async with s.db.tenant_tx(tid) as tx:
            row = await tx.get(ToolCall, tool_call_id, with_for_update=True)
            assert row is not None
            if problem is None:
                assert facts is not None
                problem = await self._still_allowed(
                    tx, principal, d, replace(basis.inp, now=now, facts=facts)
                )
            if row.status != d.status:  # an operator, or the job for overdue calls, has settled it
                problem = OUTDATED, f"the call is {row.status}"
            told: dict[str, Any] = {
                "at": now.isoformat(),
                "result": "confirmed" if problem is None else problem[0],
                "sources": {found.configured.kind.value: found.confirmation() for found in lookups},
            }
            if problem is not None:
                told["detail"] = problem[1]
            told = bounded(scrub(told))
            if signed := proofs(lookups):  # as they came: the last word before anything is sent
                told["proofs"] = signed
            row.decision_detail = {**row.decision_detail, "confirmation": told}
            ectx = self._event_context(principal, d, tool_call_id, now)
            await store(
                tx,
                [
                    record_unverified(ectx, lookup.configured.kind.value, lookup.problem or "", "blocked")
                    for lookup in lookups
                    if lookup.unverified
                ],
            )
            if problem is None and d.status == "authorized":  # no outcome of it will ever be recorded
                await s.audit.append(
                    tx,
                    tenant_id=tid,
                    actor_type="agent",
                    actor_id=f"agent:{principal.agent_id}",
                    action="tool_call.confirmation",
                    target_type="tool",
                    target_id=d.tool.name,
                    outcome="confirmed",
                    occurred_at=now,
                    details={"tool_call_id": str(tool_call_id), "facts_sha256": d.facts_sha256},
                )
        s.metrics.confirmations.labels("confirmed" if problem is None else problem[0]).inc()
        if problem is not None:
            log.warning("tool call %s was let through and is not sent: %s (%s)", tool_call_id, *problem)
            raise ConnectorError(*problem)
        d.confirmed_at = now

    async def _still_allowed(
        self, tx: AsyncSession, principal: Any, d: _Decided, inp: PolicyInput
    ) -> tuple[str, str] | None:
        """Whether the policy still lets the call through, with all of ``inp`` that can have changed since
        read again. None, or the error code and why."""
        assert d.tool is not None
        found = await load_agent(tx, tenant_id=principal.tenant_id, agent_id=principal.agent_id)
        tool = (await tx.execute(select(Tool).where(Tool.name == d.tool.name))).scalar_one_or_none()
        policy = await self.s.policies.active(tx, principal.tenant_id)
        if found is None or tool is None or tool.definition_hash != d.tool.definition_hash:
            return OUTDATED, "the tool has changed"
        if policy.content_hash != d.policy_hash:
            return OUTDATED, "there is another policy"
        grants = await active_grants(tx, principal.agent_id, inp.now)
        again = evaluate(replace(inp, **_who(found[0], found[1], tool), grants=grants), policy)
        if again.decision != Decision.ALLOW:
            return OUTDATED, ", ".join(again.reason_codes)[:300]
        return None

    def _new_approval(
        self,
        tid: uuid.UUID,
        agent_id: uuid.UUID,
        session_id: uuid.UUID,
        tool_call_id: uuid.UUID,
        op_hash: str,
        call: ToolCallInput,
        args: dict[str, Any],
        resource: str | None,
        user: UserFacts | None,
        result: DecisionResult,
        sources: dict[str, Any],
        risk: RiskAssessment,
        ttl_seconds: int,
        now: datetime,
    ) -> Approval:
        # Whoever decides has to see where a message goes and leads, so contact data stays readable
        # here. The call's own record, which more people read, keeps none.
        args_redacted, _ = redact_value(args, SECRET_TYPES)
        # The justification is written by the (possibly manipulated) agent and shown to a human:
        # flag social-engineering language so the approver sees it, without trusting it.
        justification = scrub(call.justification)[:2000] if call.justification else None
        justification_signals = manipulation_signals(justification) if justification else []
        return Approval(
            id=uuid.uuid4(),
            tenant_id=tid,
            agent_id=agent_id,
            tool_call_id=tool_call_id,
            session_id=session_id,
            operation_hash=op_hash,
            tool_name=call.tool,
            args_redacted=bounded(scrub(args_redacted)),
            resource=resource,
            user_subject=user.subject if user else None,
            # With what the records say to each question of a workflow, and where they come from.
            reasons=bounded(
                scrub(
                    {
                        "reasons": [r.as_dict() for r in result.reasons],
                        "evidence": [r.as_dict() for r in result.evidence],
                        "sources": sources,
                    }
                )
            ),
            risk=bounded(scrub(risk.summary() | {"justification_signals": justification_signals})),
            justification=redact_text(justification, SECRET_TYPES)[0] if justification else None,
            status="pending",
            requested_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )

    def _verbose(self) -> bool:
        return bool(self.s.settings.verbose_agent_errors)

    def _decision_response(
        self,
        d: _Decided,
        tool_call_id: uuid.UUID,
        approval: Approval | None,
        approval_limited: bool,
    ) -> GatewayResult | None:
        """None: the call is let through, and more has to happen before there is an answer."""
        base: dict[str, Any] = {
            "tool_call_id": str(tool_call_id),
            "decision": d.decision.value,
            "status": d.status,
        }
        if self._verbose():
            base |= self._reasons_and_risk(d)
        if d.decision == Decision.DENY:
            if not self._verbose():
                base["reasons"] = [{"code": "denied", "message": "The request was denied by policy."}]
            for code in d.result.reason_codes:
                if code in _CORRECTIONS:
                    correction = _CORRECTIONS[code]
                    base["error"] = {"code": code, "message": correction.message}
                    wait = {"Retry-After": str(correction.retry_after)} if correction.retry_after else {}
                    return GatewayResult(correction.http_status, base, wait)
            return GatewayResult(403, base)
        if d.decision == Decision.REQUIRE_APPROVAL:
            if approval_limited:
                base["error"] = {
                    "code": "approval_queue_full",
                    "message": "Too many pending approvals for this agent; wait for reviews.",
                }
                return GatewayResult(429, base, {"Retry-After": "60"})
            assert approval is not None
            base["approval"] = {
                "id": str(approval.id),
                "status": "pending",
                "expires_at": approval.expires_at.isoformat(),
                "poll": f"/v1/gateway/approvals/{approval.id}",
            }
            return GatewayResult(202, base)
        return None

    def _authorized(self, principal: Any, d: _Decided, tool_call_id: uuid.UUID) -> GatewayResult:
        body: dict[str, Any] = {"tool_call_id": str(tool_call_id), "decision": "allow", "status": d.status}
        if self._verbose():
            body |= self._reasons_and_risk(d)
        body["receipt"] = self.s.receipts.sign(self._authorization(principal, d, tool_call_id))
        body["operation_hash"] = d.op_hash
        return GatewayResult(200, body)

    def _reasons_and_risk(self, d: _Decided) -> dict[str, Any]:
        return {
            "reasons": [_agent_reason(r.code, r.message) for r in d.result.reasons],
            "risk": {
                "level": d.risk.level.value,
                "score": d.risk.score,
                "categories": sorted(set(d.risk.categories) - DECEPTION_CATEGORIES),
            },
        }

    def _authorization(self, principal: Any, d: _Decided, tool_call_id: uuid.UUID) -> Authorization:
        """The decision, as the call's receipt states it to the protected resource."""
        assert d.tool is not None
        return Authorization(
            tenant_id=str(principal.tenant_id),
            agent_id=str(principal.agent_id),
            user_subject=d.user.subject if d.user else None,
            tool=d.tool.name,
            operation_hash=d.op_hash,
            tool_call_id=str(tool_call_id),
            resource=d.resource,
            arguments_sha256=arguments_sha256(d.args),
            policy_version=d.result.policy_version,
            policy_hash=d.policy_hash,
            approval_id=d.result.approval_used,
            facts_sha256=d.facts_sha256,
        )

    async def _execute(self, principal: Any, d: _Decided, tool_call_id: uuid.UUID) -> Answer:
        assert d.tool is not None
        tid = principal.tenant_id
        if self.s.clock.now() - d.decided_at > SEND_WITHIN:
            # The process was suspended, say. Nobody may still wait for this call, and
            # honeybee.gateway.outcomes relies on it not being sent any more.
            raise ConnectorError("decision_expired", "not sent: too long after the decision")
        authorization = self._authorization(principal, d, tool_call_id)

        def sign_receipt(request: RequestBinding, ttl_seconds: float) -> str:  # per request
            return self.s.receipts.sign(authorization, request, ttl_seconds=ttl_seconds)

        changes = duplicates.can_change_something(d.tool.side_effect)
        ctx = ExecutionContext(
            tenant_id=tid,
            agent_id=principal.agent_id,
            tool_call_id=tool_call_id,
            tool_name=d.tool.name,
            user_subject=d.user.subject if d.user else None,
            idempotency_key=d.idempotency_key if changes else None,
            sign_receipt=sign_receipt,
            provenance=self._provenance(d, tid, tool_call_id),
            send_before=d.send_before,
        )
        return await self.s.connectors.execute(d.connector, d.args, ctx, secret_resolver(self.s, tid))

    def _provenance(self, d: _Decided, tid: uuid.UUID, tool_call_id: uuid.UUID) -> str | None:
        """The label for what this call writes to a memory store. Whether a person has approved the
        write makes no difference: that says nothing about where the text came from."""
        if d.tool is None or not d.tool.keeps_provenance:
            return None
        clean = not (
            d.labels & TAINT_LABELS
            or d.risk.detector_errors
            or any(f.category in INJECTION_CATEGORIES for f in d.risk.findings)
        )
        trust = provenance.TRUSTED if clean else provenance.UNTRUSTED
        return provenance.label(
            self.s.keyring, d.memory, tenant_id=tid, tool_call_id=tool_call_id, trust=trust, args=d.args
        )

    async def _settle(
        self,
        principal: Any,
        d: _Decided,
        tool_call_id: uuid.UUID,
        settled: _Settled,
        answer: Answer | None,
        error: ConnectorError | None,
        upstream_seconds: float,
        overhead: float,
    ) -> None:
        """Phase D2: record what the resource answered, before anything can fail on its content.
        Raises when no attempt could, or when one took so long that another is up to the job that
        records kept outcomes: the agent is waiting."""
        started = time.perf_counter()
        for wait in (*self.settle_retry_seconds, None):
            try:
                await self._record_outcome(
                    principal, d, tool_call_id, settled, answer, error, upstream_seconds, overhead
                )
                break
            except Exception:
                if wait is None or time.perf_counter() - started > SETTLE_WITHIN_SECONDS:
                    raise
                log.warning("recording the outcome of tool call %s failed: trying again", tool_call_id,
                            exc_info=True)  # fmt: skip
                await asyncio.sleep(wait)
        if settled.status == "executed" and answer is not None and answer.unreadable:
            self.s.metrics.output_withheld.labels("unreadable").inc()

    async def _record_outcome(
        self,
        principal: Any,
        d: _Decided,
        tool_call_id: uuid.UUID,
        settled: _Settled,
        answer: Answer | None,
        error: ConnectorError | None,
        upstream_seconds: float,
        overhead: float,
    ) -> None:
        assert d.tool is not None
        s = self.s
        now = s.clock.now()
        tid = principal.tenant_id
        async with s.db.tenant_tx(tid) as tx:
            row = await tx.get(ToolCall, tool_call_id, with_for_update=True)
            assert row is not None
            # "authorized": of a call for the agent's own runtime that was not confirmed (phase C2).
            if row.status not in ("executing", "unknown", d.status):
                return  # an earlier attempt did commit; only the reply to it was lost
            late = row.status == "unknown"  # the job had given up on this call
            if late:
                if settled.status == "unknown":
                    return  # that is what the job has recorded, and its event says so
                await resolve_events(tx, row)
            row.status = settled.status
            row.error_code = settled.error_code
            row.upstream_status = settled.upstream_status
            row.output_sha256 = settled.output_sha256
            row.upstream_latency_ms = round(upstream_seconds * 1000, 3)
            row.gateway_latency_ms = round(overhead * 1000, 3)  # phase E adds its own time
            row.completed_at = settled.at
            ectx = self._event_context(principal, d, tool_call_id, now)
            events = []
            restored = None
            if settled.status == "failed":  # it had no effect, so it has used nothing up
                restored = await give_back(tx, row, now)
            row.next_lookup_at = None
            if settled.status == "unknown":
                assert settled.error_code is not None
                schedule_lookup(row, d.connector, now)
                events.append(
                    unknown_outcome(
                        ectx, settled.error_code, d.tool.side_effect.value, settled.upstream_status
                    )
                )
            if error is not None and error.code == "destination_not_allowed":
                events.append(
                    make_event(
                        ectx,
                        event_type="connector",
                        category="ssrf",
                        severity=Severity.HIGH,
                        title="Connector destination refused (non-public address)",
                        description=error.detail[:500],
                        action_taken="blocked",
                    )
                )
            if answer is not None and answer.refused_authorization:
                s.metrics.upstream_refusals.labels(str(answer.status)).inc()
                events.append(
                    make_event(
                        ectx,
                        event_type="connector",
                        category="authentication_failure",
                        severity=Severity.MEDIUM,
                        title="Protected resource refused the gateway's authorization "
                        f"(HTTP {answer.status})",
                        description="The resource did not accept the gateway's credential, decision receipt "
                        "or authority for this call, so it reports that it did not perform it. Check its "
                        "logs: a signing key it no longer trusts, a changed credential, its own rules for "
                        "the delegated user, or a request altered between the gateway and the resource.",
                        evidence={"upstream_status": answer.status},
                        action_taken="observed",
                    )
                )
            await store(tx, events)
            await s.audit.append(
                tx,
                tenant_id=tid,
                actor_type="agent",
                actor_id=f"agent:{principal.agent_id}",
                action="tool_call.execution",
                target_type="tool",
                target_id=d.tool.name,
                outcome=settled.status,
                occurred_at=now,
                details={
                    "tool_call_id": str(tool_call_id),
                    "error": settled.error_code,
                    "upstream_status": settled.upstream_status,
                    "output_sha256": settled.output_sha256,
                }
                | ({"confirmed_at": d.confirmed_at.isoformat()} if d.confirmed_at else {})
                | ({"approval_restored": str(restored)} if restored else {})
                | ({"answered_at": settled.at.isoformat()} if now - settled.at > KEPT_BACK else {})
                | ({"late": True} if late else {}),
            )

    def _event_context(
        self, principal: Any, d: _Decided, tool_call_id: uuid.UUID, now: datetime
    ) -> EventContext:
        assert d.tool is not None
        return EventContext(
            tenant_id=principal.tenant_id,
            occurred_at=now,
            agent_id=principal.agent_id,
            session_id=d.session_id,
            tool_call_id=tool_call_id,
            user_subject=d.user.subject if d.user else None,
            extra={"tool": d.tool.name},
        )

    def _unanswered(
        self, tool_call_id: uuid.UUID, settled: _Settled, error: ConnectorError | None
    ) -> GatewayResult:
        """No answer for the agent: the call had no effect or an unknown one (502), it was not sent after
        all (409, 503), the resource refused the gateway's authorization, or its answer could not be read."""
        body: dict[str, Any] = {
            "tool_call_id": str(tool_call_id),
            "decision": "allow",
            "status": settled.status,
        }
        not_sent = _NOT_SENT.get(settled.error_code or "") if settled.status == "failed" else None
        if not_sent is not None:
            body["error"] = {"code": settled.error_code, "message": not_sent.message}
            wait = {"Retry-After": str(not_sent.retry_after)} if not_sent.retry_after else {}
            return GatewayResult(not_sent.http_status, body, wait)
        body["error"] = _error_body(settled.status, settled.error_code, settled.upstream_status)
        headers = {"Retry-After": "30"} if settled.status == "unknown" else {}
        return GatewayResult(502 if error is not None else 200, body, headers)

    async def _record(
        self,
        principal: Any,
        d: _Decided,
        tool_call_id: uuid.UUID,
        answer: Answer,
        settled: _Settled,
        overhead: float,
        record_start: float,
    ) -> GatewayResult:
        """Phase E: inspect the resource's answer, label the session, and only then hand it over."""
        assert d.tool is not None
        s = self.s
        tid = principal.tenant_id
        out_ctx = DetectionContext(
            surface=Surface.TOOL_OUTPUT,
            tool=d.tool,
            session_labels=d.labels,
            agent_id=str(principal.agent_id),
            tenant_id=str(tid),
        )
        payload = answer.payload
        entries = None
        if d.memory and d.tool.category == ToolCategory.MEMORY_READ:
            if answer.rejected:  # no entries, and no label for what the store says instead
                entries = provenance.Checked(None)
            else:
                entries = provenance.check(s.keyring, d.memory, tenant_id=tid, payload=payload)
            payload = entries.payload
            s.metrics.memory_entries.labels(provenance.TRUSTED).inc(entries.trusted)
            s.metrics.memory_entries.labels(provenance.UNTRUSTED).inc(entries.untrusted)
        value, out_risk = await scan_output(payload, engine=s.detection, ctx=out_ctx)
        s.metrics.count_detector_failures(out_risk.failed_detectors)
        processed = process_output(
            value, obligations=d.result.obligations, risk=out_risk, digest=settled.output_sha256 or ""
        )

        now = s.clock.now()
        async with s.db.tenant_tx(tid) as tx:
            row = await tx.get(ToolCall, tool_call_id, with_for_update=True)
            assert row is not None
            row.gateway_latency_ms = round((overhead + time.perf_counter() - record_start) * 1000, 3)
            row.output_findings_count = len(processed.risk.findings)
            row.output_quarantined = processed.quarantined
            session = await session_by_id(tx, d.session_id)
            if session is not None:
                labels: set[str] = set()
                if _injection_seen(processed.risk):
                    labels.add("injection_observed")
                if processed.risk.detector_errors:
                    labels.add("untrusted_content")  # not fully inspected, so not trusted (W15)
                if entries is not None and entries.delivers_untrusted:
                    labels.add("untrusted_content")
                found = _exposure_from_findings(processed.risk)
                whose = d.resource or d.tool.data_name
                await take_in(
                    tx, session, d.exposure, labels=labels, classification=found, resource=whose, now=now
                )
            ectx = self._event_context(principal, d, tool_call_id, now)
            events = []
            if entries is not None and entries.unlabelled:
                events.append(
                    make_event(
                        ectx,
                        event_type="memory_provenance",
                        category="memory_poisoning",
                        severity=Severity.LOW,
                        title="Memory entries without a valid provenance label: treated as untrusted",
                        description="They were written around the gateway or before it labelled this "
                        "store, changed since, or moved from another store.",
                        evidence={"store": d.memory.get("store")} | entries.as_dict(),
                        action_taken="observed",
                    )
                )
            if processed.risk.detector_errors:
                events.append(
                    inspection_incomplete(
                        ectx,
                        processed.risk.detector_errors,
                        surface="tool_output",
                        consequence="the output is treated as untrusted",
                        action_taken="observed",
                    )
                )
            events.extend(
                events_from_findings(
                    ectx,
                    processed.risk.findings,
                    surface="tool_output",
                    action_taken="quarantined"
                    if processed.quarantined
                    else "redacted"
                    if processed.redactions
                    else "observed",
                )
            )
            await store(tx, events)

        untrusted = (
            d.tool.ingests_untrusted
            or (entries is not None and entries.delivers_untrusted)
            or bool(processed.risk.detector_errors)
            or any(f.category in INJECTION_CATEGORIES for f in processed.risk.findings)
        )
        body: dict[str, Any] = {
            "tool_call_id": str(tool_call_id),
            "decision": "allow",
            "status": settled.status,
            "result": processed.value,
            "content_trust": "untrusted" if untrusted else "trusted_source",
            "quarantined": processed.quarantined,
            "redactions": processed.redactions,
            "truncated": processed.truncated,
        }
        if entries is not None:
            body["memory"] = entries.as_dict()
        if settled.status == "rejected":
            body["error"] = _error_body(settled.status, settled.error_code, settled.upstream_status)
        if self._verbose() and processed.risk.findings:
            body["output_risk"] = {
                "level": processed.risk.level.value,
                "categories": sorted(processed.risk.categories),
            }
        return GatewayResult(200, body)

    async def _withhold(
        self, principal: Any, d: _Decided, tool_call_id: uuid.UUID, settled: _Settled, exc: Exception
    ) -> GatewayResult:
        """Inspecting the answer failed after the call ran: record that, tell the agent what happened."""
        s = self.s
        s.metrics.output_withheld.labels("inspection_failed").inc()
        try:
            now = s.clock.now()
            async with s.db.tenant_tx(principal.tenant_id) as tx:
                row = await tx.get(ToolCall, tool_call_id, with_for_update=True)
                if row is not None:
                    row.error_code = "output_withheld"
                event = make_event(
                    self._event_context(principal, d, tool_call_id, now),
                    event_type="detector_error",
                    category="policy_violation",
                    severity=Severity.MEDIUM,
                    title="Tool output could not be inspected: withheld from the agent",
                    description="The call ran, and the gateway recorded its outcome, but inspecting the "
                    "resource's answer failed. The agent was told the outcome without the answer.",
                    evidence={"error": type(exc).__name__, "status": settled.status},
                    action_taken="quarantined",
                )
                await store(tx, [event])
        except Exception:  # the outcome is recorded (phase D2); this is only the detail
            log.exception("could not record that the answer to tool call %s was withheld", tool_call_id)
        body: dict[str, Any] = {
            "tool_call_id": str(tool_call_id),
            "decision": "allow",
            "status": settled.status,
        }
        body["error"] = _error_body(settled.status, "output_withheld", settled.upstream_status)
        return GatewayResult(200, body)


def _outcome(answer: Answer | None, error: ConnectorError | None, changes: bool, at: datetime) -> _Settled:
    """What phase D2 records about a call: the resource's HTTP status decides, whatever its body.
    Without a conclusive answer, a call that was sent and can change something may have done so."""
    if answer is None:
        assert error is not None
        status = "unknown" if error.sent and changes else "failed"
        return _Settled(status, error.code[:64], error.status, None, at)
    digest = None if answer.unreadable else output_digest(answer.payload) or None
    if answer.rejected:
        code = "upstream_unauthorized" if answer.refused_authorization else "upstream_rejected"
        return _Settled("rejected", code, answer.status, digest, at)
    # It ran. When its answer cannot be read, the code says why there is none to give.
    return _Settled("executed", answer.unreadable, answer.status, digest, at)


_MESSAGES = {
    "upstream_unauthorized": "The protected resource refused this call (HTTP {status}): it did not accept "
    "the gateway's authorization for it, and reports that it did not perform it.",
    "upstream_rejected": "The protected resource rejected this call (HTTP {status}) and reports that it "
    "did not perform it.",
    HELD_BACK: "The protected resource has not performed this call (HTTP {status}): somebody there has to "
    "approve it first, and it may still be performed then. The gateway does not send it again and refuses "
    "the same operation until this is settled. Ask again later with the same idempotency key.",
    "output_withheld": "The call ran, but its answer could not be inspected, so it is withheld.",
    NOT_RECORDED: "The protected resource answered this call, but the gateway could not record "
    "the outcome, so the answer is withheld. The call's status is what the resource reported.",
    "decision_expired": "The gateway did not send this call: too much time had passed since its decision.",
}
_BY_STATUS = {
    "executed": "The call ran (HTTP {status}), but the resource's answer could not be read: there is none.",
    "failed": "The call had no effect: it did not reach the protected resource, or it only reads and got no "
    "answer. If it is still wanted, it can be repeated, with the same idempotency key too.",
    "unknown": "It is not known whether the protected resource performed this call. Do not assume either. "
    "The gateway does not send it again and refuses the same operation until this is settled. Ask again "
    "later with the same idempotency key.",
}


class _Correction(NamedTuple):
    http_status: int
    message: str
    retry_after: int | None = None  # seconds


_ASK_AGAIN = " Call the tool again without the approval id to have the operation reviewed again."
# Denials that an agent did not bring about by reaching for something it may not have. It can do
# something about them, or only has to wait, so it is told, whatever verbose_agent_errors says. The
# call's error_code notes them, and they do not count as a burst of denials (state.behavior_snapshot).
_CORRECTIONS = {
    duplicates.KEY_REQUIRED: _Correction(
        400,
        "This tool can only be called with an idempotency key: a new one for each new operation, and the "
        "same one again for a retry.",
    ),
    duplicates.IN_DOUBT: _Correction(
        409,
        "The same operation, or another one on the same payment, is still running, or it is not known "
        "whether an earlier call performed it. It is not carried out until that is settled. Ask again later.",
        30,
    ),
    duplicates.DUPLICATE: _Correction(
        409, "The same operation was carried out recently, so it is not repeated."
    ),
    trusted.UNAVAILABLE: _Correction(
        503,
        "The records that this decision depends on cannot be read at the moment, so the call was not made. "
        "Try again later.",
        30,
    ),
    "approval_outdated": _Correction(
        403, "The same operation has been carried out since this approval was given." + _ASK_AGAIN
    ),
    "approval_context_changed": _Correction(
        403, "The records behind this operation have changed since this approval was requested." + _ASK_AGAIN
    ),
    "approval_insufficient": _Correction(
        403, "The policy now asks for the approval of more people than gave this one." + _ASK_AGAIN
    ),
}
# A call that the policy let through and that was not sent after all (phase C2). It had no effect, and it
# has used nothing up: neither its idempotency key nor an approval.
_NOT_SENT = {
    trusted.UNAVAILABLE: _Correction(
        503,
        "The records that this decision depends on could not be read again right before the call, so it was "
        "not made. Try again later.",
        30,
    ),
    RECORDS_CHANGED: _Correction(
        409,
        "The records behind this operation have changed since the decision a moment ago, so the call was not "
        "made. Call the tool again to have it decided on what they say now.",
    ),
    OUTDATED: _Correction(
        409,
        "What let this call through does not hold any more, so it was not made. Call the tool again to have "
        "it decided anew.",
    ),
    NOT_CONFIRMED: _Correction(
        503, "The decision could not be confirmed, so the call was not made. Try again later.", 30
    ),
}
_REPLAYED = (
    "This idempotency key belongs to an earlier call (the tool_call_id above); its answer is not kept. "
)


def _error_body(
    status: str, code: str | None, upstream: int | None, *, replay: bool = False
) -> dict[str, Any]:
    """The ``error`` of an answer about a call the policy let through: what the resource did with it."""
    if code is None:
        code = "upstream_rejected" if status == "rejected" else "upstream_error"
    known = status != "unknown" or code == HELD_BACK
    template = (_MESSAGES.get(code) if known else None) or _BY_STATUS[status]
    message = template.format(status=upstream if upstream is not None else "n/a")
    error: dict[str, Any] = {"code": code, "message": (_REPLAYED if replay else "") + message}
    if upstream is not None:
        error["upstream_status"] = upstream
    return error


@dataclass(slots=True)
class _Decided:
    decision: Decision
    result: DecisionResult
    risk: RiskAssessment
    status: str
    op_hash: str
    tool: ToolFacts | None
    connector: dict[str, Any]
    args: dict[str, Any]
    resource: str | None
    policy_hash: str
    idempotency_key: str  # what the resource gets, not what the agent sent
    user: UserFacts | None
    session_id: uuid.UUID
    labels: frozenset[str]
    exposure: Exposure  # of the agent, as the decision found it
    decided_at: datetime
    facts_sha256: str | None = None  # of the trusted records that the decision rests on
    memory: dict[str, Any] = field(default_factory=dict)
    basis: _Basis | None = None  # what has to be confirmed before anything is sent, if anything
    confirmed_at: datetime | None = None
    send_before: float | None = None  # time.monotonic(), of a confirmed call
    response: GatewayResult | None = None


def approval_view(row: Approval, now: datetime) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "status": effective_status(row, now).value,
        "tool": row.tool_name,
        "requested_at": row.requested_at.isoformat() if row.requested_at else None,
        "expires_at": row.expires_at.isoformat(),
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
        "execute_before": row.execute_before.isoformat() if row.execute_before else None,
        "decision_note": row.decision_note,
        "approvers_required": row.approvers_required,
    }
