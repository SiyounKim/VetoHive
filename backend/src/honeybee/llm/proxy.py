"""LLM proxy: agents reach models only through the same controls as tool calls.

Phases (each database phase is a short tenant-scoped transaction):

A. **Load** (read-only): tenant, agent, active policy, session classification (with what the
   agent took in through its other sessions lately: ``honeybee.policy.flow``). Requests the
   policy refuses outright stop here, before any scanning cost is spent (they are still
   recorded in phase C).
B. **Inspect** (no transaction): redact credentials (always) and policy-selected data types from
   the prompt, and scan every message at full length (injection, sensitive data, honeytokens,
   the optional classifier). Each message is scanned once per session: a resent conversation
   history reuses earlier results and does not raise the same events again.
C. **Decide** (write): reload state under the session lock, re-run the deterministic
   authorization (status, kill switch, model allowlist, caps, provider classification limit,
   prompt risk), reserve the token budget, and commit the request record, events, usage and
   an audit entry *before* the provider is called.
D. **Call** the provider (no transaction), bounded by a wall-clock timeout.
E. **Record** (write): scan the completion; withhold it when its attack risk reaches the policy
   threshold, otherwise redact; reconcile usage with the reported tokens; raise session labels.

Neither prompts nor completions are stored, only SHA-256 digests and counts. A detector can
add risk; nothing in this module lets a model output relax a decision.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from opentelemetry.trace import Span
from sqlalchemy import func, select

from honeybee.canonical import sha256_canonical
from honeybee.db.models import Agent, AgentSession, LlmRequest, Tenant, UsageDaily
from honeybee.detection.base import DetectionContext, Finding, RiskAssessment, Surface
from honeybee.detection.dlp import redact_text
from honeybee.detection.taxonomy import DECEPTION_CATEGORIES
from honeybee.domain import AgentStatus, DataClassification, Severity, TenantStatus
from honeybee.events import (
    EventContext,
    event_from_denial,
    events_from_findings,
    inspection_incomplete,
    make_event,
    store,
)
from honeybee.gateway.output import ALWAYS_REDACT, DATA_CATEGORIES
from honeybee.gateway.service import INJECTION_CATEGORIES, GatewayResult, GatewayService, PrincipalGoneError
from honeybee.gateway.state import (
    DEFAULT_SESSION,
    load_agent,
    lock_session,
    meter_usage,
    session_by_id,
    session_facts,
    take_in,
)
from honeybee.llm.base import ChatMessage, ChatRequest, ChatResponse, Effort, ProviderError, estimate_tokens
from honeybee.metrics import label
from honeybee.policy.document import LLMPolicy, PolicySettings
from honeybee.policy.flow import Exposure, carried_over
from honeybee.policy.glob import any_match
from honeybee.services import Services
from honeybee.telemetry import mark_error, phase, span

log = logging.getLogger("honeybee.llm")

# Message overhead the providers add around each message (role markers etc.), for estimates.
_PER_MESSAGE_TOKENS = 4
_SCAN_CACHE_ENTRIES = 20_000


@dataclass(frozen=True, slots=True)
class LLMCallInput:
    provider: str
    model: str
    messages: tuple[ChatMessage, ...]
    system: str | None = None
    max_tokens: int = 1024
    temperature: float | None = None
    effort: Effort | None = None
    json_output: bool = False
    session_id: str | None = None
    user_context: str | None = None  # a signed user token, as for tool calls: it can name the session

    @property
    def prompt_chars(self) -> int:
        return len(self.system or "") + sum(len(m.content) for m in self.messages)


@dataclass(frozen=True, slots=True)
class Verdict:
    code: str  # "allow" or a reason code
    message: str = ""
    http_status: int = 200
    outcome: str = "pending"  # LlmRequest.outcome when refused

    @property
    def allowed(self) -> bool:
        return self.code == "allow"


ALLOW = Verdict("allow")


def authorize(
    *,
    tenant: Tenant,
    agent: Agent,
    llm: LLMPolicy,
    call: LLMCallInput,
    provider_available: bool,
    session_classification: DataClassification,
    attack_level: Severity | None,
    user_context_error: str | None = None,
    failed_detectors: frozenset[str] = frozenset(),
    settings: PolicySettings | None = None,
) -> Verdict:
    """Deterministic authorization of one LLM request. The first failing check decides.

    A prompt is data leaving for a third party: when a detector failed or timed out, it is not
    forwarded (there is no approval step for LLM requests, so "require_approval" refuses as "deny"
    does). The policy can say otherwise: for every detector (``incomplete_inspection_action``) or
    for a classifier it calls advisory. Redaction and the limits on data classes do not depend on
    any detector's findings.
    """
    settings = settings or PolicySettings()
    if tenant.status != TenantStatus.ACTIVE.value:
        return Verdict("tenant_inactive", "Tenant is not active", 403, "denied")
    if tenant.kill_switch:
        return Verdict("tenant_kill_switch", "Tenant-wide emergency stop is active", 403, "denied")
    if agent.status != AgentStatus.ACTIVE.value:
        return Verdict(f"agent_{agent.status}", f"Agent is {agent.status}", 403, "denied")
    if not llm.enabled:
        return Verdict("llm_disabled", "The tenant policy does not enable the LLM proxy", 403, "denied")
    if llm.agent_roles and not set(llm.agent_roles) & set(agent.roles or []):
        return Verdict("llm_role_missing", "Agent holds no role that may use the LLM proxy", 403, "denied")
    if user_context_error is not None:  # never degrades to "no user", as for tool calls
        return Verdict("user_context_invalid", f"User context rejected: {user_context_error}", 403, "denied")
    if not any_match(llm.allowed_models, f"{call.provider}:{call.model}"):
        return Verdict("model_not_allowed", "Model is not allowed by the tenant policy", 403, "denied")
    if call.max_tokens > llm.max_tokens_cap:
        return Verdict(
            "max_tokens_exceeds_cap",
            f"max_tokens exceeds the policy cap of {llm.max_tokens_cap}",
            422,
            "denied",
        )
    if len(call.messages) > llm.max_messages:
        return Verdict("too_many_messages", f"At most {llm.max_messages} messages", 422, "denied")
    if call.prompt_chars > llm.max_prompt_chars:
        return Verdict("prompt_too_large", f"Prompt exceeds {llm.max_prompt_chars} characters", 413, "denied")
    limit = llm.provider_max_classification.get(call.provider)
    if limit is not None and session_classification > limit:
        return Verdict(
            "classification_exceeds_provider_limit",
            f"This session, or a recent one of this agent, has handled {session_classification.value} "
            f"data; the policy allows at most {limit.value} for this provider",
            403,
            "denied",
        )
    if not provider_available:
        return Verdict(
            "provider_unavailable", "The provider is not configured on this deployment", 503, "failed"
        )
    if settings.incomplete_inspection_action != "allow" and not settings.only_advice_is_missing(
        failed_detectors
    ):
        return Verdict(
            "inspection_incomplete",
            "The prompt could not be fully inspected (a detector failed or timed out); it was not forwarded",
            503,
            "failed",
        )
    if attack_level is not None and llm.block_prompt_at is not None and attack_level >= llm.block_prompt_at:
        return Verdict(
            "prompt_risk_threshold", "The prompt was blocked: it contains content that looks like an attack",
            403, "blocked",
        )  # fmt: skip
    return ALLOW


def attack_risk(risk: RiskAssessment) -> RiskAssessment:
    """Findings that indicate an attack. Sensitive data is handled by redaction instead."""
    return RiskAssessment(tuple(f for f in risk.findings if f.category not in DATA_CATEGORIES))


def injection_seen(findings: tuple[Finding, ...] | list[Finding]) -> bool:
    return any(
        f.category in INJECTION_CATEGORIES and f.effective_severity >= Severity.MEDIUM for f in findings
    )


def labels_from(risk: RiskAssessment) -> set[str]:
    """What the session takes in with an inspected text. One that a detector could not look at may say
    anything, so it counts as untrusted content, as a tool's output does (W15)."""
    labels = {"injection_observed"} if injection_seen(risk.findings) else set()
    if risk.detector_errors:
        labels.add("untrusted_content")
    return labels


def price_micros(llm: LLMPolicy, provider: str, model: str, input_tokens: int, output_tokens: int) -> int:
    """Cost in micro-USD from the tenant's price table (USD per million tokens = micro-USD per token)."""
    for price in llm.pricing:
        if any_match([price.model], f"{provider}:{model}"):
            return round(input_tokens * price.input_usd_per_mtok + output_tokens * price.output_usd_per_mtok)
    return 0


@dataclass(frozen=True, slots=True)
class _Reservation:
    """Budget held at decision time: estimated input plus the full ``max_tokens``."""

    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def total(self) -> int:
        return self.input_tokens + self.output_tokens


@dataclass(frozen=True, slots=True)
class _SessionName:
    """Which session a request belongs to, and whether the agent or a signed user token named it."""

    external: str
    signed: bool
    user: str | None
    user_error: str | None


@dataclass(frozen=True, slots=True)
class _Held:
    """What the record phase needs from the decision."""

    session_id: uuid.UUID
    exposure: Exposure
    user: str | None


@dataclass(slots=True)
class _Inspected:
    system: str | None
    messages: tuple[ChatMessage, ...]
    redactions: dict[str, int]
    risk: RiskAssessment  # every message, cached results included (drives the decision)
    new_findings: list[Finding] = field(default_factory=list)  # first seen in this session (events)
    prompt_sha256: str = ""
    estimated_input: int = 0


class LLMProxyService:
    def __init__(self, services: Services, gateway: GatewayService):
        self.s = services
        self.gateway = gateway
        self._scan_cache: OrderedDict[str, RiskAssessment] = OrderedDict()
        self._budget_event_seen: dict[str, float] = {}

    # ------------------------------------------------------------------ public entry point
    async def chat(
        self, principal: Any, call: LLMCallInput, *, source_ip: str | None, request_id: str
    ) -> GatewayResult:
        # Span attributes: identifiers, the provider (when configured) and decisions; never the
        # model name, prompts or completions (honeybee.telemetry).
        attributes = {
            "honeybee.request_id": request_id,
            "honeybee.tenant.id": str(principal.tenant_id),
            "honeybee.agent.id": str(principal.agent_id),
        }
        with span(self.s.tracer, "llm.chat", attributes) as current:
            result = await self._chat(principal, call, source_ip, current)
            current.set_attribute("honeybee.gateway.status", result.http_status)
            return result

    async def _chat(
        self, principal: Any, call: LLMCallInput, source_ip: str | None, current: Span
    ) -> GatewayResult:
        tracer, metrics = self.s.tracer, self.s.metrics
        started = time.perf_counter()
        with phase(tracer, metrics, "llm", "rate_limit"):
            limited = await self.gateway.rate_limit(principal, prefix="llm-")
        if limited is not None:
            current.set_attribute("honeybee.decision", "rate_limited")
            return limited
        request_uuid = uuid.uuid4()
        current.set_attribute("honeybee.llm_request.id", str(request_uuid))
        if self.s.llm.get(call.provider) is not None:  # configured names only: never agent text
            current.set_attribute("honeybee.llm.provider", call.provider)

        # ---- A: load
        with phase(tracer, metrics, "llm", "load"):
            async with self.s.db.tenant_tx(principal.tenant_id) as tx:
                found = await load_agent(tx, tenant_id=principal.tenant_id, agent_id=principal.agent_id)
                if found is None:
                    raise PrincipalGoneError
                tenant, agent, exposure = found
                policy = await self.s.policies.active(tx, principal.tenant_id)
                user, user_error, sid = self.gateway.user_context(tenant, agent, call.user_context)
                named = _SessionName(
                    external=sid or call.session_id or DEFAULT_SESSION,
                    signed=sid is not None,
                    user=user.subject if user else None,
                    user_error=user_error,
                )
                carried = carried_over(
                    exposure, policy.document.settings, signed=named.signed, now=self.s.clock.now()
                )
                row = (
                    await tx.execute(
                        select(AgentSession.labels, AgentSession.max_classification).where(
                            AgentSession.agent_id == agent.id, AgentSession.external_id == named.external
                        )
                    )
                ).one_or_none()
                own = DataClassification(row[1]) if row else DataClassification.PUBLIC
                labels = frozenset(row[0] or [] if row else []) | carried.labels
                pre = authorize(
                    tenant=tenant,
                    agent=agent,
                    llm=policy.document.llm,
                    call=call,
                    provider_available=self.s.llm.get(call.provider) is not None,
                    session_classification=max(own, carried.max_classification),
                    attack_level=None,
                    user_context_error=named.user_error,
                )

        # ---- B: inspect (skipped when the request is refused anyway)
        llm = policy.document.llm
        with phase(tracer, metrics, "llm", "inspect"):
            if pre.allowed:
                inspected = await self._inspect(principal, call, llm, named.external, labels)
            else:
                inspected = _Inspected(call.system, call.messages, {}, RiskAssessment())

        # ---- C: decide, reserve, record
        with phase(tracer, metrics, "llm", "decide"):
            verdict, reserved, held = await self._decide(
                principal, call, inspected, request_uuid, named, source_ip, started
            )
        current.set_attribute("honeybee.decision", "allow" if verdict.allowed else "deny")
        current.set_attribute("honeybee.decision.reasons", [label(verdict.code)])
        current.set_attribute("honeybee.risk.level", inspected.risk.level.value)
        if not verdict.allowed:
            self.s.metrics.llm_requests.labels(verdict.outcome).inc()
            return self._refusal(verdict, request_uuid, inspected)

        # ---- D: call the provider
        provider = self.s.llm.get(call.provider)
        assert provider is not None  # checked in phase C
        request = ChatRequest(
            model=call.model,
            messages=inspected.messages,
            system=inspected.system,
            max_tokens=call.max_tokens,
            temperature=call.temperature,
            effort=call.effort,
            json_output=call.json_output,
        )
        settings = self.s.settings
        deadline = settings.llm_timeout_seconds * (settings.llm_max_retries + 1) + 5
        upstream_start = time.perf_counter()
        response: ChatResponse | None = None
        error: ProviderError | None = None
        with phase(tracer, metrics, "llm", "provider") as provider_span:
            try:
                response = await asyncio.wait_for(provider.chat(request), timeout=deadline)
            except ProviderError as exc:
                error = exc
            except TimeoutError:
                error = ProviderError(call.provider, "deadline exceeded", kind="timeout")
            except Exception as exc:  # an adapter defect: record the failure, keep the reservation
                log.exception("LLM provider %s raised an unexpected error", call.provider)
                error = ProviderError(call.provider, type(exc).__name__, kind="invalid_response")
            if error is not None:
                mark_error(provider_span, f"provider.{label(error.kind)}")
        upstream = time.perf_counter() - upstream_start
        self.s.metrics.llm_upstream_latency.labels(call.provider).observe(upstream)

        # ---- E: record
        with phase(tracer, metrics, "llm", "record"):
            return await self._record(
                principal, call, llm, inspected, request_uuid, held, reserved, response, error, started
            )

    # ------------------------------------------------------------------ phase B
    async def _inspect(
        self, principal: Any, call: LLMCallInput, llm: LLMPolicy, external: str, labels: frozenset[str]
    ) -> _Inspected:
        types = set(ALWAYS_REDACT) | set(llm.redact_prompt)
        totals: dict[str, int] = {}

        def redact(text: str) -> str:
            out, counts = redact_text(text, types)
            for k, n in counts.items():
                totals[k] = totals.get(k, 0) + n
            return out

        system = redact(call.system) if call.system else None
        messages = tuple(ChatMessage(m.role, redact(m.content)) for m in call.messages)

        ctx = DetectionContext(
            surface=Surface.LLM_PROMPT,
            session_labels=labels,
            agent_id=str(principal.agent_id),
            tenant_id=str(principal.tenant_id),
        )
        parts = ([("system", call.system)] if call.system else []) + [
            (m.role, m.content) for m in call.messages
        ]
        risk = RiskAssessment()
        fresh: list[Finding] = []
        for role, content in parts:
            key = hashlib.sha256(
                f"{principal.tenant_id}\x00{principal.agent_id}\x00{external}\x00{role}\x00".encode()
                + content.encode("utf-8", "surrogatepass")
            ).hexdigest()
            cached = self._scan_cache.get(key)
            if cached is not None:
                self._scan_cache.move_to_end(key)
                risk = risk.merged(cached)
                continue
            part = await self.s.detection.scan_full_async(content, ctx)
            self.s.metrics.count_detector_failures(part.failed_detectors)
            if not part.detector_errors:  # a failed scan is retried next time, not trusted
                self._scan_cache[key] = RiskAssessment(part.findings)
                if len(self._scan_cache) > _SCAN_CACHE_ENTRIES:
                    self._scan_cache.popitem(last=False)
            risk = risk.merged(part)
            fresh.extend(part.findings)
        forwarded = {
            "model": f"{call.provider}:{call.model}",
            "system": system,
            "messages": [[m.role, m.content] for m in messages],
        }
        estimate = sum(estimate_tokens(m.content) + _PER_MESSAGE_TOKENS for m in messages)
        estimate += estimate_tokens(system) if system else 0
        return _Inspected(
            system=system,
            messages=messages,
            redactions=totals,
            risk=risk,
            new_findings=fresh,
            prompt_sha256=sha256_canonical(forwarded),
            estimated_input=estimate,
        )

    # ------------------------------------------------------------------ phase C
    async def _decide(
        self,
        principal: Any,
        call: LLMCallInput,
        inspected: _Inspected,
        request_uuid: uuid.UUID,
        named: _SessionName,
        source_ip: str | None,
        started: float,
    ) -> tuple[Verdict, _Reservation, _Held]:
        s = self.s
        now = s.clock.now()
        tid = principal.tenant_id
        attack = attack_risk(inspected.risk)
        async with s.db.tenant_tx(tid) as tx:
            found = await load_agent(tx, tenant_id=tid, agent_id=principal.agent_id)
            if found is None:
                raise PrincipalGoneError
            tenant, agent, exposure = found
            policy = await s.policies.active(tx, tid)
            llm = policy.document.llm
            session = await lock_session(
                tx, tenant_id=tid, agent_id=agent.id, external_id=named.external, now=now
            )
            carried = carried_over(exposure, policy.document.settings, signed=named.signed, now=now)
            verdict = authorize(
                tenant=tenant,
                agent=agent,
                llm=llm,
                call=call,
                provider_available=s.llm.get(call.provider) is not None,
                session_classification=session_facts(session, carried).effective_classification,
                attack_level=attack.level if attack.findings else None,
                user_context_error=named.user_error,
                failed_detectors=inspected.risk.failed_detectors,
                settings=policy.document.settings,
            )
            # Before the budget: see the order of locks in honeybee.gateway.state.
            seen = labels_from(inspected.risk)
            if not verdict.allowed:  # no model reads it, and a second attempt is inspected again
                seen.discard("untrusted_content")
            if seen:
                await take_in(tx, session, exposure, labels=seen, now=now)
            reserved = _Reservation()
            if verdict.allowed:
                wanted = _Reservation(inspected.estimated_input, call.max_tokens)
                verdict = await self._reserve(tx, tenant_id=tid, agent=agent, llm=llm, day=now.date(),
                                              wanted=wanted)  # fmt: skip
                if verdict.allowed:
                    reserved = wanted

            tx.add(
                LlmRequest(
                    id=request_uuid,
                    tenant_id=tid,
                    agent_id=agent.id,
                    session_id=session.id,
                    api_key_id=principal.key_id,
                    provider=call.provider[:32],
                    model=call.model[:128],
                    max_tokens=call.max_tokens,
                    reserved_tokens=reserved.total,
                    outcome="pending" if verdict.allowed else verdict.outcome,
                    reason_codes=[] if verdict.allowed else [verdict.code],
                    risk_level=inspected.risk.level.value,
                    findings_count=len(inspected.risk.findings),
                    redactions_count=sum(inspected.redactions.values()),
                    prompt_sha256=inspected.prompt_sha256
                    or sha256_canonical({"model": f"{call.provider}:{call.model}", "refused": verdict.code}),
                    created_at=now,
                    completed_at=None if verdict.allowed else now,
                    latency_ms=None if verdict.allowed else round((time.perf_counter() - started) * 1000, 3),
                )
            )
            await tx.flush()

            ectx = EventContext(
                tenant_id=tid,
                occurred_at=now,
                agent_id=agent.id,
                session_id=session.id,
                user_subject=named.user,
                extra={"llm_request_id": str(request_uuid), "model": f"{call.provider}:{call.model}"[:160]},
            )
            action = {"prompt_risk_threshold": "blocked"}.get(verdict.code) or (
                "redacted" if inspected.redactions else "observed"
            )
            events = events_from_findings(
                ectx, inspected.new_findings, surface="llm_prompt", action_taken=action
            )
            if not verdict.allowed:
                denial = event_from_denial(ectx, [verdict.code], verdict.message)
                if denial is not None:
                    events.append(denial)
                if verdict.code == "token_budget_exhausted" and self._first_budget_event(agent.id):
                    events.append(
                        make_event(
                            ectx,
                            event_type="token_budget",
                            category="resource_exhaustion",
                            severity=Severity.LOW,
                            title="LLM token budget exhausted",
                            description=verdict.message,
                            action_taken="throttled",
                        )
                    )
            if inspected.risk.detector_errors:
                consequence = "the session is treated as untrusted" if verdict.allowed else "not forwarded"
                events.append(
                    inspection_incomplete(
                        ectx,
                        inspected.risk.detector_errors,
                        surface="llm_prompt",
                        consequence=consequence,
                        action_taken="observed" if verdict.allowed else "blocked",
                        forwarded=verdict.allowed,
                    )
                )
            await store(tx, events)
            await s.audit.append(
                tx,
                tenant_id=tid,
                actor_type="agent",
                actor_id=f"agent:{agent.id}",
                action="llm_request.decision",
                target_type="llm_model",
                target_id=f"{call.provider}:{call.model}"[:128],
                outcome="allow" if verdict.allowed else "deny",
                occurred_at=now,
                details={
                    "llm_request_id": str(request_uuid),
                    "reasons": [] if verdict.allowed else [verdict.code],
                    "policy_version": policy.version,
                    "prompt_sha256": inspected.prompt_sha256 or None,
                    "reserved_tokens": reserved.total,
                    "risk_level": inspected.risk.level.value,
                    "prompt_redactions": inspected.redactions,
                    "user": named.user,
                    "source_ip": source_ip,
                    "key_id": principal.key_id,
                },
            )
            held = _Held(session.id, exposure, named.user)
        return verdict, reserved, held

    async def _reserve(
        self, tx: Any, *, tenant_id: uuid.UUID, agent: Agent, llm: LLMPolicy, day: Any, wanted: _Reservation
    ) -> Verdict:
        """Check and hold the daily token budget atomically (row lock, plus a tenant lock when a
        tenant-wide budget applies), so concurrent requests cannot overshoot it."""
        # Creates the row if needed; ON CONFLICT DO UPDATE holds its lock until commit.
        await meter_usage(tx, tenant_id=tenant_id, agent_id=agent.id, day=day, llm_requests=0)
        used = (
            await tx.execute(
                select(UsageDaily.llm_input_tokens + UsageDaily.llm_output_tokens).where(
                    UsageDaily.agent_id == agent.id, UsageDaily.day == day
                )
            )
        ).scalar_one()
        tokens = wanted.total
        limit = agent.daily_token_budget or llm.agent_daily_token_budget
        if limit is not None and int(used) + tokens > limit:
            return Verdict(
                "token_budget_exhausted",
                f"Agent daily token budget ({limit}) would be exceeded",
                429,
                "budget_exceeded",
            )
        if llm.tenant_daily_token_budget is not None:
            await tx.execute(select(func.pg_advisory_xact_lock(_budget_lock_key(tenant_id))))
            tenant_used = (
                await tx.execute(
                    select(
                        func.coalesce(func.sum(UsageDaily.llm_input_tokens + UsageDaily.llm_output_tokens), 0)
                    ).where(UsageDaily.day == day)
                )
            ).scalar_one()
            if int(tenant_used) + tokens > llm.tenant_daily_token_budget:
                return Verdict(
                    "token_budget_exhausted",
                    f"Tenant daily token budget ({llm.tenant_daily_token_budget}) would be exceeded",
                    429,
                    "budget_exceeded",
                )
        await meter_usage(
            tx,
            tenant_id=tenant_id,
            agent_id=agent.id,
            day=day,
            llm_requests=1,
            llm_input_tokens=wanted.input_tokens,
            llm_output_tokens=wanted.output_tokens,
        )
        return ALLOW

    def _first_budget_event(self, agent_id: uuid.UUID) -> bool:
        key = str(agent_id)
        now_m = time.monotonic()
        if now_m - self._budget_event_seen.get(key, -1e9) < 60:
            return False
        if len(self._budget_event_seen) > 50_000:
            self._budget_event_seen.clear()
        self._budget_event_seen[key] = now_m
        return True

    # ------------------------------------------------------------------ phase E
    async def _record(
        self,
        principal: Any,
        call: LLMCallInput,
        llm: LLMPolicy,
        inspected: _Inspected,
        request_uuid: uuid.UUID,
        held: _Held,
        reserved: _Reservation,
        response: ChatResponse | None,
        error: ProviderError | None,
        started: float,
    ) -> GatewayResult:
        s = self.s
        now = s.clock.now()
        tid = principal.tenant_id
        completion_risk = RiskAssessment()
        content: str | None = None
        quarantined = False
        completion_redactions: dict[str, int] = {}
        if response is not None:
            ctx = DetectionContext(
                surface=Surface.LLM_COMPLETION, agent_id=str(principal.agent_id), tenant_id=str(tid)
            )
            completion_risk = await s.detection.scan_full_async(response.text, ctx)
            s.metrics.count_detector_failures(completion_risk.failed_detectors)
            attack = attack_risk(completion_risk)
            threshold = llm.quarantine_completion_at
            if threshold is not None and attack.findings and attack.level >= threshold:
                quarantined = True
            else:
                content, completion_redactions = redact_text(
                    response.text, set(ALWAYS_REDACT) | set(llm.redact_completion)
                )

        if response is not None:
            input_tokens, output_tokens = response.input_tokens, response.output_tokens
            cost = price_micros(llm, call.provider, call.model, input_tokens, output_tokens)
            outcome = "quarantined" if quarantined else "completed"
        else:
            assert error is not None
            # The provider may have processed (and billed) a request that timed out or answered
            # garbage: keep the reservation then. Refused or unreachable requests release it.
            kept = error.kind in ("timeout", "invalid_response")
            input_tokens = inspected.estimated_input if kept else 0
            output_tokens = call.max_tokens if kept else 0
            cost = price_micros(llm, call.provider, call.model, input_tokens, output_tokens) if kept else 0
            outcome = "failed"
        latency_ms = round((time.perf_counter() - started) * 1000, 3)

        async with s.db.tenant_tx(tid) as tx:
            row = await tx.get(LlmRequest, request_uuid, with_for_update=True)
            assert row is not None
            row.outcome = outcome
            row.input_tokens = input_tokens
            row.output_tokens = output_tokens
            row.cost_micros = cost
            row.latency_ms = latency_ms
            row.completed_at = now
            row.finish_reason = (response.finish_reason or "")[:32] or None if response else None
            row.error_code = f"provider_{error.kind}"[:64] if error else None
            row.completion_sha256 = hashlib.sha256(response.text.encode()).hexdigest() if response else None
            row.findings_count = len(inspected.risk.findings) + len(completion_risk.findings)
            row.redactions_count = sum(inspected.redactions.values()) + sum(completion_redactions.values())
            row.risk_level = max(inspected.risk.level, completion_risk.level).value
            if seen := labels_from(completion_risk):  # before the usage row: see the order of locks
                session = await session_by_id(tx, held.session_id)
                if session is not None:
                    await take_in(tx, session, held.exposure, labels=seen, now=now)
            await meter_usage(
                tx,
                tenant_id=tid,
                agent_id=principal.agent_id,
                day=row.created_at.date(),  # the day the reservation was booked on
                llm_input_tokens=input_tokens - reserved.input_tokens,
                llm_output_tokens=output_tokens - reserved.output_tokens,
                llm_cost_micros=cost,
            )
            events = []
            if completion_risk.findings or completion_risk.detector_errors:
                ectx = EventContext(
                    tenant_id=tid,
                    occurred_at=now,
                    agent_id=principal.agent_id,
                    session_id=held.session_id,
                    user_subject=held.user,
                    extra={
                        "llm_request_id": str(request_uuid),
                        "model": f"{call.provider}:{call.model}"[:160],
                    },
                )
                action = "quarantined" if quarantined else "redacted" if completion_redactions else "observed"
                events = events_from_findings(
                    ectx, completion_risk.findings, surface="llm_completion", action_taken=action
                )
                if completion_risk.detector_errors:
                    events.append(
                        inspection_incomplete(
                            ectx,
                            completion_risk.detector_errors,
                            surface="llm_completion",
                            consequence="the session is treated as untrusted",
                            action_taken=action,
                        )
                    )
            await store(tx, events)

        s.metrics.llm_requests.labels(outcome).inc()
        if response is not None:
            s.metrics.llm_tokens.labels(call.provider, "input").inc(input_tokens)
            s.metrics.llm_tokens.labels(call.provider, "output").inc(output_tokens)
        for f in (*inspected.risk.findings, *completion_risk.findings):
            s.metrics.findings.labels(f.category, f.effective_severity.value).inc()

        body: dict[str, Any] = {"llm_request_id": str(request_uuid)}
        if error is not None:
            log.warning("LLM provider %s failed: %s", call.provider, error)
            body["status"] = "failed"
            body["error"] = {
                "code": "provider_error",
                "message": "The model provider did not complete the request.",
                "retryable": error.retryable,
            }
            if self._verbose():
                body["error"]["provider_status"] = error.status
                body["error"]["kind"] = error.kind
            return GatewayResult(504 if error.kind == "timeout" else 502, body)
        assert response is not None
        body.update(
            {
                "status": outcome,
                "provider": call.provider,
                "model": response.model,
                "content": content,
                "finish_reason": response.finish_reason,
                "quarantined": quarantined,
                "content_trust": "untrusted" if labels_from(completion_risk) else "model_output",
                "usage": {
                    "input_tokens": input_tokens,
                    "output_tokens": output_tokens,
                    "cost_usd": round(cost / 1_000_000, 6),
                },
                "redactions": {"prompt": inspected.redactions, "completion": completion_redactions},
            }
        )
        if quarantined:
            body["quarantine"] = {
                "reason": "Completion withheld by Honeybee: it contains content that looks like an attack. "
                "A security reviewer can investigate this request.",
            }
        if self._verbose():
            body["risk"] = {
                "prompt": _risk_view(inspected.risk),
                "completion": _risk_view(completion_risk),
            }
        return GatewayResult(200, body)

    # ------------------------------------------------------------------ responses
    def _verbose(self) -> bool:
        return bool(self.s.settings.verbose_agent_errors)

    def _refusal(self, verdict: Verdict, request_uuid: uuid.UUID, inspected: _Inspected) -> GatewayResult:
        body: dict[str, Any] = {"llm_request_id": str(request_uuid), "status": verdict.outcome}
        configuration = verdict.http_status in (413, 422, 503) or verdict.code in (
            "llm_disabled", "model_not_allowed", "token_budget_exhausted",
        )  # fmt: skip
        if self._verbose() or configuration:
            body["error"] = {"code": verdict.code, "message": verdict.message}
        else:
            body["error"] = {"code": "denied", "message": "The request was denied by policy."}
        if self._verbose() and inspected.risk.findings:
            body["risk"] = {"prompt": _risk_view(inspected.risk)}
        headers = {"Retry-After": "3600"} if verdict.code == "token_budget_exhausted" else {}
        return GatewayResult(verdict.http_status, body, headers)


def _risk_view(risk: RiskAssessment) -> dict[str, Any]:
    # Deception categories are never revealed to agents (ADR-0008).
    return {"level": risk.level.value, "categories": sorted(set(risk.categories) - DECEPTION_CATEGORIES)}


def _budget_lock_key(tenant_id: uuid.UUID) -> int:
    digest = hashlib.sha256(b"honeybee:llm-budget:" + tenant_id.bytes).digest()
    return int.from_bytes(digest[:8], "big", signed=True)
