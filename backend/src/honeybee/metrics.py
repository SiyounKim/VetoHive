"""Prometheus metrics (one registry per application instance).

Every label has a bounded set of values: decisions, reason codes and categories from fixed
vocabularies, route templates (never raw paths), HTTP methods and status codes. No metric
carries a tenant, agent, user or any request content, so an agent cannot grow the series count
and the endpoint reveals nothing about one tenant's activity (it is still operator-only: the
counters aggregate across tenants).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

from prometheus_client import (
    GC_COLLECTOR,
    PLATFORM_COLLECTOR,
    PROCESS_COLLECTOR,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
)
from prometheus_client.core import GaugeMetricFamily, Metric

from honeybee.domain import Severity
from honeybee.records import ADAPTERS

# Fast-path phases are sub-millisecond; connector and LLM-classifier phases take seconds.
_PHASE_BUCKETS = (0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
_HTTP_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 120.0)
_LABEL_RE = re.compile(r"[a-z][a-z0-9_.:-]{0,63}")
# The only values of these labels, so their series exist from start-up (see start_at_zero).
REFUSAL_STATUSES = ("401", "403")
WITHHELD_REASONS = ("unreadable", "inspection_failed", "not_recorded")
OUTCOMES = ("executed", "rejected", "failed", "unknown")
LOOKUP_RESULTS = ("executed", "not_executed", "inconclusive", "error")
FACTS_RESULTS = ("found", "not_found", "incomplete", "unavailable")
CONFIRMATIONS = ("confirmed", "records_changed", "facts_unavailable", "decision_outdated")
RECORD_RESULTS = ("found", "not_found", "stale", "unverified", "unavailable")
MEMORY_TRUST = ("trusted", "untrusted")
DROPPED_REASONS = ("expired", "backlog_full")


def label(value: object, default: str = "other") -> str:
    """A label value from a fixed vocabulary, or ``default`` for anything that does not look
    like one: a defect elsewhere must not turn a label into an unbounded string."""
    text = getattr(value, "value", value)
    return text if isinstance(text, str) and _LABEL_RE.fullmatch(text) else default


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        # Process CPU, memory and file descriptors; Python version and garbage collection.
        for collector in (PROCESS_COLLECTOR, PLATFORM_COLLECTOR, GC_COLLECTOR):
            self.registry.register(collector)
        self.build_info = Gauge(
            "honeybee_build_info",
            "Constant 1, labelled with the running version and API surface",
            ["version", "surface"],
            registry=self.registry,
        )
        # Labelled so that no series exists (and no expiry alert can fire) in a process that
        # does not serve HTTPS itself (honeybee.tls).
        self.tls_certificate_expiry = Gauge(
            "honeybee_tls_certificate_expiry_timestamp_seconds",
            "When the certificate this API surface serves expires (Unix time)",
            ["surface"],
            registry=self.registry,
        )
        # As the server showed it when this process last connected. No series without verified TLS.
        self.store_certificate_expiry = Gauge(
            "honeybee_store_certificate_expiry_timestamp_seconds",
            "When the certificate that the store showed last expires (Unix time)",
            ["store"],
            registry=self.registry,
        )

        # --- HTTP (all surfaces) ------------------------------------------------------
        self.http_requests = Counter(
            "honeybee_http_requests_total",
            "HTTP requests by route template, method and status code",
            ["route", "method", "status"],
            registry=self.registry,
        )
        self.http_latency = Histogram(
            "honeybee_http_request_duration_seconds",
            "HTTP request duration by route template",
            ["route", "method"],
            buckets=_HTTP_BUCKETS,
            registry=self.registry,
        )
        self.http_in_flight = Gauge(
            "honeybee_http_requests_in_flight", "HTTP requests being processed", registry=self.registry
        )

        # --- Gateway decisions --------------------------------------------------------
        self.tool_calls = Counter(
            "honeybee_tool_calls_total", "Tool-call decisions", ["decision"], registry=self.registry
        )
        self.decision_reasons = Counter(
            "honeybee_decision_reasons_total",
            "Policy reason codes behind tool-call decisions (a decision can carry several)",
            ["decision", "reason"],
            registry=self.registry,
        )
        self.gateway_latency = Histogram(
            "honeybee_gateway_overhead_seconds",
            "Gateway decision overhead (excluding upstream execution)",
            buckets=(0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0),
            registry=self.registry,
        )
        self.phase_latency = Histogram(
            "honeybee_phase_seconds",
            "Duration of each pipeline phase (tool_call: rate_limit, load, inspect, facts, decide, "
            "execute, settle, record; llm: rate_limit, load, inspect, decide, provider, record). "
            "facts runs within inspect: the question to the customer's records",
            ["pipeline", "phase"],
            buckets=_PHASE_BUCKETS,
            registry=self.registry,
        )
        self.upstream_latency = Histogram(
            "honeybee_upstream_seconds", "Connector execution time", registry=self.registry
        )
        self.upstream_refusals = Counter(
            "honeybee_upstream_refusals_total",
            "Calls a protected resource answered with 401 or 403: it did not accept the gateway's "
            "credential, receipt or authority for them (RR-24)",
            ["status"],
            registry=self.registry,
        )
        self.output_withheld = Counter(
            "honeybee_tool_output_withheld_total",
            "A resource's answers withheld from the agent because the gateway could not read them "
            "(reason=unreadable), inspecting them failed (reason=inspection_failed) or the outcome "
            "could not be recorded (reason=not_recorded); the agent is still told the call's status "
            "(RR-25)",
            ["reason"],
            registry=self.registry,
        )
        self.tool_call_outcomes = Counter(
            "honeybee_tool_call_outcomes_total",
            "Calls sent to a protected resource, by what became of them: executed, rejected by the "
            "resource, failed (certainly no effect) or unknown (it may or may not have run; RR-25)",
            ["status"],
            registry=self.registry,
        )
        self.outcome_lookups = Counter(
            "honeybee_outcome_lookups_total",
            "The gateway's own questions to a resource about a call of unknown outcome, by result: "
            "executed, not_executed, inconclusive or error",
            ["result"],
            registry=self.registry,
        )
        self.facts_lookups = Counter(
            "honeybee_facts_lookups_total",
            "The gateway's questions to the customer's records before a decision, by result: found, "
            "not_found, incomplete (a person decides without the word of a system that they can stand in "
            "for) or unavailable (the call is then denied, whatever the policy says)",
            ["result"],
            registry=self.registry,
        )
        self.confirmations = Counter(
            "honeybee_confirmations_total",
            "Calls let through that rest on records, by what came of asking for the records again right "
            "before sending: confirmed, records_changed, facts_unavailable, decision_outdated (the policy, a "
            "grant or the time do not allow it any more). Only confirmed calls are sent",
            ["result"],
            registry=self.registry,
        )
        self.record_lookups = Counter(
            "honeybee_record_lookups_total",
            "Records read at a payment provider, a support desk, a CRM or the financial authority before a "
            "decision, by result: found, not_found, stale (made before the question, or without a date), "
            "unverified (it did not prove who made it, for whom or for which question) or unavailable",
            ["kind", "provider", "result"],
            registry=self.registry,
        )
        self.memory_entries = Counter(
            "honeybee_memory_entries_total",
            "Entries read from memory stores that keep the gateway's labels, by what their label says "
            "(untrusted: also a missing or wrong label)",
            ["trust"],
            registry=self.registry,
        )
        # Set by the job in honeybee.gateway.outcomes (processes with background tasks).
        self.tool_calls_overdue = Gauge(
            "honeybee_tool_calls_overdue",
            "Calls, all tenants, let through over five minutes ago without a recorded outcome, as the "
            "job that marks them unknown last found them (above 0 for longer: marking them fails)",
            registry=self.registry,
        )
        self.tool_call_outcomes_kept = Gauge(
            "honeybee_tool_call_outcomes_kept",
            "Outcomes of tool calls that this process knows and the database has not taken yet. They are "
            "lost if it stops now, and somebody then has to find out what became of the calls",
            registry=self.registry,
        )
        self.idempotent_replays = Counter(
            "honeybee_idempotent_replays_total",
            "Calls answered from an earlier call with the same idempotency key, without reaching "
            "the resource (replayed, in_progress, key_reused)",
            ["outcome"],
            registry=self.registry,
        )
        self.findings = Counter(
            "honeybee_findings_total", "Detector findings", ["category", "severity"], registry=self.registry
        )
        self.detector_errors = Counter(
            "honeybee_detector_errors_total", "Detector failures", ["detector"], registry=self.registry
        )
        self.rate_limited = Counter(
            "honeybee_rate_limited_total",
            "Requests rejected by rate limits",
            ["scope"],
            registry=self.registry,
        )
        self.rate_limit_fallback = Counter(
            "honeybee_rate_limit_fallback_total",
            "Rate-limit checks answered by per-process buckets because Redis was unavailable",
            registry=self.registry,
        )
        self.auth_failures = Counter(
            "honeybee_auth_failures_total", "Failed authentications", ["kind"], registry=self.registry
        )
        self.approvals = Counter(
            "honeybee_approvals_total", "Approval lifecycle events", ["event"], registry=self.registry
        )

        # --- Security events and their consumers --------------------------------------
        self.security_events = Counter(
            "honeybee_security_events_total",
            "Committed security events by category and severity",
            ["category", "severity"],
            registry=self.registry,
        )
        self.event_consumer_failures = Counter(
            "honeybee_event_consumer_failures_total",
            "Event batches a consumer failed to process (automated response or notification skipped)",
            ["consumer"],
            registry=self.registry,
        )
        self.event_redeliveries = Counter(
            "honeybee_event_redeliveries_total",
            "Security events delivered by the outbox worker rather than right after commit "
            "(a consumer had failed, the process had stopped, or the event came from the CLI)",
            registry=self.registry,
        )
        # Updated by the outbox worker (processes with background tasks), from the database.
        self.event_outbox_pending = Gauge(
            "honeybee_event_outbox_pending",
            "Committed security events, all tenants, that not every consumer has handled yet",
            registry=self.registry,
        )
        self.event_outbox_oldest = Gauge(
            "honeybee_event_outbox_oldest_seconds",
            "Age of the oldest security event that not every consumer has handled (0 when none)",
            registry=self.registry,
        )
        self.webhook_deliveries = Counter(
            "honeybee_webhook_deliveries_total",
            "Attempts to deliver a webhook notification (delivered, refused, unavailable)",
            ["outcome"],
            registry=self.registry,
        )
        self.webhook_dropped = Counter(
            "honeybee_webhook_dropped_total",
            "Notifications given up: nobody took them in time (expired), or too many were waiting "
            "for one webhook (backlog_full)",
            ["reason"],
            registry=self.registry,
        )
        # Updated by the webhook worker (processes with background tasks), from the database.
        self.webhook_pending = Gauge(
            "honeybee_webhook_pending",
            "Notifications, all tenants, that an enabled webhook has not taken yet",
            registry=self.registry,
        )
        self.webhook_oldest = Gauge(
            "honeybee_webhook_oldest_seconds",
            "Age of the oldest notification that an enabled webhook has not taken (0 when none)",
            registry=self.registry,
        )
        self.worker_last_pass = Gauge(
            "honeybee_worker_last_pass_timestamp_seconds",
            "When a background worker of this process last finished a pass without an error",
            ["worker"],
            registry=self.registry,
        )
        # Updated by honeybee.maintenance (processes with background tasks), from the database.
        self.maintenance_last_success = Gauge(
            "honeybee_maintenance_last_success_timestamp_seconds",
            "When a job of the deployment last succeeded, by task: backup (deploy/backup), prune (the "
            "retention job) or audit (every audit trail verified, by the same job); 0 if it never did",
            ["task"],
            registry=self.registry,
        )
        self.audit_trails_broken = Gauge(
            "honeybee_audit_trails_broken",
            "Audit trails that were not whole when the retention job last verified all of them",
            registry=self.registry,
        )
        self.response_actions = Counter(
            "honeybee_response_actions_total",
            "Automated response actions",
            ["action", "status"],
            registry=self.registry,
        )

        # --- LLM proxy and MCP --------------------------------------------------------
        self.llm_requests = Counter(
            "honeybee_llm_requests_total",
            "Proxied LLM requests by outcome",
            ["outcome"],
            registry=self.registry,
        )
        self.llm_tokens = Counter(
            "honeybee_llm_tokens_total",
            "Tokens reported by LLM providers",
            ["provider", "direction"],
            registry=self.registry,
        )
        self.llm_upstream_latency = Histogram(
            "honeybee_llm_upstream_seconds",
            "LLM provider call duration",
            ["provider"],
            buckets=(0.25, 0.5, 1, 2, 5, 10, 20, 40, 80, 160),
            registry=self.registry,
        )
        self.mcp_requests = Counter(
            "honeybee_mcp_requests_total",
            "MCP JSON-RPC requests by method",
            ["method"],
            registry=self.registry,
        )

    def set_build_info(self, version: str, surface: str) -> None:
        self.build_info.labels(version, surface).set(1)

    def count_detector_failures(self, detectors: Iterable[str]) -> None:
        for name in detectors:
            self.detector_errors.labels(label(name)).inc()

    def start_at_zero(
        self,
        *,
        event_categories: Iterable[str] = (),
        detectors: Iterable[str] = (),
        consumers: Iterable[str] = (),
    ) -> None:
        """Export 0 now for the labelled series that alert rules watch with ``increase()``.

        prometheus-client creates a labelled series at its first ``inc()``, so Prometheus would
        first see it at 1. ``increase()`` has no earlier sample to compare with, and the first
        critical event, detector failure, consumer failure, refusal by a resource or withheld
        answer would never alert. Idempotent.
        """
        for category in event_categories:
            for severity in Severity:
                self.security_events.labels(label(category), severity.value)
        for name in detectors:
            self.detector_errors.labels(label(name))
        for name in consumers:
            self.event_consumer_failures.labels(label(name))
        for status in REFUSAL_STATUSES:
            self.upstream_refusals.labels(status)
        for reason in WITHHELD_REASONS:
            self.output_withheld.labels(reason)
        for status in OUTCOMES:
            self.tool_call_outcomes.labels(status)
        for result in LOOKUP_RESULTS:
            self.outcome_lookups.labels(result)
        for result in FACTS_RESULTS:
            self.facts_lookups.labels(result)
        for result in CONFIRMATIONS:
            self.confirmations.labels(result)
        for provider, adapter in ADAPTERS.items():
            for kind in adapter.kinds:
                for result in RECORD_RESULTS:
                    self.record_lookups.labels(kind.value, provider, result)
        for trust in MEMORY_TRUST:
            self.memory_entries.labels(trust)
        for reason in DROPPED_REASONS:
            self.webhook_dropped.labels(reason)
        for failure in ("agent_issuer_unavailable", "user_issuer_unavailable"):
            self.auth_failures.labels(failure)

    def watch_pool(self, pool: Any, capacity: int) -> None:
        """Expose a SQLAlchemy connection pool's occupancy, read at scrape time."""
        self.registry.register(_PoolCollector(pool, capacity))


class _PoolCollector:
    """Database pool gauges computed on scrape (no background sampling)."""

    def __init__(self, pool: Any, capacity: int) -> None:
        self._pool = pool
        self._capacity = capacity

    def collect(self) -> Iterator[Metric]:
        checked_out = getattr(self._pool, "checkedout", None)
        checked_in = getattr(self._pool, "checkedin", None)
        if not callable(checked_out) or not callable(checked_in):  # e.g. NullPool
            return
        connections = GaugeMetricFamily(
            "honeybee_db_pool_connections",
            "Database connections held by this process (in_use: checked out by a transaction)",
            labels=["state"],
        )
        connections.add_metric(["in_use"], float(checked_out()))
        connections.add_metric(["idle"], float(checked_in()))
        yield connections
        yield GaugeMetricFamily(
            "honeybee_db_pool_max_connections",
            "Pool size plus allowed overflow: in_use at this value means transactions queue",
            value=float(self._capacity),
        )
