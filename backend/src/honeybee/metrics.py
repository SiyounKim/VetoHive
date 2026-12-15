"""Prometheus metrics (one registry per application instance)."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Histogram


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.tool_calls = Counter(
            "honeybee_tool_calls_total", "Tool-call decisions", ["decision"], registry=self.registry
        )
        self.gateway_latency = Histogram(
            "honeybee_gateway_overhead_seconds",
            "Gateway decision overhead (excluding upstream execution)",
            buckets=(0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0),
            registry=self.registry,
        )
        self.upstream_latency = Histogram(
            "honeybee_upstream_seconds", "Connector execution time", registry=self.registry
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
        self.auth_failures = Counter(
            "honeybee_auth_failures_total", "Failed authentications", ["kind"], registry=self.registry
        )
        self.approvals = Counter(
            "honeybee_approvals_total", "Approval lifecycle events", ["event"], registry=self.registry
        )
        self.webhook_deliveries = Counter(
            "honeybee_webhook_deliveries_total",
            "Webhook delivery outcomes",
            ["outcome"],
            registry=self.registry,
        )
        self.webhook_dropped = Counter(
            "honeybee_webhook_dropped_total", "Notifications dropped because the queue was full",
            registry=self.registry,
        )  # fmt: skip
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
        self.response_actions = Counter(
            "honeybee_response_actions_total",
            "Automated response actions",
            ["action", "status"],
            registry=self.registry,
        )
