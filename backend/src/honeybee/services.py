"""Application service container: built once from settings, shared by all requests."""

from __future__ import annotations

import asyncio
import base64
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
from opentelemetry.trace import NoOpTracer, Tracer

from honeybee import __version__
from honeybee.audit import AuditLogger
from honeybee.clock import Clock, SystemClock
from honeybee.config import Settings, parse_key_ring
from honeybee.db.session import Database
from honeybee.detection.engine import (
    ASYNC_TIMEOUT_SECONDS,
    AsyncDetector,
    DetectionEngine,
    build_default_engine,
)
from honeybee.detection.taxonomy import CATEGORIES
from honeybee.egress import EgressGuard, Resolver, pinned_http_client
from honeybee.eventbus import EventBus
from honeybee.gateway.connectors import ConnectorRegistry
from honeybee.llm.registry import ProviderRegistry, build_registry
from honeybee.metrics import Metrics
from honeybee.policy.store import PolicyStore
from honeybee.ratelimit import MemoryRateLimiter, RateLimiter, RedisRateLimiter, redis_client
from honeybee.security.crypto import KeyRing
from honeybee.security.issuers import Issuers
from honeybee.security.receipts import ReceiptSigner
from honeybee.telemetry import build_tracer
from honeybee.tls import certificate_expiry, database_ssl, outbound_ssl_context, redis_ssl

log = logging.getLogger("honeybee")


@dataclass
class Services:
    settings: Settings
    db: Database
    keyring: KeyRing
    audit: AuditLogger
    detection: DetectionEngine
    policies: PolicyStore
    limiter: RateLimiter
    connectors: ConnectorRegistry
    receipts: ReceiptSigner
    issuers: Issuers  # those who sign the tokens of agents and people
    clock: Clock = field(default_factory=SystemClock)
    metrics: Metrics = field(default_factory=Metrics)
    redis: Any = None
    bus: EventBus = field(default_factory=EventBus)  # committed security events -> consumers
    plugins: dict[str, Any] = field(default_factory=dict)  # optional modules, by name
    response: Any = None  # honeybee.response.ResponseEngine
    webhooks: Any = None  # honeybee.webhooks.WebhookDispatcher
    outbox: Any = None  # honeybee.outbox.EventOutbox: delivers committed events to the bus
    open_calls: Any = None  # honeybee.gateway.outcomes.OpenCalls
    maintenance: Any = None  # honeybee.maintenance.MaintenanceWatch: whether backups are made
    llm: ProviderRegistry = field(default_factory=ProviderRegistry)  # configured LLM providers
    # Tracing: a no-op unless otel_endpoint is set (honeybee.telemetry); flushed in aclose().
    tracer: Tracer = field(default_factory=NoOpTracer)
    tracer_shutdown: Callable[[], object] | None = None

    def __post_init__(self) -> None:
        # Operational counters for components that are built before the container (or
        # injected by tests): event delivery, the Redis limiter's fallback, the DB pool.
        self.metrics.set_build_info(__version__, self.settings.api_surface)
        if self.settings.tls_cert_file is not None:  # served over HTTPS: alert before it expires
            expiry = certificate_expiry(self.settings.tls_cert_file)
            self.metrics.tls_certificate_expiry.labels(self.settings.api_surface).set(expiry)
        if self.bus.metrics is None:
            self.bus.metrics = self.metrics
        self.metrics.start_at_zero(
            event_categories=CATEGORIES, detectors=self.detection.names, consumers=self.bus.consumers
        )
        if isinstance(self.limiter, RedisRateLimiter) and self.limiter.metrics is None:
            self.limiter.metrics = self.metrics
        pool = getattr(getattr(self.db, "engine", None), "pool", None)
        if pool is not None:
            self.metrics.watch_pool(pool, getattr(self.db, "pool_capacity", 0))

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        db: Database | None = None,
        clock: Clock | None = None,
        connectors: ConnectorRegistry | None = None,
        async_detectors: list[AsyncDetector] | None = None,
        webhook_client: httpx.AsyncClient | None = None,
        webhook_resolver: Resolver | None = None,
        issuers: Issuers | None = None,
        llm_providers: ProviderRegistry | None = None,
    ) -> Services:
        receipts = _receipt_signer(settings)  # first: a refused start builds nothing else
        llm = llm_providers if llm_providers is not None else build_registry(settings)
        detectors = list(async_detectors or ())
        classifier = _llm_classifier(settings, llm)
        if classifier is not None:
            detectors.append(classifier)
        metrics = Metrics()
        expiry = metrics.store_certificate_expiry
        redis = None
        limiter: RateLimiter
        if settings.redis_url is not None:
            url = settings.redis_url.get_secret_value()
            redis = redis_client(url, redis_ssl(settings, url, lambda at: expiry.labels("redis").set(at)))
            limiter = RedisRateLimiter(redis)
        else:
            limiter = MemoryRateLimiter()
        database_url = settings.database_url.get_secret_value()
        audit_key = settings.audit_hmac_key.get_secret_value().encode()
        tracer, tracer_shutdown = build_tracer(settings)
        services = cls(
            settings=settings,
            db=db
            or Database(
                database_url,
                pool_size=settings.db_pool_size,
                max_overflow=settings.db_max_overflow,
                connect_timeout=settings.db_connect_timeout_seconds,
                statement_timeout=settings.db_statement_timeout_seconds,
                ssl_context=database_ssl(
                    settings, database_url, lambda at: expiry.labels("database").set(at)
                ),
            ),
            keyring=KeyRing(parse_key_ring(settings.encryption_keys.get_secret_value())),
            audit=AuditLogger({1: audit_key}),
            detection=build_default_engine(
                use_ml=settings.ml_classifier_enabled,
                async_detectors=detectors,
                # Longer than the classifier's own limit, which says what was slow.
                async_timeout_seconds=max(
                    ASYNC_TIMEOUT_SECONDS, settings.llm_classifier_timeout_seconds + 0.5
                ),
            ),
            policies=PolicyStore(),
            limiter=limiter,
            connectors=connectors
            or ConnectorRegistry(
                private_host_allowlist=frozenset(settings.connector_private_hosts),
                default_timeout=settings.connector_timeout_seconds,
                ssl_context=outbound_ssl_context(settings.outbound_ca_file),
            ),
            receipts=receipts,
            issuers=issuers
            or Issuers(
                pinned_http_client(outbound_ssl_context(settings.outbound_ca_file)),
                EgressGuard(private_host_allowlist=frozenset(settings.issuer_private_hosts)),
            ),
            clock=clock or SystemClock(),
            metrics=metrics,
            redis=redis,
            llm=llm,
            tracer=tracer,
            tracer_shutdown=tracer_shutdown,
        )
        services.install_consumers(webhook_client=webhook_client, webhook_resolver=webhook_resolver)
        return services

    def install_consumers(
        self, *, webhook_client: httpx.AsyncClient | None = None, webhook_resolver: Resolver | None = None
    ) -> None:
        """Response engine, webhooks and enabled optional modules, subscribed once per container.

        Committed events reach them through the transactional outbox (RR-11).
        """
        from honeybee.gateway.outcomes import OpenCalls
        from honeybee.maintenance import MaintenanceWatch
        from honeybee.outbox import EventOutbox
        from honeybee.plugins import enabled_modules
        from honeybee.response import CONSUMER, ResponseEngine
        from honeybee.webhooks import CONSUMER as NOTIFICATIONS
        from honeybee.webhooks import WebhookDispatcher

        if self.response is not None:
            return
        self.webhooks = WebhookDispatcher(
            self,
            http_client=webhook_client,
            resolver=webhook_resolver,
            private_hosts=frozenset(self.settings.webhook_private_hosts),
            ssl_context=None if webhook_client else outbound_ssl_context(self.settings.outbound_ca_file),
        )
        self.response = ResponseEngine(self, self.webhooks)
        self.bus.subscribe(CONSUMER, self.response.on_events)
        self.bus.subscribe(NOTIFICATIONS, self.webhooks.on_events)
        for module in enabled_modules(self.settings):
            module.install(self)
        self.outbox = EventOutbox(self)
        self.db.on_committed_events = self.outbox.deliver
        self.open_calls = OpenCalls(self)
        self.maintenance = MaintenanceWatch(self.db, self.metrics)

    @property
    def api_key_pepper(self) -> str:
        return self.settings.api_key_pepper.get_secret_value()

    def delegation_secret_context(self, tenant_id: object) -> str:
        return delegation_secret_context(tenant_id)

    async def aclose(self) -> None:
        if self.maintenance is not None:
            await self.maintenance.aclose()
        if self.open_calls is not None:
            await self.open_calls.aclose()
        if self.outbox is not None:
            await self.outbox.aclose()
        if self.webhooks is not None:
            await self.webhooks.aclose()
        await self.connectors.aclose()
        await self.issuers.aclose()
        await self.llm.aclose()
        if self.redis is not None:
            await self.redis.aclose()
        await self.db.dispose()
        if self.tracer_shutdown is not None:
            shutdown, self.tracer_shutdown = self.tracer_shutdown, None
            await asyncio.to_thread(shutdown)  # flushes queued spans; blocks up to the export timeout


def delegation_secret_context(tenant_id: object) -> str:
    """Binds a tenant's encrypted delegation secret to it."""
    return f"tenant:{tenant_id}:delegation"


def _receipt_signer(settings: Settings) -> ReceiptSigner:
    """The key that signs decision receipts (ADR-0002). Only the gateway signs them.

    A production gateway refuses to start without a configured key (RR-37). A key made up per
    process would sign receipts that no resource can verify after a restart, or when another
    replica handled the call. Outside production that fallback is kept, with a warning.
    """
    configured = settings.receipt_signing_key
    if configured is not None:
        return ReceiptSigner.from_b64(configured.get_secret_value())
    if settings.api_surface != "admin":
        if settings.env == "production":
            raise ValueError(
                "Refusing to start with insecure production config: this process serves the gateway "
                "(HONEYBEE_API_SURFACE is gateway or all) and HONEYBEE_RECEIPT_SIGNING_KEY is not set"
            )
        log.warning("no receipt signing key configured; using an ephemeral key")
    return ReceiptSigner.from_b64(None)


def _llm_classifier(settings: Settings, llm: ProviderRegistry) -> AsyncDetector | None:
    """The optional LLM-assisted classifier (ADR-0004: it can add findings, never allow)."""
    name, model = settings.llm_classifier_provider, settings.llm_classifier_model
    if not name and not model:
        return None
    if not name or not model:
        raise ValueError("set both llm_classifier_provider and llm_classifier_model, or neither")
    provider = llm.get(name)
    if provider is None:
        # Configured but unusable: refuse to start rather than silently run without it.
        raise ValueError(f"llm_classifier_provider {name!r} is not configured (missing key or URL)")
    from honeybee.detection.llm_classifier import DailyTokenBudget, LLMClassifierDetector

    return LLMClassifierDetector(
        provider,
        model,
        timeout_seconds=settings.llm_classifier_timeout_seconds,
        max_input_chars=settings.llm_classifier_max_input_chars,
        budget=DailyTokenBudget(settings.llm_classifier_daily_tokens),
    )


def random_secret(nbytes: int = 32) -> str:
    import secrets

    return base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).decode().rstrip("=")
