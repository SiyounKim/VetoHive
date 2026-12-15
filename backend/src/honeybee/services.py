"""Application service container: built once from settings, shared by all requests."""

from __future__ import annotations

import base64
import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

from honeybee.audit import AuditLogger
from honeybee.clock import Clock, SystemClock
from honeybee.config import Settings, parse_key_ring
from honeybee.db.session import Database
from honeybee.detection.engine import AsyncDetector, DetectionEngine, build_default_engine
from honeybee.egress import Resolver
from honeybee.eventbus import EventBus
from honeybee.gateway.connectors import ConnectorRegistry
from honeybee.metrics import Metrics
from honeybee.policy.store import PolicyStore
from honeybee.ratelimit import MemoryRateLimiter, RateLimiter, RedisRateLimiter
from honeybee.security.crypto import KeyRing
from honeybee.security.receipts import ReceiptSigner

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
    clock: Clock = field(default_factory=SystemClock)
    metrics: Metrics = field(default_factory=Metrics)
    redis: Any = None
    bus: EventBus = field(default_factory=EventBus)  # committed security events -> consumers
    plugins: dict[str, Any] = field(default_factory=dict)  # optional modules, by name
    response: Any = None  # honeybee.response.ResponseEngine
    webhooks: Any = None  # honeybee.webhooks.WebhookDispatcher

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
    ) -> Services:
        redis_client = None
        limiter: RateLimiter
        if settings.redis_url is not None:
            import redis.asyncio as aioredis

            redis_client = aioredis.from_url(settings.redis_url.get_secret_value(), socket_timeout=0.5)
            limiter = RedisRateLimiter(redis_client)
        else:
            limiter = MemoryRateLimiter()
        audit_key = settings.audit_hmac_key.get_secret_value().encode()
        receipt_key = (
            settings.receipt_signing_key.get_secret_value() if settings.receipt_signing_key else None
        )
        if receipt_key is None:
            log.warning("no receipt signing key configured; using an ephemeral key")
        services = cls(
            settings=settings,
            db=db
            or Database(
                settings.database_url.get_secret_value(),
                pool_size=settings.db_pool_size,
                max_overflow=settings.db_max_overflow,
            ),
            keyring=KeyRing(parse_key_ring(settings.encryption_keys.get_secret_value())),
            audit=AuditLogger({1: audit_key}),
            detection=build_default_engine(async_detectors=async_detectors or ()),
            policies=PolicyStore(),
            limiter=limiter,
            connectors=connectors
            or ConnectorRegistry(
                private_host_allowlist=frozenset(settings.connector_private_hosts),
                default_timeout=settings.connector_timeout_seconds,
            ),
            receipts=ReceiptSigner.from_b64(receipt_key),
            clock=clock or SystemClock(),
            redis=redis_client,
        )
        services.install_consumers(webhook_client=webhook_client, webhook_resolver=webhook_resolver)
        return services

    def install_consumers(
        self, *, webhook_client: httpx.AsyncClient | None = None, webhook_resolver: Resolver | None = None
    ) -> None:
        """Response engine, webhooks and enabled optional modules, subscribed once per container."""
        from honeybee.plugins import enabled_modules
        from honeybee.response import ResponseEngine
        from honeybee.webhooks import WebhookDispatcher

        if self.response is not None:
            return
        self.webhooks = WebhookDispatcher(
            self,
            http_client=webhook_client,
            resolver=webhook_resolver,
            private_hosts=frozenset(self.settings.webhook_private_hosts),
        )
        self.response = ResponseEngine(self, notify=self.webhooks.notify)
        self.bus.subscribe("response", self.response.on_events)
        self.bus.subscribe("webhooks", self.webhooks.on_events)
        for module in enabled_modules(self.settings):
            module.install(self)
        self.db.on_committed_events = self.bus.publish

    @property
    def api_key_pepper(self) -> str:
        return self.settings.api_key_pepper.get_secret_value()

    def delegation_secret_context(self, tenant_id: object) -> str:
        return f"tenant:{tenant_id}:delegation"

    async def aclose(self) -> None:
        if self.webhooks is not None:
            await self.webhooks.aclose()
        await self.connectors.aclose()
        if self.redis is not None:
            await self.redis.aclose()
        await self.db.dispose()


def random_secret(nbytes: int = 32) -> str:
    import secrets

    return base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).decode().rstrip("=")
