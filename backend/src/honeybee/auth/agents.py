"""Agent authentication with gateway API keys (``Authorization: Bearer hb_ak_...``).

* Lookup is by the public key id through a ``SECURITY DEFINER`` function that only returns a
  tenant id; everything else is read under row-level security for that tenant.
* The secret is compared as an HMAC-SHA256 with a server-side pepper (constant time). Unknown
  key ids still compute an HMAC so timing does not reveal which ids exist.
* Suspended agents still authenticate: the policy engine denies them, so the attempt is
  recorded instead of disappearing as an anonymous 401.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select

from honeybee.db.models import Agent, AgentApiKey
from honeybee.domain import Severity
from honeybee.events import EventContext, make_event, store
from honeybee.security.tokens import keyed_hash, parse_api_key, verify_keyed_hash
from honeybee.services import Services

AGENT_SCOPES = frozenset({"gateway:call", "gateway:read", "llm:proxy", "mcp"})
# Keys created without explicit scopes get only the gateway; LLM proxy and MCP access are opt-in.
DEFAULT_KEY_SCOPES = frozenset({"gateway:call", "gateway:read"})
_DUMMY_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class AgentPrincipal:
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    agent_slug: str
    key_id: str
    scopes: frozenset[str]
    rate_limit_per_minute: int | None


class _Dedupe:
    """At most one stored event per key per window (keeps attackers from flooding the log)."""

    def __init__(self, window_seconds: float = 60.0, max_keys: int = 50_000):
        self._seen: dict[str, float] = {}
        self._window = window_seconds
        self._max = max_keys

    def first(self, key: str) -> bool:
        now = time.monotonic()
        last = self._seen.get(key)
        if last is not None and now - last < self._window:
            return False
        if len(self._seen) >= self._max:
            self._seen.clear()
        self._seen[key] = now
        return True


_auth_event_dedupe = _Dedupe()


async def authenticate_agent(services: Services, raw_key: str) -> AgentPrincipal | None:
    pepper = services.api_key_pepper
    parsed = parse_api_key(raw_key)
    if parsed is None:
        verify_keyed_hash(pepper, raw_key[:128], _DUMMY_HASH)
        services.metrics.auth_failures.labels("agent_malformed").inc()
        return None
    now = services.clock.now()
    async with services.db.system_tx() as tx:
        tenant_id = (
            await tx.execute(select(func.hb_auth.resolve_api_key(parsed.key_id)))
        ).scalar_one_or_none()
        if tenant_id is None:
            verify_keyed_hash(pepper, parsed.secret, _DUMMY_HASH)
            services.metrics.auth_failures.labels("agent_unknown").inc()
            return None
        await services.db.bind_tenant(tx, tenant_id)  # same transaction, now tenant-scoped (RLS)
        row = (
            await tx.execute(
                select(AgentApiKey, Agent)
                .join(Agent, Agent.id == AgentApiKey.agent_id)
                .where(AgentApiKey.key_id == parsed.key_id)
            )
        ).one_or_none()
        if row is None:
            return None
        key, agent = row
        problem: tuple[str, Severity] | None = None
        if not verify_keyed_hash(pepper, parsed.secret, key.secret_hash):
            problem = ("Invalid secret presented for an existing agent API key", Severity.MEDIUM)
        elif key.revoked_at is not None:
            problem = ("Revoked agent API key used", Severity.MEDIUM)
        elif key.expires_at is not None and key.expires_at <= now:
            problem = ("Expired agent API key used", Severity.LOW)
        if problem is not None:
            services.metrics.auth_failures.labels("agent_rejected").inc()
            if _auth_event_dedupe.first(f"{tenant_id}:{key.key_id}:{problem[0]}"):
                ctx = EventContext(tenant_id=tenant_id, occurred_at=now, agent_id=agent.id)
                await store(
                    tx,
                    [
                        make_event(
                            ctx,
                            event_type="authentication",
                            category="authentication_failure",
                            severity=problem[1],
                            title=problem[0],
                            evidence={"key_id": key.key_id},
                            action_taken="rejected",
                        )
                    ],
                )
            return None
        if key.last_used_at is None or now - key.last_used_at > timedelta(minutes=1):
            key.last_used_at = now
        return AgentPrincipal(
            tenant_id=tenant_id,
            agent_id=agent.id,
            agent_slug=agent.slug,
            key_id=key.key_id,
            scopes=frozenset(key.scopes or ()) & AGENT_SCOPES,  # no stored scopes = no access
            rate_limit_per_minute=agent.rate_limit_per_minute,
        )


def new_key_material(pepper: str) -> tuple[str, str, str]:
    """Return (full_key_shown_once, key_id, secret_hash)."""
    from honeybee.security.tokens import generate_api_key

    full, key_id, secret = generate_api_key()
    return full, key_id, keyed_hash(pepper, secret)


def key_expiry(now: datetime, days: int | None) -> datetime | None:
    return None if days is None else now + timedelta(days=days)
