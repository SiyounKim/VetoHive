"""Agent authentication: who sends this request (``Authorization: Bearer <credential>``, ADR-0022).

* **An API key** (``hb_ak_...``) is a secret that the agent stores. Lookup is by the public key id through a
  ``SECURITY DEFINER`` function that only returns a tenant id; everything else is read under row-level
  security for that tenant. The secret is compared as an HMAC-SHA256 with a server-side pepper (constant
  time). Unknown key ids still compute an HMAC so timing does not reveal which ids exist.
* **A workload token** is a short-lived JWT signed by the platform that the agent runs on: a Kubernetes
  cluster, a cloud, a SPIFFE trust domain. The agent stores nothing. The token names its tenant in the
  audience, so one tenant's is of no use at another, and its workload in the subject, which an administrator
  has registered for the agent.
* **Either can be bound to a client certificate.** Then it counts only on a connection whose client has
  shown to hold the certificate's private key, and whoever has copied the credential alone has nothing.
* A tenant can switch **static keys** off, for one agent or for all: API keys without a certificate.

Suspended agents still authenticate: the policy engine denies them, so the attempt is recorded instead of
disappearing as an anonymous 401. Whoever is refused is not told why; the tenant's security events say it.
"""

from __future__ import annotations

import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Any

from sqlalchemy import func, select, update

from honeybee.db.models import Agent, AgentApiKey, AgentWorkload, IdentityIssuer, Tenant
from honeybee.domain import Severity
from honeybee.events import EventContext, make_event, store
from honeybee.jsonutil import scrub_text
from honeybee.security.certificates import ClientCertificate
from honeybee.security.issuers import (
    IssuerError,
    KeySet,
    TokenError,
    key_set,
    looks_like_a_token,
    read,
    verify,
)
from honeybee.security.tokens import generate_api_key, keyed_hash, parse_api_key, verify_keyed_hash
from honeybee.services import Services

AGENT_SCOPES = frozenset({"gateway:call", "gateway:read", "llm:proxy", "mcp"})
# Keys created without explicit scopes get only the gateway; LLM proxy and MCP access are opt-in.
DEFAULT_KEY_SCOPES = frozenset({"gateway:call", "gateway:read"})
USED_EVERY = timedelta(minutes=1)  # how exactly "last used" is kept
_DUMMY_HASH = "0" * 64
_TENANT_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")


class IdentityUnavailableError(Exception):
    """Nobody can tell now whether a token is genuine: its issuer does not give us its keys."""


@dataclass(frozen=True, slots=True)
class AgentPrincipal:
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    agent_slug: str
    key_id: str  # the credential's public id: of an API key, or of a registered workload
    scopes: frozenset[str]
    rate_limit_per_minute: int | None


@dataclass(frozen=True, slots=True)
class _Problem:
    title: str
    severity: Severity
    description: str = ""


COPIED = (
    "Whoever sent this has the credential, but not the private key of the certificate that it is bound to. "
    "Unless the agent itself is set up wrong, somebody has copied it: revoke it, and give the agent another."
)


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


async def authenticate_agent(
    services: Services, credential: str, certificate: ClientCertificate | None = None
) -> AgentPrincipal | None:
    """The agent that this credential belongs to, or None. ``certificate``: the one that the connection's
    client has shown, already verified."""
    if looks_like_a_token(credential):
        return await _by_token(services, credential, certificate)
    return await _by_key(services, credential, certificate)


async def _by_key(
    services: Services, raw_key: str, certificate: ClientCertificate | None
) -> AgentPrincipal | None:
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
                select(AgentApiKey, Agent, Tenant.static_keys_allowed)
                .join(Agent, Agent.id == AgentApiKey.agent_id)
                .join(Tenant, Tenant.id == AgentApiKey.tenant_id)
                .where(AgentApiKey.key_id == parsed.key_id)
            )
        ).one_or_none()
        if row is None:
            return None
        key, agent, tenant_allows = row
        problem: _Problem | None = None
        if not verify_keyed_hash(pepper, parsed.secret, key.secret_hash):
            problem = _Problem("Invalid secret presented for an existing agent API key", Severity.MEDIUM)
        elif key.revoked_at is not None:
            problem = _Problem("Revoked agent API key used", Severity.MEDIUM)
        elif key.expires_at is not None and key.expires_at <= now:
            problem = _Problem("Expired agent API key used", Severity.LOW)
        elif key.certificate is not None:
            problem = _unproven("agent API key", key.certificate, certificate, now)
        elif not _enough_alone(services.settings.static_keys_allowed and tenant_allows, agent):
            problem = _Problem(
                "Agent API key used where a key alone is not enough",
                Severity.MEDIUM,
                "This agent has to sign in with a workload token, or with a key bound to a certificate.",
            )
        if problem is not None:
            await _refuse(services, tx, problem, tenant_id, key.key_id, agent.id, now, certificate)
            return None
        if key.last_used_at is None or now - key.last_used_at > USED_EVERY:
            key.last_used_at = now
        return _principal(agent, key.key_id, key.scopes)


async def _by_token(
    services: Services, token: str, certificate: ClientCertificate | None
) -> AgentPrincipal | None:
    failures = services.metrics.auth_failures
    try:
        stated = read(token)
    except TokenError:
        failures.labels("agent_malformed").inc()
        return None
    # So far the token only says whose it is. That decides which keys it is checked with, and nothing else.
    prefix = services.settings.agent_token_audience + "/"
    slug = _tenant_meant(stated.claims.get("aud"), prefix)
    issued_by, subject = str(stated.claims.get("iss"))[:512], str(stated.claims.get("sub"))[:512]
    now = services.clock.now()
    tenant_id: uuid.UUID | None = None
    issuer: IdentityIssuer | None = None
    async with services.db.system_tx() as tx:
        if slug is not None:
            tenant_id = (await tx.execute(select(func.hb_auth.resolve_tenant(slug)))).scalar_one_or_none()
        if tenant_id is not None:
            await services.db.bind_tenant(tx, tenant_id)
            issuer = (
                await tx.execute(select(IdentityIssuer).where(IdentityIssuer.issuer == issued_by))
            ).scalar_one_or_none()
        if tenant_id is None or issuer is None:
            failures.labels("agent_unknown").inc()
            return None
        found = (
            await tx.execute(
                select(AgentWorkload, Agent)
                .join(Agent, Agent.id == AgentWorkload.agent_id)
                .where(AgentWorkload.issuer_id == issuer.id, AgentWorkload.subject == subject)
                .order_by(AgentWorkload.revoked_at.desc().nulls_first())
                .limit(1)
            )
        ).one_or_none()
        if not issuer.enabled:
            problem = _Problem("Workload token of an issuer that is switched off", Severity.LOW)
            await _refuse(services, tx, problem, tenant_id, issuer.name, None, now, certificate)
            return None

    # Reading an issuer's keys can take seconds. No transaction is open meanwhile.
    problem_found: _Problem | None = None
    try:
        verify(
            token,
            await _keys_of(services, issuer, stated.key_id),
            issuer=issuer.issuer,
            audience=f"{prefix}{slug}",
            now=now.timestamp(),
            max_lifetime_seconds=issuer.max_lifetime_minutes * 60,
        )
    except IssuerError as exc:
        failures.labels("agent_issuer_unavailable").inc()
        raise IdentityUnavailableError from exc
    except TokenError as exc:
        # Genuine tokens expire. One that the issuer has not signed was made by somebody.
        severity = Severity.LOW if exc.code == "expired" else Severity.MEDIUM
        problem_found = _Problem(f"Workload token not accepted ({exc.code})", severity)

    workload, agent = found if found is not None else (None, None)
    credential_id = workload.workload_id if workload is not None else issuer.name
    if problem_found is None:
        if workload is None:
            problem_found = _Problem(
                "Genuine token of a workload that is registered for no agent",
                Severity.LOW,
                "To let it in, register its subject for an agent.",
            )
        elif workload.revoked_at is not None:
            problem_found = _Problem("Revoked workload identity used", Severity.MEDIUM)
        elif workload.certificate is not None:
            problem_found = _unproven("workload token", workload.certificate, certificate, now)
    if problem_found is not None or workload is None or agent is None:
        async with services.db.tenant_tx(tenant_id) as tx:
            assert problem_found is not None
            who = {"issuer": issuer.issuer, "subject": scrub_text(subject)[:200]}
            await _refuse(
                services, tx, problem_found, tenant_id, credential_id, agent.id if agent else None, now,
                certificate, who,
            )  # fmt: skip
        return None
    if workload.last_used_at is None or now - workload.last_used_at > USED_EVERY:
        async with services.db.tenant_tx(tenant_id) as tx:
            await tx.execute(
                update(AgentWorkload).where(AgentWorkload.id == workload.id).values(last_used_at=now)
            )
    return _principal(agent, workload.workload_id, workload.scopes)


def _tenant_meant(audience: Any, prefix: str) -> str | None:
    """The slug in the one audience that is ours: ``honeybee/<tenant>``."""
    named = [audience] if isinstance(audience, str) else audience if isinstance(audience, list) else []
    slugs = {a.removeprefix(prefix) for a in named if isinstance(a, str) and a.startswith(prefix)}
    slug = slugs.pop() if len(slugs) == 1 else ""
    return slug if _TENANT_SLUG.fullmatch(slug) else None


async def _keys_of(services: Services, issuer: IdentityIssuer, key_id: str | None) -> KeySet:
    if issuer.jwks is not None:
        return _fixed_keys(json.dumps(issuer.jwks, sort_keys=True))
    assert issuer.jwks_url is not None  # a constraint of the table
    return await services.issuers.keys(issuer.jwks_url, key_id)


@lru_cache(maxsize=256)
def _fixed_keys(document: str) -> KeySet:
    return key_set(json.loads(document))


def _enough_alone(allowed: bool, agent: Agent) -> bool:
    """Whether an API key that is bound to no certificate lets this agent in. ``allowed``: by the operator of
    this installation, and by the organization."""
    return allowed and agent.static_keys_allowed


def _unproven(
    what: str, binding: str, certificate: ClientCertificate | None, now: datetime
) -> _Problem | None:
    if certificate is None:
        return _Problem(f"Bound {what} used without its client certificate", Severity.HIGH, COPIED)
    if not certificate.fits(binding, now.timestamp()):
        return _Problem(f"Bound {what} used with another client certificate", Severity.HIGH, COPIED)
    return None


async def _refuse(
    services: Services,
    tx: Any,
    problem: _Problem,
    tenant_id: uuid.UUID,
    credential_id: str,
    agent_id: uuid.UUID | None,
    now: datetime,
    certificate: ClientCertificate | None,
    evidence: dict[str, Any] | None = None,
) -> None:
    services.metrics.auth_failures.labels("agent_rejected").inc()
    if not _auth_event_dedupe.first(f"{tenant_id}:{credential_id}:{problem.title}"):
        return
    shown = {"client_certificate": f"sha256:{certificate.fingerprint}"} if certificate else {}
    ctx = EventContext(tenant_id=tenant_id, occurred_at=now, agent_id=agent_id)
    await store(
        tx,
        [
            make_event(
                ctx,
                event_type="authentication",
                category="authentication_failure",
                severity=problem.severity,
                title=problem.title,
                description=problem.description,
                evidence={"key_id": credential_id, **(evidence or {}), **shown},
                action_taken="rejected",
            )
        ],
    )


def _principal(agent: Agent, credential_id: str, scopes: list[str] | None) -> AgentPrincipal:
    return AgentPrincipal(
        tenant_id=agent.tenant_id,
        agent_id=agent.id,
        agent_slug=agent.slug,
        key_id=credential_id,
        scopes=frozenset(scopes or ()) & AGENT_SCOPES,  # no stored scopes = no access
        rate_limit_per_minute=agent.rate_limit_per_minute,
    )


def new_key_material(pepper: str) -> tuple[str, str, str]:
    """Return (full_key_shown_once, key_id, secret_hash)."""
    full, key_id, secret = generate_api_key()
    return full, key_id, keyed_hash(pepper, secret)


def new_workload_id() -> str:
    """What records call a registered workload, where they name the credential of a call."""
    return "wl_" + secrets.token_hex(8)
