"""What this deployment still lacks before a real company's systems are connected (docs/pilot-readiness.md).

It says what the settings and the database can tell, and changes nothing. What they cannot tell is in that
document as well: whether a backup has left the machine and was ever restored, whether anybody reads the
alerts, and what a second machine would take over.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.config import Settings
from honeybee.db.models import Agent, AgentApiKey, SsoProvider, Tenant, Tool, Webhook
from honeybee.db.session import Database
from honeybee.maintenance import broken_trails, last_success
from honeybee.outdated import outdated

# As the alerts have it (deploy/observability/prometheus/rules/honeybee.yml).
BACKUP_WITHIN, DAILY_JOB_WITHIN = timedelta(hours=26), timedelta(hours=50)


@dataclass(frozen=True, slots=True)
class Finding:
    check: str
    ok: bool
    do: str  # what to do if it is not
    detail: dict[str, Any] = field(default_factory=dict)
    tenant_id: uuid.UUID | None = None  # None: of the whole deployment

    def as_dict(self) -> dict[str, Any]:
        whose = {} if self.tenant_id is None else {"tenant_id": str(self.tenant_id)}
        return {"check": self.check, "ok": self.ok, **whose, **self.detail} | (
            {} if self.ok else {"do": self.do}
        )


async def readiness(
    owner: Database, settings: Settings, *, tenants: Sequence[uuid.UUID], now: datetime
) -> list[Finding]:
    """Of the deployment, and of each of ``tenants`` that is in use. Takes the owner of the schema."""
    async with owner.system_tx() as tx:
        found = [_connections(settings), *await _jobs(tx, now)]
    without_effect = {part["tenant_id"] for part in await outdated(owner)}
    for tenant_id in tenants:
        async with owner.tenant_tx(tenant_id) as tx:
            tenant = await tx.get(Tenant, tenant_id)
            if tenant is not None and tenant.status == "active":
                found += await _of_tenant(tx, tenant, settings, now)
                found.append(
                    Finding(
                        "policies_have_effect", str(tenant_id) not in without_effect,
                        "honeybee check-policies says what has no effect here, or always waits for a person",
                        tenant_id=tenant_id,
                    )
                )  # fmt: skip
    return found


def _connections(settings: Settings) -> Finding:
    detail = {"env": settings.env, "database": settings.database_tls, "redis": settings.redis_tls}
    ok = settings.env == "production" and settings.database_tls == settings.redis_tls == "verify-full"
    return Finding(
        "connections", ok,
        "HONEYBEE_ENV=production, with HONEYBEE_DATABASE_TLS and HONEYBEE_REDIS_TLS=verify-full", detail,
    )  # fmt: skip


async def _jobs(tx: AsyncSession, now: datetime) -> list[Finding]:
    last, broken = await last_success(tx), await broken_trails(tx)

    def of(check: str, task: str, within: timedelta, do: str, **more: Any) -> Finding:
        at = last[task]
        recent = at is not None and now - at <= within
        detail = {"last": None if at is None else at.isoformat(), **more}
        return Finding(check, recent and not any(more.values()), do, detail)

    return [
        of("backups", "backup", BACKUP_WITHIN, "docs/recovery.md, Setting up backups"),
        of("retention", "prune", DAILY_JOB_WITHIN, "the service retention has to run (honeybee prune)"),
        of(
            "audit_trails", "audit", DAILY_JOB_WITHIN,
            "the service retention verifies them once a day. If one is broken: docs/recovery.md",
            broken=broken,
        ),
    ]  # fmt: skip


async def _of_tenant(tx: AsyncSession, tenant: Tenant, settings: Settings, now: datetime) -> list[Finding]:
    async def count(model: Any, *where: Any) -> int:
        query = select(func.count()).select_from(model).where(model.tenant_id == tenant.id, *where)
        return int(await tx.scalar(query) or 0)

    alone = await tx.scalar(
        select(func.count())
        .select_from(AgentApiKey)
        .join(Agent, Agent.id == AgentApiKey.agent_id)
        .where(
            AgentApiKey.tenant_id == tenant.id,
            AgentApiKey.certificate.is_(None),
            AgentApiKey.revoked_at.is_(None),
            or_(AgentApiKey.expires_at.is_(None), AgentApiKey.expires_at > now),
            Agent.status == "active",
            Agent.static_keys_allowed,
        )
    )
    only_sso = await count(SsoProvider, SsoProvider.enabled, SsoProvider.passwords_allowed.is_(False))
    # Money that goes back is authorized by the company's own financial authority (ADR-0026), or by a person.
    unasked = (
        await tx.scalars(
            select(Tool.name)
            .where(
                Tool.tenant_id == tenant.id,
                Tool.enabled,
                Tool.side_effect.not_in(("none", "read")),
                Tool.facts["records"].has_key("payment"),
                Tool.facts["records"].has_key("authorization").is_not(True),
            )
            .order_by(Tool.name)
        )
    ).all()
    return [
        Finding(
            "agents_prove_who_they_are", not (settings.static_keys_allowed and tenant.static_keys_allowed),
            "workload tokens or client certificates for every agent. Then PUT /v1/admin/tenant/static-keys, "
            "or HONEYBEE_STATIC_KEYS_ALLOWED=false for all of them (ADR-0022)",
            {"usable_keys_alone": alone}, tenant.id,
        ),
        Finding(
            "people_prove_who_they_are", tenant.mfa_required or only_sso > 0,
            "require a second factor, or let your identity provider alone sign people in",
            {"second_factor_required": tenant.mfa_required, "identity_provider_only": only_sso > 0},
            tenant.id,
        ),
        Finding(
            "money_is_authorized", not unasked,
            "connect the financial authority to these tools: without it, a person decides on each call",
            {"tools_without_authority": list(unasked)}, tenant.id,
        ),
        Finding(
            "somebody_is_told", await count(Webhook, Webhook.enabled) > 0,
            "a webhook to where your people look: nobody watches the console all day", {}, tenant.id,
        ),
    ]  # fmt: skip
