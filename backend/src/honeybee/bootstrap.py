"""Tenant provisioning (operator task).

The runtime role cannot create tenants (least privilege), so provisioning runs with the schema
owner connection. A new tenant starts with the deny-all default policy active: no agent can
call any tool until an administrator publishes a policy that grants something.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from honeybee.audit import AuditLogger
from honeybee.clock import Clock, SystemClock
from honeybee.db.models import PolicyVersion, Tenant, User
from honeybee.db.session import Database
from honeybee.domain import TenantStatus
from honeybee.policy.document import DEFAULT_POLICY
from honeybee.security.passwords import hash_password


@dataclass(frozen=True)
class ProvisionedTenant:
    tenant_id: uuid.UUID
    admin_user_id: uuid.UUID


async def provision_tenant(
    owner_db: Database,
    audit: AuditLogger,
    *,
    slug: str,
    name: str,
    admin_email: str,
    admin_password: str,
    temporary_password_hours: int | None,
    admin_name: str = "Administrator",
    plan: str = "trial",
    evaluation: bool = False,
    clock: Clock | None = None,
) -> ProvisionedTenant:
    """``temporary_password_hours``: how long the administrator has to replace the password at their
    first sign-in; ``None`` if they chose it themselves (``honeybee.auth.passwords``). ``evaluation``: it is
    only for shadow evaluations, until :func:`activate_tenant` (ADR-0028)."""
    now = (clock or SystemClock()).now()
    tenant_id, user_id = uuid.uuid4(), uuid.uuid4()
    password_hash = hash_password(admin_password, context=(admin_email, admin_name, slug, name))
    hours = temporary_password_hours
    password_expires_at = None if hours is None else now + timedelta(hours=hours)
    async with owner_db.tenant_tx(tenant_id) as tx:
        status = TenantStatus.EVALUATION if evaluation else TenantStatus.ACTIVE
        tx.add(Tenant(id=tenant_id, slug=slug, name=name, plan=plan, status=status.value))
        await tx.flush()
        tx.add(
            User(
                id=user_id,
                tenant_id=tenant_id,
                email=admin_email.strip().lower(),
                display_name=admin_name,
                password_hash=password_hash,
                password_change_required=password_expires_at is not None,
                password_expires_at=password_expires_at,
                roles=["admin"],
            )
        )
        tx.add(
            PolicyVersion(
                id=uuid.uuid4(),
                tenant_id=tenant_id,
                version=1,
                document=DEFAULT_POLICY.model_dump(mode="json"),
                document_hash=DEFAULT_POLICY.content_hash(),
                status="active",
                comment="Initial deny-all policy",
                created_by="system:bootstrap",
                activated_by="system:bootstrap",
                activated_at=now,
            )
        )
        await tx.flush()
        await audit.append(
            tx,
            tenant_id=tenant_id,
            actor_type="system",
            actor_id="system:bootstrap",
            action="tenant.create",
            target_type="tenant",
            target_id=str(tenant_id),
            occurred_at=now,
            details={"slug": slug, "admin_user": str(user_id), "plan": plan, "status": status.value},
        )
    return ProvisionedTenant(tenant_id=tenant_id, admin_user_id=user_id)


async def activate_tenant(owner_db: Database, audit: AuditLogger, tenant_id: uuid.UUID, now: datetime) -> str:
    """An organization that only evaluated can connect its systems from now on. Returns the status that it
    had: nothing is changed unless that was ``evaluation``. Only the owner of the schema can do this."""
    async with owner_db.tenant_tx(tenant_id) as tx:
        tenant = await tx.get(Tenant, tenant_id, with_for_update=True)
        before = "unknown" if tenant is None else tenant.status
        if tenant is not None and before == TenantStatus.EVALUATION:
            tenant.status = TenantStatus.ACTIVE.value
            await audit.append(
                tx,
                tenant_id=tenant_id,
                actor_type="system",
                actor_id="system:cli",
                action="tenant.activate",
                target_type="tenant",
                target_id=str(tenant_id),
                occurred_at=now,
                details={"before": before, "after": tenant.status},
            )
    return before
