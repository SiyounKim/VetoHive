"""Webhook administration (``/v1/admin/webhooks``, permission ``webhooks:manage``).

Only administrators hold ``webhooks:manage`` by default: a webhook decides where security
data goes, so creating one is as sensitive as reading every event.

What waits for a webhook goes to the address, and is signed with the secret, that it has when it is
sent. Switching a webhook off or deleting it drops what is waiting.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.api.deps import get_services, require
from honeybee.api.errors import ApiError
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import Webhook, WebhookDelivery
from honeybee.domain import Severity
from honeybee.egress import is_blocked_ip
from honeybee.services import Services, random_secret
from honeybee.webhooks import MAX_WEBHOOKS, forget_waiting, secret_context, secret_fingerprint

router = APIRouter(prefix="/v1/admin/webhooks", tags=["webhooks"])

_EVENT_TYPE = r"^[a-z0-9_.]{1,64}$"


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class WebhookBody(_In):
    name: str = Field(min_length=1, max_length=200)
    url: str = Field(max_length=2048)
    min_severity: Severity = Severity.HIGH
    event_types: list[str] = Field(default_factory=list, max_length=32)
    enabled: bool = True


class WebhookPatch(_In):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    url: str | None = Field(default=None, max_length=2048)
    min_severity: Severity | None = None
    event_types: list[str] | None = Field(default=None, max_length=32)
    enabled: bool | None = None


def _check_url(services: Services, url: str) -> None:
    """Static checks; the destination is resolved and checked again at every delivery."""
    parts = urlsplit(url)
    allowed = ("https",) if services.settings.env == "production" else ("https", "http")
    if parts.scheme not in allowed or not parts.hostname:
        raise ApiError(422, "invalid_url", f"Webhook URLs must be absolute {' or '.join(allowed)} URLs")
    if parts.username or parts.password:
        raise ApiError(422, "invalid_url", "Credentials in webhook URLs are not allowed")
    if parts.fragment:
        raise ApiError(422, "invalid_url", "Webhook URLs cannot contain a fragment")
    try:
        literal = ipaddress.ip_address(parts.hostname.strip("[]"))
    except ValueError:
        return
    always, private = is_blocked_ip(literal)
    if always or (private and parts.hostname not in services.settings.webhook_private_hosts):
        raise ApiError(422, "destination_not_allowed", "Webhook URL points at a non-public address")


def _check_event_types(values: list[str]) -> list[str]:
    import re

    for v in values:
        if not re.fullmatch(_EVENT_TYPE, v):
            raise ApiError(422, "invalid_event_type", f"Invalid event type filter {v[:64]!r}")
    return sorted(set(values))


def _view(w: Webhook, waiting: int | None = None, oldest: datetime | None = None) -> dict[str, Any]:
    def iso(v: datetime | None) -> str | None:
        return v.isoformat() if v else None

    return {
        "id": str(w.id),
        "name": w.name,
        "url": w.url,
        "min_severity": w.min_severity,
        "event_types": list(w.event_types or []),
        "enabled": w.enabled,
        "secret_fingerprint": w.secret_fingerprint,
        "created_by": w.created_by,
        "created_at": iso(w.created_at),
        "last_delivery_at": iso(w.last_delivery_at),
        "last_status": w.last_status,
        "failure_count": w.failure_count,
        "retry_at": iso(w.retry_at),
    } | ({} if waiting is None else {"waiting": waiting, "oldest_waiting_at": iso(oldest)})


async def _audit(services: Services, tx: AsyncSession, p: UserPrincipal, action: str, w: Webhook,
                 details: dict[str, Any]) -> None:  # fmt: skip
    await services.audit.append(
        tx,
        tenant_id=p.tenant_id,
        actor_type="user",
        actor_id=p.actor_id,
        action=action,
        target_type="webhook",
        target_id=str(w.id),
        outcome="success",
        details=details,
        occurred_at=services.clock.now(),
    )


def _new_secret(services: Services, tenant_id: uuid.UUID, webhook_id: uuid.UUID) -> tuple[str, str, str]:
    secret = "whsec_" + random_secret(32)
    enc = services.keyring.encrypt(secret, context=secret_context(tenant_id, webhook_id))
    return secret, enc, secret_fingerprint(secret)


@router.get("")
async def list_webhooks(
    request: Request, p: UserPrincipal = Depends(require("webhooks:manage"))
) -> dict[str, Any]:
    services = get_services(request)
    waiting = (
        select(
            WebhookDelivery.webhook_id,
            func.count().label("waiting"),
            func.min(WebhookDelivery.created_at).label("oldest"),
        )
        .group_by(WebhookDelivery.webhook_id)
        .subquery()
    )
    stmt = (
        select(Webhook, func.coalesce(waiting.c.waiting, 0), waiting.c.oldest)
        .outerjoin(waiting, waiting.c.webhook_id == Webhook.id)
        .order_by(Webhook.created_at)
    )
    async with services.db.tenant_tx(p.tenant_id) as tx:
        rows = (await tx.execute(stmt)).all()
    return {"webhooks": [_view(w, count, oldest) for w, count, oldest in rows]}


@router.post("", status_code=201)
async def create_webhook(
    body: WebhookBody, request: Request, p: UserPrincipal = Depends(require("webhooks:manage"))
) -> dict[str, Any]:
    """The signing secret is returned exactly once."""
    services = get_services(request)
    _check_url(services, body.url)
    webhook_id = uuid.uuid4()
    secret, enc, fingerprint = _new_secret(services, p.tenant_id, webhook_id)
    w = Webhook(
        id=webhook_id,
        tenant_id=p.tenant_id,
        name=body.name,
        url=body.url,
        secret_enc=enc,
        secret_fingerprint=fingerprint,
        min_severity=body.min_severity.value,
        event_types=_check_event_types(body.event_types),
        enabled=body.enabled,
        created_by=p.actor_id,
        created_at=services.clock.now(),
        failure_count=0,
    )
    async with services.db.tenant_tx(p.tenant_id) as tx:
        if (await tx.execute(select(func.count()).select_from(Webhook))).scalar_one() >= MAX_WEBHOOKS:
            raise ApiError(409, "too_many_webhooks", f"A tenant can have {MAX_WEBHOOKS} webhooks")
        tx.add(w)
        await tx.flush()
        await _audit(services, tx, p, "webhook.create", w, {"url": body.url, "min_severity": w.min_severity})
    return _view(w) | {"secret": secret}


async def _get(tx: AsyncSession, webhook_id: uuid.UUID) -> Webhook:
    w = await tx.get(Webhook, webhook_id, with_for_update=True)
    if w is None:
        raise ApiError(404, "not_found", "Webhook not found")
    return w


@router.patch("/{webhook_id}")
async def update_webhook(
    webhook_id: uuid.UUID, body: WebhookPatch, request: Request,
    p: UserPrincipal = Depends(require("webhooks:manage")),
) -> dict[str, Any]:  # fmt: skip
    services = get_services(request)
    if body.url is not None:
        _check_url(services, body.url)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        w = await _get(tx, webhook_id)
        changes = body.model_dump(exclude_none=True)
        if body.name is not None:
            w.name = body.name
        if body.url is not None:
            w.url = body.url
            w.retry_at = None  # it may be the correction that what is waiting needs
        if body.min_severity is not None:
            w.min_severity = body.min_severity.value
        if body.event_types is not None:
            w.event_types = _check_event_types(body.event_types)
        if body.enabled is not None:
            w.enabled = body.enabled
            if body.enabled:
                w.failure_count, w.retry_at = 0, None
            else:
                await tx.execute(forget_waiting([w.id]))
        await _audit(services, tx, p, "webhook.update", w, {k: str(v) for k, v in changes.items()})
    return _view(w)


@router.post("/{webhook_id}/rotate-secret")
async def rotate_webhook_secret(
    webhook_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("webhooks:manage"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        w = await _get(tx, webhook_id)
        secret, w.secret_enc, w.secret_fingerprint = _new_secret(services, p.tenant_id, w.id)
        await _audit(services, tx, p, "webhook.rotate_secret", w, {"fingerprint": w.secret_fingerprint})
    return _view(w) | {"secret": secret}


@router.post("/{webhook_id}/test")
async def send_test_delivery(
    webhook_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("webhooks:manage"))
) -> dict[str, Any]:
    services = get_services(request)
    result = await services.webhooks.send_test(p.tenant_id, webhook_id)
    if result is None:
        raise ApiError(404, "not_found", "Webhook not found")
    return {"ok": result.ok, "status": result.status, "attempts": result.attempts}


@router.delete("/{webhook_id}")
async def delete_webhook(
    webhook_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("webhooks:manage"))
) -> dict[str, Any]:
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        w = await _get(tx, webhook_id)
        await _audit(services, tx, p, "webhook.delete", w, {"url": w.url})
        await tx.delete(w)
    return {"deleted": True}
