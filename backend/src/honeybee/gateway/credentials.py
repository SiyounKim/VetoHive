"""Connector secrets, decrypted only at the moment a request to a protected resource is built."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from sqlalchemy import select

from honeybee.db.models import ConnectorSecret
from honeybee.gateway.connectors import ConnectorError, SecretResolver
from honeybee.security.crypto import DecryptionError

if TYPE_CHECKING:
    from honeybee.services import Services


def secret_resolver(services: Services, tenant_id: uuid.UUID) -> SecretResolver:
    async def resolve(name: str) -> str:
        async with services.db.tenant_tx(tenant_id) as tx:
            enc = (
                await tx.execute(select(ConnectorSecret.secret_enc).where(ConnectorSecret.name == name))
            ).scalar_one_or_none()
        if enc is None:
            raise ConnectorError("connector_unavailable", "connector secret is not configured")
        try:
            return services.keyring.decrypt(enc, context=f"tenant:{tenant_id}:connector-secret:{name}")
        except DecryptionError as exc:
            raise ConnectorError("connector_unavailable", "connector secret cannot be decrypted") from exc

    return resolve
