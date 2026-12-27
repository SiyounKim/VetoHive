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


def secret_context(tenant_id: uuid.UUID, name: str) -> str:
    """Binds an encrypted secret to its tenant and name: a ciphertext copied to another row fails."""
    return f"tenant:{tenant_id}:connector-secret:{name}"


def secret_resolver(services: Services, tenant_id: uuid.UUID) -> SecretResolver:
    async def resolve(name: str, host: str) -> str:
        async with services.db.tenant_tx(tenant_id) as tx:
            found = (
                await tx.execute(
                    select(ConnectorSecret.secret_enc, ConnectorSecret.hosts).where(
                        ConnectorSecret.name == name
                    )
                )
            ).one_or_none()
        if found is None:
            raise ConnectorError("connector_unavailable", "connector secret is not configured")
        if found.hosts and host.lower() not in found.hosts:  # whatever the tool's definition says
            raise ConnectorError("credential_refused", "the credential is not meant for this host")
        try:
            return services.keyring.decrypt(found.secret_enc, context=secret_context(tenant_id, name))
        except DecryptionError as exc:
            raise ConnectorError("connector_unavailable", "connector secret cannot be decrypted") from exc

    return resolve
