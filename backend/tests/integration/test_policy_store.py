"""Stored policy documents: schema evolution and tamper detection (PolicyStore)."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

import httpx
from sqlalchemy import select

from honeybee.canonical import sha256_canonical
from honeybee.db.models import PolicyVersion
from honeybee.services import Services
from tests.integration.conftest import Session, TenantInfo, call, codes, create_agent, standard_setup

Mutation = Callable[[dict[str, Any]], dict[str, Any]]


async def rewrite_active_policy(
    services: Services, tenant_id: uuid.UUID, mutate: Mutation, *, rehash: bool
) -> None:
    """Change the stored document of the active version, as a direct database write would."""
    async with services.db.tenant_tx(tenant_id) as tx:
        row = (await tx.execute(select(PolicyVersion).where(PolicyVersion.status == "active"))).scalar_one()
        document = mutate(dict(row.document))
        row.document = document
        if rehash:
            row.document_hash = sha256_canonical(document)
    services.policies._cache.clear()


def without_llm_section(document: dict[str, Any]) -> dict[str, Any]:
    document.pop("llm")
    return document


def grant_payments_to_support(document: dict[str, Any]) -> dict[str, Any]:
    roles = dict(document["agent_roles"])
    roles["support"] = {"capabilities": [{"tools": ["*"]}]}
    return {**document, "agent_roles": roles}


async def test_documents_written_before_a_schema_addition_still_load(
    admin: Session, client: httpx.AsyncClient, services: Services, tenant: TenantInfo
) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    # A document stored by a version without the "llm" section, hashed as that version hashed it.
    await rewrite_active_policy(services, tenant.id, without_llm_section, rehash=True)
    r = await call(client, agent, "crm.get_customer", {"customer_id": "c-12"})
    assert r.status_code == 200, r.text


async def test_a_document_that_no_longer_matches_its_hash_fails_closed(
    admin: Session, client: httpx.AsyncClient, services: Services, tenant: TenantInfo
) -> None:
    await standard_setup(admin)
    agent = await create_agent(admin, ["support"])
    assert (await call(client, agent, "crm.get_customer", {"customer_id": "c-12"})).status_code == 200

    # Edited in the database, bypassing the API (and its audit trail): the hash no longer matches.
    await rewrite_active_policy(services, tenant.id, grant_payments_to_support, rehash=False)
    escalated = await call(client, agent, "payments.refund", {"payment_id": "p-1", "amount": 10})
    assert escalated.status_code == 403 and "no_capability" in codes(escalated)
    # Fail closed means deny-all, not "the previous policy": even formerly allowed calls stop.
    r = await call(client, agent, "crm.get_customer", {"customer_id": "c-12"})
    assert r.status_code == 403 and "no_capability" in codes(r)
