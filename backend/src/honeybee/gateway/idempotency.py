"""Idempotency keys for tool calls: a retry never reaches the resource twice (RR-25).

An agent may send a key with a call: the ``Idempotency-Key`` header on the REST API, or
``_meta["honeybee/idempotency_key"]`` on the MCP endpoint. The key is bound to the first call
with it that the gateway lets through (status ``executing``, then ``executed``, ``rejected`` or
``unknown``; or ``authorized`` for ``authorize_only`` tools). A later call from the same agent
with the same key is answered without being inspected, decided or sent:

* the same operation (same operation hash), and the bound call has finished: that call's
  outcome, without its output or receipt, which the gateway does not keep;
* the same operation, and the bound call has no outcome yet: 409, and the call is not sent
  again. When its outcome turns out to be unknown, a retry is told so (502) until the question is
  settled (:mod:`honeybee.gateway.outcomes`);
* another operation: 422.

A call the gateway denied, held for approval or limited does not bind its key, and a call that
certainly had no effect (``failed``) gives it back: the agent may repeat it with the same key.
Keys belong to one agent and stay bound as long as the tool call is kept (``retention``).

The resource gets a key too (:func:`key_for_resource`), so that it can recognize an operation it
has already performed: derived from the agent's key when there is one, else from the call's id.

The key is checked twice: when the call is loaded, so a retry costs no inspection, and again
in the decision transaction under a transaction-level advisory lock on the agent and key, so
of two concurrent calls with one key only one is let through. A partial unique index on
``tool_calls (agent_id, idempotency_key_sha256)`` backs this in the database. Only the key's
SHA-256 is stored: the key is the agent's text, and comparing digests is enough.

A retry is answered from its key only while the agent and its tenant may make calls: for a
suspended agent or tenant, or under the tenant's kill switch, it goes to the policy as a new
call and is denied.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import ToolCall

# Visible ASCII without quotes, spaces or separators: UUIDs, ULIDs, base64 and base64url fit.
KEY = re.compile(r"[A-Za-z0-9._~:+/=-]{1,128}")
HEADER = "idempotency-key"
MCP_META = "honeybee/idempotency_key"
MCP_KEY_REQUIRED = "honeybee/requires_idempotency_key"  # in the _meta of a listed tool


class IdempotencyKeyError(ValueError):
    pass


def parse_key(raw: str | None) -> str | None:
    """The key as sent; the IETF draft's quoted form (a structured-field string) is accepted too."""
    if raw is None:
        return None
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    if not KEY.fullmatch(value):
        raise IdempotencyKeyError(
            "Idempotency key must be 1 to 128 characters: letters, digits and . _ ~ : + / = -"
        )
    return value


@dataclass(frozen=True, slots=True)
class BoundCall:
    """The call a key is bound to: what a retry with the key is told."""

    id: uuid.UUID
    status: str
    operation_hash: str
    error_code: str | None
    upstream_status: int | None


def digest(key: str) -> str:
    """What is stored for a key: its SHA-256, hex."""
    return hashlib.sha256(key.encode()).hexdigest()


def key_for_resource(call: ToolCall) -> str:
    """The ``Idempotency-Key`` that the gateway sends with a call. The same for every call an agent
    makes with one key, different for any other agent or tenant, and it does not reveal the
    agent's key. Without one: the call's own id, as every call is then its own operation."""
    if call.idempotency_key_sha256 is None:
        return str(call.id)
    parts = (
        "honeybee:operation-key:v1",
        str(call.tenant_id),
        str(call.agent_id),
        call.idempotency_key_sha256,
    )
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


async def bound_call(tx: AsyncSession, agent_id: uuid.UUID, key: str) -> BoundCall | None:
    stmt = select(
        ToolCall.id, ToolCall.status, ToolCall.operation_hash, ToolCall.error_code, ToolCall.upstream_status
    ).where(ToolCall.agent_id == agent_id, ToolCall.idempotency_key_sha256 == digest(key))
    row = (await tx.execute(stmt)).one_or_none()
    return None if row is None else BoundCall(*row)


def _lock_key(agent_id: uuid.UUID, key: str) -> int:
    digest = hashlib.sha256(b"honeybee:idempotency:" + agent_id.bytes + key.encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


async def lock(tx: AsyncSession, agent_id: uuid.UUID, key: str) -> None:
    """Until the transaction ends, other decisions for this agent and key wait."""
    await tx.execute(select(func.pg_advisory_xact_lock(_lock_key(agent_id, key))))
