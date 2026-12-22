"""Idempotency keys for tool calls: a retry never reaches the resource twice (RR-25).

An agent may send a key with a call: the ``Idempotency-Key`` header on the REST API, or
``_meta["honeybee/idempotency_key"]`` on the MCP endpoint. The key is bound to the first call
with it that the gateway lets through (status ``executing``, then ``executed``, ``rejected``
or ``failed``; or ``authorized`` for ``authorize_only`` tools). A later call from the same
agent with the same key is answered without being inspected, decided or sent:

* the same operation (same operation hash), and the bound call has finished: that call's
  outcome, without its output or receipt, which the gateway does not keep;
* the same operation, and the bound call has not finished, or its process stopped before the
  resource answered: 409, and the call is not sent again;
* another operation: 422.

A call the gateway denied, held for approval or limited does not bind its key: nothing
reached the resource, so the agent may repeat it with the same key. Keys belong to one agent
and stay bound as long as the tool call is kept (``retention``).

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
