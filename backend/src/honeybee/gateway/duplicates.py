"""The same operation twice: refused while the first may still run, held for a person after it ran.

An idempotency key (:mod:`honeybee.gateway.idempotency`) makes an agent's own retry safe, but only
when the agent sends one, and sends the same one again. A model that is told of a timeout tends to
simply call the tool again, two agents may take up the same ticket, and injected text can ask for
a payment to be repeated. So the gateway also recognizes the operation itself: the tool and its
*identifying arguments* (``identity_arguments`` of the tool, all of them by default: a refund may
be the same refund with another ``reason``), for the whole tenant, whichever agent, user, session
or key a call comes with.

For a tool that can change something, and unless its ``duplicate_protection`` is off:

* an earlier call of the same operation has no known outcome (``executing`` or ``unknown``): the
  call is denied (``operation_in_doubt``), and no approval can override that. What has to happen
  first is to find out whether the first one ran (:mod:`honeybee.gateway.outcomes`);
* it ran, and that became known within the policy's ``duplicate_operation_window_minutes``: the
  call is held for approval or denied (``duplicate_operation``), as the policy says. The window
  starts when the outcome became known, not when the call was made: an agent that was refused while
  the outcome was in doubt asks again after it has been settled, which can take hours;
* it was refused by the resource, or certainly had no effect: it does not count.

Decisions about one operation wait for each other (a transaction-level advisory lock on the
operation), so of any number of concurrent identical calls one is let through. The unique index
``uq_tool_calls_open_operation`` backs this in the database. This prevents the gateway from
sending an operation twice; it cannot make a resource perform exactly once what it was sent. A
resource can recognize the operation by the ``Idempotency-Key`` it is sent.

In ``authorize_only`` mode the agent calls the resource itself, so the gateway does not know
whether an authorized operation ran: there only the resource can prevent a repeat.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.canonical import effect_sha256
from honeybee.db.models import Tool, ToolCall
from honeybee.domain import SideEffect
from honeybee.policy.facts import EarlierCallFacts

# Denials that an agent brings about by repeating a call, not by probing for permissions. They are
# noted in the call's error code, tell the agent what to do, and do not count as a burst of denials.
IN_DOUBT = "operation_in_doubt"
KEY_REQUIRED = "idempotency_key_required"
DUPLICATE = "duplicate_operation"
CORRECTABLE = frozenset({IN_DOUBT, KEY_REQUIRED, DUPLICATE})

OPEN = ("executing", "unknown")


def can_change_something(side_effect: str | SideEffect) -> bool:
    return SideEffect(side_effect) >= SideEffect.WRITE


def effect_of(tool: Tool, args: dict[str, Any]) -> str | None:
    """The operation that a call of ``tool`` with these valid arguments performs, None when the
    tool changes nothing or may be repeated freely."""
    if not tool.duplicate_protection or not can_change_something(tool.side_effect):
        return None
    names = list(tool.identity_arguments or [])
    identifying = {name: args.get(name) for name in names} if names else args
    return effect_sha256(tenant_id=str(tool.tenant_id), tool_name=tool.name, identifying_args=identifying)


async def lock(tx: AsyncSession, effect: str) -> None:
    """Until the transaction ends, other decisions about this operation wait."""
    digest = hashlib.sha256(b"honeybee:operation:" + effect.encode()).digest()
    await tx.execute(select(func.pg_advisory_xact_lock(int.from_bytes(digest[:8], "big", signed=True))))


async def earlier_call(
    tx: AsyncSession, effect: str, *, window_minutes: int, now: datetime
) -> EarlierCallFacts | None:
    """The call of this operation that a new one could repeat: one without a known outcome, however
    old, or else the latest one that is known to have run since the window began."""
    is_open = ToolCall.status.in_(OPEN)
    known_at = func.coalesce(ToolCall.reconciled_at, ToolCall.completed_at, ToolCall.created_at)
    recent = and_(ToolCall.status == "executed", known_at > now - timedelta(minutes=window_minutes))
    stmt = (
        select(is_open, known_at)
        .where(ToolCall.effect_sha256 == effect, or_(is_open, recent))
        .order_by(is_open.desc(), known_at.desc())
        .limit(1)
    )
    row = (await tx.execute(stmt)).one_or_none()
    return None if row is None else EarlierCallFacts(outcome_open=row[0], at=row[1])
