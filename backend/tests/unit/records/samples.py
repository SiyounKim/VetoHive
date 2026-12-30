"""Objects in the form that the providers describe, for tests: their own published examples
(``official.json``), changed where a test needs something else. All of it is synthetic."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import jsonschema

OFFICIAL: dict[str, Any] = json.loads(Path(__file__).with_name("official.json").read_text())
CHARGE_ID = "ch_1PgafuB7WZ01zgkWXYmPNZs8"
INTENT_ID = "pi_1PgafyB7WZ01zgkWSjxsAJo3"
PAID_AT = 1_797_000_000  # 2026-12-11
APPROVED_AT = PAID_AT + 86_400
APPROVER, COLLEAGUE = "991268011", "991268013"


def fits(provider: str, name: str, value: Any) -> bool:
    """Whether an object has the form that the provider describes."""
    jsonschema.validate(value, OFFICIAL[provider]["schemas"][name])
    return True


def example(provider: str, name: str) -> dict[str, Any]:
    return copy.deepcopy(OFFICIAL[provider]["examples"][name])


def refund(value: int = 40, **changes: Any) -> dict[str, Any]:
    return example("stripe", "refund") | {"amount": value, "created": PAID_AT + 100} | changes


def charge(*refunds: dict[str, Any], more: bool = False, **changes: Any) -> dict[str, Any]:
    """A collected payment of 100, with these refunds."""
    paid = {
        "captured": True,
        "amount_captured": 100,
        "amount_refunded": sum(r["amount"] for r in refunds),
        "created": PAID_AT,
        "customer": "cus_ada",
        "refunds": {"object": "list", "data": list(refunds), "has_more": more, "url": "/v1/refunds"},
    }
    return example("stripe", "charge") | paid | changes


def intent(latest: Any, **changes: Any) -> dict[str, Any]:
    if isinstance(latest, dict):
        latest = {"payment_intent": INTENT_ID} | {k: v for k, v in latest.items() if v is not None}
    return example("stripe", "payment_intent") | {"status": "succeeded", "latest_charge": latest} | changes


def change(attribute: str, value: Any, at: int, author: str = APPROVER, **more: Any) -> dict[str, Any]:
    """An entry of a ticket's history: somebody has set an attribute."""
    kind = more.pop("author_type", "admin")
    return {
        "type": "ticket_part",
        "id": "176",
        "part_type": "ticket_attribute_updated_by_admin",
        "created_at": at,
        "updated_at": at,
        "author": {"type": kind, "id": author, "name": "Synthetic Person", "email": "person@example.com"},
        "attachments": [],
        "redacted": False,
        "updated_attribute_data": {
            "attribute": {"type": "attribute", "id": "10", "label": attribute},
            "value": {"type": "value", "id": value, "label": value},
        },
        **more,
    }


def move(before: str | None, after: str, at: int, **more: Any) -> dict[str, Any]:
    """An entry of a ticket's history: somebody has changed its state."""
    entry = change("", None, at, **more)
    del entry["updated_attribute_data"]
    states = {"previous_ticket_state": before, "ticket_state": after}
    return entry | {"part_type": "ticket_state_updated_by_admin"} | states


ATTRIBUTES = {
    "Request type": "Refund",
    "Payment ID": CHARGE_ID,
    "Refund approval": "Approved",
    "Refund amount": 1.0,
}
APPROVED = change("Refund approval", "Approved", APPROVED_AT)


def ticket(
    *history: dict[str, Any], total: int | None = None, attributes: Any = None, **changes: Any
) -> dict[str, Any]:
    """A ticket that asks for the refund of :func:`charge`, with this history."""
    parts = [*history]
    asked = {
        "id": "631",
        "ticket_attributes": ATTRIBUTES | (attributes or {}),
        "ticket_parts": {
            "type": "ticket_part.list",
            "ticket_parts": parts,
            "total_count": len(parts) if total is None else total,
        },
    }
    return example("intercom", "get")["200"] | asked | changes
