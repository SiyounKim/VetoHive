"""Made-up refunds of a made-up shop, to try the shadow evaluation with (ADR-0028).

Always the same ones, so that everybody who tries it sees the same report. They show what the evaluation can
find, and say nothing about how often any of it happens.
"""

from __future__ import annotations

import csv
import io
import random
from datetime import UTC, datetime, timedelta
from typing import Any

HEADERS = (
    "Refund date", "Amount", "Result", "Decided by", "Minutes", "Payment", "Paid", "Paid on", "Customer",
    "Chargeback", "Asked by", "Request", "Finance", "Approved up to", "Approved on", "Account", "Note",
)  # fmt: skip
MAP: dict[str, Any] = {
    "columns": {
        "at": "Refund date", "amount": "Amount", "outcome": "Result", "by_a_person": "Decided by",
        "minutes": "Minutes", "payment.id": "Payment", "payment.captured_amount": "Paid",
        "payment.created_at": "Paid on", "payment.customer": "Customer", "payment.disputed": "Chargeback",
        "ticket.customer": "Asked by", "ticket.request": "Request", "authorization.status": "Finance",
        "authorization.approved_amount": "Approved up to", "authorization.approved_at": "Approved on",
        "customer.status": "Account",
    },
    "study": {
        "name": "Example: made-up refunds",
        "limits": {"currency": "usd", "person_above": 50_000, "refund_days": 90},
        "writing": {
            "words": {
                "outcome": {"made": ["refunded"], "refused": ["declined"]},
                "by_a_person": {"yes": ["agent", "team lead"], "no": ["automatic"]},
                "ticket.request": {"refund": ["return", "money back"], "other": ["delivery question"]},
                "authorization.status": {"approved": ["released"], "rejected": ["declined"],
                                         "pending": ["waiting"]},
                "customer.status": {"active": ["open"], "blocked": ["on hold"]},
            },
            "for_all": {"payment.currency": "usd", "ticket.status": "open"},
        },
        "reviews": {"cost_per_hour": 30.76},
    },
}  # fmt: skip
_START = datetime(2026, 7, 1, 8, tzinfo=UTC)


def _row(dice: random.Random, n: int) -> dict[str, str]:
    """An ordinary refund: asked for by who paid, released by finance, within the limit or above it."""
    at = _START + timedelta(hours=9 * n + dice.randrange(8), minutes=dice.randrange(60))
    paid = round(dice.lognormvariate(4.9, 0.9), 2) + 5
    amount = paid if dice.random() < 0.6 else round(paid * dice.uniform(0.2, 0.9), 2)
    customer = f"C-{dice.randrange(100, 900)}"
    written = "%Y-%m-%dT%H:%M:%SZ"
    decided = "agent" if amount < 300 else "team lead"
    return {
        "Refund date": at.strftime(written),
        "Amount": f"{amount:.2f}",
        "Result": "refunded",
        "Decided by": decided,
        "Minutes": str(dice.randrange(2, 9) if decided == "agent" else dice.randrange(6, 20)),
        "Payment": f"PAY-{1000 + n}",
        "Paid": f"{paid:.2f}",
        "Paid on": (at - timedelta(days=dice.randrange(2, 60))).strftime(written),
        "Customer": customer,
        "Chargeback": "no",
        "Asked by": customer,
        "Request": dice.choice(["return", "money back"]),
        "Finance": "released",
        "Approved up to": f"{amount:.2f}",
        "Approved on": (at - timedelta(hours=dice.randrange(1, 40))).strftime(written),
        "Account": "open",
        "Note": "",
    }


def rows(count: int = 240) -> list[dict[str, str]]:
    dice = random.Random("made-up refunds")  # noqa: S311 - the same ones every time is what they are for
    found: list[dict[str, str]] = []
    for n in range(count):
        row = _row(dice, n)
        match dice.randrange(48):
            case 0:
                row["Finance"], row["Approved up to"], row["Approved on"] = "", "", ""
            case 1:
                row["Finance"] = "waiting"
            case 2:
                row |= {"Finance": "declined", "Result": dice.choice(["declined", "declined", "refunded"])}
            case 3:
                row["Chargeback"] = "yes"
            case 4:
                row["Account"] = dice.choice(["on hold", ""])
            case 5:
                row["Asked by"] = f"C-{dice.randrange(900, 999)}"
            case 6:
                row["Request"] = "delivery question"
            case 7:
                row["Approved up to"] = f"{float(row['Amount']) / 2:.2f}"
            case 8:
                paid = datetime.fromisoformat(row["Refund date"]) - timedelta(days=dice.randrange(95, 300))
                row["Paid on"] = paid.strftime("%Y-%m-%dT%H:%M:%SZ")
            case 9:
                row["Result"] = "declined"
            case 10 if found:  # once more for the payment before it, whose approval has been used up
                row |= {name: found[-1][name] for name in ("Payment", "Paid", "Paid on", "Customer")}
                row |= {name: found[-1][name] for name in ("Asked by", "Approved up to", "Approved on")}
            case 11 if n % 2:
                row["Refund date"] = "unknown"
        found.append(row)
    return found


def as_csv() -> str:
    out = io.StringIO()
    table = csv.DictWriter(out, HEADERS, lineterminator="\r\n")
    table.writeheader()
    table.writerows(rows())
    return out.getvalue()
