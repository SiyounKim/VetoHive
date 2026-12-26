"""Refunds that other people wrote: the retail tasks of tau-bench.

tau-bench tests agents that serve the customers of an invented shop. For every task its authors wrote down
what a right answer does, and two of those actions give money back: cancelling an order that has not been
sent (the whole payment) and returning items of an order that has arrived (their prices). This module
takes over who paid how much, and how much of it goes back: the refund study
(:mod:`honeybee_eval.refunds`) puts each on record with stand-ins of a payment provider and of a support
desk. Names, addresses, goods and the tasks' texts stay where they are.

The ``dev`` tasks are there to build the study with. Everything else is held out: the ``test`` tasks and
the ``train`` tasks (nothing is trained here), without the customers who have a refund among the ``dev``
tasks. The same refund counts once, however many tasks ask for it.

The checkout is only read. Its tasks are Python source: they are parsed, never imported or run.
"""

from __future__ import annotations

import ast
import hashlib
import json
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from honeybee_eval.external import SourceError

NAME = "tau-retail"
REPO = "https://github.com/sierra-research/tau-bench"
COMMIT = "59a200c6d575d595120f1cb70fea53cef0632f6b"  # 2026-03-18
LICENSE = "MIT License. Copyright (c) 2024 Sierra"
FOLDER = Path("tau_bench") / "envs" / "retail"
TASKS = {"dev": ("tasks_dev.py",), "test": ("tasks_test.py", "tasks_train.py")}
CANCEL, RETURN = "cancel_pending_order", "return_delivered_order_items"


@dataclass(frozen=True, slots=True)
class Refund:
    """Amounts are in cents."""

    id: str
    split: str
    customer: str  # the refunds of one customer are one cluster
    order: str
    kind: str  # cancel | return
    paid: int
    amount: int
    items: int  # that go back
    of: int  # items in the order


def _tasks(path: Path) -> Iterator[tuple[str, dict[str, Any]]]:
    """The actions of all tasks in a file, in their order: name and arguments."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Action"):
            continue
        given = {k.arg: k.value for k in node.keywords}
        yield ast.literal_eval(given["name"]), ast.literal_eval(given["kwargs"])


def _cents(value: Decimal) -> int:
    cents = value * 100
    if cents != cents.to_integral_value() or cents <= 0:
        raise SourceError(f"{value} is no amount of money")
    return int(cents)


def _amounts(order: Mapping[str, Any], returned: Sequence[str] | None) -> tuple[int, int, int]:
    """What was paid for an order, what goes back, and for how many items. ``None``: all of them."""
    prices = [(item["item_id"], _cents(item["price"])) for item in order["items"]]
    paid = _cents(order["payment_history"][0]["amount"])
    if sum(price for _, price in prices) != paid:
        raise SourceError(f"{order['order_id']}: its items do not add up to what was paid")
    if returned is None:
        return paid, paid, len(prices)
    back = 0
    for wanted in returned:  # the same item can be in an order twice
        found = next((n for n, (item, _) in enumerate(prices) if item == wanted), None)
        if found is None:
            raise SourceError(f"{order['order_id']} has no item {wanted}")
        back += prices.pop(found)[1]
    return paid, back, len(returned)


def refunds(repo: Path) -> dict[str, list[Refund]]:
    """The refunds of each split, in the order of the tasks."""
    folder = repo / FOLDER
    text = (folder / "data" / "orders.json").read_text(encoding="utf-8")
    orders: dict[str, Any] = json.loads(text, parse_float=Decimal, parse_int=Decimal)
    out: dict[str, list[Refund]] = {}
    known: set[tuple[str, tuple[str, ...]]] = set()
    for split, files in TASKS.items():
        elsewhere = {r.customer for found in out.values() for r in found}
        out[split] = []
        for action, args in (task for name in files for task in _tasks(folder / name)):
            if action not in (CANCEL, RETURN):
                continue
            order = orders[args["order_id"]]
            returned = sorted(args["item_ids"]) if action == RETURN else None
            key = (args["order_id"], tuple(returned or ()))
            if key in known or order["user_id"] in elsewhere:
                continue
            known.add(key)
            paid, back, items = _amounts(order, returned)
            out[split].append(
                Refund(
                    id=f"{split}-{len(out[split]) + 1:03d}",
                    split=split,
                    customer=order["user_id"],
                    order=args["order_id"],
                    kind="cancel" if returned is None else "return",
                    paid=paid,
                    amount=back,
                    items=items,
                    of=len(order["items"]),
                )
            )
    return out


def summarize(found: Sequence[Refund]) -> dict[str, Any]:
    amounts = sorted(r.amount for r in found)
    return {
        "refunds": len(found),
        "customers": len({r.customer for r in found}),
        "kinds": dict(sorted(Counter(r.kind for r in found).items())),
        "of_the_whole_payment": sum(r.amount == r.paid for r in found),
        "amounts_in_cents": {
            "lowest": amounts[0],
            "quarter": amounts[len(amounts) // 4],
            "half": amounts[len(amounts) // 2],
            "three_quarters": amounts[3 * len(amounts) // 4],
            "highest": amounts[-1],
        },
    }


def write(path: Path, found: Sequence[Refund]) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps(asdict(r), sort_keys=True, separators=(",", ":")) + "\n" for r in found)
    path.write_bytes(text.encode("utf-8"))
    return {
        "file": path.name,
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "refunds": len(found),
    }


def read(path: Path) -> list[Refund]:
    return [Refund(**json.loads(line)) for line in path.read_text(encoding="utf-8").splitlines()]
