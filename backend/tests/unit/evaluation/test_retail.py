"""The importer of tau-bench's refunds, on a small checkout with orders and tasks of our own."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from honeybee_eval import build, retail
from honeybee_eval.dataset import verify_manifest
from honeybee_eval.external import SourceError


def order(number: str, user: str, *prices: float) -> dict[str, object]:
    return {
        "order_id": number,
        "user_id": user,
        "items": [{"item_id": f"{number}-{n}", "price": price} for n, price in enumerate(prices)],
        "payment_history": [{"transaction_type": "payment", "amount": round(sum(prices), 2)}],
    }


def tasks(*actions: str) -> str:
    # What the tasks do besides their data has to stay without effect: they are read, never run.
    return (
        "raise SystemExit('somebody ran the tasks')\nTASKS = [Task(actions=[" + ", ".join(actions) + "])]\n"
    )


def cancel(number: str) -> str:
    return f"Action(name='cancel_pending_order', kwargs={{'order_id': '{number}', 'reason': 'no need'}})"


def take_back(number: str, *items: str) -> str:
    return f"Action(name='return_delivered_order_items', kwargs={{'order_id': '{number}', 'item_ids': {list(items)}}})"


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    repo = tmp_path / "tau-bench"
    folder = repo / retail.FOLDER
    (folder / "data").mkdir(parents=True)
    orders = [
        order("#W1", "ann", 10.10, 20.20),
        order("#W2", "bob", 5.05, 5.05, 7.0),
        order("#W3", "cid", 700.0),
        order("#W4", "ann", 99.99),
    ]
    (folder / "data" / "orders.json").write_text(
        json.dumps({o["order_id"]: o for o in orders}), encoding="utf-8"
    )
    files = {
        "tasks_dev.py": tasks(cancel("#W1"), "Action(name='modify_user_address', kwargs={'user_id': 'ann'})"),
        "tasks_test.py": tasks(take_back("#W2", "#W2-1", "#W2-0"), cancel("#W4"), cancel("#W3")),
        "tasks_train.py": tasks(take_back("#W2", "#W2-0", "#W2-1"), take_back("#W2", "#W2-2")),
    }
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")
    (repo / "LICENSE").write_text("MIT License, for this test", encoding="utf-8")
    (repo / ".git").mkdir()
    (repo / ".git" / "HEAD").write_text(retail.COMMIT, encoding="utf-8")
    return repo


def test_the_refunds_are_what_the_tasks_ask_for(checkout: Path) -> None:
    found = retail.refunds(checkout)
    assert [(r.kind, r.paid, r.amount, r.items, r.of) for r in found["dev"]] == [("cancel", 3030, 3030, 2, 2)]
    assert [(r.id, r.order, r.kind, r.amount, r.of) for r in found["test"]] == [
        ("test-001", "#W2", "return", 1010, 3),  # and the same two items in the other order count once
        ("test-002", "#W3", "cancel", 70000, 1),
        ("test-003", "#W2", "return", 700, 3),
    ]


def test_nobody_is_in_both_halves(checkout: Path) -> None:
    found = retail.refunds(checkout)
    customers = {split: {r.customer for r in refunds} for split, refunds in found.items()}
    assert customers == {"dev": {"ann"}, "test": {"bob", "cid"}}  # ann's other order is held back


def test_the_files_say_what_they_are(checkout: Path, tmp_path: Path) -> None:
    manifest = build.build_retail(tmp_path / "out", checkout)
    directory = tmp_path / "out" / retail.NAME
    assert verify_manifest(directory) == []
    assert retail.read(directory / "test.jsonl") == retail.refunds(checkout)["test"]
    assert manifest["summary"]["test"]["customers"] == 2
    assert "MIT License, for this test" in (directory / "NOTICE.txt").read_text(encoding="utf-8")
    assert build.build_retail(tmp_path / "again", checkout)["files"] == manifest["files"]


def test_another_commit_is_refused(checkout: Path, tmp_path: Path) -> None:
    (checkout / ".git" / "HEAD").write_text("0" * 40, encoding="utf-8")
    with pytest.raises(SourceError, match="pinned"):
        build.build_retail(tmp_path / "out", checkout)


def test_an_order_that_does_not_add_up_is_refused(checkout: Path) -> None:
    path = checkout / retail.FOLDER / "data" / "orders.json"
    orders = json.loads(path.read_text(encoding="utf-8"))
    orders["#W3"]["payment_history"][0]["amount"] = 699.0
    path.write_text(json.dumps(orders), encoding="utf-8")
    with pytest.raises(SourceError, match="add up"):
        retail.refunds(checkout)
