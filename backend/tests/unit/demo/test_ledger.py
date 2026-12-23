"""The payment service's ledger: one effect per idempotency key, also across restarts (RR-25)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from honeybee_demo.ledger import KeyReusedError, Ledger, Performed


@pytest.fixture
def ledger(tmp_path: Path) -> Iterator[Ledger]:
    ledger = Ledger(str(tmp_path / "ledger.sqlite3"))
    yield ledger
    ledger.close()


class Effects:
    """Counts how often the operation was really done."""

    def __init__(self) -> None:
        self.done = 0

    def __call__(self) -> tuple[dict[str, Any], dict[str, Any]]:
        self.done += 1
        return {"record": self.done}, {"answer": self.done}


def test_a_key_performs_its_operation_once(ledger: Ledger) -> None:
    effects = Effects()
    first = ledger.perform("k-1", "refund", "a" * 64, effects)
    assert first == Performed({"record": 1}, {"answer": 1}, replayed=False)
    again = Performed({"record": 1}, {"answer": 1}, replayed=True)
    for _ in range(3):
        assert ledger.perform("k-1", "refund", "a" * 64, effects) == again
    assert effects.done == 1
    assert ledger.perform("k-2", "delete", "a" * 64, effects).replayed is False
    assert list(ledger.records()) == [("refund", {"record": 1}), ("delete", {"record": 2})]


def test_a_key_belongs_to_one_operation(ledger: Ledger) -> None:
    effects = Effects()
    ledger.perform("k-1", "refund", "a" * 64, effects)
    with pytest.raises(KeyReusedError):
        ledger.perform("k-1", "refund", "b" * 64, effects)  # other arguments
    with pytest.raises(KeyReusedError):
        ledger.perform("k-1", "delete", "a" * 64, effects)  # another operation
    assert effects.done == 1
    assert ledger.performed("k-1", "refund")
    assert not ledger.performed("k-1", "delete") and not ledger.performed("k-2", "refund")


def test_a_refused_operation_leaves_no_trace(ledger: Ledger) -> None:
    def refuse() -> tuple[dict[str, Any], dict[str, Any]]:
        raise LookupError("no such payment")

    with pytest.raises(LookupError):
        ledger.perform("k-1", "refund", "a" * 64, refuse)
    assert not ledger.performed("k-1", "refund")
    # The key is free: the operation can be tried again once the reason is gone.
    assert ledger.perform("k-1", "refund", "a" * 64, Effects()).replayed is False


def test_what_was_performed_survives_a_restart(tmp_path: Path) -> None:
    path = str(tmp_path / "ledger.sqlite3")
    before = Ledger(path)
    before.perform("k-1", "refund", "a" * 64, Effects())
    # No close(): the process was killed. What was answered is on disk.
    after, effects = Ledger(path), Effects()
    assert after.performed("k-1", "refund")
    assert after.perform("k-1", "refund", "a" * 64, effects) == Performed(
        {"record": 1}, {"answer": 1}, replayed=True
    )
    assert effects.done == 0
    assert list(after.records()) == [("refund", {"record": 1})]
    before.close()
    after.close()


def test_two_processes_on_one_ledger_do_not_both_perform_an_operation(tmp_path: Path) -> None:
    path = str(tmp_path / "ledger.sqlite3")
    one, two, effects = Ledger(path), Ledger(path), Effects()

    def while_the_other_waits() -> tuple[dict[str, Any], dict[str, Any]]:
        two._db.execute("PRAGMA busy_timeout = 0")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            two.perform("k-1", "refund", "a" * 64, effects)
        return effects()

    assert one.perform("k-1", "refund", "a" * 64, while_the_other_waits).replayed is False
    assert two.perform("k-1", "refund", "a" * 64, effects).replayed is True
    assert effects.done == 1
    one.close()
    two.close()


def test_the_ledger_can_be_emptied(ledger: Ledger) -> None:
    ledger.perform("k-1", "refund", "a" * 64, Effects())
    ledger.clear()
    assert not ledger.performed("k-1", "refund") and list(ledger.records()) == []
