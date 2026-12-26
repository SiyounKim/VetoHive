"""The memory of used receipts: what it is good for depends on where it is kept (RR-21, ADR-0020).

What several copies of a service share through PostgreSQL is in
``tests/integration/test_used_receipts.py``, with real processes that are killed.
"""

from __future__ import annotations

import asyncio
import hashlib
import multiprocessing
import sqlite3
import time
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pytest

from honeybee_demo import used_receipts
from honeybee_demo.receipts import ReceiptError, ReceiptVerifier, public_key_from_jwk
from honeybee_demo.used_receipts import (
    KEPT_AFTER_EXPIRY_SECONDS,
    InPostgres,
    InProcess,
    InSqlite,
    MemoryFullError,
    MemoryUnavailableError,
    UsedReceipts,
    open_memory,
)
from tests.unit.demo.test_receipts import SENT, SIGNER, accept, arriving, code_of, decision

Open = Callable[[], UsedReceipts]


def digest(n: int) -> str:
    return hashlib.sha256(str(n).encode()).hexdigest()


def soon() -> int:
    return int(time.time()) + 60


@pytest.fixture(params=["process", "file"])
def memory(request: pytest.FixtureRequest, tmp_path: Path) -> UsedReceipts:
    return InProcess() if request.param == "process" else InSqlite(str(tmp_path / "receipts.sqlite"))


async def test_a_receipt_is_new_once(memory: UsedReceipts) -> None:
    assert await memory.first_use(digest(1), soon())
    assert not await memory.first_use(digest(1), soon())
    assert await memory.first_use(digest(2), soon())
    assert not await memory.first_use(digest(1), soon())


async def test_a_file_remembers_across_a_restart_and_a_process_does_not(tmp_path: Path) -> None:
    path = str(tmp_path / "receipts.sqlite")
    before = InSqlite(path)
    assert await before.first_use(digest(1), soon())
    await before.close()
    assert not await InSqlite(path).first_use(digest(1), soon())

    assert await InProcess().first_use(digest(1), soon())
    assert await InProcess().first_use(digest(1), soon())  # why a service that restarts needs another one


def _new_ones(path: str, numbers: list[int]) -> list[int]:
    """In a process of its own: which of these receipts it was told are new."""

    async def ask() -> list[int]:
        memory = InSqlite(path)
        return [n for n in numbers if await memory.first_use(digest(n), soon())]

    return asyncio.run(ask())


def test_processes_that_share_a_file_accept_a_receipt_once(tmp_path: Path) -> None:
    path = str(tmp_path / "receipts.sqlite")
    InSqlite(path)
    receipts = list(range(100))
    with ProcessPoolExecutor(3, mp_context=multiprocessing.get_context("spawn")) as processes:
        accepted = [f.result() for f in [processes.submit(_new_ones, path, receipts) for _ in range(3)]]
    assert sorted(n for mine in accepted for n in mine) == receipts


async def test_a_receipt_stays_on_record_until_every_clock_says_that_it_is_over(tmp_path: Path) -> None:
    now = [1_800_000_000.0]
    path = str(tmp_path / "receipts.sqlite")

    def memory() -> InSqlite:  # a new one cleans up at its first use
        return InSqlite(path, clock=lambda: now[0])

    expires = int(now[0]) + 60
    assert await memory().first_use(digest(1), expires)
    now[0] = expires + KEPT_AFTER_EXPIRY_SECONDS - 1
    assert await memory().first_use(digest(2), int(now[0]) + 60)  # which removes what is over for long
    assert not await memory().first_use(digest(1), expires)

    now[0] += 1
    assert await memory().first_use(digest(3), int(now[0]) + 60)
    with sqlite3.connect(path) as db:
        kept = {row[0] for row in db.execute("SELECT digest FROM used_receipts")}
    assert kept == {digest(2), digest(3)}
    # Nobody can say any more whether it was used, so nobody says that it is new.
    with pytest.raises(MemoryUnavailableError, match="clock"):
        await memory().first_use(digest(1), expires)


async def test_a_memory_that_cannot_be_used_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(used_receipts, "WAIT_SECONDS", 0.1)
    path = str(tmp_path / "receipts.sqlite")
    memory = InSqlite(path)
    with sqlite3.connect(path, isolation_level=None) as other:
        other.execute("BEGIN IMMEDIATE")
        with pytest.raises(MemoryUnavailableError):
            await memory.first_use(digest(1), soon())
        other.execute("ROLLBACK")
    assert await memory.first_use(digest(1), soon())  # it did not take the receipt for used
    await memory.close()
    with pytest.raises(MemoryUnavailableError):
        await memory.first_use(digest(2), soon())


async def test_what_cannot_be_removed_does_not_stop_the_service(tmp_path: Path) -> None:
    path = str(tmp_path / "receipts.sqlite")
    memory = InSqlite(path)
    with sqlite3.connect(path) as db:
        db.execute("CREATE TRIGGER keep BEFORE DELETE ON used_receipts BEGIN SELECT RAISE(ABORT, 'no'); END")
        db.execute("INSERT INTO used_receipts VALUES (?, 1)", (digest(0),))
    assert await memory.first_use(digest(1), soon())
    assert not await memory.first_use(digest(1), soon())


class Recording:
    """A memory that gives the answer it was told to."""

    def __init__(self, answer: bool | Exception = True):
        self.answer = answer
        self.asked: list[tuple[str, int]] = []

    async def first_use(self, digest: str, expires_at: int) -> bool:
        self.asked.append((digest, expires_at))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def verifier(used: UsedReceipts) -> ReceiptVerifier:
    return ReceiptVerifier({SIGNER.key_id: public_key_from_jwk(SIGNER.public_jwk())}, used=used)


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        (False, "receipt_replayed"),
        (MemoryUnavailableError("away"), "receipt_memory_unavailable"),
        (MemoryFullError(), "receipt_capacity"),
    ],
)
async def test_without_a_yes_from_the_memory_no_call_is_accepted(answer: bool | Exception, code: str) -> None:
    auth = decision()
    assert await code_of(verifier(Recording(answer)), SIGNER.sign(auth, SENT), arriving(auth)) == code


async def test_an_error_nobody_expected_is_not_a_yes(tmp_path: Path) -> None:
    auth = decision()
    with pytest.raises(ZeroDivisionError):
        await accept(verifier(Recording(ZeroDivisionError())), SIGNER.sign(auth, SENT), arriving(auth))


async def test_only_a_request_that_fits_uses_its_receipt_up() -> None:
    """Otherwise whoever has seen a receipt could spoil the request it belongs to."""
    used = Recording()
    auth = decision()
    receipt = SIGNER.sign(auth, SENT)
    for change in ({"body": b"{}"}, {"target": b"/other"}, {"user": "ceo"}, {"idempotency_key": None}):
        with pytest.raises(ReceiptError):
            await accept(verifier(used), receipt, arriving(auth, **change))
    assert await code_of(verifier(used), receipt, arriving(auth), tool="docs.read") == "receipt_wrong_tool"
    assert used.asked == []
    await accept(verifier(used), receipt, arriving(auth))
    assert len(used.asked) == 1


def test_where_the_memory_is(tmp_path: Path) -> None:
    assert isinstance(open_memory(None), InProcess)
    assert isinstance(open_memory(""), InProcess)
    assert isinstance(open_memory(str(tmp_path / "receipts.sqlite")), InSqlite)
    assert isinstance(open_memory("postgresql://shop@db.internal/shop"), InPostgres)
    assert isinstance(open_memory("postgres://shop@db.internal/shop"), InPostgres)
