"""What the payment service has performed, by idempotency key: a durable ledger in SQLite.

The gateway sends an ``Idempotency-Key`` with every call that changes something, the same one when
an agent retries an operation with its own key. The ledger makes the service's side of the
bargain hold: the key and what was done under it are written in one transaction, so an operation
either is in the ledger and happened, or is not and did not. Then

* the same key with the same arguments returns the recorded result and does nothing again,
* the same key with other arguments is refused, and
* whoever has lost the answer can ask for it (``GET /payments/operations/{key}``), also after the
  service has restarted.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS operations (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,
    operation TEXT NOT NULL,
    arguments_sha256 TEXT NOT NULL,
    record TEXT NOT NULL,
    result TEXT NOT NULL
)
"""


class KeyReusedError(Exception):
    """The key belongs to another operation."""


@dataclass(frozen=True, slots=True)
class Performed:
    record: dict[str, Any]  # what was done
    result: dict[str, Any]  # what the caller is told
    replayed: bool  # performed earlier: nothing was done now


class Ledger:
    def __init__(self, path: str = ":memory:"):
        # One connection, used from the service's event loop only.
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = FULL")  # on disk before the service answers
        self._db.execute(_SCHEMA)

    def perform(
        self,
        key: str,
        operation: str,
        arguments_sha256: str,
        effect: Callable[[], tuple[dict[str, Any], dict[str, Any]]],
    ) -> Performed:
        """Put ``effect`` on the record once for ``key``. It returns (the record of what is done, the
        answer to the caller), or raises to refuse the operation, and then nothing is recorded."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            row = self._db.execute(
                "SELECT operation, arguments_sha256, record, result FROM operations WHERE key = ?", (key,)
            ).fetchone()
            if row is not None:
                if (row[0], row[1]) != (operation, arguments_sha256):
                    raise KeyReusedError
                performed = Performed(json.loads(row[2]), json.loads(row[3]), replayed=True)
            else:
                record, result = effect()
                self._db.execute(
                    "INSERT INTO operations (key, operation, arguments_sha256, record, result) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (key, operation, arguments_sha256, json.dumps(record), json.dumps(result)),
                )
                performed = Performed(record, result, replayed=False)
            self._db.execute("COMMIT")
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        return performed

    def performed(self, key: str, operation: str) -> bool:
        row = self._db.execute(
            "SELECT 1 FROM operations WHERE key = ? AND operation = ?", (key, operation)
        ).fetchone()
        return row is not None

    def records(self) -> Iterator[tuple[str, dict[str, Any]]]:
        """(operation, what was done), oldest first: the service's state is its initial data plus these."""
        rows = self._db.execute("SELECT operation, record FROM operations ORDER BY seq").fetchall()
        return ((row[0], json.loads(row[1])) for row in rows)

    def clear(self) -> None:
        self._db.execute("DELETE FROM operations")

    def close(self) -> None:
        self._db.close()
