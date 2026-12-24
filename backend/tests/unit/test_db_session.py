"""Which failures of a transaction mean that the database cannot be used, and which are the caller's."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from honeybee.db.session import DatabaseUnavailableError, _limits, _unavailable


def of_the_driver(
    state: str | None, *, lost: bool = False, kind: type[DBAPIError] = DBAPIError
) -> DBAPIError:
    original = Exception("from the driver")
    original.sqlstate = state  # type: ignore[attr-defined]
    return kind("SELECT 1", {}, original, connection_invalidated=lost)


@pytest.mark.parametrize(
    ("error", "unavailable"),
    [
        (ConnectionRefusedError(), True),
        (TimeoutError(), True),  # the driver's own limit
        (PoolTimeoutError("no connection was free"), True),
        (of_the_driver("08003", lost=True, kind=OperationalError), True),
        (of_the_driver(None, lost=True), True),
        (of_the_driver("57014"), True),  # over the server's limit for a statement
        (of_the_driver("57P01"), True),  # the server shuts down
        (of_the_driver("53300"), True),  # it has no connection left
        (of_the_driver("25P03"), True),  # it ended a transaction that did nothing
        (of_the_driver("23505", kind=IntegrityError), False),
        (of_the_driver("42P01"), False),
        (of_the_driver("40001"), False),  # a conflict: the caller may repeat it
        (ValueError("a mistake of ours"), False),
        (KeyError("x"), False),
    ],
)
def test_what_counts_as_unavailable(error: BaseException, unavailable: bool) -> None:
    assert _unavailable(error) is unavailable


def test_the_error_names_its_cause() -> None:
    error = DatabaseUnavailableError(ConnectionRefusedError("nobody listens"), unconfirmed=False)
    assert str(error) == "ConnectionRefusedError: nobody listens" and not error.unconfirmed


def test_the_driver_waits_longer_than_the_server() -> None:
    limits: dict[str, Any] = _limits(2.0, 15.0, 10.0)
    server = limits["server_settings"]
    assert (limits["timeout"], limits["command_timeout"]) == (2.0, 16.0)
    assert (server["statement_timeout"], server["idle_in_transaction_session_timeout"]) == ("15000", "10000")
    unlimited = _limits(2.0, None, 10.0)
    assert "command_timeout" not in unlimited and "statement_timeout" not in unlimited["server_settings"]
    assert unlimited["server_settings"]["idle_in_transaction_session_timeout"] == "10000"
