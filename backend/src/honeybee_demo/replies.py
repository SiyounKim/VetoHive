"""What the stand-ins of other systems answer, and how they fail (:mod:`honeybee_demo.providers`,
:mod:`honeybee_demo.authority`)."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class Reply:
    status: int
    body: dict[str, Any]
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class Fault:
    """How a system behaves at the moment, for tests of what the gateway does about it."""

    status: int | None = None  # every answer has this one
    age_seconds: int = 0  # the answers come from a cache, which says so
    keeps: bool = False  # something on the way hands out the first answer to each question again and again
    redates: bool = False  # with the date of now on it
    lose_answers: bool = False  # it does what it is asked, and the answer gets lost
    unreachable: bool = False
    then: Callable[[], object] | None = None  # happens once, right after the next answer
    kept: dict[str, Reply] = field(default_factory=dict)  # by path

    def instead(self, path: str, made: Reply, date: str) -> Reply:
        """What arrives when ``made`` is the answer of ``date`` to a question for ``path``."""
        if self.then is None and not self.keeps:
            return made
        made = Reply(made.status, deepcopy(made.body), made.headers)  # what is said has been said
        if (happens := self.then) is not None:
            self.then = None
            happens()
        if not self.keeps:
            return made
        first = self.kept.setdefault(path, Reply(made.status, made.body, {**made.headers, "Date": date}))
        return Reply(first.status, first.body, {**first.headers, "Date": date}) if self.redates else first


def bearer(headers: Mapping[str, str]) -> str:
    scheme, _, token = headers.get("authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" else ""
