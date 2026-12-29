"""What the stand-ins of other systems answer, and how they fail (:mod:`honeybee_demo.providers`,
:mod:`honeybee_demo.authority`)."""

from __future__ import annotations

from collections.abc import Mapping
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
    age_seconds: int = 0  # the answers come from a cache
    lose_answers: bool = False  # it does what it is asked, and the answer gets lost
    unreachable: bool = False


def bearer(headers: Mapping[str, str]) -> str:
    scheme, _, token = headers.get("authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" else ""
