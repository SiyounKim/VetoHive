"""What a ready-made workflow consists of (:class:`Template`). :mod:`honeybee.integrations.refunds` is
the first one; the onboarding (:mod:`honeybee.integrations.onboarding`) works with any."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from honeybee.records import ConfiguredSource, Kind

Sources = Mapping[Kind, ConfiguredSource]


@dataclass(frozen=True, slots=True)
class Example:
    """A call to try the policy with, and what the records say about it."""

    id: str
    title: str
    arguments: dict[str, Any]
    # None: a record is missing that no person can stand in for (honeybee.records.PERSON_INSTEAD).
    facts: dict[str, dict[str, Any]] | None
    missing: frozenset[str] = frozenset()  # the kinds of records without an answer that can be relied on


@dataclass(frozen=True, slots=True)
class StartingPoint:
    """Sources to begin with, for a person to fill in, and what a company gets from them."""

    id: str
    title: str
    description: str
    sources: Mapping[str, Any]
    settings: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Template[S: BaseModel]:
    id: str
    title: str
    description: str
    needs: frozenset[Kind]  # without these records it makes no sense
    questions: Mapping[str, str]  # that its policy asks, by the names that the policy gives them
    settings: type[S]
    starting_points: tuple[StartingPoint, ...]
    # The tool that agents call, every field of its definition. The last argument: the sources as given.
    tool_definition: Callable[[S, Sources, Mapping[str, Any]], dict[str, Any]]
    # The policy with a workflow for this tool in it, in place of an earlier version. Everything else stays,
    # the workflows of other tools included.
    in_policy: Callable[[Mapping[str, Any], S, Sources], dict[str, Any]]
    # The id that this workflow has, or gets, in a policy.
    workflow_id: Callable[[Mapping[str, Any], S], str]
    # The first one has everything in order; every other differs from it in one respect.
    examples: Callable[[S, Sources, datetime], tuple[Example, ...]]
