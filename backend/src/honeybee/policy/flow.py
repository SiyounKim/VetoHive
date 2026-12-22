"""Labels that outlive a session (ADR-0006).

A session's labels say that its agent may be acting on someone else's instructions, and what data
it has read. An agent whose own code is compromised would shed both by opening a new session, so
for ``label_carryover_minutes`` what an agent took in through any session counts in its others.

The exception is a session named by a signed user token: the customer's backend opened it, not the
agent, so it is judged on its own unless ``label_carryover_signed_sessions`` says otherwise. A
compromised agent can still move between the signed sessions it currently holds tokens for (RR-5).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from honeybee.domain import DataClassification
from honeybee.policy.document import PolicySettings
from honeybee.policy.facts import CarriedFacts


@dataclass(frozen=True, slots=True)
class Exposure:
    """When an agent, in any of its sessions, last took in each label and last read data of each
    classification."""

    labels: Mapping[str, datetime] = field(default_factory=dict)
    classifications: Mapping[DataClassification, datetime] = field(default_factory=dict)


def counting[K: str](
    times: Mapping[K, datetime], settings: PolicySettings, now: datetime
) -> dict[K, datetime]:
    """Which entries of an exposure count in the agent's other sessions now, and until when."""
    window = timedelta(minutes=settings.label_carryover_minutes)
    if not window:  # exposure times are rounded up, so one can lie just ahead of now
        return {}
    return {name: at + window for name, at in times.items() if at + window > now}


def carried_over(
    exposure: Exposure, settings: PolicySettings, *, signed: bool, now: datetime
) -> CarriedFacts:
    """What counts, besides its own labels, for a session of the agent. ``signed``: the session was
    named by a signed user token, not by the agent."""
    if signed and not settings.label_carryover_signed_sessions:
        return CarriedFacts()
    return CarriedFacts(
        labels=frozenset(counting(exposure.labels, settings, now)),
        max_classification=max(
            counting(exposure.classifications, settings, now), default=DataClassification.PUBLIC
        ),
    )
