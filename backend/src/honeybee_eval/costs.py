"""What it costs to run Honeybee: every assumption, and what follows from them.

The inputs are of four kinds, and the report says of each which it is: *measured* by this evaluation, from
a *price list* or a *published statistic*, part of the *configuration* that ships, or an *assumption*. All
but the measured ones are in ``evaluation/cost-assumptions.json``. To use other prices or volumes, change
them there and run ``python -m honeybee_eval report``.

Nothing here has been billed. No resource was provisioned, and no person was paid or timed.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

FILE = "cost-assumptions.json"
BASES = ("price list", "published statistic", "configuration", "assumption")
# Tables that gain rows with every call and keep them until the retention window ends. The others are
# updated in place: they grow with the number of agents and sessions.
KEPT_PER_CALL = ("tool_calls", "audit_log", "security_events", "approvals", "incidents", "incident_timeline")
GB = 1e9
DAYS_PER_MONTH = 365 / 12


@dataclass(frozen=True, slots=True)
class Assumptions:
    """The values of the file, by key."""

    vcpu_hour: float
    gb_hour: float
    storage_gb_month: float
    backup_gb_month: float
    vcpus: float
    memory_gb: float
    copies: float
    retention_days: float
    workflows_per_month: float
    decision_seconds: float
    reviewer_wage: float
    wage_share: float
    hours_per_month: float

    @property
    def reviewer_hour(self) -> float:
        """What an hour of a reviewer costs the employer: wage and benefits."""
        return self.reviewer_wage / self.wage_share

    @property
    def servers_per_month(self) -> float:
        hour = self.vcpus * self.vcpu_hour + self.memory_gb * self.gb_hour
        return hour * self.hours_per_month * self.copies


@dataclass(frozen=True, slots=True)
class Usage:
    """What the evaluation measured for one configuration."""

    calls_per_workflow: float
    decisions_per_workflow: float
    cpu_seconds_per_call: float  # server and database, for an allowed call
    bytes_per_call: float


@dataclass(frozen=True, slots=True)
class Costs:
    """USD a month."""

    cpu: float
    storage: float
    servers: float
    people: float
    workflows: float

    @property
    def total(self) -> float:
        """The servers' price covers the CPU that the calls use, so that is not added again."""
        return self.storage + self.servers + self.people

    @property
    def per_workflow(self) -> float:
        return self.total / self.workflows


def read(path: Path) -> dict[str, Any]:
    raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    for entry in raw["assumptions"]:
        if entry["basis"] not in BASES or not entry["source"]:
            raise ValueError(f"{path}: {entry['key']} needs a basis and a source")
    return raw


def values(raw: Mapping[str, Any]) -> Assumptions:
    by_key = {entry["key"]: float(entry["value"]) for entry in raw["assumptions"]}
    return Assumptions(**by_key, hours_per_month=float(raw["hours_per_month"]))


def bytes_per_call(storage: Mapping[str, Any]) -> float:
    by_table = storage["bytes_by_table"]
    return float(sum(by_table.get(table, 0) for table in KEPT_PER_CALL) / storage["calls"])


def costs(a: Assumptions, u: Usage) -> Costs:
    calls = a.workflows_per_month * u.calls_per_workflow
    kept_gb = calls / DAYS_PER_MONTH * a.retention_days * u.bytes_per_call / GB
    return Costs(
        cpu=calls * u.cpu_seconds_per_call / 3600 * a.vcpu_hour,
        storage=kept_gb * (a.storage_gb_month + a.backup_gb_month),
        servers=a.servers_per_month,
        people=a.workflows_per_month * u.decisions_per_workflow * a.decision_seconds / 3600 * a.reviewer_hour,
        workflows=a.workflows_per_month,
    )


def usage(
    configurations: Mapping[str, Any], performance: Mapping[str, Any], step: str = "allowed@16"
) -> dict[str, Usage]:
    """Per configuration, from the action study (``configurations``) and the performance study."""
    stored = bytes_per_call(performance["scaling"]["storage"])
    out = {}
    for key, measured in performance["configurations"].items():
        workflows = configurations["results"]["benign"]["systems"][key]["overall"]
        summary = measured["steps"][step]["summary"]
        out[key] = Usage(
            calls_per_workflow=workflows["calls_per_workflow"]["value"],
            decisions_per_workflow=workflows["decisions_per_workflow"]["value"],
            cpu_seconds_per_call=summary["gateway_cpu_seconds_per_1k"]["median"] / 1000,
            bytes_per_call=stored,
        )
    return out


def sensitivity(
    a: Assumptions, u: Usage, *, decisions: Sequence[float] = (30, 60, 180, 600),
    volumes: Sequence[float] = (1_000, 10_000, 100_000),
) -> list[tuple[float, list[Costs]]]:  # fmt: skip
    """The two assumptions that weigh most: how long a decision takes, and how many workflows there are."""
    return [
        (seconds, [costs(replace(a, decision_seconds=seconds, workflows_per_month=n), u) for n in volumes])
        for seconds in decisions
    ]
