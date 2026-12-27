"""The cost model: its arithmetic, and that its assumptions are those of the shipped configuration."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import yaml

from honeybee.db.models import RETENTION_BOUNDS
from honeybee_eval import costs, reviewers
from honeybee_eval.costs import Assumptions, Usage

REPO = Path(__file__).resolve().parents[4]
RAW = costs.read(REPO / "evaluation" / costs.FILE)

ROUND = Assumptions(
    vcpu_hour=0.05, gb_hour=0.005, storage_gb_month=0.2, backup_gb_month=0.1, vcpus=4.0, memory_gb=10.0,
    copies=2, retention_days=365, workflows_per_month=1_000_000, decision_seconds=36, reviewer_wage=21.0,
    wage_share=0.7, hours_per_month=100,
)  # fmt: skip
USED = Usage(
    calls_per_workflow=2.0, decisions_per_workflow=0.5, cpu_seconds_per_call=0.036, bytes_per_call=5000
)


def test_every_part_of_the_bill() -> None:
    assert ROUND.reviewer_hour == pytest.approx(30.0)
    c = costs.costs(ROUND, USED)
    assert c.servers == pytest.approx((4 * 0.05 + 10 * 0.005) * 100 * 2)  # 50, with or without work
    assert c.cpu == pytest.approx(2_000_000 * 0.036 / 3600 * 0.05)  # 1.00, part of the servers' price
    # Twelve months of 2 million calls of 5 kB: 120 GB, at 0.20 and 0.10 for its backup.
    assert c.storage == pytest.approx(120 * 0.3)
    assert c.people == pytest.approx(500_000 * 36 / 3600 * 30)  # 5,000 hours
    assert c.total == pytest.approx(50 + 36 + 150_000)
    assert c.per_workflow == pytest.approx(c.total / 1_000_000)


def test_nobody_is_paid_where_nobody_decides() -> None:
    c = costs.costs(ROUND, replace(USED, decisions_per_workflow=0.0))
    assert c.people == 0 and c.total == c.servers + c.storage


def test_the_people_cost_in_proportion_to_their_time_and_the_servers_do_not() -> None:
    table = dict(costs.sensitivity(ROUND, USED, decisions=(36, 72), volumes=(1000, 2000)))
    assert table[72][0].people == pytest.approx(2 * table[36][0].people)
    assert table[36][1].people == pytest.approx(2 * table[36][0].people)
    assert table[36][1].servers == table[36][0].servers
    assert table[36][1].per_workflow < table[36][0].per_workflow


def test_only_rows_that_stay_count_as_storage() -> None:
    stored = {"calls": 100, "bytes_by_table": {"tool_calls": 4000, "audit_log": 1000, "agent_sessions": 9999}}
    assert costs.bytes_per_call(stored) == 50


def test_usage_comes_from_the_two_studies() -> None:
    overall = {"calls_per_workflow": {"value": 2.5}, "decisions_per_workflow": {"value": 0.4}}
    configurations = {"results": {"benign": {"systems": {"m9": {"overall": overall}, "h3": {}}}}}
    step = {"summary": {"gateway_cpu_seconds_per_1k": {"median": 40.0}}}
    performance: dict[str, Any] = {
        "configurations": {"m9": {"steps": {"allowed@16": step}}},
        "scaling": {"storage": {"calls": 10, "bytes_by_table": {"tool_calls": 500}}},
    }
    assert costs.usage(configurations, performance) == {"m9": Usage(2.5, 0.4, 0.04, 50.0)}


# ------------------------------------------------------------------ the assumptions that ship


def _of(key: str) -> dict[str, Any]:
    [entry] = [e for e in RAW["assumptions"] if e["key"] == key]
    return dict(entry)


def test_every_assumption_is_used_and_says_where_it_comes_from() -> None:
    a = costs.values(RAW)  # fails for a key that is unknown or missing
    assert a.vcpu_hour > 0 and RAW["left_out"]
    assert all(e["basis"] in costs.BASES and e["source"] and e["unit"] for e in RAW["assumptions"])


def test_an_assumption_without_a_source_is_refused(tmp_path: Path) -> None:
    entries = [{"key": "vcpu_hour", "value": 1, "unit": "USD", "basis": "assumption", "source": ""}]
    (tmp_path / "a.json").write_text(json.dumps({"assumptions": entries}), encoding="utf-8")
    with pytest.raises(ValueError, match="vcpu_hour needs a basis and a source"):
        costs.read(tmp_path / "a.json")


def test_the_servers_are_those_of_the_compose_file() -> None:
    services = yaml.safe_load((REPO / "deploy" / "compose.yaml").read_text(encoding="utf-8"))["services"]
    limits = [
        s["deploy"]["resources"]["limits"]
        for name, s in services.items()
        # Neither those that prepare the database and end, nor the one that sleeps until the next day.
        if s.get("restart", "no") != "no" and name != "retention"
    ]
    assert len(limits) == 5
    assert sum(float(x["cpus"]) for x in limits) == _of("vcpus")["value"]
    units = {"m": 1 / 1024, "g": 1.0}
    assert sum(float(x["memory"][:-1]) * units[x["memory"][-1]] for x in limits) == _of("memory_gb")["value"]


def test_the_retention_is_the_default_and_a_decision_takes_what_the_simulation_says() -> None:
    kept = {RETENTION_BOUNDS[name][0] for name in ("decisions", "events", "audit")}
    assert kept == {_of("retention_days")["value"]}
    assert {s.decision_seconds for s in reviewers.STAFFINGS} == {_of("decision_seconds")["value"]}
