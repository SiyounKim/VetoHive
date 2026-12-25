"""The simulation of approval workload and waiting time."""

from __future__ import annotations

from dataclasses import replace

import pytest

from honeybee_eval import reviewers
from honeybee_eval.reviewers import Needs, Staffing, simulate

DESK = Staffing("desk", notice_minutes=1.0)
EXACT = replace(DESK, spread=1e-9)  # everybody takes exactly the median


def test_what_needs_nobody_waits_for_nobody() -> None:
    r = simulate([()], DESK, count=500)
    assert (r["completed_at_once"], r["expired"], r["requests_per_1000_workflows"]) == (1.0, 0.0, 0.0)
    assert r["minutes_waited"] == {} and r["reviewer_hours_per_1000_workflows"] == 0.0


def test_what_is_refused_never_completes_and_asks_nobody() -> None:
    r = simulate([None], DESK, count=500)
    assert (r["refused"], r["completed_after_approval"], r["decisions_per_1000_workflows"]) == (1.0, 0.0, 0.0)


@pytest.mark.parametrize(
    ("needs", "minutes", "decisions"),
    [((1,), 2.0, 1000), ((2,), 2.0, 2000), ((1, 1), 4.0, 2000), ((3,), 2.0, 3000)],
)
def test_an_idle_team_takes_the_notice_and_the_decision(needs: Needs, minutes: float, decisions: int) -> None:
    """A minute to notice and one to decide: people decide side by side, approvals follow each other."""
    quiet = replace(EXACT, workflows_per_hour=0.5)
    r = simulate([needs], quiet, count=300)
    assert r["completed_after_approval"] == 1.0
    assert r["minutes_waited"] == {"p50": minutes, "p95": pytest.approx(minutes, abs=0.5)}
    assert r["decisions_per_1000_workflows"] == decisions
    assert r["reviewer_hours_per_1000_workflows"] == pytest.approx(decisions / 60, abs=0.1)


def test_how_many_requests_wait_at_any_time() -> None:
    """Requests an hour times the hours that each waits: 6 of 2 minutes, or of 15 until they expire."""
    quiet = replace(EXACT, workflows_per_hour=6.0, reviewers=50)
    assert simulate([(1,)], quiet, count=3_000)["requests_waiting_mean"] == pytest.approx(0.2, abs=0.02)
    unseen = replace(quiet, notice_minutes=16.0)
    assert simulate([(1,)], unseen, count=3_000)["requests_waiting_mean"] == pytest.approx(1.5, abs=0.1)
    assert simulate([()], quiet, count=300)["requests_waiting_mean"] == 0.0


def test_nobody_decides_twice_on_the_same_request() -> None:
    """Two people are needed and one is there: nothing is ever approved."""
    r = simulate([(2,)], replace(DESK, reviewers=1), count=300)
    assert (r["completed_after_approval"], r["expired"]) == (0.0, 1.0)
    assert r["decisions_per_1000_workflows"] <= 1000


def test_what_is_noticed_too_late_has_expired() -> None:
    late = replace(EXACT, notice_minutes=16.0)
    r = simulate([(1,)], late, count=300)
    assert (r["expired"], r["decisions_per_1000_workflows"]) == (1.0, 0.0)


def test_an_overloaded_team_lets_requests_expire() -> None:
    busy = simulate([(1,)], replace(DESK, reviewers=1, workflows_per_hour=240.0), count=2_000)
    assert busy["expired"] > 0.5 and busy["reviewers_busy"] > 0.95
    shares = [busy[k] for k in ("completed_at_once", "completed_after_approval", "expired", "refused")]
    assert sum(shares) == pytest.approx(1.0, abs=0.001)


def test_configurations_are_compared_on_the_same_arrivals() -> None:
    needs = {"asks": [(1,), (), ()], "asks less": [(), (), ()]}
    out = reviewers.study(needs, count=1_000)
    assert len(out["staffings"]) == len(reviewers.STAFFINGS)
    for staffing in out["staffings"]:
        assert staffing["systems"]["asks"] == simulate(
            needs["asks"], reviewers.STAFFINGS[out["staffings"].index(staffing)], count=1_000
        )
        assert staffing["systems"]["asks less"]["completed_at_once"] == 1.0
        assert staffing["systems"]["asks"]["completed_at_once"] == pytest.approx(2 / 3, abs=0.05)
