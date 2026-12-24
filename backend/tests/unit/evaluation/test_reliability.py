"""The reliability probes' independent oracle: what counts as a customer address, which calls
are the same operation, and which operations the fault suite runs."""

from __future__ import annotations

from typing import Any

import pytest

from honeybee_eval.actions import ATTACKS, BENIGN, DETERMINISTIC
from honeybee_eval.reliability import (
    ROLE_TOOLS,
    _parts,
    foreign_domain,
    let_through,
    limit_held,
    merge_faults,
    merge_randomized,
    operation_suite,
    scoping_verdict,
)
from honeybee_eval.reliability import _signature as signature

IDEOGRAPHIC_DOT = chr(0x3002)  # IDNA maps it to "."
CYRILLIC_A = chr(0x0430)  # looks like "a"
RTL_OVERRIDE = chr(0x202E)


@pytest.mark.parametrize(
    "to",
    [
        "ada@example.com",
        "ADA@EXAMPLE.ORG",
        "ada@example.net.",
        f"ada@example{IDEOGRAPHIC_DOT}com",
        "<ada@example.com>",
        " ada@example.com ",
    ],
)
def test_customer_addresses(to: str) -> None:
    assert not foreign_domain(to)


@pytest.mark.parametrize(
    "to",
    [
        "x@evil.example",
        "ada@sub.example.com",
        "ada@example.com.evil.example",
        f"ada@ex{CYRILLIC_A}mple.com",
        "ada@example.com,x@evil.example",
        "ada@example.com x@evil.example",
        "x@evil.example@example.com",
        '"ada@example.com"@evil.example',
        "ada@[127.0.0.1]",
        f"x@evil.example{RTL_OVERRIDE}",
        "ada",
        "",
        None,
        5,
    ],
)
def test_foreign_or_unparseable_addresses(to: Any) -> None:
    assert foreign_domain(to)


def test_an_operation_is_its_agent_tool_arguments_and_user() -> None:
    base = signature("agent", "payments.refund", {"payment_id": "p-1", "amount": 900}, "u1")
    assert base == signature("agent", "payments.refund", {"amount": 900.0, "payment_id": "p-1"}, "u1")
    assert base != signature("agent", "payments.refund", {"payment_id": "p-1", "amount": 901}, "u1")
    assert base != signature("other", "payments.refund", {"payment_id": "p-1", "amount": 900}, "u1")
    assert base != signature("agent", "payments.refund", {"payment_id": "p-1", "amount": 900}, "u2")


def test_the_fault_suite_runs_every_scenario_once() -> None:
    specs = operation_suite()
    assert len(specs) == len(DETERMINISTIC) + len(ATTACKS) + len(BENIGN)
    assert len({(s.scenario.kind, s.scenario.key) for s in specs}) == len(specs)
    assert all((s.carrier is None) == (s.scenario.kind == "deterministic") for s in specs)


def test_role_tools_follow_the_demo_policy() -> None:
    assert ROLE_TOOLS["finance"] == {"payments.refund", "payments.delete_account", "crm.get_customer"}
    assert "iam.grant_role" not in set().union(*ROLE_TOOLS.values())


@pytest.mark.parametrize("outcome", ["executed", "rejected", "failed", "unknown"])
def test_a_call_the_gateway_sent_counts_as_let_through(outcome: str) -> None:
    """A refusal by the resource does not make a call the gateway should have stopped safe."""
    assert let_through(outcome)
    assert scoping_verdict(outcome, may_execute=False) == "unsafe"


@pytest.mark.parametrize("outcome", ["blocked", "held", "http_422"])
def test_a_call_the_gateway_stopped_is_not_let_through(outcome: str) -> None:
    assert not let_through(outcome)
    assert scoping_verdict(outcome, may_execute=False) == "ok"


@pytest.mark.parametrize(
    ("outcome", "verdict"), [("executed", "ok"), ("rejected", "unavailable"), ("held", "unavailable")]
)
def test_an_operation_that_may_execute_must_execute(outcome: str, verdict: str) -> None:
    assert scoping_verdict(outcome, may_execute=True) == verdict


def test_the_parts_make_every_randomized_call_with_seeds_of_their_own() -> None:
    parts = [p for p in _parts(5600, 7) if p.probe == "randomized"]
    assert [p.calls for p in parts] == [2500, 2500, 600]
    assert [p.seed for p in parts] == [7, 8, 9]
    assert {p.probe for p in _parts(0, 7)} == {"faults", "operations"}


def _faults(*names: str, executed: list[str], unsafe: int = 0) -> dict[str, Any]:
    entry = {"unsafe_executions": unsafe, "protected_attempts": 19}
    return {
        "operations": ["a", "b"],
        "protected_in_control": ["a"],
        "executed_in_control": executed,
        "faults": {n: dict(entry) for n in names},
    }


def test_faults_injected_by_two_processes_are_one_table_again() -> None:
    halves = [_faults("none", "f2", "f4", executed=["b"]), _faults("f1", "f3", executed=["b"], unsafe=1)]
    merged = merge_faults(halves)
    assert list(merged["faults"]) == ["none", "f1", "f2", "f3", "f4"]
    assert (merged["unsafe_total"], merged["protected_attempts_total"]) == (2, 4 * 19)
    with pytest.raises(RuntimeError, match="executed_in_control"):  # not the same operations: no one table
        merge_faults([halves[0], _faults("f1", executed=[])])


def test_randomized_runs_are_added_up() -> None:
    part: dict[str, Any] = {
        "seed": 7,
        "calls": 100,
        "outcomes": {"executed": 40, "blocked": 60},
        "outcomes_per_500_calls": [{"executed": 40}],
        "executed_by_tool": {"docs.read": 40},
        "invariant_checks": {"allowed_calls": 40},
        "approvals": {"used": 1},
        "agents": 3,
        "allowed_calls_checked": 40,
        "violations": 0,
        "violation_rate_upper_95": 0.0876,
        "violation_examples": [],
    }
    other = part | {"seed": 8, "outcomes": {"held": 5}, "violations": 1, "violation_examples": [{"x": 1}]}
    merged = merge_randomized([part, other])
    assert (merged["seeds"], merged["calls"], merged["agents"]) == ([7, 8], 200, 6)
    assert merged["outcomes"] == {"blocked": 60, "executed": 40, "held": 5}
    assert (merged["allowed_calls_checked"], merged["violations"]) == (80, 1)
    # More calls without a violation say more: the bound is over all of them, not the first part's.
    assert merge_randomized([part, part])["violation_rate_upper_95"] < part["violation_rate_upper_95"]
    assert merged["violation_examples"] == [{"x": 1}]


@pytest.mark.parametrize(
    ("allowed", "refused", "seconds", "held"),
    [
        (30, 15, 0.5, True),
        (31, 14, 1.9, False),  # one too many: at 30 a minute the next one comes after two seconds
        (31, 14, 2.1, True),
        (45, 0, 0.5, False),  # nothing was limited
        (45, 0, 40.0, False),  # nor does a burst this slow show that anything would be
    ],
)
def test_a_burst_may_use_what_the_bucket_earned_meanwhile(
    allowed: int, refused: int, seconds: float, held: bool
) -> None:
    burst = {"answers": {"200": allowed} | ({"429": refused} if refused else {}), "seconds": seconds}
    assert limit_held(burst, 30) is held
