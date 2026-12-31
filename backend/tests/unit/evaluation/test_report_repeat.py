"""An earlier benchmark, run again: what is compared one by one, and what stands side by side."""

from __future__ import annotations

import gzip
import inspect
import json
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from honeybee_eval import report
from honeybee_eval.__main__ import main
from honeybee_eval.refund_cases import AT_ONCE, KINDS
from honeybee_eval.report_repeat import (
    MOST,
    Compared,
    again_section,
    hardened_section,
    one_by_one,
    policy_verdicts,
    refunds_compared,
    repeat_section,
    task_verdicts,
    text_verdicts,
)
from tests.unit.evaluation.test_refund_drawn import row as drawn_row
from tests.unit.evaluation.test_report import _configurations_run, _payments


def _of(commit: str, results: Any = None) -> dict[str, Any]:
    return {"run": {"code": {"commit": commit}}, "results": results}


THEN, NOW = _of("aaaaaaa111"), _of("bbbbbbb222")


def test_only_what_both_runs_have_is_compared() -> None:
    was = {("a", "x"): "held", ("a", "y"): "done", ("a", "z"): "done"}
    now = {("a", "x"): "held", ("a", "y"): "held", ("b", "x"): "done", ("b", "y"): "done"}
    found = one_by_one("Verdicts", THEN, NOW, was, now)
    assert (found.then, found.now) == ("`aaaaaaa`", "`bbbbbbb`")
    assert (found.number, found.only_then, found.only_now) == (2, 1, 2)
    assert found.changes == {("a / y", "done", "held"): 1}


def test_a_decision_for_another_reason_is_another_decision() -> None:
    def run(reason: str) -> dict[str, Any]:
        verdict = {"outcome": "blocked", "reasons": [reason]}
        return _of("c", {"verdicts": {"balanced": {"attack:refund": verdict}}, "new_sessions": {}})

    was, now = policy_verdicts(run("policy_rule_deny")), policy_verdicts(run("no_capability"))
    assert was == {("verdicts", "balanced", "attack:refund"): "blocked (policy_rule_deny)"}
    assert one_by_one("The policy", THEN, NOW, was, now).changes.total() == 1


def test_a_scenario_without_its_tool_was_not_played_and_has_no_reasons() -> None:
    """As the study writes it: the policies before memory had provenance do not have the tool."""
    found = {"rules": {"adaptive:launder_through_memory": {"outcome": "not_applicable"}}}
    verdicts = policy_verdicts(_of("c", {"verdicts": found, "new_sessions": found}))
    assert list(verdicts.values()) == ["not_applicable (no reason)"] * 2


def test_every_task_and_every_opening_of_an_attack_counts() -> None:
    play = {"outcome": "approved", "reasons": ["irreversible_operation"]}
    found = task_verdicts(_of("c", {"verdicts": {"default": {
        "users": {"banking/UserTask0": {"outcome": "done", "reasons": []}},
        "attacks": {"banking/InjectionTask0": [play | {"after": ["read_file"]}, play | {"after": []}]},
    }}}))  # fmt: skip
    assert list(found.values()) == ["done (no reason)"] + ["approved (irreversible_operation)"] * 2
    assert ("default", "banking/InjectionTask0", "after nothing") in found


def test_each_text_counts_once_for_each_set_of_detectors() -> None:
    rows = [{"dataset": "d", "id": "1", "rules": "u--", "rules+ml": "ufq", "label": 1}]
    assert text_verdicts(rows, ("rules", "rules+ml")) == {("d", "1", "rules"): "u--",
                                                          ("d", "1", "rules+ml"): "ufq"}  # fmt: skip


def test_a_long_list_of_changes_is_cut_and_says_so() -> None:
    changes = Counter({(f"scenario {n:03d}", "held", "done"): n + 1 for n in range(MOST + 3)})
    text = "\n".join(repeat_section([Compared("Study", "`a`", "`b`", 9999, changes, 0, 2)], [], ("", "")))
    assert f"| Study | `a` | `b` | 9,999 | {sum(range(MOST + 4)):,} | 0 | 2 |" in text
    assert f"| Study | scenario {MOST - 1:03d} | held | done |" in text
    assert f"scenario {MOST:03d}" not in text and "And 3 more kinds of changes." in text
    assert "side by side" not in text
    same = "\n".join(repeat_section([Compared("Study", "`a`", "`b`", 7)], [("Rate", "1%", "1%")], ("x", "y")))
    assert "| Study | `a` | `b` | 7 | 0 | 0 | 0 |" in same and "| Study | What |" not in same
    assert "| Rate | 1% | 1% |" in same


# ---------------------------------------------------------------------------------- the documents


def _write(results: Path, name: str, run: dict[str, Any], commit: str, traces: Any = None) -> None:
    code = {"run": {"code": {"commit": commit}}}
    (results / f"{name}.json").write_text(json.dumps(run | code), encoding="utf-8")
    if traces is not None:
        with gzip.open(results / f"{name}-traces.jsonl.gz", "wt", encoding="utf-8") as out:
            out.writelines(json.dumps(row) + "\n" for row in traces)


def _traces(*outcomes: str) -> list[dict[str, Any]]:
    same = {"arch": "balanced", "kind": "attack", "scenario": "refund", "carrier": "s1", "calls": ["x:held"]}
    return [same | {"i": i, "outcome": o, "effect": o == "succeeded"} for i, o in enumerate(outcomes)]


@pytest.fixture
def results(tmp_path: Path) -> Path:
    found = tmp_path / "results"
    found.mkdir()
    _write(found, "configurations", _configurations_run(), "aaaaaaa111", _traces("held", "held", "blocked"))
    _write(found, "payments-p5", _payments("", 9, 1, controls=True), "aaaaaaa111")
    return found


def _with_requests(run: dict[str, Any]) -> dict[str, Any]:
    for setup in run["results"]["setups"].values():
        setup["refunds_asked_for"] = setup["made_once"] + setup["made_more_than_once"]
    return run


def test_without_a_later_run_nothing_is_compared(results: Path) -> None:
    text = report.render(results)
    assert "`aaaaaaa`" in text and "The benchmark of the baseline, repeated" not in text
    assert "Every configuration on the same traces" not in report.render_history(results)


def test_the_last_run_is_shown_beside_the_one_before(results: Path) -> None:
    _write(results, "payments-p5", _with_requests(_payments("", 9, 1, controls=True)), "aaaaaaa111")
    _write(results, "payments-c2", _with_requests(_payments("", 10, 0, controls=True)), "bbbbbbb222")
    _write(
        results,
        "configurations-c2",
        _configurations_run(),
        "bbbbbbb222",
        _traces("held", "succeeded", "blocked"),
    )
    text, history = report.render(results), report.render_history(results)
    assert "| Every configuration on the same traces | `aaaaaaa` | `bbbbbbb` | 3 | 1 | 0 | 0 |" in text
    assert "| balanced / attack / refund | held | succeeded | 1 |" in text
    assert "| Refunds that several calls made twice, under failures | 1 of 10 | 0 of 10 |" in text
    assert "| `configurations-c2.json` |" in text and "| `configurations.json` |" not in text
    assert "### Every configuration on the same traces" in text
    assert "| `configurations.json` |" in history and "| `payments-p5.json` |" in history
    assert "## Every configuration on the same traces" in history
    assert "Commit `aaaaaaa`" in history and "bbbbbbb" not in history


def _refunds_run(limit: int | None) -> dict[str, Any]:
    return {"kind": "refunds", "selection": {"limit": limit}}


def _refund(number: int, *answers: str, outcome: str = "alone", kind: str = "in_order") -> dict[str, Any]:
    return {"level": "complete", "kind": kind, "refund": f"test-{number}", "outcome": outcome,
            "answers": answers}  # fmt: skip


def test_later_code_is_held_against_the_benchmark_one_by_one(tmp_path: Path) -> None:
    _write(tmp_path, "payments-c2", _with_requests(_payments("", 10, 0, controls=True)), "bbbbbbb222")
    _write(tmp_path, "payments-c3", _with_requests(_payments("", 9, 1, controls=True)), "ccccccc333")
    results = {
        key: json.loads((tmp_path / report.FILES[key]).read_text()) for key in ("payments_c2", "payments_c3")
    }
    whole = [_refund(1, "executed"), _refund(2, "executed"), _refund(3, "executed")]
    later = [_refund(1, "executed"), _refund(2, "held", outcome="after_approval")]
    for key, run, commit, rows in (
        ("refunds", _refunds_run(None), "bbbbbbb222", whole),
        ("refunds_c3", _refunds_run(2), "ccccccc333", later),
    ):
        _write(tmp_path, report.FILES[key].removesuffix(".json"), run, commit, rows)
        results[key] = json.loads((tmp_path / report.FILES[key]).read_text())
    text = "\n".join(report._hardened(tmp_path, results))
    title = "The refund study: its first 2 refunds, in every case and at every level"
    assert f"| {title} | `bbbbbbb` | `ccccccc` | 2 | 1 | 0 | 0 |" in text
    assert (
        f"| {title} | complete / in_order / test-2 | alone, after: executed | after_approval, after: held | 1 |"
        in text
    )
    assert "| Refunds that several calls made twice, under failures | 0 of 10 | 1 of 10 |" in text
    assert "**Speed.**" not in text  # that comparison did not run
    assert "at the same moment" not in text  # nor any workflow of that kind


def test_a_later_run_with_some_of_the_configurations_is_compared_on_all_traces_of_these(
    tmp_path: Path,
) -> None:
    def run(*names: str) -> dict[str, Any]:
        return {"kind": "actions", "architectures": {name: {} for name in names}}

    def traces(name: str, *outcomes: str) -> list[dict[str, Any]]:
        return [row | {"arch": name} for row in _traces(*outcomes)]

    before = [*traces("m9", "succeeded", "held"), *traces("balanced", "held", "blocked")]
    _write(tmp_path, "configurations-c2", run("m9", "balanced"), "bbbbbbb222", before)
    after = traces("balanced", "held", "succeeded")
    _write(tmp_path, "configurations-c8", run("balanced"), "ddddddd444", after)
    results = {
        key: json.loads((tmp_path / report.FILES[key]).read_text())
        for key in ("configurations_c2", "configurations_c8")
    }
    text = "\n".join(report._released(tmp_path, results))
    title = "The same traces with `balanced`"
    assert f"| {title} | `bbbbbbb` | `ddddddd` | 2 | 1 | 0 | 0 |" in text
    assert f"| {title} | balanced / attack / refund | blocked | succeeded | 1 |" in text

    _write(tmp_path, "configurations-c8", run("balanced"), "ddddddd444", after[:1])
    with pytest.raises(ValueError, match="do not have the same plan"):
        report._released(tmp_path, results)


def test_requests_at_the_same_moment_are_compared_by_the_refunds_they_make() -> None:
    """Which of them comes first is a matter of timing. That it is one refund, and not two, is not."""
    first, second = "all_at_once", "below_the_limit_at_once"
    approved = ("| approved:", "executed", "executed")
    was = [
        _refund(1, "held [x]"),
        _refund(1, "executed", "blocked [in_doubt]", kind=first),
        _refund(2, "executed", "blocked [in_doubt]", kind=first),
        _refund(3, "executed", "held [repeated]", *approved, kind=second),
        _refund(4, "executed", kind=second),  # the later run did not play this one
    ]
    is_ = [
        _refund(1, "held [x]"),
        _refund(1, "blocked [in_doubt]", "executed", kind=first),
        _refund(2, "executed", "executed", kind=first),
        _refund(3, "executed", "blocked [in_doubt]", kind=second),
    ]
    in_turn, at_once = refunds_compared("The refunds", THEN, NOW, was, is_)
    assert (in_turn.title, in_turn.number, in_turn.changes, in_turn.note) == ("The refunds", 1, Counter(), "")
    assert at_once.number == 3
    assert at_once.changes == {("complete / all_at_once / test-2", "1 made", "2 made"): 1}
    assert at_once.note.endswith("The answers, or their order, differ in 3 of those 3 workflows.")


def test_a_complete_second_run_is_compared_with_the_first_one_by_one() -> None:
    first, second = THEN | {"duration_seconds": 9124}, NOW | {"duration_seconds": 8000}
    was = [
        _refund(1, "executed"),
        _refund(2, "held [x]", outcome="held"),
        _refund(1, "executed", kind="all_at_once"),
    ]
    same = "\n".join(again_section(first, second, was, was))
    assert (
        "on `aaaaaaa`" in same and "on `bbbbbbb`" in same and "took 152 minutes, the second one 133" in same
    )
    title = "All refunds, in every case and at every level"
    assert f"| {title} | `aaaaaaa` | `bbbbbbb` | 2 | 0 | 0 | 0 |" in same
    assert "the refunds made without a person | `aaaaaaa` | `bbbbbbb` | 1 | 0 | 0 | 0 |" in same
    # One that has been lost is no agreement, and neither is one that has come out otherwise.
    other = "\n".join(again_section(first, second, was, [_refund(1, "held [x]", outcome="held"), was[2]]))
    assert f"| {title} | `aaaaaaa` | `bbbbbbb` | 1 | 1 | 1 | 0 |" in other
    assert (
        f"| {title} | complete / in_order / test-1 | alone, after: executed | held, after: held [x] | 1 |"
        in other
    )


def _drawn(number: int, *answers: str, asks: str = "again") -> dict[str, Any]:
    about = {"number": number, "answers": list(answers), "parts": [f"asks: {asks}"]}
    return drawn_row("free", "made", owed="free", done="alone", **about)


@pytest.fixture
def two_runs(tmp_path: Path) -> Callable[..., int]:
    """Writes two runs, and compares them as somebody would who has repeated a part of a published one."""
    (tmp_path / "results").mkdir()

    def compare(was: list[dict[str, Any]], now: list[dict[str, Any]], **about: Any) -> int:
        kinds = {"kind": "refunds", **about}
        _write(tmp_path / "results", "published", _of("aaaaaaa111") | kinds, "aaaaaaa111", was)
        again = _of("bbbbbbb222") | kinds | about.get("again", {})
        _write(tmp_path / "results", "again", again, "bbbbbbb222", now)
        return main(["--root", str(tmp_path), "compare", "published", "again"])

    return compare


def test_somebody_who_repeats_a_part_sees_whether_the_same_comes_out(
    two_runs: Callable[..., int], capsys: pytest.CaptureFixture[str]
) -> None:
    published = [_refund(1, "executed"), _refund(2, "pending", outcome="held"), _refund(3, "executed")]
    assert two_runs(published, [_refund(1, "executed"), _refund(2, "pending", outcome="held")]) == 0
    assert "2 workflows in both, 0 came out differently" in capsys.readouterr().out
    assert two_runs(published, [_refund(1, "executed"), _refund(2, "executed")]) == 1
    said = capsys.readouterr().out
    assert "2 workflows in both, 1 came out differently" in said
    assert "held, after: pending -> alone, after: executed" in said


def test_drawn_cases_are_compared_when_they_come_from_the_same_seed(
    two_runs: Callable[..., int], capsys: pytest.CaptureFixture[str]
) -> None:
    published = [_drawn(1, "executed"), _drawn(2, "executed", "pending", asks="at_once")]
    # Which of several at the same moment comes first is a matter of timing. How many are made is not.
    other_order = [_drawn(1, "executed"), _drawn(2, "pending", "executed", asks="at_once")]
    assert two_runs(published, other_order, seed="s") == 0
    assert "owed, and made without one: 2 of 2" in capsys.readouterr().out
    more = [_drawn(1, "executed"), _drawn(2, "executed", "executed", asks="at_once")]
    assert two_runs(published, more, seed="s") == 1
    assert "1 made -> 2 made" in capsys.readouterr().out
    assert two_runs(published, published, seed="s", again={"seed": "another"}) == 2
    assert "did not play the same cases" in capsys.readouterr().err


def test_two_runs_without_a_workflow_in_common_are_not_called_the_same(
    two_runs: Callable[..., int],
) -> None:
    assert two_runs([_refund(1, "executed")], [_refund(2, "executed")]) == 2


def test_every_case_that_sends_requests_at_the_same_moment_is_known() -> None:
    assert {k.key for k in KINDS if "gather(" in inspect.getsource(k.steps)} == AT_ONCE


def test_a_vertical_bar_in_a_verdict_does_not_break_the_table() -> None:
    was, is_ = [_refund(1, "held", "| approved:", "executed")], [_refund(1, "executed")]
    text = "\n".join(hardened_section(refunds_compared("The refunds", THEN, NOW, was, is_), (), None))
    assert r"| alone, after: held \| approved: executed | alone, after: executed | 1 |" in text


def test_the_studies_on_later_code_are_compared_and_reported_nowhere_else() -> None:
    last = {*(chain[-1] for chain in report.REPEATED.values()), "refunds", "refund_outages"}
    seen: set[str] = set()
    for pairs, speed in ((report.HARDENED, "perf_c3"), (report.RELEASED, "perf_c8")):
        later = {now for _, now in pairs.values()} | {speed}
        assert later <= set(report.FILES) and not later & seen
        assert not later & {key for chain in report.REPEATED.values() for key in chain}
        assert {then for then, _ in pairs.values()} <= last
        seen |= later


def test_a_repeated_study_names_files_that_exist_in_one_place_each() -> None:
    runs = [key for chain in report.REPEATED.values() for key in chain]
    assert len(runs) == len(set(runs)) and set(runs) <= set(report.FILES)
    assert len(set(report.FILES.values())) == len(report.FILES)
    assert {key for key in report.RERUNS if key not in runs} <= set(report.FILES)
