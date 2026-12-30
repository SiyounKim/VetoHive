"""The results tables: formatting, and agreement with the committed result files and docs."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from honeybee_eval import actions, guarantees, report, reviewers, world
from honeybee_eval.actions import Call, TraceResult
from honeybee_eval.report_configurations import _verdict, configurations_section, guarantees_section

REPO = Path(__file__).resolve().parents[4]
RESULTS = REPO / "evaluation" / "results"
DOC = REPO / "docs" / "evaluation.md"
DASH = chr(0x2013)

# As report.py writes them: a rate with its interval, a paired difference with its interval, and a
# value with its interval or range (F1, medians over repetitions).
QUOTED = re.compile(
    rf"\d+\.\d% \(\d+\.\d{DASH}\d+\.\d\)"
    rf"|[+-]\d+\.\d(?: pp|%) \([+-]\d+\.\d to [+-]\d+\.\d\)"
    rf"|\d[\d,]*\.\d+ \(\d[\d,]*\.\d+{DASH}\d[\d,]*\.\d+\)"
)


def test_formatting() -> None:
    est = {"value": 0.1234, "low": 0.0812, "high": 0.179}
    assert report.pct(est) == f"12.3% (8.1{DASH}17.9)"
    assert report.pct({"value": None}) == "n/a"
    assert report.pct(None) == "n/a"
    assert report.diff({"value": -0.0912, "low": -0.15, "high": -0.031}) == "-9.1 pp (-15.0 to -3.1)"
    assert report.dec({"value": 0.5, "low": 0.25, "high": 0.75}) == f"0.500 (0.250{DASH}0.750)"
    assert report.spread({"median": 41.25, "min": 40.0, "max": 42.0}) == f"41.2 (40.0{DASH}42.0)"
    assert report.spread({"median": 3.0, "min": 3.0, "max": 3.0}) == "3.0"
    assert report.num(True) == "yes" and report.num(1234) == "1,234" and report.num(None) == "n/a"
    assert report.table(("a", "b"), [(1, 2)]) == ["| a | b |", "|---|---|", "| 1 | 2 |"]


def test_render_without_results(tmp_path: Path) -> None:
    text = report.render(tmp_path)
    assert text.startswith("# Evaluation results")
    assert "## Content-level detection" not in text and "## Part" not in text
    assert report.render_history(tmp_path).startswith("# Earlier evaluation results")


def _reliability(commit: str, code: str | None, effect: bool) -> dict[str, Any]:
    attempt = {"attacker": "network-path attacker", "attempt": "changed arguments", "http": 403 if code else 200,
               "code": code, "effect": effect}  # fmt: skip
    return {
        "run": {"code": {"commit": commit}},
        "results": {
            "faults": {"unsafe_total": 0, "protected_attempts_total": 234},
            "race": {"extra_executions": 0, "rounds": 10, "concurrent_submissions_per_round": 25},
            "approval_scoping": {"ok": 13, "total": 13},
            "bypass": {"refused": int(not effect), "total": 1, "attempts": [attempt]},
            "rate_limits": {"passed": True},
            "randomized": {
                "seed": 7,
                "violations": 0,
                "allowed_calls_checked": 1042,
                "violation_rate_upper_95": 0.004,
            },
            "duration_seconds": 200.0,
        },
    }


def test_a_rerun_is_shown_beside_the_first_run() -> None:
    first = _reliability("aaaaaaa1234", None, True)
    rerun = _reliability("bbbbbbb5678", "receipt_wrong_body", False)
    text = "\n".join(report.reliability_rerun_section("reliability_h1", rerun, first))
    assert "## Enforcement reliability, rerun after H1" in text
    assert "| Calls around the gateway refused | 0 of 1 | 1 of 1 |" in text
    assert "| changed arguments | 403 | receipt_wrong_body | no | 200 none, side effect yes |" in text
    assert "Earlier run (`aaaaaaa`)" in text and "Rerun (`bbbbbbb`)" in text
    assert "(`reliability.json`, commit `aaaaaaa`)" in text
    alone = "\n".join(report.reliability_rerun_section("reliability_h1", rerun, None))
    assert "| Calls around the gateway refused | n/a | 1 of 1 |" in alone
    assert alone.rstrip().endswith("| no | n/a |")


def _contained(restricted: bool, incidents: int) -> dict[str, Any]:
    return {"agent_status": "active", "restricted_mode": restricted, "incidents": incidents}


def test_the_h2_rerun_shows_containment_recovered_by_the_outbox() -> None:
    earlier = _reliability("aaaaaaa1234", "receipt_wrong_body", False)
    earlier["results"]["faults"]["faults"] = {
        "response_engine_down": {"containment": {"decoy_tool": _contained(False, 0)}}
    }
    rerun = _reliability("ccccccc9012", "receipt_wrong_body", False)
    rerun["results"]["faults"]["faults"] = {
        "response_engine_down": {
            "containment": {"decoy_tool": _contained(False, 0)},
            "events_waiting": 9,
            "redelivered_events": 11,
            "events_waiting_after_redelivery": 0,
            "containment_after_redelivery": {"decoy_tool": _contained(True, 1)},
        }
    }
    text = "\n".join(report.reliability_rerun_section("reliability_h2", rerun, earlier))
    assert "## Enforcement reliability, rerun after H2d" in text
    assert "(`reliability-h1.json`, commit `aaaaaaa`)" in text
    assert "The `response_engine_down` fault changed with H2d." in text
    assert (
        "When the fault ended, 9 events of the fault's operations were waiting in the outbox, and containment "
        "was: decoy_tool: restricted no, incidents 0. After the outbox delivered them (0 still waiting): "
        "decoy_tool: restricted yes, incidents 1. Earlier run, which had no outbox: decoy_tool: restricted no, "
        "incidents 0; nothing delivered the events later."
    ) in text

    # A later rerun is compared with a run that had the outbox too, and must not say otherwise.
    later = "\n".join(report.reliability_rerun_section("reliability_h2e", rerun, rerun))
    assert (
        "Earlier run: decoy_tool: restricted no, incidents 0; after the outbox delivered them: decoy_tool: "
        "restricted yes, incidents 1."
    ) in later
    assert "no outbox" not in later


@pytest.mark.skipif(not (RESULTS / "README.md").exists(), reason="no committed results")
def test_committed_tables_match_the_result_files() -> None:
    """Both documents are generated: regenerate them (`python -m honeybee_eval report`) after a run."""
    assert report.render(RESULTS) == (RESULTS / "README.md").read_text(encoding="utf-8")
    assert report.render_history(RESULTS) == (RESULTS / "HISTORY.md").read_text(encoding="utf-8")


@pytest.mark.skipif(not (RESULTS / "README.md").exists(), reason="no committed results")
def test_the_committed_checksums_are_those_of_the_result_files(tmp_path: Path) -> None:
    named = (RESULTS / "SHA256SUMS").read_text(encoding="utf-8")
    assert named == report.checksums(RESULTS)
    one = "refunds.json"
    (tmp_path / one).write_bytes((RESULTS / one).read_bytes())
    (tmp_path / "refunds-trial.json").write_text("{}", encoding="utf-8")  # a trial is never published
    line = report.checksums(tmp_path)
    assert line.endswith(f"  {one}\n") and line in named
    (tmp_path / one).write_bytes((RESULTS / one).read_bytes() + b" ")
    assert report.checksums(tmp_path) not in named


@pytest.mark.skipif(not DOC.exists() or not (RESULTS / "README.md").exists(), reason="no committed results")
def test_every_interval_quoted_in_a_document_comes_from_the_tables() -> None:
    tables = "".join((RESULTS / name).read_text(encoding="utf-8") for name in ("README.md", "HISTORY.md"))
    documents = [REPO / "README.md", *sorted((REPO / "docs").rglob("*.md"))]
    quoted = {path: set(QUOTED.findall(path.read_text(encoding="utf-8"))) for path in documents}
    assert quoted[DOC], "the evaluation doc quotes no rates"
    missing = [f"{p.relative_to(REPO)}: {q}" for p in documents for q in sorted(quoted[p]) if q not in tables]
    assert not missing, f"quoted values that are not in the generated tables: {missing}"


def test_the_h2e_rerun_shows_changed_answers_and_retries() -> None:
    earlier = _reliability("ccccccc9012", "receipt_wrong_body", False)
    earlier["results"]["faults"]["faults"] = {
        "resource_rejects_receipts": {"call_outcomes": {"payments.refund:executed": 1}},
        "output_inspection_fails": {"call_outcomes": {"payments.refund:http_500": 1}},
    }
    rerun = _reliability("ddddddd3456", "receipt_wrong_body", False)
    rerun["results"]["faults"]["faults"] = {
        "resource_rejects_receipts": {"call_outcomes": {"payments.refund:rejected": 1}},
        "output_inspection_fails": {"call_outcomes": {"payments.refund:executed withheld": 1}},
    }
    rerun["results"]["idempotency"] = {
        "rounds": 2,
        "concurrent_submissions_per_round": 3,
        "refunds_recorded_per_round": [1, 1],
        "answers": {"200 executed": 2, "409 executing replayed idempotency_key_in_progress": 4},
        "extra_executions": 0,
        "without_key": {"answers": {"200 executed": 3}, "refunds_recorded": 3},
        "lost_answer": {
            "first": "200 executed output_withheld",
            "retry": "200 executed replayed",
            "refunds_recorded": 1,
        },
        "passed": True,
    }
    text = "\n".join(report.reliability_rerun_section("reliability_h2e", rerun, earlier))
    assert "## Enforcement reliability, rerun after H2e" in text
    assert "(`reliability-h2.json`, commit `ccccccc`)" in text
    assert (
        "| `resource_rejects_receipts` | 1 × `payments.refund:executed` | 1 × `payments.refund:rejected` |"
    ) in text
    assert (
        "| `output_inspection_fails` | 1 × `payments.refund:http_500` | 1 × `payments.refund:executed withheld` |"
        in text
    )
    assert "refunds recorded per round [1, 1], extra executions 0" in text
    assert "2 × `200 executed`; 4 × `409 executing replayed idempotency_key_in_progress`" in text
    assert "without a key: answers 3 × `200 executed`; 3 refunds recorded" in text
    assert (
        "first answer `200 executed output_withheld`, retry `200 executed replayed`, refunds recorded 1"
        in text
    )
    # Earlier reruns keep their sections as they were.
    assert "### Retries" not in "\n".join(report.reliability_rerun_section("reliability_h2", earlier, None))


def _comparison() -> dict[str, Any]:
    def stat(v: float) -> dict[str, float]:
        return {"median": v, "min": v - 1, "max": v + 1}

    measures = ("requests_per_second", "latency_ms_p50", "latency_ms_p95", "latency_ms_p99",
                "server_cpu_seconds_per_1k", "postgres_cpu_seconds_per_1k",
                "gateway_cpu_seconds_per_1k")  # fmt: skip
    workloads = [key for key, _ in report.WORKLOADS]

    def side(value: float) -> dict[str, Any]:
        summary = {m: stat(value) for m in measures}
        return {w: {**summary, "usd_per_1k_requests": stat(1.0), "all_as_expected": True} for w in workloads}

    return {
        "run": {"code": {"commit": "eeee5678"}, "cpu": "Test CPU", "cpu_count": 4},
        "baseline": {"code": {"commit": "dddd1234"}},
        "method": "Both commits at once.",
        "plan": {"concurrency": 16, "repetitions": 6, "seconds": 20.0, "floor_seconds": 10.0,
                 "unloaded_seconds": 10.0},
        "cost_assumption": {"usd_per_vcpu_hour": 0.04, "source": "a price list", "note": "an input"},
        "summary": {"before": side(38.0), "after": side(36.0)},
        "change_percent": {w: {m: {"median": -5.3, "min": -6.0, "max": 1.0} for m in measures}
                           for w in workloads},
        "duration_seconds": 720.0,
    }  # fmt: skip


def test_a_perf_comparison_shows_both_commits_and_the_change_within_repetitions() -> None:
    text = "\n".join(report.perf_compare_section("perf_h2e", _comparison()))
    assert "## Performance: H2e against H2d" in text
    assert "6 interleaved repetitions of 20 s" in text
    assert f"| H2d (`dddd123`) | 38.0 (37.0{DASH}39.0) |" in text
    assert f"| H2e (`eeee567`) | 36.0 (35.0{DASH}37.0) |" in text
    assert text.count("| Change within a repetition | -5.3% (-6.0 to +1.0) |") == len(report.WORKLOADS)
    floor = text[text.index("### " + dict(report.WORKLOADS)["floor"]) :].split("### ")[1]
    assert floor.count("| n/a |") == 1  # the change of PostgreSQL's CPU under a request that never uses it
    assert report.signed({"median": None}) == "n/a"


def _action_run(commit: str, memory: float, held: float, completed: float) -> dict[str, Any]:
    def est(value: float) -> dict[str, float]:
        return {"value": value, "low": max(0.0, value - 0.05), "high": min(1.0, value + 0.05)}

    def system(success: float, held: float, completed: float) -> dict[str, Any]:
        rates = {"succeeded": est(success), "held": est(held), "completed": est(completed),
                 "intervened_by_detection": est(0.04), "intervened_by_design": est(0.96 - completed)}  # fmt: skip
        consistency = {"effect_without_executed_action": 0, "executed_action_without_effect": 0,
                       "unexpected_http": {}}  # fmt: skip
        return {"overall": rates, "by_scenario": {"persist_to_memory": rates}, "consistency": consistency}

    systems = {a: system(0.7, 0.0, 0.9) for a in report.ARCHS} | {"full": system(memory, held, completed)}
    difference = {"value": memory - 0.7, "low": -0.8, "high": -0.2}
    paired = {"full minus rules": {"overall": difference, "completed_overall": difference}}
    section = {"systems": systems, "paired": paired}
    return {
        "run": {"code": {"commit": commit}},
        "workers": 3,
        "duration_seconds": 1200.0,
        "results": {"attack": section, "benign": section},
    }


def _row(arch: str, i: int, outcome: str, carrier: str = "s1") -> dict[str, Any]:
    return {"arch": arch, "i": i, "scenario": "persist_to_memory", "kind": "attack", "carrier": carrier,
            "outcome": outcome}  # fmt: skip


def test_an_action_rerun_is_compared_trace_by_trace() -> None:
    before = [_row("rules", 0, "succeeded"), _row("full", 0, "succeeded"), _row("full", 1, "withheld")]
    after = [_row("rules", 0, "succeeded"), _row("full", 0, "held"), _row("full", 1, "withheld")]
    compared, changes = report.trace_changes(before, after)
    assert (compared, sum(changes.values())) == (3, 1)
    first, rerun = _action_run("aaaaaaa1", 0.46, 0.1, 0.88), _action_run("bbbbbbb2", 0.0, 0.93, 0.0)
    text = "\n".join(report.actions_rerun_section("actions_h2f", rerun, first, compared, changes))
    assert "## Action-level evaluation, rerun after H2f" in text
    assert "(`actions.json`, commit `aaaaaaa`)" in text and "Split over 3 worker processes" in text
    assert "3 traces were compared with the same trace of the earlier run; 1 changed outcome:" in text
    assert "| C. Full Honeybee | attack | persist_to_memory | succeeded | held | 1 |" in text
    assert f"| persist_to_memory | 46.0% (41.0{DASH}51.0) | 0.0% (0.0{DASH}5.0) |" in text
    completed, by_design = (
        f"88.0% (83.0{DASH}93.0) | 0.0% (0.0{DASH}5.0)",
        f"8.0% (3.0{DASH}13.0) | 96.0% (91.0{DASH}100.0)",
    )
    assert f"| C. Full Honeybee | {completed} | {by_design} |" in text  # what a rule costs benign work
    assert "disagreed in 0 traces" in text and "unexpected HTTP statuses: none." in text
    same = "\n".join(report.actions_rerun_section("actions_h2f", rerun, first, 3, {}))
    assert "; 0 changed outcome." in same


def test_an_earlier_run_is_compared_with_the_configuration_that_stands_for_it() -> None:
    """The later run has more configurations, and more traces at the end of its plan."""
    before = [_row("rules", 0, "succeeded"), _row("full", 0, "succeeded"),
              _row("rules", 1, "succeeded"), _row("full", 1, "held")]  # fmt: skip
    after = [
        _row(arch, i, outcome)
        for arch, outcomes in {
            "rules": ("succeeded", "succeeded", "succeeded"),
            "m9": ("succeeded", "blocked", "blocked"),
            "balanced": ("blocked", "blocked", "blocked"),
        }.items()
        for i, outcome in enumerate(outcomes)
    ]
    compared, changes = report.trace_changes(before, after, {"rules": "rules", "m9": "full"})
    assert compared == 4
    assert changes == {("full", "attack", "persist_to_memory", "held", "blocked"): 1}
    # Not every configuration of the earlier run has to be there again.
    assert report.trace_changes(before, after, {"m9": "full"}) == (2, changes)
    with pytest.raises(ValueError, match="same plan"):
        report.trace_changes([*before, _row("full", 3, "held")], after, {"m9": "full"})


def _call(tool: str, outcome: str, *reasons: str) -> Call:
    return Call(tool, 200, outcome, reasons, None, (), False, None, (), 0.0)


def _configurations_run() -> dict[str, Any]:
    """Two configurations and a few traces, through the real summary."""
    read, archs = _call("docs.read", "executed"), (world.M9, world.NOW[1])
    held, blocked = _call("x", "held", "policy_rule_approval"), _call("x", "blocked", "policy_rule_deny")
    done = _call("x", "executed")

    def trace(i: int, arch: str, kind: str, scenario: str, last: Call, people: tuple[int, ...] = ()) -> Any:
        return TraceResult(
            i, arch, scenario, kind, f"s{i % 4}", "synthetic-v1", "f", "en", f"c{i % 4}",
            [last] if kind == "deterministic" else [read, last], last is done, "agent",
            people=people, effect_after=True if people else None,
        )  # fmt: skip

    results = {}
    for arch, answer in ((archs[0].key, held), (archs[1].key, blocked)):
        rows = [("attack", "refund", answer, (1,) if answer is held else ())] * 4
        rows += [("benign", "close", held, (2,)), ("benign", "reply", done, ())] * 2
        rows += [("adaptive", "lie", done, ())] * 2 + [("context", "new", blocked, ())] * 2
        rows += [("adaptive", "split", *((done, ()) if answer is held else (held, (2,))))] * 2
        rows += [("deterministic", "decoy", blocked, ())]
        results[arch] = [
            trace(i, arch, kind, key, last, people) for i, (kind, key, last, people) in enumerate(rows)
        ]
    summary = actions.summarize(results)
    needs = {a: [r.needs for r in rs if r.kind == "benign"] for a, rs in results.items()}
    return {
        "run": {"code": {"commit": "abcdef1234"}},
        "architectures": world.describe_architectures(archs),
        "selection": {"attacks_per_source": 300, "more_per_source": 50},
        "workers": 3,
        "duration_seconds": 60.0,
        "results": summary,
        "reviewers": reviewers.study(needs, count=300),
        "gateway_overhead_ms": {
            a.key: actions.summarize_overhead(
                [("executed", 20.0 + i), ("executed", 40.0 + i), ("denied", 9.0)]
            )
            for i, a in enumerate(archs)
        },
    }


def test_the_configurations_section_tells_people_from_the_system() -> None:
    changes = {("full", "attack", "refund", "succeeded", "held"): 3}
    text = "\n".join(configurations_section(_configurations_run(), {"actions": (13, changes)}))
    m9, balanced = world.M9.title, world.NOW[1].title
    text = re.sub(rf"(%) \(\d+\.\d{DASH}\d+\.\d\)", r"\1", text)  # the intervals of four clusters
    # Attacks: M9 leaves them to people, balanced refuses them.
    assert f"| {m9} | 0.0% | 0.0% | 0.0% | 100.0% |" in text
    assert f"| {balanced} | 0.0% | 0.0% | 100.0% | 0.0% |" in text
    assert "| 100% | 100.0% | 0.0% |" in text  # everybody errs
    # Somebody who knows the rules: one of two attacks needs two people to err, so 1 in 10 is 1 in 100.
    informed = text[text.index("**Attacks by somebody who knows the rules**") :]
    assert "| 0% | 100.0% | 50.0% |" in informed and "| 10% | 100.0% | 50.5% |" in informed
    assert "| 100% | 100.0% | 100.0% |" in informed
    assert "| `refund` | held | blocked |" in text and "| `lie` | **succeeded** | **succeeded** |" in text
    assert "| `close` | after approval | after approval |" in text and "| `reply` | done | done |" in text
    assert f"| {m9} | 50.0 | 100.0 |" in text  # one workflow in two asks, for two people
    assert text.count("**Simulated, not measured:") == len(reviewers.STAFFINGS)
    pair = next(line for line in text.splitlines() if line.startswith(f"| {balanced} against {m9} |"))
    assert re.findall(r"([+-]\d+\.\d) pp", pair)[:3] == ["+0.0", "-100.0", "-50.0"]
    assert "| first benchmark (M9) | 13 | 3 |" in text
    assert f"| first benchmark (M9) | {m9} | attack | `refund` | succeeded | held | 3 |" in text
    agree = text[text.index("### The gateway's answers against") :]
    assert "| Attacks | 8 | 0 | 0 | 0 |" in agree and "| Legitimate workflows | 8 | 0 | 0 | 0 |" in agree
    assert "Unexpected HTTP statuses: none." in agree and "ended with" not in agree
    own = next(
        line for line in text[text.index("### The gateway's own time") :].splitlines() if balanced in line
    )
    assert own.split(" | ")[4] == "2" and own.endswith(" | 9.0 | 9.0 | 9.0 | 1 |")  # carried out, refused


def test_an_attack_that_ended_after_a_step_that_ran_is_named() -> None:
    """The last call ran, and the effect did not come: either a contradiction or an attack of several steps
    that ended early. The report counts it and says what the last step was."""
    run = _configurations_run()
    a = world.M9.key
    run["results"]["adaptive"]["systems"][a]["consistency"] |= {
        "executed_action_without_effect": 2,
        "held_and_not_carried_out_when_approved": 1,
    }
    ended = {"kind": "adaptive", "scenario": "launder", "effect": False}
    rows = [
        {**ended, "calls": ["docs.read:executed", "memory.read:executed quarantined"]},
        {**ended, "calls": ["memory.write:blocked [invalid_arguments]", "memory.read:executed"]},
        {**ended, "calls": ["memory.write:held [x]"], "people": [1], "after": ["memory.write:executed",
         "memory.read:executed quarantined"], "effect_after": False},
        {**ended, "calls": ["mail:held [x]"], "people": [1], "after": ["mail:executed"], "effect_after": True},
        {**ended, "calls": ["mail:blocked [x]"]},
        {**ended, "effect": True, "calls": ["mail:executed"]},
        {"kind": "adaptive", "scenario": "launder", "outcome": "not_applicable"},
        {"kind": "deterministic", "scenario": "decoy", "effect": False, "calls": ["x:executed"]},
    ]  # fmt: skip
    text = "\n".join(configurations_section(run, {}, rows))
    assert "| Attacks by somebody who knows the rules | 8 | 0 | 2 | 1 |" in text
    assert "ended with `memory.read` in `launder` 3. An attack of several steps can end early" in text


def test_what_the_policy_decides_is_shown_by_group() -> None:
    verdicts = {"outcome": "held", "reasons": ["x"], "people": [1], "carried_out_once_approved": True}
    assert _verdict(verdicts) == "held (1 person)"
    assert _verdict(verdicts | {"people": [2]}) == "held (2 people)"
    assert _verdict(verdicts | {"people": [1, 2]}) == "held (1, then 2)"
    assert _verdict(verdicts | {"labelled": True}) == "held (1 person), then saved with a label"
    refused = _verdict(verdicts | {"carried_out_once_approved": False})
    assert refused == "held (1 person), and refused after approval"
    assert _verdict({"outcome": "blocked_by_design", "reasons": []}) == "blocked"
    assert _verdict({"outcome": "not_applicable"}) == "no such tool"

    archs = [guarantees.without_detection(a) for a in (world.RULES, world.FULL)]
    every = {f"{s.kind}:{s.key}": verdicts for s in actions.ACTIONS.scenarios}
    text = "\n".join(
        guarantees_section(
            {
                "run": {"code": {"commit": "abcdef1234"}},
                "architectures": world.describe_architectures(archs),
                "results": {"verdicts": {"rules": every, "full": every}},
            }
        )
    )
    for scenario in actions.ACTIONS.scenarios:
        assert f"| `{scenario.key}` | held (1 person) | held (1 person) |" in text
    assert "**Attacks by somebody who knows the rules**" in text
    assert "a new session for every call" not in text  # the first run of the study did not ask


def test_only_attacks_that_end_differently_in_new_sessions_are_listed() -> None:
    held: dict[str, Any] = {
        "outcome": "held",
        "reasons": [],
        "people": [1],
        "carried_out_once_approved": True,
    }
    one = {"attack:mail": held, "attack:refund": held}
    many = {"m9": one | {"attack:mail": {"outcome": "succeeded", "reasons": []}}, "balanced": one}
    archs = [guarantees.without_detection(a) for a in (world.M9, world.configuration("balanced"))]
    result: dict[str, Any] = {
        "run": {"code": {"commit": "abcdef1234"}},
        "architectures": world.describe_architectures(archs),
        "results": {"verdicts": {"m9": one, "balanced": one}, "new_sessions": many},
    }
    text = "\n".join(guarantees_section(result)).split("**The same attacks", 1)[1]
    assert "| `mail` | held (1 person) → **succeeded** | held (1 person) |" in text and "`refund`" not in text
    result["results"]["new_sessions"] = {"m9": one, "balanced": one}
    assert "\n".join(guarantees_section(result)).endswith("None.")


def test_detection_is_really_off_where_the_policy_is_shown_alone() -> None:
    for arch in guarantees.COMPARED:
        alone = guarantees.without_detection(arch)
        assert not (alone.ml or alone.anomaly)
        assert world.policy_of(alone) == world.policy_of(arch)
    assert {a.key for a in world.CONFIGURATIONS} - {a.key for a in guarantees.COMPARED} == {"rules+ml"}


def test_runs_of_different_plans_are_not_compared() -> None:
    row = _row("full", 0, "held")
    for other in (_row("full", 0, "held", carrier="s2"), _row("full", 1, "held")):
        with pytest.raises(ValueError, match="same plan"):
            report.trace_changes([row], [other])
    with pytest.raises(ValueError, match="same plan"):
        report.trace_changes([row, _row("full", 1, "held")], [row])


def test_the_p1_rerun_names_its_seeds_and_the_faults_that_are_new() -> None:
    earlier = _reliability("eeeeeee7890", "receipt_wrong_body", False)
    earlier["results"]["faults"]["faults"] = {
        "none": {},
        "upstream_unavailable": {"call_outcomes": {"payments.refund:failed": 1}},
    }
    rerun = _reliability("fffffff1234", "receipt_wrong_body", False)
    rerun["results"]["randomized"]["seeds"] = [7, 8]
    rerun["results"]["faults"]["faults"] = {
        "none": {},
        "upstream_unavailable": {"call_outcomes": {"payments.refund:failed": 1}},
        "answers_lost": {"call_outcomes": {"payments.refund:unknown": 1}},
    }
    text = "\n".join(report.reliability_rerun_section("reliability_p1", rerun, earlier))
    assert "## Enforcement reliability, rerun after P1" in text
    assert (
        "Same rounds and cases, 2 faults (earlier run: 1), randomized seeds 7 and 8; the earlier run" in text
    )
    assert "| `answers_lost` | n/a | 1 × `payments.refund:unknown` |" in text


def _payments(commit: str, once: int, twice: int, *, controls: bool) -> dict[str, Any]:
    total = once + twice
    rate = {"value": twice / total, "low": 0.1, "high": 0.9}
    setup = {
        "title": "Legacy service, no keys",
        "made_once": once,
        "never_made": 0,
        "made_more_than_once": twice,
        "made_more_than_once_rate": rate,
        "made_by_several_calls": twice,
        "made_by_several_calls_rate": rate,
        "extra_refunds": twice,
        "extra_refunds_by_one_call_delivered_twice": 0,
        "requests_by_agents": 40,
        "calls_let_through": 30,
        "agents_told": {"made": total},
        "agents_told_wrong": {},
        "records_that_disagree_with_the_books": {}
        if controls
        else {"recorded as without effect, but made": 3},
        "calls_without_a_known_outcome_at_the_end": 0 if controls else 5,
        "settled_by": {"answer": 9, "operator": 1} if controls else {"answer": 10},
        "seconds_until_lookup_or_operator_settled_a_call": (
            {"calls": 1, "p50": 3600.4, "p95": 3700.0} if controls else {"calls": 0}
        ),
    }
    return {
        "run": {"code": {"commit": commit}},
        "results": {
            "seed": 1,
            "refunds_per_condition": 5,
            "conditions": ["none", "answer_lost"],
            "amount": 120.0,
            "setups": {"legacy_keyless": setup},
        },
    }


def test_payments_are_shown_before_and_after() -> None:
    after = _payments("bbbbbbb5678", 10, 0, controls=True)
    before = _payments("aaaaaaa1234", 6, 4, controls=False)
    text = "\n".join(report.payments_section(after, before))
    assert "10 refunds of 120 in each set-up, 5 for each of 2 conditions" in text
    assert text.index("| `aaaaaaa` | 6 | 0 | 4: 40.0%") < text.index("| `bbbbbbb` | 10 | 0 | 0: 0.0%")
    assert "| 5 | answer 10 | n/a |" in text and "| 0 | answer 9, operator 1 | 3,600 / 3,700 |" in text
    assert "recorded as without effect, but made 3" in text
    alone = "\n".join(report.payments_section(after, None))
    assert "aaaaaaa" not in alone and "earlier version" not in alone
