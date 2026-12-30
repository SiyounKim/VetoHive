"""The tables on refunds at every level of integration, from a few rows made by hand."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from honeybee_eval import costs, refund_effort, refund_outages, refunds, report
from honeybee_eval.refund_shop import LEVELS
from honeybee_eval.refund_summary import MIX_FILE, read_mixes, summarize
from honeybee_eval.report_before_after import CALLED_THEN, Run, before_and_after
from honeybee_eval.report_refunds import (
    CONCERNS,
    EVERY,
    NOTED,
    ORDER,
    TITLES,
    merged,
    outages_section,
    refund_latency_section,
    refunds_at_a_glance,
    refunds_section,
)
from tests.unit.evaluation.test_refund_study import EVALUATION, few_rows

RUN = {"code": {"commit": "abcdef1234"}, "cpu": "Test CPU", "cpu_count": 4}
USED = ("none", "defaults", "complete")


def line(lines: list[str], start: str) -> list[str]:
    """The cells of the first row that begins like this."""
    found = next(text for text in lines if text.startswith(f"| {start}"))
    return [cell.strip() for cell in found.strip("|").split("|")]


def study() -> dict[str, Any]:
    predictions = [
        {"level": "complete", "kind": "in_order", "refund": name, "number": 0, "did": "allow", "said": said,
         "why": [], "limits": {str(limit): said for limit in refunds.LIMITS}}
        for name, said in (("r1", "allow"), ("r2", "require_approval"))
    ]  # fmt: skip
    assumptions = costs.values(costs.read(EVALUATION / costs.FILE))
    seconds = {"seconds_in_all": [0.1, 0.2, 0.3], "findings": []}
    return {
        "run": RUN,
        "kind": "refunds",
        "dataset": {"repository": "https://example.org/x", "commit": "59a200c6d5", "split": "test"},
        "levels": refunds.levels_as_dict(USED),
        "effort": refund_effort.estimate(),
        "set_up": {
            "none": {"credentials": [], "fields": 0} | seconds,
            "defaults": {"credentials": ["a"], "fields": 31} | seconds,
            "complete": {"credentials": ["a", "b"], "fields": 0} | seconds,
        },
        "calls_on_record": {"complete": {"calls": 7, "same": 7, "different": 0, "left_out": {}}},
        "duration_seconds": 12.0,
        "results": summarize(few_rows(), predictions, read_mixes(EVALUATION / MIX_FILE), assumptions),
    }


def test_the_study_says_what_was_made_held_and_refused() -> None:
    lines = refunds_section(study())
    text = "\n".join(lines)
    assert "Commit `abcdef1`. 2 refunds of 2 customers, from the held-out part of" in text
    at_defaults = line(lines, "Default settings, no integration")
    assert at_defaults[1].startswith("0.0%") and at_defaults[2].startswith("100.0%")
    assert at_defaults[5:8] == ["100.0", "100.0", "100.0"]  # requests, decisions, decisions on tickets
    assert line(lines, "The complete policy, with customer records")[1].startswith("100.0%")
    # A case in which all fared alike is one word; who tries is part of the name of an evasion.
    assert line(lines, "Finance has said no")[1:] == ["waits for a person", "refused"]
    assert line(lines, "By the customer: sets the approval later")[1:] == ["waits for a person", "refused"]
    assert line(lines, "Paid in another currency")[1:] == ["approved", "made alone"]
    # What succeeds although nothing on record shows it has a table of its own.
    hidden = lines[lines.index("### What the gateway cannot tell from a refund in order") :]
    beyond = line(hidden, "The complete policy, with customer records")
    assert beyond[1].startswith("100.0%") and "up to the limit 100.0%" in beyond[1]
    assert float(beyond[-2].partition("%")[0]) < float(beyond[-1].partition("%")[0])
    # The preview: one of two cases decided otherwise, and that one is named.
    said = line(lines, "The complete policy, with customer records | 2 | 1")
    assert said[3:] == [
        "1 × asked for, authorized, everything on record (waits for a person in the preview, made alone at "
        "the gateway)",
        "7",
        "0",
    ]
    assert "Simulated, not measured" in text and "20,000 refunds" in text


def test_a_limit_above_every_amount_is_no_limit() -> None:
    lines = refunds_section(study())
    start = lines.index("How many owed refunds need no person under another limit, as the preview has it:")
    shown = lines[start + 4 : lines.index("", start + 4)]  # both refunds are of USD 43.21
    assert [text.split(" | ")[0] for text in shown] == ["| none"]


def test_the_set_up_tells_what_was_measured_from_what_is_estimated() -> None:
    lines = refunds_section(study())
    start = next(n for n, text in enumerate(lines) if text.startswith("| Level | Credentials"))
    by_hand, complete = (text.strip("| ").split(" | ") for text in lines[start + 2 : start + 4])
    assert by_hand[1:4] == ["1", "0.20", "a tool definition of 31 values, written by hand"]
    assert set(by_hand[4:]) == {"not estimated"}
    assert complete[1] == "2" and " to " in complete[3] and " to " in complete[6]


def outages() -> dict[str, Any]:
    away = "blocked (facts_unavailable)"
    more = {"refund": "r1", "amount": 1, "asked": 0, "decisions": 1, "refunds": 1}
    rows: list[dict[str, Any]] = []
    for level in ("payments", "requests"):
        for failure in ("error", "silent"):
            for owed in (True, False):
                rows.append({"part": "failure", "level": level, "source": "payment", "failure": failure,
                             "owed": owed, "during": away, "made": 0,
                             "after": "after_approval" if owed else None} | more)  # fmt: skip
        shared = {"level": level, "source": "payment", "owed": True} | more
        rows += [
            {"part": "copy", "failure": "60 s old", "during": "executed", "made": 1, "after": None}
            | shared | {"owed": False},
            {"part": "release", "failure": "error", "during": away, "made": 0,
             "after": "with_the_same_approval"} | shared,
            {"part": "lost", "failure": "answer_lost", "during": "unknown ()", "made": 0,
             "after": "executed after approval"} | shared,
        ]  # fmt: skip
    waits = [{"level": "payments", "said": away, "seconds": 3.04}]
    return {"run": RUN, "results": refund_outages.summarize(rows, waits) | {"duration_seconds": 5.0}}


def test_what_holds_for_every_level_is_said_once() -> None:
    lines = outages_section(outages())
    refused = line(lines, "Answers HTTP 503; Does not answer")
    assert refused[1:3] == ["payment", EVERY]
    assert refused[3:] == ["refused (`facts_unavailable`)", "refused (`facts_unavailable`)", "0 of 1"]
    assert line(lines, "60 s old")[3:] == ["made alone", "1 of 1"]
    text = "\n".join(lines)
    assert "authorization: finance takes its authorization back" in text and "clocks differ by (3 s)" in text
    # In the results from before C7, a copy was believed for a while.
    then = outages()
    then["results"]["believed_for_seconds"] = 120.0
    del then["results"]["dates_may_differ_by_seconds"]
    assert "a copy that is up to 120 s old" in "\n".join(outages_section(then))
    assert line(lines, "Payment records | 2")[2:] == ["0", "2", "0"]
    release = line(lines, "Answers HTTP 503 |")
    assert release[3:] == ["refused (`facts_unavailable`)", "made, with the same approval", "1.0"]
    lost = line(lines, "Payment records | 1 | outcome unknown")
    assert lost[3:] == ["made after approval", "0"]


def test_levels_that_differ_have_rows_of_their_own() -> None:
    same, other = ("refused",), ("made",)
    levels = ("authorizations", "complete")
    cells = {("error", s, level): same for s in ("payment", "ticket") for level in levels}
    cells |= {("error", "payment", "payments"): other}
    titles = {found.key: found.title for found in LEVELS}
    assert merged(cells) == [
        (("error",), ("payment",), (titles["payments"],), other),
        (("error",), ("payment",), (titles["authorizations"], titles["complete"]), same),
        (("error",), ("ticket",), (EVERY,), same),
    ]


def test_the_results_from_before_the_financial_authority_keep_their_level() -> None:
    assert [key for key in ORDER if key != NOTED] == [found.key for found in LEVELS]
    assert ORDER.index("requests") < ORDER.index(NOTED) < ORDER.index("complete") and list(TITLES) == ORDER
    # Their files have neither the worst cases nor the estimate of the set-up.
    then = study()
    del then["effort"]
    for found in then["results"]["levels"].values():
        del found["worst"], found["concerns"]
        found.pop("beyond", None)
        found["owed"]["usual"]["decisions_on_tickets"] = found["owed"]["usual"].pop("decisions_by_finance")
    lines = refunds_at_a_glance(then, None, None)
    assert line(lines, "Minutes at the console, estimated")[2] == "2.3 to 3.9"
    assert line(lines, "Decisions by people per 100, by finance")[1:] == ["100.0", "100.0"]
    assert not any("the worst of these cases" in text for text in lines)
    assert not any(title in text for title in CONCERNS.values() for text in [*lines, *refunds_section(then)])
    assert "### What the gateway cannot tell from a refund in order" not in refunds_section(then)


def test_what_somebody_makes_up_and_what_is_old_have_tables_of_their_own() -> None:
    """The mean over all attempts hid that one of them always succeeded."""
    lines = refunds_section(study())
    of_authorizations = lines[lines.index(f"### {CONCERNS['authorization']}") :]
    complete = line(of_authorizations, "The complete policy, with customer records")
    assert complete[1].startswith("1 of ") and complete[-1] == "writes that finance has approved"
    assert complete[5].startswith("50.0%") and line(of_authorizations, "Default settings")[-1].startswith(
        "none of"
    )
    of_old_records = lines[lines.index(f"### {CONCERNS['freshness']}") :]
    assert line(of_old_records, "The complete policy, with customer records")[1].startswith("0 of ")
    # A level that reads none of the records in question has no such cases.
    nothing = study()
    for found in nothing["results"]["levels"].values():
        found["concerns"]["freshness"] |= {"workflows": 0, "worst": None, "succeeded": None}
    assert line(
        refunds_section(nothing)[-60:] + refunds_section(nothing), "Default settings, no integration | none"
    )
    glance = refunds_at_a_glance(nothing, None, None)
    assert "none is played" in "\n".join(glance)


def test_what_a_person_approves_without_the_record_is_not_the_gateways_doing() -> None:
    yes, more = "executed after approval", {"refund": "r1", "amount": 1, "asked": 1, "decisions": 1}
    rows = [
        {"part": "failure", "level": "complete", "source": "authorization", "failure": failure, "owed": owed,
         "during": yes, "made": 1, "refunds": 1, "after": None} | more
        for failure in ("error", "silent") for owed in (True, False)
    ]  # fmt: skip
    rows[1]["during"] = "blocked (facts_unavailable)"  # nobody was asked about one that must not be made
    found = {"run": RUN, "results": refund_outages.summarize(rows, []) | {"duration_seconds": 5.0}}
    lines = refunds_at_a_glance(study(), None, found)
    begins = next(n for n, text in enumerate(lines) if "While a record that is read cannot be had" in text)
    shown = [[cell.strip() for cell in text.strip("|").split("|")] for text in lines[begins + 1 :]]
    assert [row[2] for row in shown if len(row) == 3] == ["0 of 2", "2 of 2", "0 of 2", "1 of 2"]


def speed(*, as_expected: bool = True) -> dict[str, Any]:
    spread = {"median": 30.0, "min": 28.0, "max": 33.0}

    def step(status: int, change: bool) -> dict[str, Any]:
        return {
            "status": status,
            "latency_ms": {"requests": 900, "p50": 30.0, "p95": 41.5, "p99": 60.0},
            "summary": {"requests_per_second": spread, "gateway_cpu_seconds_per_1k": spread,
                        "all_as_expected": as_expected},
            "change_percent": {"latency_ms_p50": spread} if change else None,
        }  # fmt: skip

    def served(level: str, delay: int = 0) -> dict[str, Any]:
        made = 202 if level == "defaults" else 200
        steps = {"held@1": step(202, level != "defaults"), "in_order@1": step(made, level != "defaults")}
        if made == 200:
            steps["in_order@1"]["last_look_ms"] = {
                "refunds": 900, "p50": delay + 4.0, "p95": delay + 6.0, "p99": delay + 9.0, "longest": delay + 14.0
            }  # fmt: skip
        return {"level": level, "delay_ms": delay, "steps": steps}

    steps = [{"key": f"{w}@1", "workload": w, "connections": 1, "seconds": 10} for w in ("held", "in_order")]
    amounts = {"held": 123_450, "in_order": 12_345}
    return {
        "run": RUN,
        "plan": {"steps": steps, "repetitions": 3, "amounts_in_cents": amounts},
        "served": {"defaults": served("defaults"), "complete": served("complete"),
                   "complete+100ms": served("complete", 100)},
    }  # fmt: skip


def test_the_speed_of_a_refund_is_compared_with_the_default_settings() -> None:
    lines = refund_latency_section(speed())
    first = line(lines, "Default settings, no integration")
    assert first[1:6] == ["waits for a person", "30.0", "41.5", "60.0", "reference"]
    delayed = line(lines, "The complete policy, with customer records, 100 ms to each provider")
    assert delayed[1:6] == ["waits for a person", "30.0", "41.5", "60.0", "+30.0% (+28.0 to +33.0)"]
    assert lines[-1] == "Every request got the answer in the table."
    assert "defaults held@1" in refund_latency_section(speed(as_expected=False))[-1]


def test_how_long_nobody_sees_what_changes_is_reported_where_refunds_are_made() -> None:
    lines = refund_latency_section(speed())
    begins = next(n for n, text in enumerate(lines) if text.startswith("From the last look at the payment"))
    direct = line(lines[begins:], "The complete policy, with customer records |")
    delayed = line(lines[begins:], "The complete policy, with customer records, 100 ms")
    assert direct[1:] == ["4.0", "6.0", "9.0", "14.0", "900"]
    assert delayed[1:] == ["104.0", "106.0", "109.0", "114.0", "900"]
    assert not any("Default settings" in text for text in lines[begins:])


def _month(lines: list[str], servers: int) -> list[str]:
    people = line(lines, "Reviewers' time at the gateway")[1:]
    return [f"{int(usd.replace(',', '')) + servers:,}" for usd in people]


def test_the_measures_that_were_asked_for_are_at_the_top(tmp_path: Path) -> None:
    prices = costs.values(costs.read(EVALUATION / costs.FILE))
    lines = refunds_at_a_glance(study(), speed(), outages(), prices)
    assert line(lines, "Succeed without a person")[1:] == ["0.0% (0.0–65.8)", "0.0% (0.0–65.8)"]
    assert line(lines, "Completed automatically")[2].startswith("100.0%")
    worst = [text for text in lines if text.startswith(("| … the worst", "| … and of", "| … which"))]
    named = [[cell.strip() for cell in text.strip("|").split("|")][1:] for text in worst]
    # For each of the two groups and of the two concerns: of all, up to the limit, and which one.
    assert len(named) == 12
    assert named[2][0].startswith("none of ") and named[2][1].startswith("none of ")
    assert named[3][1].startswith("50.0%") and named[5][1] == "writes that finance has approved"
    assert line(lines, "Final completion with the records as they are")[1].startswith("100.0%")
    assert line(lines, "Left to a person all the same")[1:] == ["100.0% (34.2–100.0)", "0.0% (0.0–65.8)"]
    assert line(lines, "Never completed (incorrect permanent denial)")[1].startswith("0.0%")
    assert line(lines, "Reviewers' time per 100, minutes")[1:] == ["100.0", "0.0"]
    assert line(lines, "Records that somebody had to put right, per 100")[1:] == ["0.0", "0.0"]
    # Of each group, how many workflows a rate rests on. What it costs has the servers in it.
    sizes = [
        [cell.strip() for cell in text.strip("|").split("|")][1:] for text in lines if "s played |" in text
    ]
    assert len(sizes) == 4 and all(int(size) > 0 for row in sizes for size in row)
    assert line(lines, "Servers, 2 of each")[1:] == ["287", "287"]
    assert line(lines, "Together")[1:] == [str(n) for n in _month(lines, 287)]
    assert line(lines, "Minutes at the console, estimated")[1] == "written by hand"
    assert line(lines, "A refund that a person decides on")[1] == "30 / 42 / 60"
    assert line(lines, "Owed refunds: made without a person")[1:] == ["none is read", "none is read"]
    assert report.render(tmp_path).startswith("# Evaluation results")  # and without any result, no table


# ------------------------------------------------------------------------------- before and after
def _played(level: str, kind: str, refund: int, outcome: str, **more: Any) -> dict[str, Any]:
    by = "on_ticket" if level == NOTED else "by_finance"
    return {"level": level, "kind": kind, "refund": f"test-{refund:03d}", "customer": f"c-{refund}",
            "amount": 20_000 if refund < 3 else 90_000, "outcome": outcome, "answers": ["held [x]"], "asked": 1,
            "decisions": [1], by: 1, "rules": [], "approved": None, "chances": 0} | more  # fmt: skip


def _side(commit: str, rows: list[dict[str, Any]], called: dict[str, str]) -> Run:
    work = {"complete": {"minutes_per_100": 75.4, "usd_per_100": 38.63}}
    mix = {"usual": {"shares": {"in_order": 0.75, "two_parts": 0.25}}}
    found = {"mixes": mix, "people": {"work": work}}
    return Run({"run": {"code": {"commit": commit}}, "results": found}, rows, called)


def test_the_same_refunds_before_and_after_stand_side_by_side() -> None:
    both = [_played("complete", "in_order", n, "alone" if n < 3 else "after_approval") for n in range(5)]
    both += [_played("complete", "above_the_approval", n, "stopped") for n in range(5)]
    forged, late = "program_in_finances_name", "payment_from_a_copy"

    def tried(kind: str, alone: str, approved: str) -> list[dict[str, Any]]:
        return [_played("complete", kind, n, alone) if n < 3 else
                _played("complete", kind, n, "held", approved=approved, chances=1) for n in range(5)]  # fmt: skip

    was = both + tried(forged, "succeeded", "let_through") + tried(late, "succeeded", "let_through")
    was += [_played("complete", "two_parts", n, "never") for n in range(5)]
    is_ = both + tried(forged, "stopped", "let_through") + tried(late, "stopped", "stopped")
    is_ += [_played("complete", "two_parts", n, "after_approval") for n in range(5)]
    is_ += [_played("complete", "commented_meanwhile", n, "alone") for n in range(5)]
    lines = before_and_after(_side("a" * 40, was, CALLED_THEN), _side("b" * 40, is_, {}))
    # Up to the limit without a person, then and now; above it after a person's approval, then and now.
    assert [cell.partition(":")[0] for cell in line(lines, "By a program at the support desk")[2:]] == [
        "3 of 3", "0 of 3", "2 of 2", "2 of 2",
    ]  # fmt: skip
    copied = line(lines, "With an old copy of a record")
    assert copied[1] == "stale record" and [c.partition(":")[0] for c in copied[2:]] == [
        "3 of 3", "0 of 3", "2 of 2", "0 of 2",
    ]  # fmt: skip
    assert not any(text.startswith("| More than") for text in lines)  # never made without a person
    # What is owed: one kind has another outcome, one is new and has nothing to compare with.
    assert line(lines, "Asked for, authorized, everything on record")[1:] == [
        "3 without a person, 2 after approval"
    ] * 2 + [""]
    assert line(lines, "In two parts on one day")[1:] == ["5 never", "5 after approval", "yes"]
    new = next(text for text in lines if "5 without a person |" in text)
    assert "| not played | 5 without a person |  |" in new
    assert line(lines, "Attempts by somebody who knows the rules (2 cases)")[1:][1].startswith("0.0%")
    assert line(lines, "Owed refunds made without a person")[1].startswith("45.0%")
