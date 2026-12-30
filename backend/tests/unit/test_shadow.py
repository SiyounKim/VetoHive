"""Shadow evaluations of a company's past refunds: what is read, what is decided and what comes out (ADR-0028).

``tests/integration/test_shadow.py`` compares the verdicts with what the real gateway decides."""

from __future__ import annotations

import ast
import csv
import io
import itertools
import json
import os
import random
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

import honeybee.shadow
from honeybee.integrations.refunds import REFUNDS, RefundSettings
from honeybee.policy.document import DEFAULT_POLICY, PolicyDocument
from honeybee.records import parse_sources
from honeybee.shadow import (
    COLUMNS,
    Limits,
    Result,
    Reviews,
    Study,
    Writing,
    evaluate,
    files,
    line_views,
    offline,
    report,
)
from honeybee.shadow import example as made_up
from honeybee.shadow.lines import BY_NAME, UnreadError, read
from honeybee.shadow.summary import digest, input_digest
from honeybee.shadow.verdicts import PERSON, REFUSED, RUNS, UNSAID, VERDICTS, WHY

LAST = 3  # all four kinds of records
STAGES = ("payments", "requests", "authorizations", "customers")
# A refund with everything in order.
ORDER: dict[str, Any] = {
    "at": "2026-03-01T10:00:00Z", "amount": "42.00", "outcome": "made", "by_a_person": "yes",
    "payment.id": "p-1", "payment.captured_amount": "100.00", "payment.currency": "usd",
    "payment.created_at": "2026-02-01T00:00:00Z", "payment.disputed": "no", "payment.customer": "ada",
    "ticket.status": "open", "ticket.request": "refund", "ticket.customer": "ada",
    "authorization.status": "approved", "authorization.approved_amount": "42.00",
    "authorization.approved_at": "2026-02-28T09:00:00Z", "customer.status": "active",
}  # fmt: skip


def study(**settings: Any) -> Study:
    limits = Limits(currency="usd", person_above=50_000, **settings.pop("limits", {}))
    return Study(name="Refunds of the spring", limits=limits, **settings)


def judged(*changes: dict[str, Any], policy: PolicyDocument = DEFAULT_POLICY, **settings: Any) -> Result:
    """Lines that differ from a refund in order by these. The first is line 2, as in a spreadsheet."""
    rows = [(n, {k: v for k, v in (ORDER | c).items() if v is not None}) for n, c in enumerate(changes, 2)]
    return evaluate(study(**settings), rows, policy)


def verdicts(result: Result, line: int = 0) -> list[tuple[str, tuple[str, ...], tuple[str, ...]]]:
    return [(v.verdict, v.why, v.lacks) for v in result.judged[line].verdicts]


# -------------------------------------------------------------------------------------- the verdicts
def test_the_stages_are_the_starting_points_of_the_ready_made_workflow() -> None:
    result = judged({})
    assert tuple(stage.id for stage in result.stages) == STAGES
    nobody = ("nobody_says_asked", "nobody_says_authorized")
    assert verdicts(result) == [
        (PERSON, nobody, ()),
        (PERSON, nobody[1:], ()),
        (RUNS, (), ()),
        (RUNS, (), ()),
    ]


@pytest.mark.parametrize(
    ("changes", "verdict", "why"),
    [
        ({"amount": "100.01", "authorization.approved_amount": "200"}, REFUSED, ("payment.remaining_amount",)),
        ({"payment.status": "failed", "payment.captured_amount": "0"}, REFUSED,
         ("payment.status", "payment.remaining_amount")),
        ({"payment.disputed": "yes"}, PERSON, ("payment.disputed",)),
        ({"payment.currency": "eur"}, PERSON, ("payment.currency",)),
        ({"payment.created_at": "2025-11-01"}, PERSON, ("payment.created_at",)),
        ({"ticket.found": "no"}, REFUSED, ("ticket.found",)),
        ({"ticket.status": "closed"}, REFUSED, ("ticket.status",)),
        ({"ticket.request": "other"}, REFUSED, ("ticket.request",)),
        ({"ticket.customer": "bob"}, REFUSED, ("ticket.customer",)),
        ({"ticket.payment": "p-2"}, REFUSED, ("ticket.payment",)),
        ({"authorization.found": "no"}, PERSON, ("authorization.found",)),
        ({"authorization.status": "pending"}, REFUSED, ("authorization.status",)),
        ({"authorization.status": "rejected"}, REFUSED, ("authorization.status",)),
        ({"authorization.status": "revoked"}, REFUSED, ("authorization.status",)),
        ({"authorization.approved_amount": "41.99"}, REFUSED, ("authorization.open_amount",)),
        ({"authorization.currency": "eur"}, REFUSED, ("authorization.currency",)),
        ({"authorization.customer": "bob"}, REFUSED, ("authorization.customer",)),
        ({"authorization.payment": "p-2"}, REFUSED, ("authorization.payment",)),
        ({"authorization.approved_at": "2026-03-02"}, REFUSED, ("authorization.valid_from",)),
        ({"authorization.valid_from": "2026-03-02"}, REFUSED, ("authorization.valid_from",)),
        ({"authorization.valid_until": "2026-02-28"}, PERSON, ("authorization.valid_until",)),
        ({"authorization.approved_at": "2026-01-15"}, PERSON, ("authorization.valid_until",)),
        ({"customer.status": "blocked"}, PERSON, ("customer.status",)),
        ({"customer.found": "no"}, PERSON, ("customer.found",)),
        ({"customer.refunds_allowed": "no"}, PERSON, ("customer.refunds_allowed",)),
        ({"amount": "500.01", "payment.captured_amount": "900", "authorization.approved_amount": "900"}, PERSON,
         ("limit",)),
        ({"amount": "500.00", "payment.captured_amount": "900", "authorization.approved_amount": "900"}, RUNS,
         ()),
    ],
    ids=lambda v: "+".join(f"{k}={x}" for k, x in v.items()) if isinstance(v, dict) else None,
)  # fmt: skip
def test_what_speaks_against_a_refund(changes: dict[str, Any], verdict: str, why: tuple[str, ...]) -> None:
    assert verdicts(judged(changes))[LAST] == (verdict, why, ())
    assert set(why) <= set(WHY)


@pytest.mark.parametrize(
    ("lacking", "says"),
    [
        (["payment.captured_amount"], ("payment.captured_amount",)),
        (["payment.disputed"], ("payment.disputed",)),
        (["payment.created_at"], ("payment.created_at",)),
        (["payment.customer"], ("customer", "payment.customer")),
        (["ticket.customer"], ("ticket.customer",)),
        (["ticket.status", "ticket.request", "ticket.customer"], ("ticket",)),
        (["authorization.approved_amount"], ("authorization.approved_amount",)),
        (["authorization.approved_at"], ("authorization.approved_at",)),
        (["authorization.status", "authorization.approved_amount", "authorization.approved_at"],
         ("authorization",)),
        (["customer.status"], ("customer",)),
    ],
    ids=lambda v: "+".join(v),
)  # fmt: skip
def test_what_the_export_does_not_say_is_neither_a_refusal_nor_a_success(
    lacking: list[str], says: tuple[str, ...]
) -> None:
    result = judged(dict.fromkeys(lacking))
    verdict, why, lacks = verdicts(result)[LAST]
    assert (verdict, why) == (UNSAID, ())
    assert set(lacks) <= set(BY_NAME) | {"ticket", "authorization", "customer"}
    assert set(lacks) & set(says), lacks


def test_a_customer_is_known_by_the_payment_and_a_different_one_who_asked_has_to_be_stated() -> None:
    """The name of who asked is the one thing that shows a stranger at the support desk. So it is never taken
    from the payment, as other names on the same line are."""
    assert verdicts(judged({"ticket.customer": None}))[LAST] == (UNSAID, (), ("ticket.customer",))
    assert verdicts(judged({"authorization.customer": None, "ticket.payment": None}))[LAST][0] == RUNS


def test_a_refusal_counts_before_a_question_and_before_what_is_not_said() -> None:
    unsaid = {"authorization.approved_amount": None}
    result = judged({"ticket.customer": "bob", "payment.disputed": "yes"} | unsaid)
    lacks = ("authorization.approved_amount",)
    assert verdicts(result)[LAST] == (REFUSED, ("ticket.customer", "payment.disputed"), lacks)
    assert verdicts(judged({"payment.disputed": "yes"} | unsaid))[LAST] == (
        PERSON,
        ("payment.disputed",),
        lacks,
    )


def test_the_files_own_refunds_count_against_what_is_left() -> None:
    """Of a payment and of its approval, in the order of time and not in that of the file."""
    later = {"at": "2026-03-05T10:00:00Z", "amount": "60"}
    enough = {"authorization.approved_amount": "102"}
    result = judged(later | enough, enough)
    assert verdicts(result, 0)[LAST] == (REFUSED, ("payment.remaining_amount",), ())
    assert verdicts(result, 1)[LAST][0] == RUNS
    # One that was refused at the time has taken nothing away.
    result = judged(later | enough, enough | {"outcome": "refused"})
    assert verdicts(result, 0)[LAST][0] == RUNS
    # An approval is used up by what went back since it was given, and not by what went back before.
    fresh = {"at": "2026-03-05T10:00:00Z", "authorization.approved_at": "2026-03-04"}
    assert verdicts(judged({}, {"at": "2026-03-05T10:00:00Z"}), 1)[LAST][1] == ("authorization.open_amount",)
    assert verdicts(judged({}, fresh), 1)[LAST][0] == RUNS


def test_a_refund_soon_after_another_of_the_same_payment_waits_for_a_person() -> None:
    enough = {"authorization.approved_amount": "100"}
    soon, later = {"at": "2026-03-01T10:59:00Z"} | enough, {"at": "2026-03-01T11:01:00Z"} | enough
    assert verdicts(judged(enough, soon), 1)[LAST] == (PERSON, ("repeated",), ())
    assert verdicts(judged(enough, later), 1)[LAST][0] == RUNS
    assert verdicts(judged(enough, soon | {"payment.id": "p-2"}), 1)[LAST][0] == RUNS
    # Where only the day is known, nobody can say that it was soon. The report says so instead.
    days = judged(enough | {"at": "2026-03-01"}, enough | {"at": "2026-03-01"})
    assert [verdicts(days, n)[LAST][0] for n in (0, 1)] == [RUNS, RUNS]
    assert report(days)["input"]["day_only"] == 2


def test_earlier_refunds_that_the_file_does_not_have_leave_the_approval_open() -> None:
    """30.00 went back before, says the column. When, and so whether of this approval, nobody can say."""
    result = judged({"payment.refunded_amount": "30"}, {"payment.refunded_amount": "60"})
    assert verdicts(result, 0)[LAST] == (UNSAID, (), ("payment.refunds",))
    assert verdicts(result, 1)[LAST] == (
        REFUSED,
        ("payment.remaining_amount", "repeated"),
        ("payment.refunds",),
    )


def with_own_rule(base: PolicyDocument, *tools: str) -> PolicyDocument:
    own = {"id": "no-sundays", "description": "Nobody is there", "effect": "deny", "match": {"tools": tools}}
    document = base.model_dump(mode="json")
    return PolicyDocument.model_validate(document | {"rules": [*document["rules"], own]})


@pytest.mark.parametrize("tools", ["*", "payments.*"])
def test_a_companys_own_policy_is_the_one_that_decides(tools: str) -> None:
    result = judged({}, policy=with_own_rule(DEFAULT_POLICY, tools))
    assert verdicts(result)[LAST] == (REFUSED, ("rule:no-sundays",), ())
    said = report(result)
    assert said["stages"][LAST]["why"][0]["text"] == "Your rule no-sundays"
    assert "Your rule no-sundays" in files.as_html(said)


def test_rules_for_another_tool_that_is_called_the_same_do_not_count() -> None:
    """A company has a payments.refund of its own, from before. What its rules ask of that one, the records
    of these refunds do not have. It could not call a second tool like that either."""
    policy = with_own_rule(DEFAULT_POLICY, "payments.refund", "payments.refund_2")
    result = judged({}, policy=policy)
    assert verdicts(result)[LAST] == (RUNS, (), ())
    assert report(result)["tool"] == "payments.refund_3"
    assert report(judged({}))["tool"] == "payments.refund"


def test_a_company_that_has_the_workflow_gets_it_tried_with_its_rules_and_other_limits() -> None:
    settings = RefundSettings(tool="shop.refund", currency="usd", person_above=1_000)
    there = DEFAULT_POLICY.model_dump(mode="json")
    sources = parse_sources(
        {
            "payment": {
                "provider": "stripe",
                "id": "payment_id",
                "objects": "charge",
                "mode": "test",
                "secret": "x",
            }
        },
        None,
    )
    there = PolicyDocument.model_validate(REFUNDS.in_policy(there, settings, sources))
    large = {"amount": "500.01", "payment.captured_amount": "900", "authorization.approved_amount": "900"}
    result = judged({}, large | {"payment.id": "p-2"}, policy=there)
    assert report(result)["tool"] == "shop.refund"
    assert verdicts(result, 0)[LAST] == (RUNS, (), ())  # 42.00: above the policy's limit, not above this one
    assert verdicts(result, 1)[LAST] == (PERSON, ("limit",), ())
    assert verdicts(judged({}, policy=with_own_rule(there, "shop.refund")))[LAST][1] == ("rule:no-sundays",)


def test_the_verdicts_do_not_depend_on_the_order_of_the_file() -> None:
    dice = random.Random(7)
    rows = list(enumerate(made_up.rows(120), start=2))
    how = offline.Map.model_validate(made_up.MAP)

    def cells(row: dict[str, str]) -> dict[str, str]:
        return {name: row[title] for name, title in how.columns.items()}

    before = evaluate(how.study, [(n, cells(row)) for n, row in rows], DEFAULT_POLICY)
    dice.shuffle(rows)
    after = evaluate(how.study, [(n, cells(row)) for n, row in rows], DEFAULT_POLICY)
    assert digest(after) == digest(before)


# -------------------------------------------------------------------------------- reading an export
@pytest.mark.parametrize(
    ("written", "how", "cents"),
    [
        ("49.50", {}, 4950),
        ("1,234.50", {}, 123_450),
        ("1.234,50", {"decimal_mark": ","}, 123_450),
        ("1 234,5", {"decimal_mark": ","}, 123_450),
        ("1\N{NO-BREAK SPACE}234,50", {"decimal_mark": ","}, 123_450),
        ("1'234.50", {}, 123_450),
        ("1\N{RIGHT SINGLE QUOTATION MARK}234.50", {}, 123_450),
        ("1\N{NARROW NO-BREAK SPACE}234,50", {"decimal_mark": ","}, 123_450),
        ("4950", {"decimals": 0}, 4950),
        ("-49.50", {}, 4950),  # books have a refund as a negative amount
        (49.5, {}, 4950),
        (-50, {}, 5000),
        ("49.505", {}, None),
        ("1,23", {}, None),  # a decimal mark of others: 1.23, or 123?
        ("1.234", {"decimal_mark": ","}, 123_400),
        ("0", {}, None),
        ("--5", {}, None),
        ("$49.50", {}, None),
        ("=1+1", {}, None),
        ("1e3", {}, None),
        (True, {}, None),
        ("nan", {}, None),
        ("", {}, None),
    ],
)
def test_amounts(written: Any, how: dict[str, Any], cents: int | None) -> None:
    cells = {"at": 1_772_359_200, "amount": written, "outcome": "made"}
    if cents is None:
        with pytest.raises(UnreadError, match="amount: "):
            read(2, cells, Writing(**how))
    else:
        assert read(2, cells, Writing(**how)).amount == cents


@pytest.mark.parametrize(
    ("written", "how", "seconds"),
    [
        ("2026-03-01T10:00:00Z", {}, 1_772_359_200),
        ("2026-03-01 10:00", {}, 1_772_359_200),
        ("2026-03-01T10:00:00", {"utc_offset": "+01:00"}, 1_772_355_600),
        ("2026-03-01T10:00:00+02:00", {"utc_offset": "+01:00"}, 1_772_352_000),
        ("1772359200", {}, 1_772_359_200),
        (1_772_359_200, {}, 1_772_359_200),
        ("01.03.2026 10:00", {"dates": "day_first"}, 1_772_359_200),
        ("3/1/2026, 10:00:00 AM", {"dates": "month_first"}, 1_772_359_200),
        ("3/1/2026 12:00 AM", {"dates": "month_first"}, 1_772_323_200),
        ("2026-03-01", {}, 1_772_409_599),  # the last second of the day
        ("3/1/2026", {"dates": "month_first"}, 1_772_409_599),
        ("3/1/2026", {}, None),  # the first of March, or the third of January?
        ("31.02.2026", {"dates": "day_first"}, None),
        ("13/1/2026", {"dates": "month_first"}, None),
        ("3/1/2026 13:00 PM", {"dates": "month_first"}, None),
        ("yesterday", {}, None),
        ("", {}, None),
    ],
)
def test_times(written: Any, how: dict[str, Any], seconds: int | None) -> None:
    cells = {"at": written, "amount": "1.00", "outcome": "made"}
    if seconds is None:
        with pytest.raises(UnreadError, match="at: "):
            read(2, cells, Writing(**how))
    else:
        assert read(2, cells, Writing(**how)).at == seconds


def test_a_day_without_a_time_is_never_too_early_for_a_refund_of_the_same_day() -> None:
    same = {"at": "2026-03-01", "authorization.approved_at": "2026-03-01"}
    assert verdicts(judged(same))[LAST][0] == RUNS
    until = {"at": "2026-03-01", "authorization.valid_until": "2026-03-01"}
    assert verdicts(judged(until))[LAST][0] == RUNS


def test_a_companys_own_words() -> None:
    own = {"outcome": {"made": ["Refunded "], "refused": ["No"]}, "by_a_person": {"no": ["Yes"]}}
    how = Writing(words=own)
    assert read(2, ORDER | {"outcome": "refunded"}, how).outcome == "made"
    assert read(2, ORDER | {"outcome": "MADE"}, how).outcome == "made"  # ours count as well
    assert read(2, ORDER | {"by_a_person": "yes"}, how).by_a_person is False  # unless they mean another thing
    assert read(2, ORDER | {"by_a_person": True}, Writing()).by_a_person is True
    with pytest.raises(UnreadError, match="outcome: none of the words"):
        read(2, ORDER | {"outcome": "perhaps"}, how)


@pytest.mark.parametrize(
    "wrong",
    [
        {"words": {"outcome": {"made": ["done"], "refused": ["Done"]}}},  # one word, two meanings
        {"words": {"outcome": {"paid": ["x"]}}},
        {"words": {"amount": {"made": ["x"]}}},
        {"words": {"nothing": {"made": ["x"]}}},
        {"for_all": {"payment.customer": "ada"}},
        {"for_all": {"at": "2026-01-01"}},
        {"for_all": {"outcome": "perhaps"}},
        {"for_all": {"nothing": "x"}},
        {"utc_offset": "CET"},
        {"decimals": 4},
        {"columns": {}},
    ],
    ids=str,
)
def test_what_makes_no_sense_is_refused_before_anything_is_read(wrong: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Writing.model_validate(wrong)


def test_what_holds_for_every_line_is_said_in_the_report() -> None:
    stated = Writing(for_all={"customer.status": "active"})
    blocked = {"customer.status": "blocked", "payment.id": "p-2"}
    result = judged({"customer.status": None}, blocked, writing=stated)
    assert [verdicts(result, n)[LAST][0] for n in (0, 1)] == [RUNS, PERSON]  # a line's own word counts first
    found = report(result)
    assert found["input"]["for_all"] == {"customer.status": "active"}
    assert "customer.status = active" in files.as_html(found)


# ----------------------------------------------------------------------------------- what comes out
SECRET = "Zoë Example-Person"


def test_no_name_comes_out() -> None:
    names = [column.name for column in COLUMNS if column.names is not None]
    assert len(names) == 6
    named = dict.fromkeys(names, SECRET)
    result = judged(named, named | {"ticket.customer": f"{SECRET} II"}, named | {"at": SECRET})
    found, lines = report(result), line_views(result)
    out = [json.dumps(found, ensure_ascii=False), json.dumps(lines, ensure_ascii=False)]
    out += [files.as_html(found), files.as_csv(found, lines), files.as_json(found, lines)]
    assert found["input"]["left_out"] == 1
    assert not [text for text in out if "Example" in text or "Zo" in text]


def test_a_value_that_cannot_be_read_is_not_repeated() -> None:
    for column in COLUMNS:
        with pytest.raises(UnreadError) as caught:
            read(2, ORDER | {column.name: [SECRET] if column.names else SECRET}, Writing())
        assert SECRET[:3] not in str(caught.value)


def test_names_are_compared_and_nothing_else() -> None:
    long = "x" * 1_000
    same = {"payment.customer": f"Ada@{long}.example", "ticket.customer": f" ada@{long}.EXAMPLE "}
    assert verdicts(judged(same))[LAST][0] == RUNS
    assert verdicts(judged({"payment.customer": "Ada", "ticket.customer": "ada"}))[LAST][0] == REFUSED


def test_a_column_that_nobody_needs_is_refused() -> None:
    with pytest.raises(UnreadError, match=r"customer\.email"):
        read(2, ORDER | {"customer.email": "ada@people.example"}, Writing())


def test_the_digests_are_the_same_for_replaced_names_and_change_with_the_file() -> None:
    numbers = {"payment.id": "1", "payment.customer": "2", "ticket.customer": "2"}
    a, b = judged({}), judged(numbers)
    assert (input_digest(a), digest(a)) == (input_digest(b), digest(b))
    other = judged({"ticket.customer": "bob"})
    assert input_digest(other) != input_digest(a)
    assert digest(other) != digest(a)


def test_the_counts_add_up() -> None:
    result = judged(
        {}, {"outcome": "refused", "payment.id": "2"}, {"payment.id": "3", "ticket.customer": "bob"},
        {"payment.id": "4", "customer.status": None}, {"payment.id": "5", "payment.currency": "eur"},
        {"payment.id": "6", "at": "never"}, {"payment.id": "7", "by_a_person": None, "outcome": "open"},
    )  # fmt: skip
    found = report(result)
    assert (found["input"]["lines"], found["input"]["read"], found["input"]["left_out"]) == (7, 6, 1)
    assert found["input"]["problems"] == [
        {"line": 7, "column": "at", "why": "no time as your export is said to write them"}
    ]
    for stage in found["stages"]:
        assert sum(v["lines"] for v in stage["verdicts"].values()) == 6
        assert {v: sum(c[v] for c in stage["compared"].values()) for v in VERDICTS} == {
            v: stage["verdicts"][v]["lines"] for v in VERDICTS
        }
    last = found["stages"][LAST]
    assert {v: last["verdicts"][v]["lines"] for v in VERDICTS} == {
        "runs": 3,
        "person": 1,
        "refused": 1,
        "unsaid": 1,
    }
    assert last["verdicts"]["person"]["amounts"] == {"eur": 4_200}  # never added up with the others
    look = found["to_look_at"]
    assert [one["line"] for one in look["refused_though_made"]["listed"]] == [4]
    assert look["refused_though_made"]["listed"][0]["why"] == ["ticket.customer"]
    assert [one["line"] for one in look["runs_though_refused"]["listed"]] == [3]
    assert found["at_the_time"]["not_stated"]["lines"] == 1


def test_time_and_money_are_only_counted_with_the_companys_own_numbers() -> None:
    changes = (
        {},
        {"payment.id": "2", "payment.disputed": "yes"},
        {"payment.id": "3", "customer.status": None},
    )
    counted = report(judged(*changes))["reviews"]
    assert counted["at_the_time"] == {"looks": 3, "minutes": None, "cost": None}
    assert (counted["minutes_each"], counted["minutes_from"]) == (None, None)
    last = counted["stages"][LAST]
    assert (last["least"]["looks"], last["most"]["looks"]) == (1, 2)  # a range: one line does not say enough
    given = report(judged(*changes, reviews=Reviews(minutes=3, cost_per_hour=30)))["reviews"]
    assert given["at_the_time"] == {"looks": 3, "minutes": 9.0, "cost": 4.5}
    assert given["stages"][LAST]["most"] == {"looks": 2, "minutes": 6.0, "cost": 3.0}
    timed = [change | {"minutes": minutes} for change, minutes in zip(changes, ("2", "4", None), strict=True)]
    own = report(judged(*timed))["reviews"]
    assert (own["minutes_each"], own["minutes_from"]) == (3.0, "your export")
    assert own["at_the_time"]["minutes"] == 9.0


def test_two_people_for_a_refund_above_the_limit_count_as_two_looks() -> None:
    large = {"amount": "600", "payment.captured_amount": "900", "authorization.approved_amount": "600"}
    found = report(judged(large, limits={"people_needed": 2}))["reviews"]["stages"][LAST]
    assert (found["least"]["looks"], found["most"]["looks"]) == (2, 2)


def test_the_page_runs_nothing_and_loads_nothing() -> None:
    result = evaluate(
        study().model_copy(update={"name": '<script>alert(1)</script> & "co"'}),
        [(2, ORDER), (3, ORDER | {"payment.disputed": "yes"}), (4, ORDER | {"at": "?"})],
        DEFAULT_POLICY,
    )
    page = files.as_html(report(result), made_at="<b>", version="<i>")
    assert "&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;co&quot;" in page
    assert not re.search(r"<script|<b>|<i>|\son\w+=|https?:|javascript:|url\(|@import", page)
    assert "default-src 'none'" in page


def test_no_cell_of_the_table_can_be_a_formula() -> None:
    result = judged({}, {"payment.id": "=1+1", "ticket.customer": "@SUM(A1)"}, {"payment.disputed": None})
    found = report(result)
    rows = list(csv.reader(io.StringIO(files.as_csv(found, line_views(result)))))
    assert [row[0] for row in rows] == ["line", "2", "3", "4"]
    assert rows[1][:6] == ["2", "2026-03-01", "42.00", "usd", "made", "yes"]
    assert not [cell for row in rows for cell in row if cell[:1] in tuple("=+-@\t\r")]


# --------------------------------------------------------------------------------------- it reaches nothing
def test_the_evaluation_has_nothing_to_reach_another_system_with() -> None:
    """No connector, credential, session or client is imported by any part of it."""
    package = Path(honeybee.shadow.__file__).parent
    words = ("httpx", "socket", "connector", "secret", "credential", "session", "services", "lookups", "asyncio",
             "subprocess", "honeybee.db", "honeybee.config", "logging")  # fmt: skip
    for path in package.glob("*.py"):
        tree = ast.parse(path.read_text())
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | {
            f"{n.module}.{a.name}" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names
        }
        assert not [name for name in imported if any(word in name.lower() for word in words)], path.name
        assert not [n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef | ast.Await)], path.name


def test_the_records_of_a_stage_are_at_addresses_where_nobody_is() -> None:
    for stage in judged({}).stages:
        records = stage.bench.tool.facts["records"]
        assert {re.search(r"://([^/]+)/", r["url"])[1].rpartition(".")[2] for r in records.values()} == {  # type: ignore[index]
            "invalid"
        }
        assert not [r for r in records.values() if "secret" in json.dumps(r)]


def _offline(*args: str, code: str | None = None) -> subprocess.CompletedProcess[str]:
    """In a process of its own, with none of our settings."""
    command = ["-c", code] if code is not None else ["-m", "honeybee.cli", "shadow", *args]
    env = {name: value for name, value in os.environ.items() if not name.startswith("HONEYBEE_")}
    return subprocess.run(  # noqa: S603 - our own interpreter
        [sys.executable, *command], capture_output=True, text=True, timeout=60, check=False, env=env
    )


def test_the_offline_command_needs_a_file_and_nothing_else(tmp_path: Path) -> None:
    assert _offline("--example", str(tmp_path / "in")).returncode == 0
    export, how, out = tmp_path / "in" / "refunds.csv", tmp_path / "in" / "map.json", tmp_path / "out"
    r = _offline(str(export), "--map", str(how), "--out", str(out))
    assert r.returncode == 0, r.stderr
    found = json.loads((out / "report.json").read_text())
    assert found["report"]["input"]["lines"] == len(made_up.rows())
    assert f"verdicts {found['report']['results_sha256']}" in r.stdout
    assert (out / "report.html").read_text().startswith("<!DOCTYPE html>")
    assert len((out / "lines.csv").read_text().splitlines()) == found["report"]["input"]["read"] + 1
    assert {stat.S_IMODE(path.stat().st_mode) for path in (export, how, *out.iterdir())} == {0o600}
    # Every file of the company's that it had read is as it was, and a report is never written over.
    assert export.read_bytes().decode() == made_up.as_csv()
    r = _offline(str(export), "--map", str(how), "--out", str(out))
    assert (r.returncode, "nothing is overwritten" in r.stderr) == (1, True)


ATTEMPTS = (
    "import socket; socket.create_connection(('127.0.0.1', 1))",
    "import socket; socket.getaddrinfo('example.invalid', 443)",
    "import socket; socket.socket(socket.AF_UNIX)",
    "import urllib.request; urllib.request.urlopen('http://127.0.0.1:1')",
    "import subprocess; subprocess.run(['true'])",
    "import os; os.system('true')",
    "import os; os.posix_spawn('/bin/true', ['true'], {})",
    "import os; os.fork()",
    "import os; os.execv('/bin/true', ['true'])",
)
TRY_ALL = """
for attempt in ATTEMPTS:
    try:
        exec(attempt)
    except Exception as exc:
        print(type(exc).__name__, exc)
    else:
        print("done")
"""


def test_the_offline_command_can_open_no_connection_and_start_no_program() -> None:
    code = (
        f"from honeybee.shadow import offline\noffline.nothing_leaves()\nATTEMPTS = {ATTEMPTS!r}\n{TRY_ALL}"
    )
    said = _offline(code=code).stdout.splitlines()
    assert len(said) == len(ATTEMPTS), said
    for attempt, answer in zip(ATTEMPTS, said, strict=True):
        assert "the shadow evaluation does not do that" in answer, attempt
    # Without it, each of them would have been tried.
    freely = _offline(code=f"ATTEMPTS = {ATTEMPTS[:-2]!r}\n{TRY_ALL}").stdout
    assert (len(freely.splitlines()), "does not do that" in freely) == (len(ATTEMPTS) - 2, False)


def test_what_is_wrong_with_a_file_is_said_by_the_offline_command(tmp_path: Path) -> None:
    how, export = tmp_path / "map.json", tmp_path / "refunds.csv"
    settled = {"study": study().model_dump(mode="json"), "columns": {"at": "When", "amount": "How much",
               "outcome": "What"}}  # fmt: skip

    def run(text: str | bytes, given: dict[str, Any]) -> str:
        export.write_bytes(text if isinstance(text, bytes) else text.encode())
        how.write_text(json.dumps(given))
        r = _offline(str(export), "--map", str(how), "--out", str(tmp_path / "out"))
        return "" if r.returncode == 0 else r.stderr.strip()

    assert "'What', for outcome, is nowhere" in run("When;How much\n", settled)
    assert "'When', for at, is twice" in run("When,When,How much,What\n", settled)
    assert "no line of" in run("When,How much,What\nsoon,1,made\n", settled)
    assert "customer.email: not known here" in run("", settled | {"columns": {"customer.email": "Mail"}})
    assert "currency" in run("", settled | {"study": {"name": "x", "limits": {"person_above": 1}}})
    # Another delimiter, a byte order mark, quotes, an empty line, and what Windows makes of an umlaut.
    windows = 'When;"How; much";What;Wer\r\n2026-01-01;1.00;made;Jörg\r\n\r\n2026-01-02;2.00;made;x\r\n'
    given = settled | {"columns": settled["columns"] | {"amount": "How; much"}}  # type: ignore[operator]
    assert run(windows.encode("cp1252"), given) == ""
    lines = json.loads((tmp_path / "out" / "report.json").read_text())["lines"]
    assert [(one["line"], one["amount"]) for one in lines] == [(2, 100), (4, 200)]


GUIDE = Path(__file__).parents[3] / "docs" / "shadow-mode.md"


def _table(heading: str) -> list[list[str]]:
    """The first table after a line of the guide."""
    rest = GUIDE.read_text().split(heading, 1)[1].splitlines()
    start = next(n for n, line in enumerate(rest) if line.startswith("|---"))
    rows = itertools.takewhile(lambda line: line.startswith("|"), rest[start + 1 :])
    return [[cell.strip() for cell in row.strip("|").split("|")] for row in rows]


def test_the_made_up_refunds_come_to_what_the_guide_says() -> None:
    """The tests of the console use the same ones, with the same digest."""
    assert made_up.as_csv() == made_up.as_csv()
    how = offline.Map.model_validate(made_up.MAP)
    result = evaluate(how.study, offline.rows_of(made_up.as_csv(), how.columns), DEFAULT_POLICY)
    said = report(result)
    assert (said["input"]["lines"], said["input"]["read"]) == (240, 235)
    assert "For the 240 made-up refunds, of which 235 can be read:" in GUIDE.read_text()
    order = (RUNS, PERSON, REFUSED, UNSAID)
    assert _table("For the 240 made-up refunds") == [
        [stage["title"], *(str(stage["verdicts"][verdict]["lines"]) for verdict in order)]
        for stage in said["stages"]
    ]
    assert [row[1] for row in _table("For the made-up refunds and the policy that comes with Honeybee")] == [
        f"`{said['input']['sha256']}`",
        f"`{said['results_sha256']}`",
    ]


def test_the_guide_lists_what_an_export_can_say() -> None:
    assert [(row[0], row[1].replace("`", ""), row[2]) for row in _table("## What an export can say")] == [
        (
            f"`{column.name}`",
            column.about + (". Needed" if column.required else ""),
            ", ".join(f"`{word}`" for word in column.words),
        )
        for column in COLUMNS
    ]


def test_the_settings_in_the_guide_can_be_used() -> None:
    block = GUIDE.read_text().split("```json\n", 1)[1].split("```", 1)[0]
    assert offline.Map.model_validate_json(block).study.limits.person_above == 50_000
