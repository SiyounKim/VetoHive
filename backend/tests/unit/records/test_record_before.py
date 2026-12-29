"""Records of today, taken back to the moment of a past case (ADR-0019, SR-58).

The stand-ins play a random history, and each record is read at every step. Whatever the last answer says
about an earlier step must be what was on record at that step. It may know less, never something else.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from honeybee.records import FOUND, ConfiguredSource, Kind, Record, combine, parse_sources, record_before
from honeybee_demo.providers import BOT, CUSTOMER, IntercomLike, StripeLike
from tests.integration.refund_desk import APPROVER, CLERK, COMPLETE, NOTED, PAYMENT, TICKET

START = 1_790_000_000
# With what staff note on tickets, which older set-ups read. What finance says of a refund is in
# ``test_authority.py``.
SOURCES = parse_sources(COMPLETE | {"ticket": TICKET | NOTED}, frozenset())
CRM = {"provider": "json", "id": "payment_id", "url": "https://pay.internal/{id}", "refunds": {"path": "refunds"},
       "fields": {"id": "id", "status": "state", "captured_amount": "paid", "refunded_amount": "back",
                  "currency": "currency", "created_at": "made"},
       "values": {"status": {"paid": ["ok"]}}}  # fmt: skip


class Desk:
    """One payment and one ticket, and everything that people do to them."""

    def __init__(self) -> None:
        self.now = START
        self.stripe, self.intercom = StripeLike(lambda: self.now), IntercomLike(lambda: self.now)
        self.payment = self.stripe.pay("cus_ada", 10_000)
        self.now += 60
        self.ticket = self.intercom.file("cus_ada", {"Request type": "Refund", "Payment ID": self.payment})
        self.names = {Kind.PAYMENT: self.payment, Kind.TICKET: self.ticket}

    def shown(self) -> dict[Kind, dict[str, Any]]:
        """The answers that the providers' APIs give now."""
        expand = ["latest_charge", "latest_charge.refunds"]
        return copy.deepcopy(
            {
                Kind.PAYMENT: self.stripe._read("payment_intents", self.payment, expand).body,
                Kind.TICKET: self.intercom._shown(self.ticket),
            }
        )

    def before(self, answers: dict[Kind, dict[str, Any]], at: int) -> dict[Kind, Record]:
        return {k: record_before(SOURCES[k], self.names[k], answers[k], at) for k in self.names}

    def happen(self, what: str, by: str, value: str) -> None:
        if what == "refund":
            left = 10_000 - self.stripe.refunded(self.payment)
            if left:
                self.stripe.refund(self.payment, min(left, int(value) * 100))
        elif what == "dispute":
            self.stripe.charge_of(self.payment)["disputed"] = True
        elif what == "move":
            states = ["submitted", "in_progress", "waiting_on_customer", "resolved"]
            self.intercom.move(self.ticket, states[int(value) % 4], by=by)
        elif what == "comment":
            self.intercom.comment(self.ticket, "Synthetic", by=by)
        else:
            shown = {"Refund approval": ["Approved", "Rejected", ""], "Refund amount": ["10", "50", "100"],
                     "Request type": ["Refund", "Question"], "Payment ID": [self.payment, "pi_other"],
                     "Not before": ["2026-09-22T00:00:00+00:00", ""]}[what]  # fmt: skip
            self.intercom.set(self.ticket, what, shown[int(value) % len(shown)], by=by)


WHAT = ["refund", "dispute", "move", "comment", "Refund approval", "Refund approval", "Refund amount",
        "Request type", "Payment ID", "Not before"]  # fmt: skip
EVENTS = st.lists(
    st.tuples(
        st.integers(0, 90_000),  # seconds since the last one; two can fall on the same second
        st.sampled_from(WHAT),
        st.sampled_from([APPROVER, APPROVER, CLERK, CUSTOMER, BOT]),
        st.sampled_from(["1", "2", "3", "10", "50"]),
    ),
    max_size=14,
)


@settings(max_examples=300, deadline=None)
@given(EVENTS)
def test_what_is_said_about_an_earlier_moment_is_what_was_on_record(
    events: list[tuple[int, str, str, str]],
) -> None:
    desk = Desk()
    seen: list[tuple[int, dict[Kind, dict[str, Any]]]] = []
    for seconds, what, by, value in events:
        desk.now += seconds
        if not seen or desk.now > seen[-1][0]:  # what happened in one second is after its beginning
            seen.append((desk.now, desk.shown()))
        desk.happen(what, by, value)
    desk.now += 1
    seen.append((desk.now, desk.shown()))
    last = seen[-1][1]
    for at, answers in seen:
        then, back = combine(desk.before(answers, at)), combine(desk.before(last, at))
        for kind, values in back.items():
            wrong = {name: value for name, value in values.items() if then[kind].get(name) != value}
            assert not wrong, f"{kind} at {at}: {wrong}, but it was {then[kind]}"


def test_nothing_is_lost_that_the_history_tells() -> None:
    """The property above would also hold for a record without any field."""
    desk = Desk()
    desk.now += 3_600
    asked = desk.now
    desk.intercom.set(desk.ticket, "Refund amount", "50", by=APPROVER)
    desk.intercom.set(desk.ticket, "Refund approval", "Approved", by=APPROVER)
    desk.now += 3_600
    approved = desk.now
    desk.stripe.refund(desk.payment, 5_000)
    desk.intercom.move(desk.ticket, "resolved", by=CLERK)
    desk.now += 86_400
    last = desk.shown()

    now = combine(desk.before(last, desk.now))
    assert (now["payment"]["refunded_amount"], now["ticket"]["open_amount"], now["ticket"]["status"]) == (
        5_000,
        0,
        "closed",
    )
    then = combine(desk.before(last, approved))
    assert (then["payment"]["refunded_amount"], then["payment"]["remaining_amount"]) == (0, 10_000)
    assert (then["ticket"]["approval"], then["ticket"]["open_amount"], then["ticket"]["status"]) == (
        "approved",
        5_000,
        "open",
    )
    first = combine(desk.before(last, asked))
    assert "approval" not in first["ticket"] and first["ticket"]["request"] == "refund"
    assert combine(desk.before(last, START))["payment"] == {FOUND: False}


def test_a_dispute_of_today_says_nothing_about_then() -> None:
    desk = Desk()
    desk.happen("dispute", CLERK, "1")
    record = desk.before(desk.shown(), desk.now + 60)[Kind.PAYMENT]
    assert "disputed" not in record.values and any("disputed" in note for note in record.notes)
    calm = Desk()
    assert calm.before(calm.shown(), calm.now + 60)[Kind.PAYMENT].values["disputed"] is False


def test_a_history_that_is_not_complete_proves_no_approval() -> None:
    desk = Desk()
    desk.happen("Refund amount", APPROVER, "1")
    desk.happen("Refund approval", APPROVER, "3")
    desk.now += 60
    whole = desk.shown()
    assert desk.before(whole, desk.now)[Kind.TICKET].values["approval"] == "approved"
    cut = copy.deepcopy(whole)
    cut[Kind.TICKET]["ticket_parts"]["total_count"] += 1
    assert "approval" not in desk.before(cut, desk.now)[Kind.TICKET].values


def configured(kind: Kind, source: dict[str, Any]) -> ConfiguredSource:
    return parse_sources({kind.value: source}, frozenset())[kind]


def test_records_of_a_companys_own_system_are_taken_back_as_far_as_they_say_when() -> None:
    answer = {"id": "p-1", "state": "ok", "paid": 90, "back": 60, "currency": "usd", "made": START,
              "refunds": [{"amount": 20, "created_at": START + 100, "status": "ok"},
                          {"amount": 40, "created_at": START + 500, "status": "ok"}]}  # fmt: skip
    source = configured(Kind.PAYMENT, CRM)
    record = record_before(source, "p-1", answer, START + 500)
    assert (record.values["refunded_amount"], record.values["remaining_amount"]) == (20, 70)
    assert record.refunds is not None and [r.amount for r in record.refunds] == [20]

    # Without a list of refunds, their sum is the one of today, and a note says so.
    silent = configured(Kind.PAYMENT, {k: v for k, v in CRM.items() if k != "refunds"})
    record = record_before(silent, "p-1", answer, START + 500)
    assert record.values["refunded_amount"] == 60 and any("not listed" in note for note in record.notes)

    # A copy that is older than the case is taken as it is.
    dated = configured(Kind.PAYMENT, CRM | {"as_of": "exported"})
    record = record_before(dated, "p-1", answer | {"exported": START + 400}, START + 500)
    assert record.values["refunded_amount"] == 60 and record.notes == ()

    approvals = {"provider": "json", "id": "t", "url": "https://desk.internal/{id}",
                 "fields": {"id": "id", "approval": "decision", "approved_at": "when", "approved_amount": "sum"},
                 "values": {"approval": {"approved": ["yes"]}}}  # fmt: skip
    ticket = {"id": "t-1", "decision": "yes", "when": START + 500, "sum": 40}
    assert record_before(configured(Kind.TICKET, approvals), "t-1", ticket, START + 501).values["approval"]
    late = record_before(configured(Kind.TICKET, approvals), "t-1", ticket, START + 500)
    assert late.values == {FOUND: True, "id": "t-1"} and any("later" in note for note in late.notes)


@pytest.mark.parametrize(("payload", "name"), [(None, "pi_1"), ({"id": "x"}, "no such name")])
def test_no_record_is_an_answer_too(payload: dict[str, Any] | None, name: str) -> None:
    assert record_before(SOURCES[Kind.PAYMENT], name, payload, START).values == {FOUND: False}


def test_the_sources_of_these_tests_are_those_of_the_desk() -> None:
    assert {k.value: s.source.provider for k, s in SOURCES.items()} == {
        "payment": PAYMENT["provider"], "ticket": TICKET["provider"], "authorization": "authority"}  # fmt: skip
    assert "approval" in NOTED
