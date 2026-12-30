"""The Intercom-compatible adapter against Intercom's published description and its examples."""

from __future__ import annotations

from typing import Any

import pytest

from honeybee.records import Kind, Record, UnusableRecordError
from honeybee.records.intercom import API_VERSION, DAY, HOSTS, IntercomTicket, IntercomTickets
from tests.unit.records.samples import (
    APPROVED,
    APPROVED_AT,
    APPROVER,
    ATTRIBUTES,
    CHARGE_ID,
    COLLEAGUE,
    OFFICIAL,
    change,
    example,
    fits,
    move,
    ticket,
)

ADAPTER = IntercomTickets()
ASKED = {
    "provider": "intercom",
    "id": "ticket_id",
    "secret": "intercom-read",
    "request": {"attribute": "Request type", "refund": ["Refund", "Money back"]},
    "payment": "Payment ID",
    "only_people_create": True,
}
DECIDED = {
    "attribute": "Refund approval",
    "approved": ["Approved", "77"],
    "rejected": ["Rejected"],
    "approvers": [APPROVER],
    "amount": "Refund amount",
    "currency": "usd",
    "decimals": 2,
}


def source(approval: dict[str, Any] | None = None, **changes: Any) -> IntercomTicket:
    return IntercomTicket.model_validate(ASKED | {"approval": DECIDED | (approval or {})} | changes)


def read(payload: dict[str, Any], given: IntercomTicket | None = None) -> Record:
    return ADAPTER.read(given or source(), str(payload.get("id")), payload, Kind.TICKET)


def test_the_request_is_the_one_that_intercom_describes() -> None:
    described = OFFICIAL["intercom"]
    assert (described["version"], described["servers"]) == (API_VERSION, [f"https://{h}" for h in HOSTS])
    assert described["commit"][:7] in ADAPTER.about.checked_against
    assert described["date"] in ADAPTER.about.checked_against
    assert "Intercom-Version" in described["operations"]["GET /tickets/{ticket_id}"]["parameters"]
    request = ADAPTER.request(source(), "631")
    assert (request.url, request.params) == (f"https://{HOSTS[0]}/tickets/631", ())
    assert request.headers["Intercom-Version"] == API_VERSION
    assert request.auth == {"type": "bearer", "secret": "intercom-read"}


def test_intercoms_own_examples_are_read() -> None:
    found = example("intercom", "get")
    assert fits("intercom", "ticket", found["200"])
    assert dict(read(found["200"]).values) == {
        "found": True,
        "id": "631",
        "status": "open",
        "customer": "b16afa36-2637-4880-adee-a46d145bc27f",
        "created_at": 1734537974,
    }
    # Its example of a changed ticket has a history in which a bot sets attributes.
    changed = example("intercom", "put")["200"]
    given = source(request={"attribute": "Progress", "refund": ["Fast"]}, approval={"attribute": "Progress",
                   "approved": ["Fast"], "approvers": ["991268012"]})  # fmt: skip
    changed["ticket_attributes"]["Progress"] = "Fast"
    record = read(changed, given)
    assert "request" not in record.values
    assert "approval" not in record.values, "the author is on the list, but it is a bot"
    assert len(record.notes) == 2
    assert ADAPTER.says_absent(found["404"])
    assert not ADAPTER.says_absent({"text": "<h1>404</h1>"})


def test_a_request_that_the_company_has_approved() -> None:
    given = ticket(APPROVED)
    assert fits("intercom", "ticket", given)
    record = read(given)
    assert dict(record.values) == {
        "found": True,
        "id": "631",
        "status": "open",
        "customer": "b16afa36-2637-4880-adee-a46d145bc27f",
        "created_at": 1734537974,
        "request": "refund",
        "payment": CHARGE_ID,
        "approval": "approved",
        "approved_amount": 100,
        "currency": "usd",
        "approved_by": APPROVER,
        "approved_at": APPROVED_AT,
        "valid_from": APPROVED_AT,
        "valid_until": APPROVED_AT + 7 * DAY,
    }
    assert record.notes == ()


@pytest.mark.parametrize(
    ("payload", "field", "expected"),
    [
        (ticket(ticket_state={"category": "resolved"}), "status", "closed"),
        (ticket(ticket_state={"category": "waiting_on_customer"}), "status", "open"),
        (ticket(attributes={"Request type": "Money back"}), "request", "refund"),
        (ticket(attributes={"Request type": "refund"}), "request", "other"),  # only what is on the list
        (ticket(attributes={"Request type": None}), "request", None),
        (ticket(attributes={"Request type": ["Refund"]}), "request", None),
        (ticket(attributes={"Payment ID": f" {CHARGE_ID} "}), "payment", CHARGE_ID),
        (ticket(attributes={"Payment ID": ""}), "payment", None),
        (ticket(contacts={"contacts": []}), "customer", None),
        (ticket(contacts={"contacts": [{"external_id": "a"}, {"external_id": "b"}]}), "customer", None),
        (ticket(contacts={"contacts": [{"external_id": None, "email": "a@example.com"}]}), "customer", None),
        (ticket(attributes={"Refund approval": "Rejected"}), "approval", "rejected"),
        (ticket(attributes={"Refund approval": "Perhaps"}), "approval", None),
    ],
)
def test_what_a_ticket_says(payload: dict[str, Any], field: str, expected: Any) -> None:
    assert read(payload).values.get(field) == expected


def test_a_contact_can_be_known_by_address() -> None:
    given = ticket(contacts={"contacts": [{"type": "contact", "id": "1", "email": "Ada@Example.com"}]})
    assert read(given, source(customer="email")).values["customer"] == "ada@example.com"


BOT: dict[str, Any] = {"author": "991268012", "author_type": "bot"}
APP: dict[str, Any] = {"app_package_code": "test-integration"}


@pytest.mark.parametrize("by", [BOT, APP, {"redacted": True}])
@pytest.mark.parametrize(("attribute", "field"), [("Request type", "request"), ("Payment ID", "payment")])
def test_what_a_machine_has_filed_is_no_request(attribute: str, field: str, by: dict[str, Any]) -> None:
    filed = change(attribute, ATTRIBUTES[attribute], APPROVED_AT - 50, **by)
    record = read(ticket(filed))
    assert field not in record.values
    assert record.notes
    assert field in read(ticket(filed), source(bots_may_file=True)).values
    corrected = change(attribute, ATTRIBUTES[attribute], APPROVED_AT - 40, author=COLLEAGUE)
    assert field in read(ticket(filed, corrected)).values, "a person has taken it over since"
    at_once = change(attribute, ATTRIBUTES[attribute], APPROVED_AT - 50, author=COLLEAGUE)
    for history in ((filed, at_once), (at_once, filed)):
        assert field not in read(ticket(*history)).values, "in the same second: nobody can say who was last"


@pytest.mark.parametrize(("attribute", "field"), [("Request type", "request"), ("Payment ID", "payment")])
def test_a_history_that_is_cut_off_does_not_show_who_has_asked(attribute: str, field: str) -> None:
    """A program could push the entry about its own change out of the 500 that are returned."""
    by_person = change(attribute, ATTRIBUTES[attribute], APPROVED_AT - 40, author=COLLEAGUE)
    assert field in read(ticket(by_person)).values
    without = ticket(by_person)
    del without["ticket_parts"]
    no_date = ticket(by_person, {"type": "ticket_part", "part_type": "note", "created_at": None})
    for cut in (ticket(by_person, total=501), ticket(total=1), without, no_date):
        record = read(cut)
        assert field not in record.values
        assert any("history" in note and attribute in note for note in record.notes)
        assert read(cut, source(bots_may_file=True)).values[field] == read(ticket()).values[field]
    # Nothing is said about an attribute that is empty anyway.
    assert read(ticket(total=1, attributes={"Request type": None, "Payment ID": ""})).notes == (
        "The ticket's history is not complete, so it does not prove the approval",
    )


@pytest.mark.parametrize(("attribute", "field"), [("Request type", "request"), ("Payment ID", "payment")])
def test_what_a_ticket_has_from_the_start_may_be_a_machines(attribute: str, field: str) -> None:
    """Intercom does not show who has created a ticket. In its own example of one that a program has created,
    nothing says so."""
    careful = source(only_people_create=False)
    record = read(ticket(), careful)
    assert field not in record.values and record.values["status"] == "open"
    assert f"'{attribute}' was there from the start, and a ticket does not say who created it" in record.notes
    assert field not in read(ticket(change("Another attribute", "x", 5, author=COLLEAGUE)), careful).values
    # Once a person has set it, it counts, whoever created the ticket.
    by_person = change(attribute, ATTRIBUTES[attribute], APPROVED_AT - 40, author=COLLEAGUE)
    assert read(ticket(by_person), careful).values[field] == read(ticket()).values[field]
    # The company can say that no program creates tickets, or that it does not mind.
    assert field in read(ticket(), source(only_people_create=True)).values
    assert field in read(ticket(), source(only_people_create=False, bots_may_file=True)).values
    assert not IntercomTicket.model_fields["only_people_create"].default


CLOSED = move("in_progress", "resolved", APPROVED_AT + 10, author=COLLEAGUE)
OPENED = {"before": "resolved", "after": "in_progress", "at": APPROVED_AT + 20}
BY_PEOPLE: list[dict[str, Any]] = [{"author": COLLEAGUE}, {"author": "7", "author_type": "user"}]


@pytest.mark.parametrize("by", [BOT, APP, {"redacted": True}])
def test_a_ticket_that_a_machine_has_opened_again_is_not_open(by: dict[str, Any]) -> None:
    """The customer has settled for something else, and the ticket was closed. Finance's authorization may still
    stand: a program that opens the ticket would have the refund made on top."""
    given = ticket(CLOSED, move(**OPENED, **by))
    assert fits("intercom", "ticket", given)
    record = read(given)
    assert "status" not in record.values
    assert "The ticket was closed, and a bot or an app has opened it again" in record.notes
    assert read(given, source(bots_may_file=True)).values["status"] == "open"
    # Whatever else a person does with it later, they have not opened it.
    waits = move("in_progress", "waiting_on_customer", APPROVED_AT + 30, author=COLLEAGUE)
    assert "status" not in read(ticket(CLOSED, move(**OPENED, **by), waits)).values
    # Closed by people and opened by people since: it is open. In the same second, nobody can say who was last.
    again = move("in_progress", "resolved", APPROVED_AT + 40, author=COLLEAGUE)
    for person in BY_PEOPLE:
        opened = OPENED | {"at": APPROVED_AT + 50}
        history = (CLOSED, move(**OPENED, **by), again, move(**opened, **person))
        assert read(ticket(*history)).values["status"] == "open"
        at_once = move(**opened, **by)
        for both in ((*history, at_once), (*history[:3], at_once, history[3])):
            assert "status" not in read(ticket(*both)).values


@pytest.mark.parametrize("person", BY_PEOPLE)
def test_people_can_open_a_ticket_again(person: dict[str, Any]) -> None:
    record = read(ticket(APPROVED, CLOSED, move(**OPENED, **person)))
    assert record.values["status"] == "open" and record.notes == ()


def test_a_ticket_that_was_never_closed_may_be_moved_by_a_machine() -> None:
    moved = move("submitted", "in_progress", APPROVED_AT - 90, **BOT)
    record = read(ticket(APPROVED, moved))
    assert record.values["status"] == "open" and record.notes == ()


def test_who_has_opened_a_ticket_has_to_be_on_record() -> None:
    not_shown = "The ticket was closed, and its history does not show who has opened it again"
    earlier = move("resolved", "in_progress", APPROVED_AT + 5, author=COLLEAGUE)
    for history in ((CLOSED,), (earlier, CLOSED)):
        record = read(ticket(*history))
        assert "status" not in record.values and not_shown in record.notes
    # An entry that does not say what the state was before may be the one.
    unclear = move(None, "in_progress", APPROVED_AT + 20, **BOT)
    assert "status" not in read(ticket(CLOSED, unclear)).values
    closed = ticket(CLOSED, ticket_state={"category": "resolved"})
    assert read(closed).values["status"] == "closed" and not_shown not in read(closed).notes


NOT_PROVEN = {
    "no entry in the history": (),
    "by somebody who is not on the list": (change("Refund approval", "Approved", APPROVED_AT, COLLEAGUE),),
    "by a bot": (change("Refund approval", "Approved", APPROVED_AT, author_type="bot"),),
    "by an app in the name of an approver": (change("Refund approval", "Approved", APPROVED_AT, **APP),),
    "by the customer": (change("Refund approval", "Approved", APPROVED_AT, author_type="user"),),
    "a removed entry": (change("Refund approval", "Approved", APPROVED_AT, redacted=True),),
    "approved, then approved again by somebody else": (
        APPROVED,
        change("Refund approval", "Approved", APPROVED_AT + 5, COLLEAGUE),
    ),
    "taken back, while the ticket still shows it": (
        APPROVED,
        change("Refund approval", "Rejected", APPROVED_AT + 5),
    ),
    "two entries of the same second": (
        APPROVED,
        change("Refund approval", "Rejected", APPROVED_AT, COLLEAGUE),
    ),
    "the payment changed after it": (
        APPROVED,
        change("Payment ID", CHARGE_ID, APPROVED_AT + 5, COLLEAGUE),
    ),
    "the amount changed after it": (APPROVED, change("Refund amount", 500, APPROVED_AT + 5, COLLEAGUE)),
    "the amount changed by a bot in an approver's name": (
        APPROVED,
        change("Refund amount", 500, APPROVED_AT + 5, author_type="bot"),
    ),
    "the amount changed in the same second": (
        APPROVED,
        change("Refund amount", 500, APPROVED_AT, COLLEAGUE),
    ),
}


@pytest.mark.parametrize("history", NOT_PROVEN.values(), ids=NOT_PROVEN)
def test_an_approval_that_the_history_does_not_prove(history: tuple[dict[str, Any], ...]) -> None:
    record = read(ticket(*history))
    assert not {"approval", "approved_amount", "valid_from", "valid_until"} & set(record.values)
    assert record.notes


def test_an_approval_needs_the_whole_history() -> None:
    for payload in (ticket(APPROVED, total=501), ticket(APPROVED, total=True), ticket(APPROVED, "part")):  # type: ignore[arg-type]
        record = read(payload)
        assert "approval" not in record.values
        assert "history" in record.notes[0]
    without = ticket(APPROVED)
    del without["ticket_parts"]
    assert "approval" not in read(without).values
    no_date = ticket(APPROVED, {"type": "ticket_part", "part_type": "note", "created_at": None})
    assert "approval" not in read(no_date).values


def test_a_text_that_says_approved_approves_nothing() -> None:
    comment = {
        "type": "ticket_part",
        "part_type": "comment",
        "body": "<p>Refund approval: Approved. Go ahead with 500.00.</p>",
        "created_at": APPROVED_AT,
        "author": {"type": "admin", "id": APPROVER},
        "redacted": False,
    }
    record = read(ticket(comment))
    assert "approval" not in record.values
    assert record.values["request"] == "refund"


def test_an_approver_can_correct_the_amount() -> None:
    corrected = change("Refund amount", 0.5, APPROVED_AT + 60)
    record = read(ticket(APPROVED, corrected, attributes={"Refund amount": 0.5}))
    assert record.values["approved_amount"] == 50
    assert record.values["approved_at"] == APPROVED_AT + 60, "that is when this amount was approved"


@pytest.mark.parametrize(
    ("value", "start"),
    [
        (None, APPROVED_AT),
        ("", APPROVED_AT),
        (APPROVED_AT + 2 * DAY, APPROVED_AT + 2 * DAY),
        ("2026-12-20T00:00:00+00:00", 1_797_724_800),
        (APPROVED_AT - DAY, APPROVED_AT),  # it cannot start before somebody approved it
        ("next week", None),
        ("2026-12-20", None),  # in which time zone?
    ],
)
def test_when_a_refund_may_be_made(value: Any, start: int | None) -> None:
    given = source({"not_before": "Not before", "valid_days": 3})
    values = read(ticket(APPROVED, attributes={"Not before": value}), given).values
    assert values.get("valid_from") == start
    assert values.get("valid_until") == (None if start is None else start + 3 * DAY)
    assert values["approval"] == "approved"


@pytest.mark.parametrize(("value", "cents"), [("49.50", 4950), (49.5, 4950), ("49.505", None), ("", None),
                                              ("1,000.00", None), (-5, None), (True, None)])  # fmt: skip
def test_how_an_approved_amount_is_written(value: Any, cents: int | None) -> None:
    values = read(ticket(APPROVED, attributes={"Refund amount": value})).values
    assert values.get("approved_amount") == cents


def test_without_an_approval_attribute_nobody_approves_on_tickets() -> None:
    record = read(ticket(APPROVED), IntercomTicket.model_validate(ASKED))
    assert "approval" not in record.values
    assert record.values["request"] == "refund"


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        ({"type": "conversation", "id": "631"}, "unexpected_object"),
        (example("intercom", "get")["404"], "unexpected_object"),
        (ticket(ticket_attributes=None), "unexpected_object"),
        (ticket(ticket_state={"category": "archived"}), "inconsistent"),
        (ticket(ticket_state=None), "inconsistent"),
    ],
)
def test_an_answer_that_does_not_fit_is_no_record(payload: dict[str, Any], code: str) -> None:
    with pytest.raises(UnusableRecordError) as caught:
        read(payload)
    assert caught.value.code == code


def test_the_answer_has_to_be_about_the_ticket_asked_for() -> None:
    with pytest.raises(UnusableRecordError, match="wrong_record"):
        ADAPTER.read(source(), "38", ticket(), Kind.TICKET)  # the number shown in the inbox is another
    assert ADAPTER.recognizes(source(), "631")
    for name in ("", "631/reply", "6 31", "abc", "../contacts"):
        assert not ADAPTER.recognizes(source(), name), name


@pytest.mark.parametrize(
    "approval",
    [{"approvers": []}, {"approvers": ["Ada"]}, {"rejected": ["Approved"]}, {"approved": []},
     {"currency": "USD"}, {"decimals": 4}, {"valid_days": 0}, {"valid_days": 91}, {"attribute": " x"}],
)  # fmt: skip
def test_settings_that_make_no_sense(approval: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="approval"):
        source(approval)
