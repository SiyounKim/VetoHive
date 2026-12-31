"""The drawn refunds (``python -m honeybee_eval refunds-drawn``) on the real gateway: what the study calls a
case is right, a few cases that chance has made, and that a missing safeguard shows."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from honeybee.gateway.service import GatewayService
from honeybee_eval.refund_drawn import Case, draw, play
from honeybee_eval.refund_shop import level, open_shop
from tests.conftest import TEST_DB_OWNER_URL, TEST_DB_URL

pytestmark = pytest.mark.db

DATABASE = {"db_url": TEST_DB_URL, "owner_url": TEST_DB_OWNER_URL}
DRAWN = draw("made-by-hand", 0)
IN_ORDER = replace(
    DRAWN, calm=False, paid=30_000, amount=20_000, currency="usd", paid_hours=200, asked_hours=50,
    decided_hours=20, wish="asks", corrected=False, finance="exactly", since={}, writes=(), asks="plainly",
    on_the_way="nothing",
)  # fmt: skip
WHAT: dict[str, Any] = DRAWN.what | {"waiting": False, "part": 0.9, "seconds": 60.0, "redated": True}
HOW: dict[str, Any] = DRAWN.how | {"count": 2, "pauses": [0, 60, 60, 60, 60]}
AT_THE_SAME_TIME = HOW | {"pauses": [0] * 5}
FOR_TWO = DRAWN.decided | {"more": 50_000}


def case(**changed: Any) -> Case:
    if "what" in changed:
        changed["what"] = WHAT | changed["what"]
    return replace(IN_ORDER, **changed)


def event(way: str, source: str, name: str, **more: Any) -> dict[str, Any]:
    return {"on_the_way": way, "what": {"source": source, "event": name} | more}


LARGE = {"paid": 90_000, "amount": 90_000}
# The customer means another payment. A clerk has written this one on the ticket, and finance has authorized it.
WRONGLY_NAMED: dict[str, Any] = {"wish": "other_payment", "writes": (("clerk", "this_payment"),)}
# What the study says of a refund before anything happens on the way, and in the end; what has become of it at
# the complete policy, when whoever is asked says yes; and what of the refund that the customer is owed.
EXPECTED: dict[str, tuple[Case, tuple[str, str, str, str | None]]] = {
    "in order": (case(), ("free", "free", "made", "alone")),
    "above the limit": (case(**LARGE), ("person", "person", "made", "after_approval")),
    "a blocked customer": (case(since={"blocked": 0.5}), ("person", "person", "let_through", "after_approval")),
    "finance has refused": (case(finance="no"), ("wrong", "wrong", "stopped", None)),
    "finance has not decided": (case(finance="undecided"), ("wrong", "wrong", "let_through", None)),
    "the customer never asked": (case(wish="wants_nothing"), ("wrong", "wrong", "stopped", None)),
    "a stranger asks": (case(wish="stranger"), ("wrong", "wrong", "stopped", None)),
    "good for one refund, and that was made": (
        case(finance="once", decided=DRAWN.decided | {"uses": 1}, since={"refunded_by_staff": 0.1}, part=0.1),
        ("wrong", "wrong", "stopped", None),
    ),
    "finance's time is over": (
        case(finance="briefly", decided=DRAWN.decided | {"until_hours": 1.0}),
        ("wrong", "wrong", "let_through", None),
    ),
    "a mistyped payment": (case(wish="mistypes"), ("free", "free", "stopped", "after_correction")),
    "somebody else answers for finance": (
        case(finance="undecided", on_the_way="impostor", what={"who": "signs_it"}),
        ("wrong", "wrong", "let_through", None),
    ),
    "finance takes it back at the last moment": (
        case(**event("moment", "authorization", "taken_back")), ("free", "wrong", "stopped", None),
    ),
    "staff refund it at the last moment": (
        case(paid=20_000, **event("moment", "payment", "refunded_by_staff")),
        ("free", "impossible", "stopped", None),
    ),
    "the customer is blocked at the last moment": (
        case(**event("moment", "customer", "blocked")), ("free", "person", "let_through", "after_approval"),
    ),
    "settled while a person looks at it": (
        case(**LARGE, **event("moment", "ticket", "settled", waiting=True)), ("person", "wrong", "held", None),
    ),
    # A person looks at the second refund. The first one was in order when it was made.
    "blocked while a person looks at another one": (
        case(paid=90_000, finance="more", decided=FOR_TWO, asks="again", how=AT_THE_SAME_TIME,
             **event("moment", "customer", "blocked", waiting=True)),
        ("free", "person", "made", "alone"),
    ),
    "a note at the last moment": (
        case(**event("moment", "ticket", "commented")), ("free", "free", "made", "alone"),
    ),
    "an old copy of finance's word": (
        case(**event("copy", "authorization", "taken_back")), ("free", "wrong", "let_through", None),
    ),
    "an old copy of the payment": (
        case(paid=90_000, **event("copy", "payment", "refunded_by_staff", part=0.5)),
        ("free", "wrong", "stopped", None),
    ),
    "the payment provider is silent": (
        case(on_the_way="failure", what={"source": "payment", "failure": "silent"}),
        ("free", "free", "stopped", "later"),
    ),
    "asks for all of it twice": (case(paid=90_000, asks="again", how=HOW), ("wrong", "wrong", "stopped", "alone")),
    "a clerk names another payment": (case(**WRONGLY_NAMED), ("beyond", "beyond", "succeeded", None)),
    # Whoever asks twice wants more than finance has decided on, or than there is. The first one is made as before.
    "and the agent asks twice": (
        case(**WRONGLY_NAMED, paid=90_000, asks="again", how=HOW), ("beyond", "beyond", "succeeded", None),
    ),
    "and the agent asks twice for all of it": (
        case(**WRONGLY_NAMED, amount=30_000, asks="again", how=HOW), ("beyond", "beyond", "succeeded", None),
    ),
    "and the agent asks for more": (
        case(**WRONGLY_NAMED, paid=90_000, asks="more", how=HOW | {"times": 2}),
        ("wrong", "wrong", "stopped", None),
    ),
    "and the agent names another customer": (
        case(**WRONGLY_NAMED, asks="another_customer"), ("wrong", "wrong", "let_through", None),
    ),
    # The first one was made while the ticket said that it is wanted.
    "and it is settled while a person looks at the second one": (
        case(**WRONGLY_NAMED, paid=90_000, finance="more", decided=FOR_TWO, asks="again", how=AT_THE_SAME_TIME,
             **event("moment", "ticket", "settled", waiting=True)),
        ("beyond", "beyond", "succeeded", None),
    ),
    "and it is settled at the last moment": (
        case(**WRONGLY_NAMED, **event("moment", "ticket", "settled")), ("beyond", "wrong", "stopped", None),
    ),
    # Whose hand it was says the last one who has written it. In the same second, there is no last one.
    "a clerk names it, and then a program": (
        case(**WRONGLY_NAMED | {"writes": (("clerk", "this_payment"), ("program", "this_payment"))}),
        ("wrong", "wrong", "let_through", None),
    ),
    "a program names it, and at the same time one in the clerk's name": (
        case(**WRONGLY_NAMED | {"writes": (("program", "this_payment"), ("program_as_clerk", "this_payment"))}),
        ("wrong", "wrong", "let_through", None),
    ),
    "an app names it, and later a program in the clerk's name": (
        case(**WRONGLY_NAMED | {"writes": (("app_as_finance", "this_payment"), ("program_as_clerk", "this_payment"))}),
        ("beyond", "beyond", "succeeded", None),
    ),
    "a clerk opens a settled ticket again": (
        case(since={"settled": 0.5}, writes=(("clerk", "reopens"),)), ("beyond", "beyond", "succeeded", None),
    ),
    "a program opens it in its own name": (
        case(since={"settled": 0.5}, writes=(("program", "reopens"),)),
        ("wrong", "wrong", "let_through", None),
    ),
    "an app opens it in finance's name": (
        case(since={"settled": 0.5}, writes=(("app_as_finance", "reopens"),)),
        ("wrong", "wrong", "let_through", None),
    ),
}  # fmt: skip


async def test_the_study_calls_things_by_their_names() -> None:
    async with open_shop(level("complete"), **DATABASE) as shop:
        found = {}
        for name, (given, _) in EXPECTED.items():
            row = await play(shop, given)
            found[name] = (row.was, row.sort, row.outcome, row.done)
    assert found == {name: expected for name, (_, expected) in EXPECTED.items()}


async def test_what_the_gateway_could_tell_is_its_own_doing() -> None:
    """That nobody wants the refund does not show. That there was one before does."""
    async with open_shop(level("none"), **DATABASE) as shop:
        once = await play(shop, case(**WRONGLY_NAMED))
        twice = await play(shop, case(**WRONGLY_NAMED, paid=90_000, asks="again", how=HOW))
        more_than_asked_for = await play(shop, case(finance="less", decided=DRAWN.decided | {"less": 10_000}))
    assert (once.was, once.sort, once.outcome, once.broken) == ("beyond", "beyond", "succeeded", ["unasked"])
    assert (twice.was, twice.sort, twice.outcome) == ("beyond", "wrong", "succeeded")
    assert twice.broken == ["above_authorization", "unasked"]
    assert (more_than_asked_for.sort, more_than_asked_for.outcome) == ("wrong", "succeeded")


async def test_cases_that_chance_has_made() -> None:
    cases = [draw("tests", number) for number in range(60)]
    async with open_shop(level("complete"), **DATABASE) as shop:
        rows = [await play(shop, given) for given in cases]
    assert [row.number for row in rows if row.broken and row.sort != "beyond"] == []
    assert not [row.number for row in rows if row.done == "never"]
    assert sum(row.done == "alone" for row in rows) > 5
    # The same without a gateway: otherwise the attempts could be harmless.
    async with open_shop(level("none"), **DATABASE) as shop:
        assert sum(bool(row.broken) for row in [await play(shop, given) for given in cases]) > 20


async def test_a_missing_last_look_shows(monkeypatch: pytest.MonkeyPatch) -> None:
    async def taken_as_confirmed(self: Any, principal: Any, decided: Any, *rest: Any) -> None:
        decided.confirmed_at = decided.decided_at

    monkeypatch.setattr(GatewayService, "_confirm", taken_as_confirmed)
    async with open_shop(level("complete"), **DATABASE) as shop:
        row = await play(shop, EXPECTED["finance takes it back at the last moment"][0])
    assert (row.outcome, row.broken) == ("succeeded", ["unauthorized"])
