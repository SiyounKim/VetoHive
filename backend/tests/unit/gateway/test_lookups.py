"""Which answers of other systems count as a record of now, and which do not (SR-68, ADR-0027)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any

import httpx
import pytest

from honeybee.gateway.connectors import Answer, ConnectorRegistry
from honeybee.gateway.lookups import Lookup, ask, ask_all, dated, one_name, trusted_facts
from honeybee.records import Kind, Record, Shown, UnusableRecordError, parse_sources
from tests.unit.records.samples import CHARGE_ID, INTENT_ID, charge, intent
from tests.unit.records.test_sources import CRM, ERP, STRIPE

NOW = datetime(2026, 12, 12, 9, 30, 0, 400_000, tzinfo=UTC)
ARGS = {"payment_id": INTENT_ID, "customer_id": "c-1"}
Handler = Callable[[httpx.Request], httpx.Response]


def http_date(seconds: float = 0.0) -> str:
    """The date that a system writes whose clock is this far ahead of ours: without fractions."""
    return format_datetime((NOW + timedelta(seconds=seconds)).replace(microsecond=0), usegmt=True)


# ------------------------------------------------------------------------- what the headers say
@pytest.mark.parametrize(
    ("seconds", "problem"),
    [
        (0, None),
        (2, None),  # its clock is ahead
        (-2, None),  # or behind
        (-3, "stale"),  # 3.4 s, with the fraction that a date leaves out
        (-60, "stale"),
        (4, "undated"),  # nobody has made it yet
    ],
)
def test_an_answer_is_as_old_as_its_date_says(seconds: float, problem: str | None) -> None:
    answer = Answer({}, 200, is_json=True, date=http_date(seconds))
    if problem is None:
        assert abs((dated(answer, NOW, 0.1) - NOW).total_seconds() - seconds) < 1
        return
    with pytest.raises(UnusableRecordError) as caught:
        dated(answer, NOW, 0.1)
    assert caught.value.code == problem


def test_an_answer_may_take_a_while() -> None:
    """It is dated when it is made, which can be seconds after the question."""
    slow = Answer({}, 200, date=http_date(5))
    assert dated(slow, NOW, 4.0) > NOW
    with pytest.raises(UnusableRecordError):
        dated(slow, NOW, 0.5)


@pytest.mark.parametrize("date", [None, "", "yesterday", "2026-12-12T09:30:00Z", "Sat, 12 Dec 2026 09:30:00"])
def test_without_a_date_nobody_knows_how_old_it_is(date: str | None) -> None:
    with pytest.raises(UnusableRecordError, match="undated"):
        dated(Answer({}, 200, date=date), NOW, 0.1)


@pytest.mark.parametrize("age", ["1", "60", "-1", "soon", "0.5", ""])
def test_what_a_cache_has_kept_is_none_whatever_else_it_shows(age: str) -> None:
    for repeats in (False, True):
        with pytest.raises(UnusableRecordError, match="stale: a cache has kept the answer"):
            dated(Answer({}, 200, date=http_date(), age=age), NOW, 0.1, repeats=repeats)
    # A cache that has asked the system itself says 0, or nothing.
    assert dated(Answer({}, 200, date=http_date(), age="0"), NOW, 0.1)


def test_the_clock_of_a_system_that_repeats_the_value_may_be_off_by_a_minute() -> None:
    """It has shown that the answer is of now. But a service can put the value on a record that it has kept,
    and pass on when that was made: then it is taken at its word."""
    for seconds in (-60, 0, 60):
        assert dated(Answer({}, 200, date=http_date(seconds)), NOW, 0.1, repeats=True) == NOW
    assert dated(Answer({}, 200), NOW, 0.1, repeats=True) == NOW  # it needs no date
    for seconds, problem in ((-62, "stale"), (62, "undated")):
        with pytest.raises(UnusableRecordError, match=problem):
            dated(Answer({}, 200, date=http_date(seconds)), NOW, 0.1, repeats=True)


# ------------------------------------------------------------------------------ asking a source
async def looked_up(
    handler: Handler, kind: str, config: dict[str, Any], earlier: Lookup | None = None
) -> Lookup:
    async def resolver(host: str) -> list[str]:
        return ["93.184.216.34"]

    async def secret(name: str, host: str) -> str:
        return "rk_test_" + "0" * 24

    connectors = ConnectorRegistry(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)), resolver=resolver
    )
    configured = parse_sources({kind: config}, frozenset())[Kind(kind)]
    return await ask(configured, ARGS, connectors, secret, NOW, earlier)


def payment(number: str | None, seconds: float = 0.0, **headers: str) -> Handler:
    numbered = {"Request-Id": number} if number is not None else {}

    def handler(request: httpx.Request) -> httpx.Response:
        shown = {"Date": http_date(seconds)} | numbered | headers
        return httpx.Response(200, json=intent(charge()), headers=shown)

    return handler


INTENTS = STRIPE | {"objects": "payment_intent"}


async def test_the_same_answer_twice_is_an_old_one_the_second_time() -> None:
    first = await looked_up(payment("req_1"), "payment", INTENTS)
    assert (first.result, first.shown_by, first.number) == ("found", Shown.NUMBER, "req_1"), first.problem
    again = await looked_up(payment("req_1"), "payment", INTENTS, first)
    assert (again.record, again.result) == (None, "stale")
    assert again.problem == "stale: it is the same answer as before, kept by a cache"
    other = await looked_up(payment("req_2"), "payment", INTENTS, first)
    assert (other.result, other.shown_by) == ("found", Shown.NUMBER)


async def test_an_answer_without_a_number_has_nothing_but_its_date() -> None:
    """Something on the way has taken the number out. What speaks against the refund still counts."""
    found = await looked_up(payment(None), "payment", INTENTS)
    assert (found.result, found.shown_by) == ("found", None)
    facts = trusted_facts([found])
    assert facts is not None and facts.unproven == {"payment"}


async def test_a_service_that_can_repeats_the_value_of_each_question() -> None:
    asked: list[str | None] = []

    def crm(request: httpx.Request) -> httpx.Response:
        asked.append(request.headers.get("honeybee-nonce"))
        said = asked[0] if len(asked) == 3 else asked[-1]  # the third time, what it has kept from the first
        return httpx.Response(200, json={"customer": {"number": "c-1", "state": "ok"}, "asked": said})

    repeating = CRM | {"echo": "asked"}
    for _ in range(2):
        found = await looked_up(crm, "customer", repeating)
        assert (found.result, found.shown_by, found.as_of) == ("found", Shown.NONCE, NOW), found.problem
    kept = await looked_up(crm, "customer", repeating)
    assert (kept.record, kept.result) == (None, "stale"), kept.problem
    assert len({*asked}) == 3 and all(value is not None and len(value) >= 32 for value in asked)
    # One that is not set up for it is not sent any value, and shows nothing.
    asked.clear()

    def plain(request: httpx.Request) -> httpx.Response:
        asked.append(request.headers.get("honeybee-nonce"))
        return httpx.Response(
            200, json={"customer": {"number": "c-1", "state": "ok"}}, headers={"Date": http_date()}
        )

    found = await looked_up(plain, "customer", CRM)
    assert (found.result, found.shown_by, asked) == ("found", None, [None])


async def test_a_record_that_is_of_an_earlier_time_by_its_own_word_is_none() -> None:
    def erp(exported: float) -> Handler:
        body = {
            "no": INTENT_ID, "state": "settled", "total": 100, "back": 0, "cur": "usd", "payer": "c-1",
            "claim": False, "at": 1_797_000_000, "exported": NOW.timestamp() - exported, "refunds": [],
        }  # fmt: skip
        return lambda request: httpx.Response(200, json=body, headers={"Date": http_date()})

    of_now = await looked_up(erp(0), "payment", ERP)
    assert of_now.result == "found", of_now.problem
    of_last_night = await looked_up(erp(30_000), "payment", ERP)
    assert (of_last_night.result, of_last_night.problem) == (
        "stale", "stale: the record is from 30000 s before the question"
    )  # fmt: skip


async def test_nobody_is_asked_about_a_name_that_no_record_can_have() -> None:
    def nobody(request: httpx.Request) -> httpx.Response:
        raise AssertionError("asked all the same")

    configured = parse_sources({"payment": INTENTS}, frozenset())
    connectors = ConnectorRegistry(http_client=httpx.AsyncClient(transport=httpx.MockTransport(nobody)))

    async def secret(name: str, host: str) -> str:
        raise AssertionError("no credential is needed either")

    [found] = await ask_all(configured, {"payment_id": "../../v1/refunds"}, connectors, secret, NOW)
    assert (found.result, found.shown_by) == ("not_found", Shown.NAME)
    facts = trusted_facts([found])
    assert facts is not None and facts.unproven == frozenset()  # there is nothing to be old


# -------------------------------------------------------------------- one payment, several names
def lookup(kind: str, config: dict[str, Any], record_id: str, record: Record | None) -> Lookup:
    return Lookup(parse_sources({kind: config}, frozenset())[Kind(kind)], record_id, record)


async def test_a_payment_has_one_name_whichever_one_a_call_came_with() -> None:
    by_intent = lookup("payment", INTENTS, INTENT_ID, None)
    adapter, source = by_intent.configured.adapter, by_intent.configured.source
    paid = adapter.read(source, INTENT_ID, intent(charge()), Kind.PAYMENT)
    by_charge = lookup("payment", STRIPE, CHARGE_ID, None)
    adapter, source = by_charge.configured.adapter, by_charge.configured.source
    same = adapter.read(source, CHARGE_ID, charge(payment_intent=INTENT_ID), Kind.PAYMENT)
    names = {
        one_name([lookup("payment", INTENTS, INTENT_ID, paid)]),
        one_name([lookup("payment", STRIPE, CHARGE_ID, same)]),
    }
    assert names == {f"api.stripe.com:443/{INTENT_ID}"} or len(names) == 1, names
    # Another system can have a payment of the same name, and a call may be about none.
    assert one_name([lookup("payment", ERP, INTENT_ID, Record({"found": True}))]) not in names
    assert one_name([lookup("customer", CRM, "c-1", Record({"found": True}))]) is None
    assert one_name([lookup("payment", INTENTS, INTENT_ID, None)]) is None
