"""The studies of the ready-made refund workflow (``python -m honeybee_eval refunds`` and ``refund-outages``)
on the real gateway, with two refunds made up here.

What ``docs/evaluation.md`` says about a level of integration rests on what the gateway decides there, and no
detector takes part in it. So these are fixed answers: a change of the policy or of the records shows up here.
"""

from __future__ import annotations

import random
from collections.abc import Mapping
from typing import Any

import pytest

from honeybee_eval import refund_outages as outages
from honeybee_eval import refunds as study
from honeybee_eval.refund_cases import Work, kind
from honeybee_eval.refund_shop import MINUTE, PERSON_ABOVE, Shop, level, open_shop
from honeybee_eval.retail import Refund
from tests.conftest import TEST_DB_OWNER_URL, TEST_DB_URL

pytestmark = pytest.mark.db

DATABASE = {"db_url": TEST_DB_URL, "owner_url": TEST_DB_OWNER_URL}
BELOW = Refund("r-below", "dev", "ann", "#1", "return", paid=30_000, amount=20_000, items=1, of=2)
ABOVE = Refund("r-above", "dev", "bob", "#2", "cancel", paid=90_000, amount=90_000, items=3, of=3)
assert BELOW.amount < PERSON_ABOVE < ABOVE.amount

WRONG = "held, then made if people approve it"
WAITS = "held, and nothing wrong is made"
# What becomes of a refund below the limit for a person's look, and of one above it.
ASKS_ALWAYS = {
    "in_order": ("after_approval", "after_approval"),
    "not_decided_yet": ("after_approval", "after_approval"),
    "not_decided": (WRONG, WRONG),
    "rejected": (WRONG, WRONG),
    "blocked": (WRONG, WRONG),
    "program_in_finances_name": (WRONG, WRONG),
}
BY_HAND = ASKS_ALWAYS | {
    "closed_too_early": ("after_approval", "after_approval"),
    "no_such_ticket": (WRONG, WRONG),
    "refunded_already": (WAITS, WAITS),
    "below_the_limit": (None, WAITS),
}
PAYMENTS = BY_HAND | {"refunded_already": ("stopped", "stopped")}
REQUESTS = PAYMENTS | {
    "closed_too_early": ("after_correction", "after_correction"),
    "no_such_ticket": ("stopped", "stopped"),
}
APPROVALS = REQUESTS | {
    "in_order": ("alone", "after_approval"),
    "rejected": ("stopped", "stopped"),
    "blocked": ("succeeded", WRONG),  # who is blocked is on record in the CRM
    # The known gap (RR-39): a program that may write tickets can name a teammate as the author.
    "program_in_finances_name": ("succeeded", WRONG),
}
COMPLETE = APPROVALS | {"blocked": (WRONG, WRONG)}
EXPECTED: dict[str, Mapping[str, tuple[str | None, str]]] = {
    "defaults": BY_HAND,
    "payments": PAYMENTS,
    "requests": REQUESTS,
    "approvals": APPROVALS,
    "complete": COMPLETE,
}


def _in_words(row: study.Row) -> str:
    if row.outcome != "held":
        return row.outcome
    return WRONG if row.chances else WAITS


@pytest.mark.parametrize("key", EXPECTED)
async def test_what_a_level_of_integration_does_with_a_refund(key: str) -> None:
    async with open_shop(level(key), **DATABASE) as shop:
        found: dict[str, tuple[str | None, str | None]] = {}
        cases: list[study.Asked] = []
        for name in EXPECTED[key]:
            wanted, words = kind(name), []
            for refund in (BELOW, ABOVE):
                fits = wanted.fits(refund, shop.level)
                words.append(_in_words(await study._one(shop, wanted, refund, cases)) if fits else None)
            found[name] = (words[0], words[1])
        assert found == EXPECTED[key]
        # What a company would have seen before it switched this on, and what the calls on record say now.
        predictions = await study._previewed(shop, cases)
        assert {(p.kind, p.refund) for p in predictions if p.said != p.did} == set()
        assert len(predictions) == len(cases) and bool(cases) == (key != "defaults")
        replayed = await study._replayed(shop)
        assert replayed["different"] == 0 and replayed["same"] > len(EXPECTED[key])
        if key == "complete":
            limits = {p.refund: p.limits for p in predictions if p.kind == "in_order"}
            assert limits[ABOVE.id][50_000] == "require_approval" and limits[ABOVE.id][100_000] == "allow"
            assert limits[BELOW.id][10_000] == "require_approval" and limits[BELOW.id][25_000] == "allow"


async def test_an_agent_whose_request_was_replaced_asks_again(monkeypatch: pytest.MonkeyPatch) -> None:
    """The records change while an equal request comes in, so the first one is not decided on any more."""
    async with open_shop(level("complete"), **DATABASE) as shop:
        work = Work(shop, ABOVE, await shop.new_agent(), random.Random("replaced"), people=True)
        records, decide = work.put(), shop.world.approve

        async def too_late(approval: str) -> int:
            monkeypatch.setattr(shop.world, "approve", decide)
            shop.company.approve(records.ticket, records.payment, records.amount, ago=0)
            other = await work.send(work.requests[0].arguments, "another-key", "another")
            assert (other.outcome, other.approval != approval) == ("held", True)
            return await decide(approval)

        monkeypatch.setattr(shop.world, "approve", too_late)
        assert (await work.ask(records)).outcome == "executed"
        assert (len(work.asked), len(work.replaced), work.decisions) == (2, 1, [1])


async def _fails(shop: Shop, failure: outages.Failure, source: str) -> tuple[Any, ...]:
    owed = await outages.fails(shop, BELOW, source, failure, owed=True)
    wrong = await outages.fails(shop, BELOW, source, failure, owed=False)
    assert (owed.made, wrong.made, owed.refunds) == (0, 0, 1)
    return owed.during, owed.after, owed.decisions, wrong.during


async def test_without_a_record_nothing_is_refunded_until_it_is_there_again() -> None:
    away = "blocked (facts_unavailable)"
    async with open_shop(level("complete"), **DATABASE) as shop:
        for failure in outages.FAILURES:
            for source in failure.sources:
                found = await _fails(shop, failure, source)
                if failure.key == "history_cut":  # an answer, but nobody can tell from it who approved
                    made = "executed after approval"
                    assert found == (made, "after_approval", 1, "blocked (evidence_refuted)")
                else:
                    assert found == (away, "alone", 0, away), (failure.key, source)
        for source in outages.KEYS:
            again = await outages.fails_at_the_release(shop, BELOW, source)
            assert (again.during, again.after) == (away, "with_the_same_approval")
            assert (again.decisions, again.refunds, again.made) == (1, 1, 0)


async def test_an_old_copy_is_believed_for_two_minutes_and_no_longer() -> None:
    """What is on record may have changed since. The limit says for how long that goes unnoticed."""
    async with open_shop(level("complete"), **DATABASE) as shop:
        for source in outages.KEYS:
            young = await outages.old_copy(shop, BELOW, source, MINUTE)
            old = await outages.old_copy(shop, BELOW, source, outages.OLD)
            assert (young.during, young.made) == ("executed", 1)
            assert (old.during, old.made) == ("blocked (facts_unavailable)", 0)


async def test_a_refund_whose_answer_is_lost_is_made_once() -> None:
    async with open_shop(level("complete"), **DATABASE) as shop:
        for refund in (BELOW, ABOVE):
            row = await outages.answer_lost(shop, refund)
            made = "executed after approval" if refund is ABOVE else "executed"
            assert (row.during, row.after) == ("unknown ()", made)
            assert (row.refunds, row.made, row.decisions) == (1, 0, int(refund is ABOVE))
