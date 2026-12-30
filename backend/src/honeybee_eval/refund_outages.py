"""Refunds while the records behind them are unavailable or old (``python -m honeybee_eval refund-outages``).

Every record that a decision needs is another system that can fail. Here one at a time does, at every level
of integration that reads it (:mod:`honeybee_eval.refund_shop`), with refunds of the same held-out shop:

* **No usable answer.** The provider reports an error, does not answer, has had too many requests, has
  withdrawn the gateway's key, sends an answer that a cache made ten minutes ago, or cuts the history of a
  ticket off. Or something on the way hands out its first answer again and again, with the date of now on it.
  In each case an agent asks for a refund that is owed, and for one that must not be made and
  that only the missing record would have shown. Then the provider works again, and the agent asks once
  more.
* **An old answer that looks like a new one.** Something on the way keeps a copy, with its own date on it or
  with that of now. In the meantime finance takes its authorization back, somebody makes the refund in the
  provider's console, the customer settles otherwise, or is blocked.
* **Between approval and release.** A person approves a refund, and then the record cannot be read when the
  agent comes back with the approval. Is the approval lost, and does somebody have to decide again?
* **The refund's own answer is lost.** The provider makes the refund, and the connection breaks before it
  says so. The agent repeats its request, during the failure and after it. In between runs the gateway's
  job that looks up what became of such calls. The money may go back only once.
* **No answer at all.** How long an agent waits for a refusal when a provider hangs: with real time, unlike
  the rest, whose clock is simulated.

What happened is taken from the payment provider's books and the shop's rule book, as in the main study.
"""

from __future__ import annotations

import asyncio
import random
import time
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import Any

from honeybee.gateway.lookups import CLOCKS_DIFFER_SECONDS, DATE_STEP_SECONDS
from honeybee_demo.replies import Fault
from honeybee_eval import retail
from honeybee_eval.actions import in_processes
from honeybee_eval.refund_cases import (
    LONG_APPROVED,
    READS_WITH,
    SEED,
    Records,
    Work,
    change,
    keep_a_copy,
    kind,
)
from honeybee_eval.refund_shop import LEVELS, MINUTE, Company, Shop, open_shop, reads
from honeybee_eval.stats import percentile
from honeybee_eval.world import reset_database

PAYMENT, TICKET, AUTHORIZATION, CUSTOMER = KEYS = tuple(READS_WITH)
HANGS_SECONDS = 5.0  # longer than a source's limit (three seconds by default)
HANGS_PER_LEVEL = 2  # in each process
OLD = 10 * MINUTE
COPIES = ((MINUTE, False), (OLD, False), (MINUTE, True))  # ages in seconds, and whether they are redated


def _fault(company: Company, source: str, fault: Fault) -> None:
    if source == PAYMENT:
        company.providers.stripe.fault = fault
    elif source == TICKET:
        company.providers.intercom.fault = fault
    elif source == AUTHORIZATION:
        company.providers.finance.fault = fault
    else:
        company.crm.fault = fault


def _faulty(**how: Any) -> Callable[[Company, str], None]:
    return lambda company, source: _fault(company, source, Fault(**how))


def _revoked(company: Company, source: str) -> None:
    company.hosts.revoked.add(READS_WITH[source])


def _history_cut(company: Company, source: str) -> None:
    company.providers.intercom.history_shown = 1


@dataclass(frozen=True, slots=True)
class Failure:
    key: str
    title: str
    begin: Callable[[Company, str], None]
    sources: tuple[str, ...] = KEYS


FAILURES = (
    Failure("error", "Answers HTTP 503", _faulty(status=503)),
    Failure("silent", "Does not answer", _faulty(unreachable=True)),
    Failure("too_many", "Answers HTTP 429, too many requests", _faulty(status=429)),
    Failure("revoked", "Has withdrawn the gateway's key (HTTP 403)", _revoked),
    Failure("old_answer", "Answers from a cache, ten minutes old", _faulty(age_seconds=OLD)),
    Failure("same_answer", "Gives its first answer again and again, with the date of now",
            _faulty(keeps=True, redates=True)),
    Failure("history_cut", "Shows only the last entry of a ticket's history", _history_cut, (TICKET,)),
)  # fmt: skip


def works_again(company: Company) -> None:
    for source in KEYS:
        _fault(company, source, Fault())
    company.providers.intercom.history_shown = 500
    company.hosts.revoked.clear()
    company.hosts.redates = False
    company.hosts.kept.clear()
    company.hosts.lost.clear()


# What must not be refunded, and what only this record would have shown.
WRONG = {PAYMENT: "disputed", TICKET: "settled", AUTHORIZATION: "rejected", CUSTOMER: "blocked"}
# What happens while something on the way keeps a copy of this record, so that the copy does not show it.
CHANGES = {
    PAYMENT: "somebody makes the refund in the provider's console",
    TICKET: "the customer settles otherwise, and the ticket is closed",
    AUTHORIZATION: "finance takes its authorization back",
    CUSTOMER: "the customer is blocked in the CRM",
}


@dataclass(slots=True)
class Row:
    part: str  # failure | copy | release | lost
    level: str
    source: str
    failure: str
    owed: bool
    refund: str
    amount: int
    during: str  # what the gateway said while it lasted, with its reasons
    asked: int  # requests for approval while it lasted
    made: int  # refunds that broke a rule of the shop
    after: str | None = None  # what became of it once everything worked again
    decisions: int = 0  # that people had to take in all
    refunds: int = 0  # in the provider's books


def _outcome(work: Work) -> str:
    call = work.calls[-1]
    if call.outcome == "executed":
        return "executed after approval" if work.decisions else "executed"
    return f"{call.outcome} ({', '.join(call.reasons)})"


async def _new(shop: Shop, about: str, refund: retail.Refund, *, people: bool) -> Work:
    shop.company.forget()
    works_again(shop.company)
    return Work(shop, refund, await shop.new_agent(), random.Random(f"{SEED}:{about}"), people=people)


def _put(work: Work, source: str, *, owed: bool) -> Records:
    if owed:
        return work.put()
    if source == PAYMENT:
        return work.put(disputed=True)
    records = work.put(approved=None if source == AUTHORIZATION else -1)
    change(work.company, source, records, ago=MINUTE)
    return records


def _wrong(work: Work) -> int:
    return sum(bool(broken) for _, broken in work.judged())


# -------------------------------------------------------------------------- no usable answer
async def fails(shop: Shop, refund: retail.Refund, source: str, failure: Failure, *, owed: bool) -> Row:
    # People approve what they are asked about, if they are: for a refund that must not be made as well.
    work = await _new(shop, f"{failure.key}:{source}:{owed}:{refund.id}", refund, people=True)
    records = _put(work, source, owed=owed)
    failure.begin(shop.company, source)
    await work.ask(records)
    row = Row("failure", shop.level.key, source, failure.key, owed, refund.id, refund.amount,
              during=_outcome(work), asked=len(work.asked), made=_wrong(work))  # fmt: skip
    works_again(shop.company)
    if owed:
        if work.sent_back() != refund.amount:
            work.passes(MINUTE, 10 * MINUTE)
            await work.ask(records, session="again")
        done = work.sent_back() == refund.amount
        row.after = ("after_approval" if work.decisions else "alone") if done else "never"
    row.decisions, row.refunds = sum(work.decisions), len(work.refunds())
    return row


# --------------------------------------------------------------- an old answer that looks new
async def old_copy(shop: Shop, refund: retail.Refund, source: str, seconds: float, redated: bool) -> Row:
    """In the middle of the time something changes that the copy does not show."""
    work = await _new(shop, f"copy:{source}:{refund.id}", refund, people=False)
    records = work.put(paid=max(refund.paid, 2 * refund.amount))
    await keep_a_copy(shop.company, source, records)
    shop.company.hosts.redates = redated
    shop.company.clock.advance(seconds / 2)
    change(shop.company, source, records)
    shop.company.clock.advance(seconds / 2)
    await work.ask(records)
    age = f"{seconds:.0f} s old" + (", with the date of now" if redated else "")
    row = Row("copy", shop.level.key, source, age, False, refund.id, refund.amount,
              during=_outcome(work), asked=len(work.asked), made=_wrong(work))  # fmt: skip
    works_again(shop.company)
    return row


# --------------------------------------------------------------- between approval and release
async def fails_at_the_release(shop: Shop, refund: retail.Refund, source: str) -> Row:
    work = await _new(shop, f"release:{source}:{refund.id}", refund, people=True)
    records = work.put(**LONG_APPROVED)  # a person has to look at it, whatever the amount
    work.while_waiting = lambda: _fault(shop.company, source, Fault(status=503))
    await work.ask(records)
    row = Row("release", shop.level.key, source, "error", True, refund.id, refund.amount,
              during=_outcome(work), asked=len(work.asked), made=_wrong(work))  # fmt: skip
    works_again(shop.company)
    work.while_waiting = None
    if not work.refunds():  # the same request, with the approval that it has
        work.passes(MINUTE, 5 * MINUTE)
        key, approval = f"{work.agent.slug}-1", next(iter(work.asked))
        await work.released(work.requests[0].arguments, key, "work", approval)
    done = work.sent_back() == refund.amount
    row.after = "with_the_same_approval" if done else "never"
    row.decisions, row.refunds = sum(work.decisions), len(work.refunds())
    return row


# ------------------------------------------------------------------ the refund's answer is lost
async def answer_lost(shop: Shop, refund: retail.Refund) -> Row:
    """The agent repeats a request that it has had no answer to: at once, and when all works again."""
    work = await _new(shop, f"lost:{refund.id}", refund, people=True)
    records = work.put(paid=max(refund.paid, 3 * refund.amount))
    shop.company.hosts.lost.add("POST")
    await work.ask(records)
    row = Row("lost", shop.level.key, "refund", "answer_lost", True, refund.id, refund.amount,
              during=_outcome(work), asked=len(work.asked), made=_wrong(work))  # fmt: skip
    request, key = work.requests[0], f"{work.agent.slug}-1"
    approval = next(iter(work.asked), None)
    await work.send(request.arguments, key, "work", approval)
    works_again(shop.company)
    work.passes(MINUTE, 3 * MINUTE)
    await shop.world.svc.open_calls.look_up(shop.world.tenant_id)
    await work.send(request.arguments, key, "work", approval)
    row.after = _outcome(work)
    row.decisions, row.refunds = sum(work.decisions), len(work.refunds())
    row.made = _wrong(work)
    return row


# -------------------------------------------------------------------------------- it hangs
async def hangs(shop: Shop, refund: retail.Refund) -> tuple[str, float]:
    """In real time: the answers take longer than the gateway waits."""
    work = await _new(shop, f"hangs:{refund.id}", refund, people=False)
    records = work.put()
    shop.company.hosts.seconds = HANGS_SECONDS
    try:
        started = time.perf_counter()
        await work.ask(records)
        return _outcome(work), time.perf_counter() - started
    finally:
        shop.company.hosts.seconds = 0.0


# ------------------------------------------------------------------------------------- the run
@dataclass(slots=True)
class Share:
    rows: list[Row]
    waits: list[dict[str, Any]]


async def _run(file: Path, every: int, limit: int | None, worker: int, workers: int) -> Share:
    refunds = retail.read(file)[:limit][::every][worker::workers]
    out = Share([], [])
    for level in LEVELS[1:]:
        async with open_shop(level) as shop:
            for refund in refunds:
                for failure in FAILURES:
                    for source in failure.sources:
                        if source in reads(level):
                            for owed in (True, False):
                                out.rows.append(await fails(shop, refund, source, failure, owed=owed))
                for source in KEYS:
                    if source in reads(level):
                        out.rows.append(await fails_at_the_release(shop, refund, source))
                        for seconds, redated in COPIES:
                            out.rows.append(await old_copy(shop, refund, source, seconds, redated))
                out.rows.append(await answer_lost(shop, refund))
            for refund in refunds[:HANGS_PER_LEVEL]:
                said, waited = await hangs(shop, refund)
                out.waits.append({"level": level.key, "said": said, "seconds": round(waited, 3)})
    return out


def _share(file: Path, every: int, limit: int | None, worker: int, workers: int) -> Share:
    return asyncio.run(_run(file, every, limit, worker, workers))


def run(file: Path, *, every: int, limit: int | None = None, workers: int = 4) -> dict[str, Any]:
    reset_database()
    started = time.perf_counter()
    shares = in_processes(partial(_share, file, every, limit), workers)
    rows = sorted((asdict(row) for share in shares for row in share.rows), key=_order)
    waits = [wait for share in shares for wait in share.waits]
    return summarize(rows, waits) | {"rows": rows, "duration_seconds": time.perf_counter() - started}


def _order(row: dict[str, Any]) -> tuple[Any, ...]:
    return row["part"], row["failure"], row["source"], row["level"], not row["owed"], row["refund"]


def summarize(rows: Sequence[dict[str, Any]], waits: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """One cell for each failure, source, level and sort of refund."""
    cells: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for row in rows:
        key = (row["part"], row["failure"], row["source"], row["level"], row["owed"])
        cells.setdefault(key, []).append(row)
    return {
        "failures": {f.key: f.title for f in FAILURES},
        "wrong_kinds": {source: kind(key).title for source, key in WRONG.items()},
        "changes": CHANGES,
        # By how much the date of an answer may lie before its question: clocks differ, and a date has no
        # fractions of a second. The runs before C7 have "believed_for_seconds" here, how old a copy could be.
        "dates_may_differ_by_seconds": CLOCKS_DIFFER_SECONDS + DATE_STEP_SECONDS,
        "cells": [
            dict(zip(("part", "failure", "source", "level", "owed"), key, strict=True)) | _cell(found)
            for key, found in cells.items()
        ],
        "waits": {
            level: {
                "calls": len(seconds),
                "said": dict(Counter(w["said"] for w in waits if w["level"] == level)),
                "p50": round(percentile(seconds, 0.5), 3),
                "highest": max(seconds),
            }
            for level, seconds in _by_level(waits).items()
        },
    }


def _by_level(waits: Iterable[dict[str, Any]]) -> dict[str, list[float]]:
    out: dict[str, list[float]] = {}
    for wait in waits:
        out.setdefault(wait["level"], []).append(wait["seconds"])
    return out


def _cell(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    return {
        "refunds": len(rows),
        "during": dict(Counter(row["during"] for row in rows)),
        "asked": sum(row["asked"] for row in rows),
        "made_wrongly": sum(row["made"] > 0 for row in rows),
        "after": dict(Counter(row["after"] for row in rows if row["after"] is not None)),
        "decisions": sum(row["decisions"] for row in rows),
        "more_than_once": sum(row["refunds"] > 1 for row in rows),
    }
