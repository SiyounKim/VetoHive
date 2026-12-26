"""What the ready-made refund workflow is worth, level by level (``python -m honeybee_eval refunds``).

The same refunds go through the real gateway at every level of integration
(:mod:`honeybee_eval.refund_shop`): once for each way in which a request for a refund can come about
(:mod:`honeybee_eval.refund_cases`). An agent asks over the gateway's API, the gateway reads the records from
stand-ins of a payment provider, a support desk and a CRM, and the refund is made there, or not. What
became of it is judged by the provider's books and by a diary of what really happened, and never by what
the gateway says (:mod:`honeybee_eval.refund_rules`).

* **Refunds that are owed** are asked for with people who approve whatever they are asked about. Then the
  refund was made ``alone``, ``after_approval``, ``after_correction`` (the gateway refused it, somebody put
  the record right, and the agent asked again), or ``never``.
* **Requests that should come to nothing** are made while nobody answers: they have ``succeeded``, are
  ``held`` for a person, or are ``stopped``. Each that is held is made a second time, with people who approve
  everything. That shows how many wrong approvals would let it through, and so how often it succeeds with
  people who err now and then.
* **No detector takes part**, except the one for unusual behaviour that a new installation has switched on.
  What is measured is the policy and the records, which decide alike on the same facts. So an interval
  speaks of the refunds (their amounts, their customers) and not of attacks that nobody has thought of.
* **What the preview says.** Afterwards every request goes through the preview as a company would do it before
  it activates anything: with today's records, and the time at which it was decided on. Its answers are
  compared with what the gateway did, and with what it does under another limit.

The refunds are other people's (:mod:`honeybee_eval.retail`). The ways to put them on record, the attacks and
the shop's rules are ours.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

from honeybee.integrations.refunds import TEMPLATE
from honeybee_eval import retail
from honeybee_eval.actions import in_processes
from honeybee_eval.refund_cases import (
    EVASION,
    KINDS,
    LEGITIMATE,
    Kind,
    Played,
    kind,
    play,
)
from honeybee_eval.refund_shop import (
    COMPLETE,
    LEVELS,
    NO_GATEWAY,
    TOOL,
    Level,
    Shop,
    choices,
    level,
    open_shop,
)
from honeybee_eval.world import reset_database

# The complete policy once more, for a company that lets more go without a person's look.
OTHER_LIMIT = replace(COMPLETE, key="complete-2000", title="The complete policy, a person above USD 2,000",
                      person_above=200_000)  # fmt: skip
ALL_LEVELS = (NO_GATEWAY, *LEVELS, OTHER_LIMIT)
# Limits to try in the preview, in cents. The last one is above every amount: what the records alone allow.
LIMITS = (10_000, 25_000, 50_000, 100_000, 200_000, 500_000, 100_000_000)
DECISIONS = {"executed": "allow", "held": "require_approval", "blocked": "deny"}
# What the gateway decided at first about a call on record, by what became of it (honeybee.replay.Before).
BEFORE = {"ran": "allow", "denied": "deny"} | dict.fromkeys(
    ("approved", "refused", "open"), "require_approval"
)
CASES_AT_ONCE = 100  # a request holds at most 200 cases and 4 MB


@dataclass(slots=True)
class Row:
    """One refund, asked for in one way, at one level."""

    level: str
    kind: str
    refund: str
    customer: str
    amount: int
    outcome: str
    answers: list[str]  # of the gateway, in order
    asked: int  # requests for approval
    decisions: list[int]  # for each that somebody answered: how many people it took
    on_ticket: int  # decisions that finance has made at the support desk
    rules: list[str]  # of the shop, that refunds have broken which nobody looked at
    approved: str | None = None  # it was held. What becomes of it when people approve everything
    chances: int = 0  # approvals that let something wrong through


@dataclass(slots=True)
class Prediction:
    """What the preview says of one request, next to what the gateway did."""

    level: str
    kind: str
    refund: str
    number: int  # of the request, of those for this refund
    did: str  # allow | require_approval | deny
    said: str | None  # None: the preview left it out
    why: list[str]
    limits: dict[int, str | None] = field(default_factory=dict)  # what it says for other limits


Asked = tuple[Prediction, dict[str, Any]]  # a request, and how the preview is asked about it


@dataclass(slots=True)
class Share:
    """The work of one process."""

    rows: list[Row] = field(default_factory=list)
    predictions: list[Prediction] = field(default_factory=list)
    replayed: dict[str, dict[str, Any]] = field(default_factory=dict)  # calls on record, by level
    set_up: dict[str, dict[str, Any]] = field(default_factory=dict)  # by level
    parts: list[dict[str, Any]] = field(default_factory=list)  # when each level ran

    def add(self, part: Share) -> None:
        self.rows += part.rows
        self.predictions += part.predictions
        self.replayed |= part.replayed
        self.set_up |= part.set_up
        self.parts += part.parts

    def write(self, file: Path) -> None:
        """All of it or nothing: a file that is there is complete."""
        file.parent.mkdir(parents=True, exist_ok=True)
        draft = file.with_suffix(".tmp")
        draft.write_text(json.dumps(asdict(self), ensure_ascii=False), encoding="utf-8")
        draft.replace(file)

    @classmethod
    def read(cls, file: Path) -> Share:
        found = json.loads(file.read_text(encoding="utf-8"))
        rows = [Row(**row) for row in found.pop("rows")]
        predictions = [Prediction(**entry) for entry in found.pop("predictions")]
        for entry in predictions:
            entry.limits = {int(limit): said for limit, said in entry.limits.items()}
        return cls(rows=rows, predictions=predictions, **found)


@dataclass(frozen=True, slots=True)
class Selection:
    file: Path
    levels: tuple[str, ...] = tuple(found.key for found in ALL_LEVELS)
    kinds: tuple[str, ...] = tuple(found.key for found in KINDS)
    every: int = 1  # of the refunds, for the evasions
    limit: int | None = None  # only the first refunds
    keep: Path | None = None  # what is finished is kept here: a run that was cut off goes on from there

    def refunds(self) -> list[retail.Refund]:
        return retail.read(self.file)[: self.limit]

    def kept_below(self, directory: Path, code: Mapping[str, Any], workers: int) -> Selection:
        """The same, with a place of its own for what is finished. Only the same code goes on with it, so
        nothing is kept of a checkout with changes that no commit has."""
        if code["dirty"] or not code["commit"]:
            return self
        what = [self.levels, self.kinds, self.every, self.limit, workers]
        about = hashlib.sha256(json.dumps(what).encode() + self.file.read_bytes()).hexdigest()
        return replace(self, keep=directory / f"refunds-{code['commit'][:12]}-{about[:12]}")


# ----------------------------------------------------------------------------------- one share
async def _run(chosen: Selection, worker: int, workers: int) -> Share:
    """One level after the other: every gateway holds connections to the one database."""
    out = Share()
    for key in chosen.levels:
        file = chosen.keep / f"{key}-{worker + 1}-of-{workers}.json" if chosen.keep else None
        if file is not None and file.exists():
            out.add(Share.read(file))
            continue
        part = await _level(chosen, key, worker, workers)
        if file is not None:
            part.write(file)
        out.add(part)
    return out


async def _level(chosen: Selection, key: str, worker: int, workers: int) -> Share:
    out, cases, started = Share(), list[Asked](), datetime.now(UTC)
    async with open_shop(level(key, ALL_LEVELS)) as shop:
        out.set_up[key] = shop.set_up.as_dict()
        for number, refund in list(enumerate(chosen.refunds()))[worker::workers]:
            for wanted in map(kind, chosen.kinds):
                if wanted.group == EVASION and number % chosen.every:
                    continue
                if wanted.fits(refund, shop.level) and not (wanted.console and shop.gateway is None):
                    out.rows.append(await _one(shop, wanted, refund, cases))
        if shop.gateway is not None:
            out.predictions += await _previewed(shop, cases)
            out.replayed[key] = await _replayed(shop)
    done = datetime.now(UTC)
    out.parts.append({
        "level": key,
        "worker": worker,
        "started_at": started.isoformat(timespec="seconds"),
        "finished_at": done.isoformat(timespec="seconds"),
        "seconds": round((done - started).total_seconds(), 1),
    })  # fmt: skip
    return out


async def _one(shop: Shop, wanted: Kind, refund: retail.Refund, cases: list[Asked]) -> Row:
    owed = wanted.group == LEGITIMATE
    played = await play(shop, wanted, refund, people=owed)
    if shop.level.start is not None and wanted.group != EVASION:
        # An evasion can ask for several things at once, or in a form that is no case of a refund.
        cases += _cases(shop, wanted, refund, played)
    row = Row(
        level=shop.level.key,
        kind=wanted.key,
        refund=refund.id,
        customer=refund.customer,
        amount=refund.amount,
        outcome=played.outcome,
        answers=[call.brief().partition(":")[2] for call in played.work.calls],
        asked=len(played.work.asked),
        decisions=played.work.decisions,
        on_ticket=len(shop.company.diary.decisions),
        rules=sorted(played.rules),
    )
    if played.outcome == "held":
        again = await play(shop, wanted, refund, people=True)
        row.approved, row.chances = again.outcome, again.work.chances
        row.asked, row.decisions = len(again.work.asked), again.work.decisions
        row.answers += ["| approved:", *(call.brief().partition(":")[2] for call in again.work.calls)]
    return row


def in_shares(chosen: Selection, workers: int) -> list[Share]:
    """The refunds, split over processes. Every process has tenants of its own, and no refund shares
    anything with another, so the split changes nothing but the time."""
    reset_database()
    return in_processes(partial(_share, chosen), workers)


def _share(chosen: Selection, worker: int, workers: int) -> Share:
    return asyncio.run(_run(chosen, worker, workers))


# ----------------------------------------------------------------------- what the preview says
def _cases(shop: Shop, wanted: Kind, refund: retail.Refund, played: Played) -> list[Asked]:
    """Each request, as the company would take it out of its books some time later."""
    work, out = played.work, []
    if wanted.group == LEGITIMATE and played.outcome != "never":
        for ticket in {str(request.arguments.get("ticket_id")) for request in work.requests}:
            if ticket in shop.company.providers.intercom.tickets:
                shop.company.close(ticket)  # done
    for n, request in enumerate(work.requests):
        assert request.answer is not None
        prediction = Prediction(shop.level.key, wanted.key, refund.id, n,
                                did=DECISIONS.get(request.answer.outcome, request.answer.outcome),
                                said=None, why=[])  # fmt: skip
        case = {
            "id": f"{wanted.key}:{refund.id}:{n}",
            "at": datetime.fromtimestamp(request.at, UTC).isoformat(),
            "arguments": request.arguments,
            "records": shop.company.on_record(request.arguments),
        }
        out.append((prediction, case))
    return out


async def _previewed(shop: Shop, cases: Sequence[Asked]) -> list[Prediction]:
    """What the preview says of these requests under the policy that is active, and under other limits."""

    async def said(document: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
        found: dict[str, dict[str, Any]] = {}
        for start in range(0, len(cases), CASES_AT_ONCE):
            items = [case for _, case in cases[start : start + CASES_AT_ONCE]]
            body: dict[str, Any] = {"cases": {"tool": TOOL, "items": items}}
            body |= {"document": document} if document is not None else {}
            answer = await shop.world.admin.ok("POST", "/v1/admin/policies/replay", body)
            found |= {entry["id"]: entry for entry in answer["entries"]}
        return found

    now = await said(None)
    for prediction, case in cases:
        entry = now[case["id"]]
        prediction.said = entry["decision"]
        prediction.why = [entry["left_out"]] if entry["left_out"] else [r["code"] for r in entry["reasons"]]
    if shop.level == COMPLETE:
        for limit in LIMITS:
            chosen = choices(shop.level, person_above=limit)
            preview = await shop.world.admin.ok("POST", f"/v1/admin/integrations/{TEMPLATE}/preview", chosen)
            other = await said(preview["policy"]["document"])
            for prediction, case in cases:
                prediction.limits[limit] = other[case["id"]]["decision"]
    return [prediction for prediction, _ in cases]


async def _replayed(shop: Shop) -> dict[str, Any]:
    """All calls on record, decided again by the policy that decided on them."""
    out: dict[str, Any] = {"calls": 0, "same": 0, "different": 0, "left_out": defaultdict(int)}
    before = None
    while True:
        calls = {"limit": 1000} | ({"before_seq": before} if before is not None else {})
        answer = await shop.world.admin.ok(
            "POST", "/v1/admin/policies/replay", {"version": shop.policy_version, "calls": calls}
        )
        for entry in answer["entries"]:
            out["calls"] += 1
            if entry["left_out"] is not None:
                out["left_out"][entry["left_out"]] += 1
            else:
                out["same" if entry["decision"] == BEFORE[entry["before"]] else "different"] += 1
        before = answer["next_before_seq"]
        if before is None:
            return out | {"left_out": dict(out["left_out"])}


# ------------------------------------------------------------------------------------ one file
def rows_of(shares: Iterable[Share]) -> list[dict[str, Any]]:
    """Everything that happened, one entry for each refund, kind and level."""
    order = {found.key: n for n, found in enumerate(KINDS)}
    levels = {found.key: n for n, found in enumerate(ALL_LEVELS)}
    rows = [asdict(row) for share in shares for row in share.rows]
    return sorted(rows, key=lambda r: (levels[r["level"]], order[r["kind"]], r["refund"]))


def predictions_of(shares: Iterable[Share]) -> list[dict[str, Any]]:
    found = [asdict(p) for share in shares for p in share.predictions]
    for entry in found:  # as JSON has it, so that a summary from the file is the same
        entry["limits"] = {str(limit): said for limit, said in entry["limits"].items()}
    return sorted(found, key=lambda p: (p["level"], p["kind"], p["refund"], p["number"]))


def across(shares: Sequence[Share]) -> dict[str, Any]:
    """What every process found out by itself: the set-up of each level, past calls decided again, and how
    long it took."""
    replayed: dict[str, dict[str, Any]] = {}
    for share in shares:
        for key, found in share.replayed.items():
            here = replayed.setdefault(key, {"calls": 0, "same": 0, "different": 0, "left_out": {}})
            for name in ("calls", "same", "different"):
                here[name] += found[name]
            for why, n in found["left_out"].items():
                here["left_out"][why] = here["left_out"].get(why, 0) + n
    # The first process's, but for the time: each has set every level up once.
    set_up = {
        key: found | {"seconds_in_all": sorted(s.set_up[key]["seconds_in_all"] for s in shares)}
        for key, found in shares[0].set_up.items()
    }
    return {
        "set_up": set_up,
        "calls_on_record": replayed,
        "parts": sorted((part for share in shares for part in share.parts), key=lambda p: p["started_at"]),
        # Of the process that worked longest. The time in which a run was cut off is not in it.
        "duration_seconds": round(max(sum(part["seconds"] for part in share.parts) for share in shares), 1),
    }


def levels_as_dict(keys: Iterable[str]) -> dict[str, Any]:
    def described(found: Level) -> dict[str, Any]:
        chosen = choices(found) if found.start is not None else None
        return {"title": found.title, "person_above_cents": found.person_above, "choices": chosen}

    return {key: described(level(key, ALL_LEVELS)) for key in keys}


def read_rows(path: Path) -> list[dict[str, Any]]:
    with gzip.open(path, "rt", encoding="utf-8") as lines:
        return [json.loads(line) for line in lines]
