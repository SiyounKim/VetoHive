"""What the policy makes of a line at each stage of connecting a company's systems (ADR-0028)."""

from __future__ import annotations

import base64
import hashlib
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import count
from typing import Any

from honeybee.canonical import canonical_json
from honeybee.domain import Decision
from honeybee.gateway.toolschema import TOOL_NAME
from honeybee.integrations import onboarding
from honeybee.integrations.refunds import (
    AMOUNT,
    DAY,
    HIGH_AMOUNT,
    NOT_YET,
    REFUNDS,
    TEMPLATE,
    RefundSettings,
)
from honeybee.policy.document import PolicyDocument
from honeybee.policy.engine import CONFIRMED, REFUTED, DecisionResult, named
from honeybee.policy.facts import EarlierCallFacts
from honeybee.records import FIELDS, FOUND, Kind, Record, combine, parse_sources
from honeybee.records.base import Refund, accounted_for, settled_amounts
from honeybee.replay import Bench
from honeybee.shadow.lines import COLUMNS, Limits, Line, Study, UnreadError, read

# ---------------------------------------------------------------------------- the stages, and a verdict
RUNS, PERSON, REFUSED, UNSAID = VERDICTS = ("runs", "person", "refused", "unsaid")
OTHER = "other"
OWN_RULE = "rule:"  # and the id of a rule that the company has written itself
# Why a refund does not run by itself. The keys: the column that speaks against it, or what else does.
WHY = {
    "payment.found": "There is no such payment",
    "payment.status": "The payment was never collected",
    "payment.remaining_amount": "More than was left of the payment",
    "payment.disputed": "The customer had disputed the payment with their bank",
    "payment.currency": "In another currency than your limit",
    "payment.created_at": "The payment was older than your refund period",
    "ticket.found": "The customer had not asked for it",
    "ticket.status": "The request was closed already",
    "ticket.request": "The customer had asked for something else",
    "ticket.customer": "Somebody asked for it who had not paid",
    "ticket.payment": "The request was about another payment",
    "authorization.found": "Nobody had authorized it",
    "authorization.status": "It was not authorized: refused, revoked or still open",
    "authorization.open_amount": "More than was left of the authorized amount",
    "authorization.currency": "Authorized in another currency",
    "authorization.customer": "Authorized for another customer",
    "authorization.payment": "Authorized for another payment",
    "authorization.valid_from": "Made before it was authorized, or before the authorization was good",
    "authorization.valid_until": "The authorization had expired",
    "customer.found": "Your customer records do not have them",
    "customer.status": "The customer was blocked, or no customer any more",
    "customer.refunds_allowed": "Your records say that this customer gets no refunds",
    "limit": "More than your limit, with what had gone back on the same payment before",
    "repeated": "Another refund of the same payment, shortly after one",
    "nobody_says_asked": "No system connected at this stage says that the customer asked",
    "nobody_says_authorized": "No system connected at this stage says that your company authorized it",
    OTHER: "Another part of your policy",
}
_NOBODY = {
    "customer_intent": "nobody_says_asked",
    "financial_authorization": "nobody_says_authorized",
    "execution_timing": "nobody_says_authorized",
}
EARLIER_REFUNDS = "payment.refunds"
# What a field of a rule follows from, where an export states something else.
_FROM = {
    "payment.remaining_amount": "payment.captured_amount",
    "payment.status": "payment.captured_amount",
    "customer.id": "payment.customer",
    "authorization.currency": "payment.currency",
    "authorization.customer": "payment.customer",
    "authorization.valid_from": "authorization.approved_at",
    "authorization.valid_until": "authorization.approved_at",
}


def explain(code: str) -> str:
    return WHY.get(code) or f"Your rule {code.removeprefix(OWN_RULE)}"


@dataclass(frozen=True, slots=True)
class Verdict:
    verdict: str
    why: tuple[str, ...] = ()  # keys of WHY, or a rule of the company's own
    lacks: tuple[str, ...] = ()  # columns, or a kind of record of which the line says nothing
    people: int = 0  # how many have to look at it, if any


@dataclass(frozen=True, slots=True)
class Stage:
    """How far a company has connected its systems."""

    id: str
    title: str
    kinds: frozenset[Kind]
    bench: Bench
    workflow: str  # its id in the policy
    rules_sha256: str  # of the policy, and of the tool with its records
    unanswered: frozenset[str]  # the questions that no system of this stage can answer
    codes: Mapping[str, tuple[str, tuple[str, ...]]]  # a condition as text -> (why, the fields it needs)

    def judge(self, line: Line, before: Sequence[Refund], limits: Limits) -> Verdict:
        records = {kind: record for kind in self.kinds if (record := _record(kind, line, before, limits))}
        facts = combine(records)
        lacking = {kind.value for kind in self.kinds - set(records)}
        now = datetime.fromtimestamp(line.at, UTC)
        window = timedelta(minutes=self.bench.policy.document.settings.duplicate_operation_window_minutes)
        latest = datetime.fromtimestamp(max((r.created_at for r in before), default=0), UTC)
        # As in the gateway: a payment whose refund ran within the window. A day alone cannot tell.
        earlier = None if line.day_only or latest <= now - window else EarlierCallFacts(False, latest)
        result = self.bench.decide(
            {f"{Kind.PAYMENT}_id": "payment", AMOUNT: line.amount},
            self.bench.seen(facts, "line", lacking),
            now,
            earlier=earlier,
        )
        return self._verdict(result, facts)

    def _verdict(self, result: DecisionResult, facts: Mapping[str, Mapping[str, Any]]) -> Verdict:
        if result.decision is Decision.ALLOW:
            return Verdict(RUNS)
        against: dict[str, Decision] = {}  # what speaks against it, and how strongly
        lacks: dict[str, None] = {}
        for answer in (a for report in result.evidence for a in report.answers if a.verdict != CONFIRMED):
            conditions = [self.codes.get(unmet, (OTHER, ())) for unmet in answer.unmet]
            needed = {path for _, paths in conditions for path in paths if _missing(path, facts)}
            absent = {path.partition(".")[0] for path in needed if _absent(path, facts)}
            if answer.verdict == REFUTED:
                against |= dict.fromkeys((code for code, _ in conditions), answer.effect)
            elif answer.question in self.unanswered:
                against[_NOBODY.get(answer.question, OTHER)] = answer.effect
            elif absent:  # the export says that there is none, and that is an answer
                against |= dict.fromkeys((f"{kind}.{FOUND}" for kind in sorted(absent)), answer.effect)
            else:
                lacks |= dict.fromkeys(sorted(_lacking(path, facts) for path in needed))
        for reason in result.reasons:
            if reason.effect is not Decision.ALLOW and reason.layer not in ("evidence", "context"):
                against[self._rule(reason.rule_id, reason.code)] = reason.effect
        why = tuple(sorted(against, key=lambda code: against[code] is not Decision.DENY))  # refusals first
        missing = tuple(lacks)
        if Decision.DENY in against.values():
            return Verdict(REFUSED, why, missing)
        if against:
            return Verdict(PERSON, why, missing, result.approvers_required)
        if missing:
            return Verdict(UNSAID, (), missing, 1)
        # Nothing that this module knows of. The policy has spoken all the same.
        return Verdict(REFUSED if result.decision is Decision.DENY else PERSON, (OTHER,), (), 1)

    def _rule(self, rule_id: str | None, code: str) -> str:
        if code == "duplicate_operation":
            return "repeated"
        if rule_id == self.workflow + HIGH_AMOUNT:
            return "limit"
        if rule_id == self.workflow + NOT_YET:
            return "authorization.valid_from"
        return f"{OWN_RULE}{rule_id}" if rule_id else OTHER


def _missing(path: str, facts: Mapping[str, Mapping[str, Any]]) -> bool:
    kind, _, what = path.partition(".")
    return what not in facts.get(kind, {})


def _absent(path: str, facts: Mapping[str, Mapping[str, Any]]) -> bool:
    return facts.get(path.partition(".")[0], {}).get(FOUND) is False


def _lacking(path: str, facts: Mapping[str, Mapping[str, Any]]) -> str:
    """The column to fill in, or the kind of record of which the line says nothing."""
    kind = path.partition(".")[0]
    if kind not in facts:
        return kind
    if path == "authorization.open_amount":  # what was approved, less what has gone back since then
        for name in ("authorization.approved_amount", "authorization.approved_at", "payment.currency"):
            if _missing(name, facts):
                return name
        return EARLIER_REFUNDS
    return _FROM.get(path, path)


def _record(kind: Kind, line: Line, before: Sequence[Refund], limits: Limits) -> Record | None:
    """What the line says about a record, None where it says nothing. What stands on one line belongs
    together: unless it says otherwise, the request, the authorization and the customer are its payment's."""
    said = dict(line.says.get(kind, {}))
    payment = line.says.get(Kind.PAYMENT, {})
    ours = {"id": payment.get("id", "payment"), "customer": payment.get("customer")}
    if kind is Kind.PAYMENT:
        said["id"] = ours["id"]
        captured, stated = said.pop("captured_amount", None), said.pop("refunded_amount", None)
        if captured:
            said.setdefault("status", "paid")
        refunded = sum(r.amount for r in before) if stated is None else stated
        if captured is not None:
            refunded = min(refunded, captured)  # more cannot go back: nothing is left of it
        said |= settled_amounts(said.get("status"), captured, refunded, None, tuple(before))
        return Record({FOUND: True, **said}, refunds=accounted_for(refunded, tuple(before)))
    if not said:
        return None
    if said.get(FOUND) is False:
        return Record.absent()
    if kind is Kind.CUSTOMER:
        said["id"] = ours["customer"]
    else:
        said.setdefault("payment", ours["id"])
    if kind is Kind.AUTHORIZATION:
        said |= {"operation": "refund"} | {
            name: value
            for name, value in (("customer", ours["customer"]), ("currency", payment.get("currency")))
            if name not in said
        }
        decided = said.get("approved_at")
        if decided is not None:
            said.setdefault("valid_from", decided)
            said.setdefault("valid_until", max(decided, said["valid_from"]) + limits.approval_days * DAY)
    return Record({FOUND: True, **{name: value for name, value in said.items() if value is not None}})


def _nobodys_key() -> dict[str, str]:
    """A public key without a private one: the point is a digest. Nothing will ever be signed with it."""
    point = base64.urlsafe_b64encode(hashlib.sha256(b"nobody").digest()).rstrip(b"=").decode()
    return {"kty": "OKP", "crv": "Ed25519", "kid": "nobody", "x": point}


def _sources(kinds: Iterable[Kind], with_refunds_allowed: bool) -> dict[str, dict[str, Any]]:
    """Where the records would be. That says which questions the policy can ask, and nobody is asked."""
    found: dict[str, dict[str, Any]] = {}
    for kind in kinds:
        url = f"https://{kind}.invalid/{{id}}"
        if kind is Kind.AUTHORIZATION:
            found[kind.value] = {
                "provider": "authority", "id": f"{Kind.PAYMENT}_id", "url": url, "issuer": "nobody",
                "audience": "nobody", "keys": [_nobodys_key()],
            }  # fmt: skip
            continue
        stated = {column.name.partition(".")[2] for column in COLUMNS if column.name.startswith(f"{kind}.")}
        if kind is Kind.CUSTOMER and not with_refunds_allowed:
            stated.discard("refunds_allowed")
        names = sorted((stated | {"id"}) - {FOUND})
        words = {name: values for name in names if isinstance(values := FIELDS[kind][name], tuple)}
        found[kind.value] = {
            "provider": "json", "id": f"{kind}_id", "url": url, "fields": {name: name for name in names},
            "values": {name: {word: [word] for word in values} for name, values in words.items()},
            "echo": "nonce",
        } | ({"refunds": {"path": "refunds"}} if kind is Kind.PAYMENT else {})  # fmt: skip
    return found


def tool_name(base: PolicyDocument) -> str:
    """What the refunds are called in the policy. A company that has the workflow in it already gets it tried
    on the tool that it is for, with all the rules that it has for that tool. Any other company would get a
    new tool, so this has a name that the policy does not mention: rules for another tool that is called the
    same by chance ask for records that these refunds do not have."""
    for workflow in base.workflows:
        ours = re.fullmatch(rf"{TEMPLATE}(-\d+)?", workflow.id) and len(workflow.tools) == 1
        if ours and re.fullmatch(TOOL_NAME, workflow.tools[0]):  # and no pattern
            return workflow.tools[0]
    usual, mentioned = RefundSettings.model_fields["tool"].default, base.model_dump_json()
    names = (usual if n == 1 else f"{usual}_{n}" for n in count(1))
    return next(name for name in names if f'"{name}"' not in mentioned)


def stages(limits: Limits, base: PolicyDocument, *, refunds_allowed: bool = False) -> tuple[Stage, ...]:
    """The starting points of the ready-made workflow, each with the policy that it would come with, on top of
    ``base``. ``refunds_allowed``: whether the company's customer records say who may have refunds."""
    settings = RefundSettings(tool=tool_name(base), **limits.model_dump(exclude={"approval_days"}))
    found = []
    for point in REFUNDS.starting_points:
        kinds = frozenset(Kind(kind) for kind in point.sources)
        records = _sources(sorted(kinds), refunds_allowed)
        plan = onboarding.plan(
            REFUNDS, settings, parse_sources(records, None), records, base.model_dump(mode="json")
        )
        document = PolicyDocument.model_validate(plan.policy)
        workflow = next(w for w in document.workflows if w.id == plan.workflow["id"])
        codes = {}
        for _, evidence in workflow.evidence.questions():
            for condition in evidence.conditions:
                paths = [p for p in (condition.attr, condition.value_from) if p and p.startswith("facts.")]
                needs = tuple(path.removeprefix("facts.") for path in paths)
                # What is compared with the payment speaks about the other record.
                about = [name for name in needs if not name.startswith(f"{Kind.PAYMENT}.")] or list(needs)
                codes[named(condition)] = (about[0] if about and about[0] in WHY else OTHER, needs)
        unanswered = {q["question"] for q in onboarding.coverage(plan) if q["answered_by"] != "records"}
        bench = Bench(plan.tool, document)
        rules = canonical_json({"policy": bench.policy.content_hash, "tool": plan.tool})
        rules_sha256 = hashlib.sha256(rules.encode()).hexdigest()
        stage = Stage(
            point.id, point.title, kinds, bench, workflow.id, rules_sha256, frozenset(unanswered), codes
        )
        found.append(stage)
    return tuple(found)


# ------------------------------------------------------------------------------------- the whole file
@dataclass(frozen=True, slots=True)
class Judged:
    line: Line
    verdicts: tuple[Verdict, ...]  # one for each stage


@dataclass(frozen=True, slots=True)
class Problem:
    """A line that was left out."""

    line: int
    column: str
    why: str


@dataclass(frozen=True, slots=True)
class Result:
    study: Study
    stages: tuple[Stage, ...]
    judged: tuple[Judged, ...]  # in the order of the file
    problems: tuple[Problem, ...]
    columns: tuple[str, ...]  # what the export says anything about


def evaluate(study: Study, rows: Iterable[tuple[int, Mapping[str, Any]]], base: PolicyDocument) -> Result:
    """``rows``: the number of each line, and its cells by the names of :data:`COLUMNS`. ``base``: the policy
    that the workflow is put into."""
    lines, problems = [], []
    for number, cells in rows:
        try:
            lines.append(read(number, cells, study.writing))
        except UnreadError as exc:
            problems.append(Problem(number, exc.column, exc.why))
    said = {f"{kind}.{name}" for line in lines for kind, fields in line.says.items() for name in fields}
    said |= {"at", "amount", "outcome"} if lines else set()
    said |= {"by_a_person"} if any(line.by_a_person is not None for line in lines) else set()
    said |= {"minutes"} if any(line.minutes is not None for line in lines) else set()
    found = stages(study.limits, base, refunds_allowed="customer.refunds_allowed" in said)
    made: dict[str, list[Refund]] = defaultdict(list)  # what the file has gone back on each payment
    judged = []
    for line in sorted(lines, key=lambda one: (one.at, one.number)):
        payment = line.says.get(Kind.PAYMENT, {}).get("id")
        before = tuple(made[payment]) if payment is not None else ()
        judged.append(Judged(line, tuple(stage.judge(line, before, study.limits) for stage in found)))
        if payment is not None and line.outcome == "made":
            made[payment].append(Refund(line.amount, line.at))
    judged.sort(key=lambda one: one.line.number)
    columns = tuple(column.name for column in COLUMNS if column.name in said)
    return Result(study, found, tuple(judged), tuple(problems), columns)
