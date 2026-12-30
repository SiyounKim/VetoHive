"""Asks other systems for the records that a decision rests on (ADR-0019, ADR-0026, ADR-0027).

One question per source (:mod:`honeybee.records`), all at the same time, each with its own credential and
its own time limit. They are asked twice about a call: before the decision, and again right before anything
is sent (``GatewayService._confirm``). Nothing is kept: a record that was right a minute ago says nothing
about now.

**An answer counts only when it was made after the question.** One that a cache has kept (``Age``), that is
dated before the question or ahead of our clock, or whose record is of an earlier time by its own word, is
none, however short that time is. No setting relaxes it.

**An answer has to show it** (:class:`honeybee.records.Shown`), because whatever stands in between can put
a new date on an old copy. It repeats a random value of the question, or its provider has given it a number
that the answer before did not have. One that has nothing but its date to show is read, so that what speaks
against the operation counts, and a person decides (``unproven``). Where clocks differ, only the date of one
that repeats the value may be off by a minute.

When there is no usable answer about the payment, the call is denied, whatever the others say: what is left
of it cannot be guessed (``facts_unavailable``, HTTP 503). What was wrong is on record for operators; the
agent learns only that it may try again. Any other record a person can look at for themselves
(:data:`honeybee.records.PERSON_INSTEAD`), so without it the call waits for one.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from secrets import token_urlsafe
from typing import Any

from honeybee.canonical import arguments_sha256
from honeybee.detection.dlp import redact_value
from honeybee.gateway.connectors import Answer, ConnectorError, ConnectorRegistry, SecretResolver
from honeybee.policy.facts import TrustedFacts
from honeybee.records import (
    CLOCK_OFF_SECONDS,
    FOUND,
    NONCE_HEADER,
    PERSON_INSTEAD,
    Asked,
    ConfiguredSource,
    Kind,
    Record,
    Shown,
    UnusableRecordError,
    UnverifiedRecordError,
    combine,
)

log = logging.getLogger("honeybee.lookups")

CLOCKS_DIFFER_SECONDS = 2.0  # by how much another system's clock may differ from ours
DATE_STEP_SECONDS = 1.0  # a Date has no fractions: an answer of 12:00:00.9 says 12:00:00
NONCE_BYTES = 24


@dataclass(frozen=True, slots=True)
class Lookup:
    """What came of asking one source."""

    configured: ConfiguredSource
    record_id: str
    record: Record | None  # None: there was no usable answer
    problem: str | None = None  # why; a code, then details without values
    as_of: datetime | None = None
    seconds: float = 0.0
    unverified: bool = False  # it did not prove who made it, for whom or for which question
    shown_by: Shown | None = None  # by what it shows that it was made for this question. None: by its date
    number: str | None = None  # its provider's number for it

    @property
    def result(self) -> str:
        if self.unverified:
            return "unverified"
        if self.record is None:
            return "stale" if (self.problem or "").startswith(("stale", "undated")) else "unavailable"
        return "found" if self.record.values[FOUND] else "not_found"

    def provenance(self) -> dict[str, Any]:
        """Where the record comes from, for people. The credential by its name."""
        source = self.configured.source
        told = {
            "provider": self.configured.adapter.provider,
            "host": self.configured.host,
            "record": self.record_id,
            "result": self.result,
            "as_of": self.as_of.isoformat() if self.as_of is not None else None,
            "shown_by": self.shown_by.value if self.shown_by is not None else None,
            "credential": ", ".join(sorted(source.secrets())) or None,
            "problem": self.problem,
            "notes": list(self.record.notes) if self.record is not None else [],
        }
        return {name: value for name, value in told.items() if value not in (None, [])}

    def confirmation(self) -> dict[str, Any]:
        """What the second answer adds to the first one's :meth:`provenance`."""
        return {k: v for k, v in self.provenance().items() if k in ("result", "as_of", "shown_by", "problem")}


def proofs(lookups: Sequence[Lookup]) -> dict[str, dict[str, Any]]:
    """What lets somebody else check later who said what a decision rests on: the key, the digest and the
    signed statement as it came, because one changed character would make it worthless. A statement that
    names somebody by an address, a number of a card or the like is not kept, only its digest."""
    kept = {}
    for found in lookups:
        if found.record is None or not found.record.proof:
            continue
        personal = redact_value(dict(found.record.values), {"*"})[1]
        proof = {k: v for k, v in found.record.proof.items() if k != "statement" or not personal}
        kept[found.configured.kind.value] = proof
    return kept


def dated(answer: Answer, now: datetime, took: float, *, repeats: bool = False) -> datetime:
    """When the answer to a question of ``now``, which came ``took`` seconds later, was made. Raises
    :class:`UnusableRecordError` when its headers do not say, or say that it was before the question.
    ``repeats``: the answer has the random value of the question in it. Then its date is not needed, but it
    must not say the contrary."""
    if answer.kept_by_a_cache:
        raise UnusableRecordError("stale", "a cache has kept the answer")
    if repeats and answer.date is None:
        return now
    try:
        made = parsedate_to_datetime(answer.date) if answer.date is not None else None
    except (ValueError, TypeError):
        made = None
    if made is None or made.tzinfo is None:
        raise UnusableRecordError("undated", "the answer does not say when it was made")
    before, differ = (now - made).total_seconds(), CLOCK_OFF_SECONDS if repeats else CLOCKS_DIFFER_SECONDS
    if before > differ + DATE_STEP_SECONDS:
        raise UnusableRecordError("stale", f"made {before:.0f} s before the question")
    if -before > took + differ:
        raise UnusableRecordError("undated", "the answer is dated ahead of our clock")
    return now if repeats else made.astimezone(UTC)


def _read(configured: ConfiguredSource, record_id: str, answer: Answer, asked: Asked) -> Record:
    if answer.status == 404 and configured.adapter.says_absent(answer.payload):
        configured.adapter.opened(configured.source, answer.payload, asked)  # an old copy can say so, too
        return Record.absent()
    if answer.refused_authorization:
        raise UnusableRecordError("not_permitted", f"the credential may not read it (HTTP {answer.status})")
    if answer.status == 429:
        raise UnusableRecordError("rate_limited", "too many requests to this provider")
    if answer.rejected:
        raise UnusableRecordError("refused", f"HTTP {answer.status}")
    if not answer.is_json or not isinstance(answer.payload, dict):
        raise UnusableRecordError("unreadable", "the answer is no JSON object")
    adapter, source = configured.adapter, configured.source
    said, proof = adapter.opened(source, answer.payload, asked)
    return replace(adapter.read(source, record_id, said, configured.kind), proof=proof)


async def ask(
    configured: ConfiguredSource,
    args: Mapping[str, Any],
    connectors: ConnectorRegistry,
    secrets: SecretResolver,
    now: datetime,
    earlier: Lookup | None = None,
) -> Lookup:
    """``earlier``: what came of the same question about the same call before."""
    adapter, source = configured.adapter, configured.source
    record_id = str(args[source.id])
    if not adapter.recognizes(source, record_id):
        return Lookup(configured, record_id, Record.absent(), as_of=now, shown_by=Shown.NAME)

    async def checked(name: str, host: str) -> str:
        secret = await secrets(name, host)
        problem = adapter.secret_problem(source, secret)
        if problem is not None:
            raise ConnectorError("credential_refused", problem)
        return secret

    started = time.perf_counter()
    record, as_of, number, problem, unverified = None, None, None, None, False
    asked = Asked(token_urlsafe(NONCE_BYTES), int(now.timestamp()))
    shown_by = adapter.shown_by(source)
    try:
        request = adapter.request(source, record_id)
        if shown_by is Shown.NONCE:
            request = replace(request, headers={**request.headers, NONCE_HEADER: asked.nonce})
        answer = await connectors.read(request, checked, source.timeout_seconds)
        read, number = _read(configured, record_id, answer, asked), answer.number
        as_of = dated(answer, now, time.perf_counter() - started, repeats=shown_by is Shown.NONCE)
        if shown_by is not Shown.NONCE:
            if number is None:
                shown_by = None
            elif earlier is not None and number == earlier.number:
                raise UnusableRecordError("stale", "it is the same answer as before, kept by a cache")
        if read.as_of is not None:
            as_of = min(as_of, datetime.fromtimestamp(read.as_of, UTC))
            before = (now - as_of).total_seconds()
            if before > CLOCKS_DIFFER_SECONDS + DATE_STEP_SECONDS:
                raise UnusableRecordError("stale", f"the record is from {before:.0f} s before the question")
        record = read
    except (UnusableRecordError, ConnectorError) as exc:
        problem, unverified = str(exc), isinstance(exc, UnverifiedRecordError)
    except Exception as exc:  # a mistake of ours must not become a record either
        log.exception("reading a %s at %s failed", configured.kind, adapter.provider)
        problem = type(exc).__name__
    return Lookup(
        configured,
        record_id,
        record,
        problem,
        as_of,
        time.perf_counter() - started,
        unverified,
        shown_by if record is not None else None,
        number,
    )


async def ask_all(
    sources: Mapping[Kind, ConfiguredSource],
    args: Mapping[str, Any],
    connectors: ConnectorRegistry,
    secrets: SecretResolver,
    now: datetime,
    earlier: Sequence[Lookup] = (),
) -> tuple[Lookup, ...]:
    """``earlier``: the lookups of the first round, when this is the second."""
    first = {found.configured.kind: found for found in earlier}
    questions = (
        ask(configured, args, connectors, secrets, now, first.get(kind))
        for kind, configured in sources.items()
    )
    return tuple(await asyncio.gather(*questions))


def one_name(lookups: Sequence[Lookup]) -> str | None:
    """The payment that a call is about, by the system that keeps it and the one name it has there. None
    when the call names no payment, or no record of one was read."""
    for found in lookups:
        if found.configured.kind is Kind.PAYMENT and found.record is not None:
            return f"{found.configured.address}/{found.record.one_name or found.record_id}"
    return None


def trusted_facts(lookups: Sequence[Lookup]) -> TrustedFacts | None:
    """What the records say, None when one is missing that no person can stand in for
    (:data:`PERSON_INSTEAD`). The digest is over the fields that the rules can see and where they come from,
    not over the answers: those hold a link or a counter that changes by itself, and an approval must not
    become void by that. It covers what is missing as well: an approval that was given without somebody's
    word does not hold once that is there, whatever it says."""
    records = {found.configured.kind: found.record for found in lookups if found.record is not None}
    missing = {found.configured.kind for found in lookups if found.record is None}
    if missing - PERSON_INSTEAD:
        return None
    values = combine(records)
    origin = {
        found.configured.kind.value: [found.configured.adapter.provider, found.configured.host]
        for found in lookups
    }
    told: dict[str, Any] = {"records": values, "origin": origin}
    if missing:
        told["missing"] = sorted(missing)
    return TrustedFacts(
        values,
        arguments_sha256(told),
        frozenset(kind.value for kind in missing),
        {found.configured.kind.value: found.provenance() for found in lookups},
        unproven=frozenset(
            found.configured.kind.value
            for found in lookups
            if found.record is not None and found.shown_by is None
        ),
    )
