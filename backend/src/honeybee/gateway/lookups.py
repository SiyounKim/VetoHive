"""Asks other systems for the records that a decision rests on (ADR-0019, ADR-0026).

One question per source (:mod:`honeybee.records`), all at the same time, each with its own credential and
its own time limit, before every decision. Nothing is kept: a record that was right a minute ago says
nothing about now.

A record counts only while it is **fresh**: the answer has to say when it was made (``Date``, less the
``Age`` that a cache adds, or the time that the record itself states, whichever is earlier), and that must
not be longer ago than the source's ``max_age_seconds``. An answer without a date, or with one that lies
ahead, does not say how old it is.

When one source has no usable answer, the call is denied, whatever the others say: a policy that would
have refused it because of that record could not know (``facts_unavailable``, HTTP 503). What was wrong is
on record for operators; the agent learns only that it may try again.

The financial authority is the exception (:data:`honeybee.records.PERSON_INSTEAD`): when it has not
answered, or its statement does not prove itself (``unverified``), nobody has authorized the operation, and
that is a question that a person can answer. So the call waits for one.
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
    FOUND,
    NONCE_HEADER,
    PERSON_INSTEAD,
    Asked,
    ConfiguredSource,
    Kind,
    Record,
    UnusableRecordError,
    UnverifiedRecordError,
    combine,
)

log = logging.getLogger("honeybee.lookups")

CLOCK_TOLERANCE_SECONDS = 60  # by how much another system's clock may be ahead of ours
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
            "credential": ", ".join(sorted(source.secrets())) or None,
            "problem": self.problem,
            "notes": list(self.record.notes) if self.record is not None else [],
        }
        return {name: value for name, value in told.items() if value not in (None, [])}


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


def _made_at(answer: Answer) -> datetime | None:
    """When the answer was made, None when its headers do not say."""
    if answer.date is None:
        return None
    try:
        made = parsedate_to_datetime(answer.date)
        age = int(answer.age) if answer.age is not None else 0
    except (ValueError, TypeError):
        return None
    if made.tzinfo is None or age < 0:
        return None
    return datetime.fromtimestamp(made.timestamp() - age, UTC)


def _read(configured: ConfiguredSource, record_id: str, answer: Answer, asked: Asked) -> Record:
    if answer.status == 404 and configured.adapter.says_absent(answer.payload):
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
) -> Lookup:
    adapter, source = configured.adapter, configured.source
    record_id = str(args[source.id])
    if not adapter.recognizes(source, record_id):
        return Lookup(configured, record_id, Record.absent(), as_of=now)

    async def checked(name: str, host: str) -> str:
        secret = await secrets(name, host)
        problem = adapter.secret_problem(source, secret)
        if problem is not None:
            raise ConnectorError("credential_refused", problem)
        return secret

    started = time.perf_counter()
    record, as_of, problem, unverified = None, None, None, False
    asked = Asked(token_urlsafe(NONCE_BYTES), int(now.timestamp()))
    try:
        request = adapter.request(source, record_id)
        if adapter.wants_nonce(source):
            request = replace(request, headers={**request.headers, NONCE_HEADER: asked.nonce})
        answer = await connectors.read(request, checked, source.timeout_seconds)
        read = _read(configured, record_id, answer, asked)
        made = _made_at(answer)
        if made is None:
            raise UnusableRecordError("undated", "the answer does not say when it was made")
        as_of = made if read.as_of is None else min(made, datetime.fromtimestamp(read.as_of, UTC))
        age = (now - as_of).total_seconds()
        if age < -CLOCK_TOLERANCE_SECONDS:
            raise UnusableRecordError("undated", "the answer is dated ahead of our clock")
        if age > source.max_age_seconds:
            raise UnusableRecordError(
                "stale", f"{age:.0f} s old, at most {source.max_age_seconds} s are allowed"
            )
        record = read
    except (UnusableRecordError, ConnectorError) as exc:
        problem, unverified = str(exc), isinstance(exc, UnverifiedRecordError)
    except Exception as exc:  # a mistake of ours must not become a record either
        log.exception("reading a %s at %s failed", configured.kind, adapter.provider)
        problem = type(exc).__name__
    return Lookup(configured, record_id, record, problem, as_of, time.perf_counter() - started, unverified)


async def ask_all(
    sources: Mapping[Kind, ConfiguredSource],
    args: Mapping[str, Any],
    connectors: ConnectorRegistry,
    secrets: SecretResolver,
    now: datetime,
) -> tuple[Lookup, ...]:
    questions = (ask(configured, args, connectors, secrets, now) for configured in sources.values())
    return tuple(await asyncio.gather(*questions))


def trusted_facts(lookups: Sequence[Lookup]) -> TrustedFacts | None:
    """What the records say, None when one is missing that no person can stand in for
    (:data:`PERSON_INSTEAD`). The digest is over the fields that the rules can see and where they come from,
    not over the answers: those hold a link or a counter that changes by itself, and an approval must not
    become void by that. It covers what is missing as well: an approval that was given without the
    authority's word does not hold once that is there, whatever it says."""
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
    )
