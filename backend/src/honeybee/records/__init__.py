"""Trusted records of other systems, in a form that does not depend on the provider (ADR-0019).

A tool names its sources (``facts.records`` of the tool), one per kind of record::

    {"records": {
        "payment": {"provider": "stripe", "id": "payment_id", "secret": "stripe-read",
                    "objects": "payment_intent", "mode": "test", "customer": "metadata.customer_id"},
        "ticket":  {"provider": "intercom", "id": "ticket_id", "secret": "intercom-read",
                    "request": {"attribute": "Request type", "refund": ["Refund"]},
                    "payment": "Payment ID"}}}

``id`` is the argument of the call that names the record: all that the agent supplies. The rules see
``facts.payment.*``, ``facts.ticket.*`` and ``facts.customer.*``.

**What two records say together** is worked out here and not left to the rules: an authorization covers
the payment that it names, in its currency, and only once. :func:`combine` states what is left of it as
``facts.ticket.open_amount``: the approved amount less every refund of that payment since the approval,
whoever made it. When that cannot be known, the field is missing, and a person decides.

A new provider is a new :class:`Adapter` in :data:`ADAPTERS`. Policies, the engine, the gateway and the
console need no change.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from honeybee.records.base import (
    FIELDS,
    FOUND,
    MAX_AGE_SECONDS,
    About,
    Adapter,
    FieldType,
    Kind,
    Record,
    RecordRequest,
    Refund,
    Source,
    UnusableRecordError,
    value_at,
)
from honeybee.records.generic import JsonRecord, JsonRecords
from honeybee.records.intercom import APPROVED, IntercomTickets
from honeybee.records.stripe import StripePayments

__all__ = [
    "ADAPTERS",
    "FIELDS",
    "FOUND",
    "About",
    "Adapter",
    "ConfiguredSource",
    "FieldType",
    "Kind",
    "Record",
    "RecordRequest",
    "Refund",
    "Source",
    "SourceConfigError",
    "UnusableRecordError",
    "acting_problem",
    "combine",
    "is_provider_host",
    "parse_sources",
    "record_before",
    "stated",
    "value_at",
]

ADAPTERS: dict[str, Adapter[Any]] = {
    adapter.provider: adapter for adapter in (StripePayments(), IntercomTickets(), JsonRecords())
}
# The clocks of two providers may differ by this much. A refund this long before an approval counts as
# one made after it: rather ask a person than refund twice.
CLOCKS_DIFFER_SECONDS = 300


class SourceConfigError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ConfiguredSource:
    kind: Kind
    adapter: Adapter[Any]
    source: Any

    @property
    def host(self) -> str:
        return urlsplit(self.source.host_url()).hostname or ""


def is_provider_host(host: str | None) -> bool:
    """Whether a host is one that an adapter knows: another company's, which gets nothing of ours."""
    return host is not None and any(host.lower() in a.about.hosts for a in ADAPTERS.values())


def acting_problem(host: str | None, secret: str) -> str | None:
    """What is wrong with a credential for changing something at this host. Only providers that an adapter
    knows have an opinion."""
    problems = (a.acting_problem(secret) for a in ADAPTERS.values() if (host or "").lower() in a.about.hosts)
    return next((problem for problem in problems if problem is not None), None)


def parse_sources(config: Any, own_hosts: frozenset[str]) -> dict[Kind, ConfiguredSource]:
    """The sources that a tool's definition names. ``own_hosts``: the hosts that the operator of the
    gateway has allowed besides the providers' own, for a service with the same API. An administrator of a
    tenant cannot name one, or a server of their choice could state that a payment exists."""
    if not isinstance(config, Mapping) or not config:
        raise SourceConfigError("records names a payment, a ticket or a customer source")
    sources: dict[Kind, ConfiguredSource] = {}
    for name, given in config.items():
        where = f"records.{str(name)[:32]}"
        if name not in list(Kind):
            raise SourceConfigError(f"{where}: the kinds of records are {', '.join(Kind)}")
        kind = Kind(name)
        adapter = ADAPTERS.get(str(given.get("provider"))) if isinstance(given, Mapping) else None
        if adapter is None or kind not in adapter.kinds:
            choices = ", ".join(a.provider for a in ADAPTERS.values() if kind in a.kinds)
            raise SourceConfigError(f"{where}.provider must be one of: {choices}")
        try:
            source = adapter.settings.model_validate(dict(given))
            if isinstance(source, JsonRecord):
                source.check(kind)
        except ValidationError as exc:
            first = exc.errors()[0]
            path = ".".join(str(part) for part in (where, *first["loc"]))
            raise SourceConfigError(f"{path}: {first['msg']}"[:500]) from exc
        except ValueError as exc:
            raise SourceConfigError(f"{where}.{exc}"[:500]) from exc
        if source.max_age_seconds > MAX_AGE_SECONDS[kind]:
            raise SourceConfigError(f"{where}.max_age_seconds: at most {MAX_AGE_SECONDS[kind]} for a {kind}")
        _check_host(where, adapter, source.host_url(), own_hosts)
        sources[kind] = ConfiguredSource(kind, adapter, source)
    return sources


def _check_host(where: str, adapter: Adapter[Any], url: str, own_hosts: frozenset[str]) -> None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if not adapter.about.hosts:  # the company's own system
        if is_provider_host(host):
            raise SourceConfigError(f"{where}.url: {host} has an adapter of its own, use that")
        return
    plain = parts.scheme in ("http", "https") and not (parts.username or parts.query or parts.fragment)
    if host in adapter.about.hosts:
        if url != f"https://{host}":
            raise SourceConfigError(f"{where}.base_url must be https://{host}")
    elif not plain or url.endswith("/") or host not in {h.lower() for h in own_hosts}:
        official = " or ".join(f"https://{h}" for h in adapter.about.hosts)
        raise SourceConfigError(
            f"{where}.base_url must be {official}. Another host needs the consent of the gateway's operator "
            "(HONEYBEE_CONNECTOR_PRIVATE_HOSTS)"
        )


def stated(sources: Mapping[Kind, ConfiguredSource]) -> dict[Kind, frozenset[str]]:
    """The fields that the rules can ever see with these sources, what follows from two records included
    (:func:`combine`). A question that needs any other is always left to a person, or refused."""
    fields = {kind: found.adapter.states(found.source, kind) for kind, found in sources.items()}
    ticket, payment = fields.get(Kind.TICKET), sources.get(Kind.PAYMENT)
    if ticket is None:
        return fields
    tied = (
        payment is not None
        and {"approval", "payment", "currency"} <= ticket
        and {"id", "currency"} <= fields[Kind.PAYMENT]
    )
    countable = (
        payment is not None
        and {"approved_amount", "approved_at"} <= ticket
        and payment.adapter.lists_refunds(payment.source)
    )
    known = tied and ("open_amount" in ticket or countable)
    fields[Kind.TICKET] = ticket | {"open_amount"} if known else ticket - {"open_amount"}
    return fields


def record_before(
    configured: ConfiguredSource, record_id: str, payload: Mapping[str, Any] | None, at: int
) -> Record:
    """What the record said right before ``at``, from an answer of a later time (None: there is no such
    record). Refunds, approvals and changes made since are taken back. What cannot be known any more is
    left out, and what is taken as it is now is said in the notes. Raises :class:`UnusableRecordError`."""
    adapter, source, kind = configured.adapter, configured.source, configured.kind
    if payload is None or not adapter.recognizes(source, record_id):
        return Record.absent()
    record = adapter.read(source, record_id, adapter.before(source, payload, at), kind)
    values, notes, refunds = dict(record.values), list(record.notes), record.refunds
    if values.get("created_at") is not None and values["created_at"] >= at:
        return Record({FOUND: False}, notes=("It did not exist yet",))
    if record.as_of is not None and record.as_of < at:
        return record  # it is from before
    if kind is Kind.PAYMENT and values.get("refunded_amount"):
        if refunds is None:
            notes.append("Its refunds are not listed, so their sum is taken as it is now")
        else:
            since = sum(r.amount for r in refunds if r.created_at >= at)
            refunds = tuple(r for r in refunds if r.created_at < at)
            values["refunded_amount"] = max(0, values["refunded_amount"] - since)
            if values.get("status") == "paid":
                left = values["captured_amount"] - values["refunded_amount"]
                values["remaining_amount"] = min(left, values["remaining_amount"] + since)
    if values.get("disputed"):
        del values["disputed"]
        notes.append("It is disputed now. Whether it was then, it does not say")
    if (values.get("approved_at") or 0) >= at:
        values = {name: value for name, value in values.items() if name not in APPROVED}
        notes.append("Its approval is from later")
    return Record(values, as_of=record.as_of, refunds=refunds, notes=tuple(notes))


def combine(records: Mapping[Kind, Record]) -> dict[str, dict[str, Any]]:
    """The records of one call as the rules see them, with what follows from two of them together."""
    facts = {kind.value: dict(record.values) for kind, record in records.items()}
    ticket = facts.get(Kind.TICKET.value)
    if ticket is None:
        return facts
    stated = ticket.pop("open_amount", None)
    payment = records.get(Kind.PAYMENT)
    if payment is None or ticket.get("approval") != "approved":
        return facts
    for ours, theirs in (("payment", "id"), ("currency", "currency")):
        if ticket.get(ours) is None or ticket[ours] != payment.values.get(theirs):
            return facts
    if stated is None:
        approved, at = ticket.get("approved_amount"), ticket.get("approved_at")
        if approved is None or at is None or payment.refunds is None:
            return facts
        since = sum(r.amount for r in payment.refunds if r.created_at >= at - CLOCKS_DIFFER_SECONDS)
        stated = max(0, approved - since)
    ticket["open_amount"] = stated
    return facts
