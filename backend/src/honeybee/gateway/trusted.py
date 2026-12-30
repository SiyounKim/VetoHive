"""What the customer's own records say about a call, asked before each decision (ADR-0015).

An agent's permission says what it may do in general. Whether anybody wants *this* refund, for this
amount, only the payment system knows, and an agent that follows injected text will claim that
somebody does. So a tool can name the record that settles it (``facts`` of the tool)::

    {"url": "https://payments.internal/v1/refund-requests/{payment_id}",
     "auth": {"type": "bearer", "secret": "payments-read"},
     "fields": {"request_status": "request.status", "approved_amount": "request.amount"},
     "timeout_seconds": 3}

* The gateway asks, not the agent, while it inspects the call: a GET without side effects, with its
  own credential and a receipt that authorizes nothing but the question. The agent supplies the
  arguments that name the record and nothing else, and it is never shown the answer.
* It asks only for a call that the agent may make at all (:func:`honeybee.policy.engine.entitlement`),
  so an agent without the capability cannot use it to reach the system of record.
* The rules see the named fields as ``facts.<name>``, and ``facts.found`` says whether there is a
  record (HTTP 404: there is none). A field that is missing, or that is no plain value or list of
  plain values, is left out; a rule that needs it then fails closed.
* No answer, or one that cannot be read, means that the records are unavailable, and the call is
  denied (``facts_unavailable``). No setting relaxes that: the decision depends on them.
* The digest of the whole answer goes into the approval (which is void once the record has
  changed) and into the receipt of the call (``fct``). The resource compares it with its own
  record in the transaction that has the effect, so nothing can change in between. For that, the
  answer must depend on the record only: no timestamps of the question, no counters of reads.
* Another company that performs the operation gets no receipt and compares nothing. Then the answer has
  to show by itself that it is no older copy (ADR-0027): ``"echo": "nonce"`` names the field in which the
  service repeats the value of the question's header ``Honeybee-Nonce``. That field is no part of the
  record. Without it, a person decides about every call that changes something.

This is for a service of the company's own that already knows what is wanted. Records of a payment
provider, a support desk, a CRM or the financial authority have another form, ``{"records": {...}}``
(:mod:`honeybee.records`, :mod:`honeybee.gateway.lookups`, ADR-0019): several systems, each asked in its own
way, and none of them knows the whole story.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from honeybee.canonical import arguments_sha256
from honeybee.gateway.connectors import (
    Answer,
    ConnectorConfigError,
    check_auth,
    gets_receipt,
    unusable_in_url,
)
from honeybee.policy.facts import TrustedFacts
from honeybee.records import (
    RETIRED,
    Kind,
    SourceConfigError,
    address_of,
    is_provider_host,
    parse_sources,
    unproven,
)

UNAVAILABLE = "facts_unavailable"
RECORDS = "records"
FOUND = "found"
THE_RECORD = "record"  # what the one record of a service of the company's own is called for people
DEFAULT_TIMEOUT_SECONDS = 3.0
MAX_TIMEOUT_SECONDS = 10.0
MAX_FIELDS = 20
MAX_TEXT = 1_000
MAX_ITEMS = 100
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,63})\}")
_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_PATH = re.compile(r"[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}")
_FIELD = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SCALARS = {"string", "integer", "number", "boolean"}


def arguments_of(config: dict[str, Any]) -> frozenset[str]:
    """The arguments that name the record: it vouches for them, so they are not free text."""
    if RECORDS in config:
        named = (source.get("id") for source in config[RECORDS].values())
        return frozenset(name for name in named if isinstance(name, str))
    return frozenset(_PLACEHOLDER.findall(str(config.get("url", ""))))


def time_limit(config: Mapping[str, Any]) -> float:
    """How long the answers may take, in seconds: all of them are asked for at the same time."""
    asked = config[RECORDS].values() if RECORDS in config else (config,)
    return max(float(source.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)) for source in asked)


def never_current(config: Mapping[str, Any], connector: Mapping[str, Any] | None) -> frozenset[str]:
    """The records of a tool that will never show that they are of now, whatever they say. A person decides
    about each of its calls that would change something (ADR-0027)."""
    if RECORDS in config:
        return frozenset(kind.value for kind in unproven(parse_sources(config[RECORDS], None)))
    return frozenset() if "echo" in config or gets_receipt(connector) else frozenset({THE_RECORD})


def authority_of(config: Mapping[str, Any] | None) -> str | None:
    """Where the financial authority is that a tool relies on (host and port), if it names one."""
    source = ((config or {}).get(RECORDS) or {}).get(Kind.AUTHORIZATION.value)
    return address_of(str(source.get("url", ""))) if isinstance(source, Mapping) else None


def changes_at(connector: Mapping[str, Any] | None, side_effect: str) -> str | None:
    """Where a tool can change something (host and port), as far as its definition shows. No tool may at the
    address of a financial authority: an agent that could write there would authorize itself."""
    connector = connector or {}
    reads = side_effect in ("none", "read") and str(connector.get("method", "POST")).upper() == "GET"
    return None if reads else address_of(str(connector.get("url", ""))) or None


def unusable_arguments(config: dict[str, Any], args: Mapping[str, Any]) -> list[str]:
    """The arguments that cannot name a record in a URL."""
    template = str(config.get("url", ""))
    if RECORDS in config:
        template = "".join(f"{{{name}}}" for name in arguments_of(config))
    return unusable_in_url(template, args)


def _validate_sources(
    config: dict[str, Any], schema: dict[str, Any], own_hosts: frozenset[str], acting_with: str | None
) -> None:
    if set(config) != {RECORDS}:
        raise ConnectorConfigError("facts has records, or else url, auth, fields, echo and timeout_seconds")
    for kind, given in config[RECORDS].items() if isinstance(config[RECORDS], dict) else ():
        for name in sorted(RETIRED & set(given)) if isinstance(given, dict) else ():
            raise ConnectorConfigError(
                f"facts.records.{kind}.{name} is no setting any more: answers have to be of now"
            )
    try:
        sources = parse_sources(config[RECORDS], own_hosts)
    except SourceConfigError as exc:
        raise ConnectorConfigError(f"facts.{exc}") from exc
    for kind, configured in sources.items():
        _check_names_record(schema, configured.source.id, f"facts.records.{kind}.id")
        if hasattr(configured.source, "auth"):
            check_auth(configured.source.auth, f"facts.records.{kind}.auth")
        if acting_with in configured.source.secrets():
            raise ConnectorConfigError(
                f"facts.records.{kind} reads with '{acting_with}', the credential that the tool acts with. "
                "It needs one of its own that can only read"
            )


def _check_names_record(schema: dict[str, Any], name: str, where: str) -> None:
    prop = schema.get("properties", {}).get(name)
    kind = prop.get("type") if isinstance(prop, dict) else None
    if name not in set(schema.get("required", [])) or not isinstance(kind, str) or kind not in _SCALARS:
        raise ConnectorConfigError(f"{where} can only use required, plain arguments, not '{name}'")


def validate_facts(
    config: dict[str, Any],
    schema: dict[str, Any],
    own_hosts: frozenset[str] = frozenset(),
    connector: Mapping[str, Any] | None = None,
) -> None:
    """``own_hosts``: as for :func:`honeybee.records.parse_sources`. ``connector``: of the same tool."""
    if not config:
        return
    if RECORDS in config:
        _validate_sources(config, schema, own_hosts, ((connector or {}).get("auth") or {}).get("secret"))
        return
    unknown = set(config) - {"url", "auth", "fields", "echo", "timeout_seconds"}
    if unknown:
        raise ConnectorConfigError("facts has url, auth, fields, echo and timeout_seconds")
    url = config.get("url")
    if not isinstance(url, str) or len(url) > 2048:
        raise ConnectorConfigError("facts.url is required")
    parts = urlsplit(_PLACEHOLDER.sub("x", url))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConnectorConfigError("facts.url must be an absolute http(s) URL")
    if parts.username or parts.password or parts.fragment:
        raise ConnectorConfigError("facts.url must be a plain URL; credentials go into facts.auth")
    if is_provider_host(parts.hostname):  # "succeeded" there is no word about what anybody wants
        raise ConnectorConfigError(f"facts.url: {parts.hostname} is read through facts.records")
    host = re.split(r"[/?]", url.split("://", 1)[1], maxsplit=1)[0]
    if "{" in host or "{" in _PLACEHOLDER.sub("", url):
        raise ConnectorConfigError("facts.url takes the names of arguments in its path and query only")
    for name in sorted(arguments_of(config)):
        _check_names_record(schema, name, "facts.url")
    check_auth(config.get("auth"), "facts.auth")
    fields = config.get("fields", {})
    if not isinstance(fields, dict) or len(fields) > MAX_FIELDS:
        raise ConnectorConfigError(f"facts.fields names at most {MAX_FIELDS} fields of the answer")
    for name, path in fields.items():
        if not _NAME.fullmatch(name) or name == FOUND:
            raise ConnectorConfigError(f"facts.fields cannot name a fact '{str(name)[:64]}'")
        if not isinstance(path, str) or not _PATH.fullmatch(path):
            raise ConnectorConfigError(f"facts.fields.{name} must be a path such as request.status")
    echo = config.get("echo")
    if echo is not None and not (isinstance(echo, str) and _FIELD.fullmatch(echo)):
        raise ConnectorConfigError("facts.echo names a field of the answer, at its top level")
    timeout = config.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if isinstance(timeout, bool) or not isinstance(timeout, int | float):
        raise ConnectorConfigError("facts.timeout_seconds must be a number")
    if not 0 < timeout <= MAX_TIMEOUT_SECONDS:
        raise ConnectorConfigError(f"facts.timeout_seconds must be in (0, {MAX_TIMEOUT_SECONDS:g}]")


def _plain(value: Any) -> bool:
    return isinstance(value, bool | int | float) or (isinstance(value, str) and len(value) <= MAX_TEXT)


def _at(payload: Any, path: str) -> Any:
    for key in path.split("."):
        if not isinstance(payload, dict) or key not in payload:
            return None
        payload = payload[key]
    if _plain(payload):
        return payload
    if isinstance(payload, list) and len(payload) <= MAX_ITEMS and all(_plain(v) for v in payload):
        return payload
    return None


def read_answer(
    config: Mapping[str, Any], answer: Answer, nonce: str | None = None, *, compared: bool = True
) -> TrustedFacts | None:
    """The facts in the records' answer; None when it does not settle what they say. ``nonce``: what the
    question said, for a service that repeats it. ``compared``: whoever performs the operation compares the
    record with its own (:func:`honeybee.gateway.connectors.gets_receipt`)."""
    payload, echo = answer.payload, config.get("echo")
    repeated = nonce is not None and isinstance(payload, dict) and payload.get(str(echo)) == nonce
    only_dated = frozenset() if repeated or compared else frozenset({THE_RECORD})
    if answer.status == 404:
        return TrustedFacts({FOUND: False}, arguments_sha256(None), unproven=only_dated)
    if answer.rejected or not answer.is_json or not isinstance(payload, dict):
        return None  # a login page or a proxy's error page with status 200 is no record either
    if echo is not None and not repeated:
        return None  # made for another question
    if answer.kept_by_a_cache and (echo is not None or not compared):
        return None  # by its own word it is an older one, and nobody would notice later
    record = {name: value for name, value in payload.items() if name != echo}
    found = {name: _at(record, path) for name, path in (config.get("fields") or {}).items()}
    values = {name: value for name, value in found.items() if value is not None}
    return TrustedFacts({FOUND: True, **values}, arguments_sha256(record), unproven=only_dated)
