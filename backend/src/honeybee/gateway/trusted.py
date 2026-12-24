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
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from honeybee.canonical import arguments_sha256
from honeybee.gateway.connectors import Answer, ConnectorConfigError, check_auth
from honeybee.policy.facts import TrustedFacts

UNAVAILABLE = "facts_unavailable"
FOUND = "found"
DEFAULT_TIMEOUT_SECONDS = 3.0
MAX_TIMEOUT_SECONDS = 10.0
MAX_FIELDS = 20
MAX_TEXT = 1_000
MAX_ITEMS = 100
_PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]{0,63})\}")
_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_PATH = re.compile(r"[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}")
_SCALARS = {"string", "integer", "number", "boolean"}


def arguments_of(config: dict[str, Any]) -> frozenset[str]:
    """The arguments that name the record: it vouches for them, so they are not free text."""
    return frozenset(_PLACEHOLDER.findall(str(config.get("url", ""))))


def validate_facts(config: dict[str, Any], schema: dict[str, Any]) -> None:
    if not config:
        return
    unknown = set(config) - {"url", "auth", "fields", "timeout_seconds"}
    if unknown:
        raise ConnectorConfigError("facts has url, auth, fields and timeout_seconds")
    url = config.get("url")
    if not isinstance(url, str) or len(url) > 2048:
        raise ConnectorConfigError("facts.url is required")
    parts = urlsplit(_PLACEHOLDER.sub("x", url))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConnectorConfigError("facts.url must be an absolute http(s) URL")
    if parts.username or parts.password or parts.fragment:
        raise ConnectorConfigError("facts.url must be a plain URL; credentials go into facts.auth")
    host = re.split(r"[/?]", url.split("://", 1)[1], maxsplit=1)[0]
    if "{" in host or "{" in _PLACEHOLDER.sub("", url):
        raise ConnectorConfigError("facts.url takes the names of arguments in its path and query only")
    properties, required = schema.get("properties", {}), set(schema.get("required", []))
    for name in sorted(arguments_of(config)):
        kind = properties[name].get("type") if isinstance(properties.get(name), dict) else None
        if name not in required or not isinstance(kind, str) or kind not in _SCALARS:
            raise ConnectorConfigError(f"facts.url can only use required, plain arguments, not '{name}'")
    check_auth(config.get("auth"), "facts.auth")
    fields = config.get("fields", {})
    if not isinstance(fields, dict) or len(fields) > MAX_FIELDS:
        raise ConnectorConfigError(f"facts.fields names at most {MAX_FIELDS} fields of the answer")
    for name, path in fields.items():
        if not _NAME.fullmatch(name) or name == FOUND:
            raise ConnectorConfigError(f"facts.fields cannot name a fact '{str(name)[:64]}'")
        if not isinstance(path, str) or not _PATH.fullmatch(path):
            raise ConnectorConfigError(f"facts.fields.{name} must be a path such as request.status")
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


def read_answer(config: dict[str, Any], answer: Answer) -> TrustedFacts | None:
    """The facts in the records' answer; None when it does not settle what they say."""
    if answer.status == 404:
        return TrustedFacts({FOUND: False}, arguments_sha256(None))
    if answer.rejected or not answer.is_json or not isinstance(answer.payload, dict):
        return None  # a login page or a proxy's error page with status 200 is no record either
    found = {name: _at(answer.payload, path) for name, path in (config.get("fields") or {}).items()}
    values = {name: value for name, value in found.items() if value is not None}
    return TrustedFacts({FOUND: True, **values}, arguments_sha256(answer.payload))
