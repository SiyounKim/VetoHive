"""Where memory came from: labels that travel with it (ADR-0016).

An agent's memory outlives the session that wrote it. What a session wrote after reading untrusted
content is untrusted content for every later reader, and no reader can tell that from the text. So
the gateway says it: with each write to a memory store it sends a label, which the store keeps with
the entry and returns when the entry is read (``memory`` of the tool). The label states whether the
writing session was clean, and it is authenticated with a key that only the gateway has.

Writing (category ``memory_write``, ``{"store": "notes", "content": ["text"]}``): the label covers
the tenant, the store and the arguments named in ``content``. ``trusted`` means that neither the
session, nor what carries over to it from the agent's other sessions, holds untrusted content, and
that the call was inspected completely and nothing in it looked like an injection. A person's
approval lets a write happen; it does not change where the text came from, so it does not change the
label either.

Reading (category ``memory_read``, ``{"store": "notes", "entries": "notes", "content": ["text"],
"label": "provenance"}``): the gateway checks each entry's label against the entry. Without a valid
one the entry is untrusted: it was written around the gateway, changed since, or moved here from
another store. The agent gets each entry with ``trust`` in place of the label, and reading an untrusted
one marks its session like any other untrusted content. With ``"untrusted": "omit"`` such
entries are left out instead.

Only the fields in ``content`` are covered. Of a trusted entry's other fields, the agent gets those
that cannot carry a text (numbers, dates, identifiers); the rest is dropped, or changing it in the
store would put words into a trusted entry's mouth. A ``memory_read`` tool without this configuration
returns untrusted content, all of it.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any

from honeybee.canonical import CanonicalizationError, arguments_sha256, jcs
from honeybee.domain import ToolCategory
from honeybee.gateway.connectors import ConnectorConfigError
from honeybee.security.crypto import KeyRing

HEADER = "X-Honeybee-Provenance"
TRUSTED, UNTRUSTED = "trusted", "untrusted"
_PURPOSE = "memory-provenance"
_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PATH = re.compile(r"[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}")
_LABEL = re.compile(r"hb1\.([0-9]{1,9})\.(trusted|untrusted)\.([0-9a-f-]{36})\.([0-9a-f]{64})")
_NO_TEXT = re.compile(r"[A-Za-z0-9:.+_@-]{0,64}")  # an id, a date, a version: one word
MAX_ENTRIES = 1_000


def _names(config: dict[str, Any]) -> list[str]:
    return list(config.get("content") or [])


def validate_memory(
    config: dict[str, Any], *, category: str, execution_mode: str, schema: dict[str, Any]
) -> None:
    if not config:
        return
    reading = category == ToolCategory.MEMORY_READ
    if not reading and category != ToolCategory.MEMORY_WRITE:
        raise ConnectorConfigError("memory is for tools of category memory_write or memory_read")
    if execution_mode != "execute":
        raise ConnectorConfigError("memory needs execution_mode execute: the gateway carries the labels")
    allowed = {"store", "content"} | ({"entries", "label", "untrusted"} if reading else set())
    if not set(config) <= allowed:
        raise ConnectorConfigError(f"memory of a {category} tool has {', '.join(sorted(allowed))}")
    if not _NAME.fullmatch(str(config.get("store", ""))):
        raise ConnectorConfigError("memory.store must name the store")
    content = config.get("content")
    if not isinstance(content, list) or not 0 < len(content) <= 20:
        raise ConnectorConfigError("memory.content lists the fields that a label covers")
    if not all(isinstance(name, str) and _NAME.fullmatch(name) and name != "trust" for name in content):
        raise ConnectorConfigError("memory.content lists names of fields, and trust is the gateway's own")
    if not reading:
        undeclared = sorted(set(content) - set(schema.get("properties", {})))
        if undeclared:
            raise ConnectorConfigError(f"memory.content names unknown argument '{undeclared[0][:64]}'")
        return
    entries = config.get("entries")
    if entries is not None and (not isinstance(entries, str) or not _PATH.fullmatch(entries)):
        raise ConnectorConfigError("memory.entries must be a path such as notes")
    if not _NAME.fullmatch(str(config.get("label", ""))) or config["label"] in content:
        raise ConnectorConfigError("memory.label must name the field that holds an entry's label")
    if config.get("untrusted", "label") not in ("label", "omit"):
        raise ConnectorConfigError("memory.untrusted must be label or omit")


def _message(tenant_id: uuid.UUID, store: str, trust: str, call: str, content: dict[str, Any]) -> bytes:
    present = {name: value for name, value in content.items() if value is not None}
    covered = [1, str(tenant_id), store, trust, call, arguments_sha256(present)]
    return jcs(covered).encode()


def label(
    keys: KeyRing, config: dict[str, Any], *, tenant_id: uuid.UUID, tool_call_id: uuid.UUID, trust: str,
    args: dict[str, Any],
) -> str:  # fmt: skip
    """The label that goes to the store with this write."""
    content = {name: args.get(name) for name in _names(config)}
    message = _message(tenant_id, str(config["store"]), trust, str(tool_call_id), content)
    version, mac = keys.mac(message, purpose=_PURPOSE)
    return f"hb1.{version}.{trust}.{tool_call_id}.{mac}"


def trust_of(keys: KeyRing, config: dict[str, Any], *, tenant_id: uuid.UUID, entry: Any) -> str | None:
    """What the entry's label says about it; None when it has no label that belongs to it."""
    if not isinstance(entry, dict):
        return None
    match = _LABEL.fullmatch(str(entry.get(str(config["label"]), "")))
    if match is None:
        return None
    version, trust, call, mac = match.groups()
    content = {name: entry.get(name) for name in _names(config)}
    try:
        message = _message(tenant_id, str(config["store"]), trust, call, content)
    except CanonicalizationError:
        return None
    return trust if keys.verify_mac(message, int(version), mac, purpose=_PURPOSE) else None


@dataclass(frozen=True, slots=True)
class Checked:
    """A memory store's answer, with every entry marked."""

    payload: Any
    trusted: int = 0
    untrusted: int = 0  # among them those without a valid label, and those left out
    unlabelled: int = 0
    omitted: int = 0

    @property
    def delivers_untrusted(self) -> bool:
        return self.untrusted > self.omitted

    def as_dict(self) -> dict[str, int]:
        return {
            "trusted": self.trusted,
            "untrusted": self.untrusted,
            "unlabelled": self.unlabelled,
            "omitted": self.omitted,
        }


def _shown(entry: dict[str, Any], config: dict[str, Any], trust: str) -> dict[str, Any]:
    covered = set(_names(config))

    def keep(name: str, value: Any) -> bool:
        if name in covered or trust == UNTRUSTED:
            return True
        return value is None or isinstance(value, bool | int | float) or (
            isinstance(value, str) and _NO_TEXT.fullmatch(value) is not None
        )  # fmt: skip

    shown = {k: v for k, v in entry.items() if k != config["label"] and keep(k, v)}
    return shown | {"trust": trust}


def check(keys: KeyRing, config: dict[str, Any], *, tenant_id: uuid.UUID, payload: Any) -> Checked:
    """Check the entries in a store's answer. What is not where the configuration says, or is not an
    entry at all, counts as untrusted."""
    path = str(config["entries"]).split(".") if config.get("entries") else []
    found = payload
    for key in path:
        if not isinstance(found, dict) or key not in found:
            return Checked(payload, untrusted=1, unlabelled=1)
        found = found[key]
    single = isinstance(found, dict)
    entries = [found] if single else found
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        return Checked(payload, untrusted=1, unlabelled=1)
    omit = config.get("untrusted", "label") == "omit"
    out: list[Any] = []
    trusted = untrusted = unlabelled = omitted = 0
    for entry in entries:
        trust = trust_of(keys, config, tenant_id=tenant_id, entry=entry)
        unlabelled += trust is None
        if trust == TRUSTED:
            trusted += 1
        else:
            untrusted += 1
            if omit:
                omitted += 1
                continue
        out.append(_shown(entry, config, trust or UNTRUSTED) if isinstance(entry, dict) else entry)
    marked: Any = (out[0] if out else None) if single else out
    payload = _replaced(payload, path, marked) if path else marked
    return Checked(payload, trusted, untrusted, unlabelled, omitted)


def _replaced(payload: dict[str, Any], path: list[str], value: Any) -> dict[str, Any]:
    head, rest = path[0], path[1:]
    return payload | {head: value if not rest else _replaced(payload[head], rest, value)}
