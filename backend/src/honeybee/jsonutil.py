"""Helpers for turning internal values into safe, bounded JSON."""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping
from datetime import date, datetime
from enum import Enum
from typing import Any

from honeybee.canonical import find_forbidden_char

MAX_EVIDENCE_BYTES = 16 * 1024


def jsonable(value: Any, *, max_depth: int = 12) -> Any:
    """Convert UUIDs, datetimes, enums, sets and tuples into plain JSON types."""
    if max_depth <= 0:
        return "…"
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime | date):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(k): jsonable(v, max_depth=max_depth - 1) for k, v in value.items()}
    if isinstance(value, set | frozenset):
        return sorted(jsonable(v, max_depth=max_depth - 1) for v in value)
    if isinstance(value, list | tuple):
        return [jsonable(v, max_depth=max_depth - 1) for v in value]
    return str(value)


def scrub_text(text: str) -> str:
    """Replace characters that canonical JSON rejects (controls, bidi overrides, ...)."""
    if find_forbidden_char(text) is None:
        return text
    return "".join(c if find_forbidden_char(c) is None else "�" for c in text)


def scrub(value: Any) -> Any:
    """``jsonable`` plus character scrubbing, for audit details and event evidence."""
    value = jsonable(value)
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {scrub_text(k): scrub(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    return value


def bounded(value: Any, max_bytes: int = MAX_EVIDENCE_BYTES) -> Any:
    """Keep stored JSON small: oversized values are replaced by a truncated preview."""
    raw = json.dumps(value, ensure_ascii=False, default=str)
    if len(raw.encode()) <= max_bytes:
        return value
    return {"truncated": True, "preview": raw[: max_bytes // 2]}
