"""Strict JSON parsing, argument canonicalization and operation hashing.

These functions close parser-differential policy bypasses (design review W13):

* **Duplicate keys** are rejected: the policy check and the executor must never see different
  values for the same key.
* **NaN/Infinity** and integers outside the IEEE-754 safe range are rejected, so the number
  cannot change meaning between Python and the JavaScript/Go services behind a connector.
* **Invisible and control characters** (C0/C1 controls except tab/newline/CR, Unicode format
  characters such as bidi overrides, zero-width space, BOM and *tag characters*, surrogates and
  private-use characters) are rejected. Tag characters (U+E0000 block) are used for "ASCII
  smuggling" of instructions that humans cannot see.
* Strings are **NFC-normalized**, and the canonical value is exactly what is executed and hashed.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from decimal import Decimal
from typing import Any

MAX_SAFE_INT = 2**53 - 1
# ZWNJ/ZWJ are legitimate in several scripts and in emoji sequences.
_ALLOWED_FORMAT_CHARS = {"\u200c", "\u200d"}
_ALLOWED_CONTROLS = {"\t", "\n", "\r"}


class CanonicalizationError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalizationError("duplicate_key", key[:64])
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise CanonicalizationError("non_finite_number", name)


def parse_json_strict(raw: bytes | str, *, max_bytes: int, max_depth: int) -> Any:
    data = raw.encode() if isinstance(raw, str) else raw
    if len(data) > max_bytes:
        raise CanonicalizationError("payload_too_large", f"{len(data)} > {max_bytes}")
    try:
        value = json.loads(data, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except CanonicalizationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CanonicalizationError("invalid_json", str(exc)[:200]) from exc
    _check_depth(value, max_depth)
    return value


def _check_depth(value: Any, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise CanonicalizationError("too_deep", f"> {max_depth}")
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)


def find_forbidden_char(text: str) -> str | None:
    """Return a description of the first forbidden character, or None."""
    for ch in text:
        if ch in _ALLOWED_CONTROLS or ch in _ALLOWED_FORMAT_CHARS:
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co"):
            return f"U+{ord(ch):04X} ({cat})"
    return None


def canonicalize_string(text: str) -> str:
    bad = find_forbidden_char(text)
    if bad is not None:
        raise CanonicalizationError("forbidden_character", bad)
    return unicodedata.normalize("NFC", text)


def canonicalize(value: Any) -> Any:
    """Return the canonical form of a JSON value or raise CanonicalizationError."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CanonicalizationError("integer_out_of_range")
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise CanonicalizationError("non_finite_number")
        # Integral floats are canonicalized to int so 5 and 5.0 hash identically.
        if value.is_integer() and abs(value) <= MAX_SAFE_INT:
            return int(value)
        return value
    if isinstance(value, str):
        return canonicalize_string(value)
    if isinstance(value, list):
        return [canonicalize(v) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalizationError("non_string_key")
            ck = canonicalize_string(k)
            if ck in out:  # two keys that differ only by normalization
                raise CanonicalizationError("duplicate_key_after_normalization", ck[:64])
            out[ck] = canonicalize(v)
        return out
    raise CanonicalizationError("unsupported_type", type(value).__name__)


def canonical_json(value: Any) -> str:
    """Deterministic serialization: sorted keys, no whitespace, UTF-8, finite numbers only."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_canonical(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode()).hexdigest()


def _es_number(value: int | float) -> str:
    """A finite number as ECMAScript prints it (RFC 8785, section 3.2.2.3)."""
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CanonicalizationError("integer_out_of_range")
        return str(value)
    if value != value or value in (float("inf"), float("-inf")):
        raise CanonicalizationError("non_finite_number")
    if value == 0:
        return "0"  # also for -0.0
    # repr() and ECMAScript agree on the digits (the shortest that round-trip), not on the layout.
    sign, raw, exponent = Decimal(repr(value)).as_tuple()
    assert isinstance(exponent, int)
    digits = "".join(map(str, raw)).lstrip("0")
    stripped = digits.rstrip("0")
    exponent += len(digits) - len(stripped)
    count, point = len(stripped), len(stripped) + exponent  # the decimal point's position
    if count <= point <= 21:
        text = stripped + "0" * (point - count)
    elif 0 < point <= 21:
        text = f"{stripped[:point]}.{stripped[point:]}"
    elif -6 < point <= 0:
        text = "0." + "0" * -point + stripped
    else:
        mantissa = stripped if count == 1 else f"{stripped[0]}.{stripped[1:]}"
        text = f"{mantissa}e{'+' if point > 0 else '-'}{abs(point - 1)}"
    return "-" + text if sign else text


def jcs(value: Any) -> str:
    """The JSON Canonicalization Scheme (RFC 8785), which any resource can recompute in its own
    language. :func:`canonical_json` is Honeybee's own form, and what stored hashes use; the two
    differ only in how numbers with an exponent are printed and in how keys outside the Basic
    Multilingual Plane sort."""
    if value is None or isinstance(value, bool | str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int | float):
        return _es_number(value)
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))  # by UTF-16 code unit
        return "{" + ",".join(f"{json.dumps(k, ensure_ascii=False)}:{jcs(value[k])}" for k in keys) + "}"
    raise CanonicalizationError("unsupported_type", type(value).__name__)


def arguments_sha256(args: Any) -> str:
    """The digest of a call's canonical arguments: on its record, and in its receipt."""
    return hashlib.sha256(jcs(args).encode()).hexdigest()


def effect_sha256(*, tenant_id: str, tool_name: str, identifying_args: dict[str, Any]) -> str:
    """Identifies what a call would change, whoever asks for it (honeybee.gateway.duplicates)."""
    effect = {"v": 1, "tenant": tenant_id, "tool": tool_name, "args": identifying_args}
    return hashlib.sha256(jcs(effect).encode()).hexdigest()


def operation_hash(
    *,
    tenant_id: str,
    agent_id: str,
    user_subject: str | None,
    tool_name: str,
    tool_definition_hash: str,
    canonical_args: Any,
) -> str:
    """Identity of one concrete operation. Approvals are bound to it (design review W6).

    Any change to who, on whose behalf, which tool definition or which arguments yields a
    different hash, so an approval cannot be reused for a different operation.
    """
    return sha256_canonical(
        {
            "v": 1,
            "tenant": tenant_id,
            "agent": agent_id,
            "user": user_subject,
            "tool": tool_name,
            "tool_def": tool_definition_hash,
            "args": canonical_args,
        }
    )
