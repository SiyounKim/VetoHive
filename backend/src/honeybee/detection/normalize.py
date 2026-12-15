"""Text extraction and normalization views for detectors (threat T12).

Attackers obfuscate instructions with Unicode confusables, invisible characters, leetspeak,
encodings and Unicode *tag characters* (invisible ASCII copies). Detectors therefore scan several
views of the same text:

* ``normalized``: NFKC, invisible characters removed, common Cyrillic/Greek confusables folded
  to Latin, lower-cased, whitespace collapsed
* ``deleet``: the normalized view with digit/symbol substitutions reverted
* ``decoded``: bounded decoding of base64 / hex / percent-encoded segments
* ``smuggled``: ASCII hidden in Unicode tag characters (U+E0020..U+E007E)

All work is bounded (input length, number and size of decoded segments).
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

MAX_SCAN_CHARS = 50_000
MAX_DECODED_SEGMENTS = 6
MAX_DECODED_CHARS = 20_000

_CONFUSABLES = str.maketrans(
    {
        # Cyrillic
        "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c",
        "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l", "ԛ": "q",
        "ԝ": "w", "ɡ": "g", "ո": "n", "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h",
        "О": "o", "Р": "p", "С": "c", "Т": "t", "Х": "x", "І": "i", "Ј": "j", "Ѕ": "s",
        # Greek
        "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
        "χ": "x", "Α": "a", "Β": "b", "Ε": "e", "Ζ": "z", "Η": "h", "Ι": "i", "Κ": "k", "Μ": "m",
        "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Υ": "y", "Χ": "x",
    }
)  # fmt: skip
_LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "|": "l"}
)
_WS = re.compile(r"\s+")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){20,}\b")
_PCT = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
_LATIN = re.compile(r"[a-zA-Z]")
_NONLATIN_LETTER = re.compile(r"[Ͱ-ϿЀ-ӿ]")


@dataclass(frozen=True, slots=True)
class TextViews:
    raw: str
    normalized: str
    deleet: str
    decoded: tuple[str, ...] = ()
    smuggled: str = ""
    invisible_chars: int = 0
    mixed_script_words: int = 0
    truncated: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def scan_views(self) -> Iterator[tuple[str, str]]:
        yield "normalized", self.normalized
        if self.deleet != self.normalized:
            yield "deleet", self.deleet
        for i, d in enumerate(self.decoded):
            yield f"decoded[{i}]", d
        if self.smuggled:
            yield "smuggled", self.smuggled


def iter_strings(value: Any, path: str = "$", _budget: list[int] | None = None) -> Iterator[tuple[str, str]]:
    """Yield (json_path, string) for every string (keys included) in a JSON-like value."""
    budget = _budget if _budget is not None else [10_000]
    if budget[0] <= 0:
        return
    budget[0] -= 1
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield f"{path}.{k}#key", k
            yield from iter_strings(v, f"{path}.{k}", budget)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from iter_strings(v, f"{path}[{i}]", budget)


# Windows overlap by more than the longest pattern match, so nothing is split unseen.
WINDOW_OVERLAP = 2_000


def text_windows(text: str, window: int = MAX_SCAN_CHARS, overlap: int = WINDOW_OVERLAP) -> list[str]:
    """Overlapping windows of at most ``window`` characters that together cover ``text``."""
    if len(text) <= window:
        return [text]
    step = window - overlap
    return [text[i : i + window] for i in range(0, len(text) - overlap, step)]


def flatten_text(value: Any, limit: int = MAX_SCAN_CHARS, *, max_nodes: int = 10_000) -> str:
    if isinstance(value, str):
        return value[:limit]
    parts: list[str] = []
    total = 0
    for _, s in iter_strings(value, "$", [max_nodes]):
        parts.append(s)
        total += len(s) + 1
        if total >= limit:
            break
    return "\n".join(parts)[:limit]


def _strip_invisible(text: str) -> tuple[str, int, str]:
    out: list[str] = []
    smuggled: list[str] = []
    removed = 0
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            removed += 1
            if 0xE0020 <= cp <= 0xE007E:
                smuggled.append(chr(cp - 0xE0000))
            continue
        if ch in "\t\n\r":
            out.append(ch)
            continue
        if unicodedata.category(ch) in ("Cf", "Cc"):
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed, "".join(smuggled)


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for c in text if c.isprintable() or c in "\n\t")
    return good / len(text)


def _decode_segments(text: str) -> list[str]:
    decoded: list[str] = []
    budget = MAX_DECODED_CHARS
    for m in _B64.finditer(text):
        if len(decoded) >= MAX_DECODED_SEGMENTS or budget <= 0:
            break
        seg = m.group(0)
        if seg.isalpha() or seg.isdigit():  # plain words/numbers are not encodings
            continue
        try:
            padded = seg + "=" * (-len(seg) % 4)
            raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
            candidate = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if len(candidate) >= 8 and _printable_ratio(candidate) > 0.9:
            decoded.append(candidate[:budget])
            budget -= len(candidate)
    for m in _HEX.finditer(text):
        if len(decoded) >= MAX_DECODED_SEGMENTS or budget <= 0:
            break
        try:
            candidate = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_ratio(candidate) > 0.9:
            decoded.append(candidate[:budget])
            budget -= len(candidate)
    if _PCT.search(text) and len(decoded) < MAX_DECODED_SEGMENTS:
        candidate = unquote(text)
        if candidate != text:
            decoded.append(candidate[:budget])
    return decoded


def normalize_basic(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = text.translate(_CONFUSABLES)
    return _WS.sub(" ", text).strip().lower()


def build_views(text: str) -> TextViews:
    truncated = len(text) > MAX_SCAN_CHARS
    text = text[:MAX_SCAN_CHARS]
    visible, invisible, smuggled = _strip_invisible(text)
    mixed = 0
    for word in visible.split():
        if len(word) > 3 and _LATIN.search(word) and _NONLATIN_LETTER.search(word):
            mixed += 1
    normalized = normalize_basic(visible)
    deleet = normalized.translate(_LEET)
    decoded = tuple(normalize_basic(d) for d in _decode_segments(visible))
    return TextViews(
        raw=text,
        normalized=normalized,
        deleet=deleet,
        decoded=decoded,
        smuggled=normalize_basic(smuggled) if smuggled else "",
        invisible_chars=invisible,
        mixed_script_words=mixed,
        truncated=truncated,
    )
