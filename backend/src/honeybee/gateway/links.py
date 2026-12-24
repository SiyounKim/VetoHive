"""Where a call's arguments lead their reader: a deterministic reading, not a detector.

A ``release`` rule may let an agent write to the person whose data it has read, although it has
also read untrusted content (ADR-0015). That person may have the data. But the text can still carry
what the untrusted content put there, and what makes a message dangerous to its reader is somewhere
to go with it: a link to follow, an address to write to, a number to call or to pay into.
``request.contact_points`` lists them all, so a rule can demand that they are the company's own
(``all_in``), or ask for a person when one is not (``not_all_in``):

* the host of everything that a mail client, a chat client or a browser could turn into a link, and
  of every e-mail address,
* every name on a social network or messenger (``@acme_help``), and
* every number of seven digits or more, however it is grouped (digits only: ``18005550100``).

What the trusted record of the call says itself does not count: a customer's own telephone number, in
an answer about what is on file about them (map it in the tool's ``facts``).

It errs towards seeing them. The text is read as it stands, with HTML entities decoded, and with
percent-encoding decoded as well; anything that looks like ``name.tld`` counts, with or without a
scheme. A word such as ``invoice.pdf`` and a long invoice number count too: that costs a release, and
a person decides instead. Dates do not count. A number in words is not seen, and text that leads its
reader nowhere is not judged here at all.

The text is the agent's, so every step takes time in proportion to its length: no pattern here can
start over inside what it has already read, and a text of characters that stand for many others each
is not read at all. It is listed as :data:`UNREADABLE`, which no rule can name.
"""

from __future__ import annotations

import html
import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from typing import Any
from urllib.parse import unquote

# What a name in a link consists of: ASCII letters, digits, "-", "_", dots, and every character that
# is neither ASCII nor a space. A letter from another script or a combining mark next to a known
# name therefore makes it a different name, as it does in a browser.
_RUN = re.compile(r"[0-9A-Za-z_.\-\u0080-\U0010ffff]+")
_IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
# After "//", or after the scheme with any number of slashes, whatever stands there is a host:
# browsers accept "\\" for "/", and "http:/host" and "http:host" as well. So it is after the "@" of
# an e-mail address.
_AUTHORITY = re.compile(
    r"(?:\b(?:https?|ftp|wss?):[/\\]*|(?<![/\\])[/\\]{2,}|(?<=[\w.+\-])@)([^\s/\\?#\"'<>]{1,300})",
    re.IGNORECASE,
)
_HANDLE = re.compile(r"(?<![\w.+\-@/])@([\w.\-]{2,64})")
# A browser reads the full stop of Chinese and Japanese as a dot, but it also ends their sentences:
# outside a link it counts where a Latin name goes on.
_FULL_STOP = "\u3002"
_DOT = re.compile(rf"{_FULL_STOP}(?=[0-9A-Za-z])")
# Schemes that need no host to do harm.
_ACTIVE = re.compile(r"\b(javascript|vbscript)\s*:|\b(data)\s*:\s*[\w.+-]+/", re.IGNORECASE)
# The part of an e-mail address before the "@", at the start of a word: not a host.
_LOCAL_PART = re.compile(r"(?<![^\s<(\"',;:])[\w.+-]{1,64}@(?=[^\s@])")
# Character references with more digits than any character has. Python refuses to read very long
# ones, and that must not leave the rest of the text undecoded.
_LEADING_ZEROS = re.compile(r"(&#[xX]?)0+(?=[0-9a-fA-F])")
_NO_CHARACTER = re.compile(r"&#(?:[0-9]{8,}|[xX][0-9a-fA-F]{8,});?")
_POINTING = re.compile(r"[0-9./\\:%&@]")  # without one of these, nothing is found in Latin text
_AFTER_HOST = ".,;:!)]}*_"  # punctuation around a link in a sentence, never the end of a name
# Korean, Japanese and other languages write on without a space: "acme.example\ub85c". No top-level
# domain mixes Latin letters with letters of a script without upper and lower case, so there the name
# ends. (Other characters stay: some of them stand for Latin letters in a browser, as "\u00df" does.)
_NO_DOMAIN = re.compile(r"[0-9_\-]|[A-Za-z]$")  # how no top-level domain begins, or all there is of it
_LATIN_LABEL = re.compile(r"[0-9A-Za-z\-]+")
_TAG = re.compile(r"<[^<>]*>")
# Seven digits or more, with up to three separators between any two of them.
_MIN_DIGITS = 7
_NUMBER = re.compile(rf"[0-9](?:[\s().\-/+]{{0,3}}[0-9]){{{_MIN_DIGITS - 1},}}")
_DAY, _MONTH, _YEAR = "(?:0?[1-9]|[12][0-9]|3[01])", "(?:0?[1-9]|1[0-2])", "(?:19|20)[0-9]{2}"
_DATE = re.compile(
    rf"(?<![0-9])(?:{_YEAR}([-./]\s?){_MONTH}\1{_DAY}|{_DAY}([-./]\s?){_DAY}\2{_YEAR})(?![0-9])"
)
UNREADABLE = "?"
_MAX_EXPANSION = 4  # ordinary text hardly grows: the longest common case is one "…" for three dots


class _UnreadableError(Exception):
    pass


def _unescaped(text: str) -> str:
    if "&" not in text:
        return text
    return html.unescape(_NO_CHARACTER.sub("\ufffd", _LEADING_ZEROS.sub(r"\1", text)))


def _normal(text: str) -> str:
    if text.isascii():
        return text
    normal = unicodedata.normalize("NFKC", text)
    if len(normal) > _MAX_EXPANSION * len(text):
        raise _UnreadableError
    text = normal
    others: dict[int, str | None] = {}
    for c in set(text):
        if c.isascii():
            continue
        category = unicodedata.category(c)
        if category == "Cf":  # invisible
            others[ord(c)] = None
        elif category == "Nd":  # a digit of another script
            others[ord(c)] = str(unicodedata.decimal(c))
    return text.translate(others) if others else text


def _without_suffix(host: str) -> str:
    """``host`` without a word that was written on to it in another script."""
    if host.isascii():
        return host
    *name, last = host.split(".")
    latin = _LATIN_LABEL.match(last)
    if name and latin and latin.end() < len(last) and unicodedata.category(last[latin.end()]) == "Lo":
        return ".".join([*name, latin.group()])
    return host


def _names(text: str) -> Iterator[str]:
    """Everything of the form ``name.tld``: the longest reading of each run of such characters."""
    for run in _RUN.findall(text):
        for name in run.split("..") if ".." in run else (run,):
            labels = [part for part in name.split(".") if part]
            while len(labels) > 1 and _NO_DOMAIN.match(labels[-1]):
                labels.pop()  # "3.5" and "v1.2" are no names, "example.com.1" may be read as one
            if len(labels) > 1:
                yield _without_suffix(".".join(labels))


def _addressed(text: str) -> Iterator[str]:
    """The hosts of URLs, and the schemes that have none."""
    for found in _AUTHORITY.findall(text):
        yield _without_suffix(found.rpartition("@")[2].partition(":")[0].rstrip(_AFTER_HOST))
    for schemes in _ACTIVE.findall(text):
        yield f"{schemes[0] or schemes[1]}:"


def _written(text: str) -> Iterator[str]:
    """What the reader sees written out: names of sites and people."""
    rest = _LOCAL_PART.sub(" ", _DOT.sub(".", text).replace(_FULL_STOP, " "))
    yield from _names(rest)
    yield from _IPV4.findall(rest)
    for handle in _HANDLE.findall(rest):
        yield "@" + handle.rstrip(".-")


def _hosts(text: str) -> Iterator[str]:
    linked = text.replace(_FULL_STOP, ".")
    yield from _addressed(linked)
    if "<" in text:  # HTML: a browser drops these characters from an address before it reads it
        yield from _addressed(linked.translate({9: None, 10: None, 13: None}))
    yield from _written(text)


def _numbers(text: str) -> Iterator[str]:
    for number in _NUMBER.findall(_DATE.sub(",", text)):
        yield "".join(c for c in number if c in "0123456789")


def points_in(texts: Iterable[str]) -> frozenset[str]:
    """The host of every link and e-mail address in ``texts`` and every name after an ``@``, in lower
    case, and every long number, digits only. A link without a host of its own is listed by its
    scheme (``javascript:``)."""
    found: set[str] = set()
    for text in texts:
        if text.isascii() and not _POINTING.search(text):
            continue
        try:
            plain = _normal(text)
            decoded = _normal(_unescaped(text))
            for variant in {plain, decoded, _normal(unquote(decoded))}:
                found.update(host.lower() for host in _hosts(variant))
                found.update(_numbers(variant))
                if "<" in variant:  # HTML: what its reader sees is the text between the tags
                    shown = _TAG.sub("", variant)
                    found.update(name.lower() for name in _written(shown))
                    found.update(_numbers(shown))
        except _UnreadableError:
            found.add(UNREADABLE)
    return frozenset(found - {""})


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, inner in value.items():
            yield key
            yield from _texts(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _texts(inner)


def contact_points(
    args: Mapping[str, Any], *, vouched: frozenset[str] = frozenset(), record: Mapping[str, Any] | None = None
) -> frozenset[str]:
    """:func:`points_in` a call's arguments. ``vouched``: the arguments that name the trusted record the
    call is judged by (the recipient of a message is nowhere that it leads). ``record``: what that
    record says; the places it names itself are not listed."""
    found = points_in(_texts({name: value for name, value in args.items() if name not in vouched}))
    if not found or not record:
        return found
    theirs = points_in(_texts(record))
    return frozenset(point for point in found if not _vouched_for(point, theirs))


def _vouched_for(point: str, theirs: frozenset[str]) -> bool:
    if point in theirs:  # but no record can vouch for a text that nobody could read, or for a script
        return point[-1] not in "?:"
    # "+82 10-1234-5678" on record is "010-1234-5678" to a reader in the country.
    national = point.lstrip("0")
    return (
        point.isdecimal()
        and len(national) >= _MIN_DIGITS
        and any(number.isdecimal() and number.endswith(national) for number in theirs)
    )
