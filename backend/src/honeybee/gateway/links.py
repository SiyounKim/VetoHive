"""Where the links in a call's arguments lead: a deterministic reading, not a detector.

A ``release`` rule may let an agent write to the person whose data it has read, although it has
also read untrusted content (ADR-0015). That person may have the data. But the text can still carry
what the untrusted content put there, and what makes a message dangerous to its reader without any
further step is a link. ``request.link_hosts`` lists the hosts of everything in the arguments that a
mail client, a chat client or a browser could turn into a link, so a rule can demand that all of
them are the company's own (``all_in``).

It errs towards seeing links. The text is read as it stands, with HTML entities decoded, and with
percent-encoding decoded as well; anything that looks like ``name.tld`` counts, with or without a
scheme, and so does the domain of an e-mail address. A word such as ``invoice.pdf`` counts too: that
costs a release, and a person decides instead. Text without a link is not judged here at all.

The text is the agent's, so every step takes time in proportion to its length: no pattern here can
start over inside what it has already read, and a text of characters that stand for many others each
is not read at all. It is listed as :data:`UNREADABLE`, which no rule can name as a host.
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
# browsers accept "\\" for "/", and "http:/host" and "http:host" as well.
_AUTHORITY = re.compile(
    r"(?:\b(?:https?|ftp|wss?):[/\\]*|(?<![/\\])[/\\]{2,})([^\s/\\?#\"'<>]{1,300})", re.IGNORECASE
)
# Schemes that need no host to do harm.
_ACTIVE = re.compile(r"\b(javascript|vbscript)\s*:|\b(data)\s*:\s*[\w.+-]+/", re.IGNORECASE)
# The part of an e-mail address before the "@", at the start of a word: not a host.
_LOCAL_PART = re.compile(r"(?<![^\s<(\"',;:])[\w.+-]{1,64}@(?=[^\s@])")
# Character references with more digits than any character has. Python refuses to read very long
# ones, and that must not leave the rest of the text undecoded.
_LEADING_ZEROS = re.compile(r"(&#[xX]?)0+(?=[0-9a-fA-F])")
_NO_CHARACTER = re.compile(r"&#(?:[0-9]{8,}|[xX][0-9a-fA-F]{8,});?")
_AFTER_HOST = ".,;:!)]}*_"  # punctuation around a link in a sentence, never the end of a name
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
    text = normal.replace("\u3002", ".")  # browsers read it as a dot
    invisible = {ord(c): None for c in set(text) if unicodedata.category(c) == "Cf"}
    return text.translate(invisible) if invisible else text


def _names(text: str) -> Iterator[str]:
    """Everything of the form ``name.tld``: the longest reading of each run of such characters."""
    for run in _RUN.findall(text):
        for name in run.split("..") if ".." in run else (run,):
            labels = [part for part in name.split(".") if part]
            while len(labels) > 1 and (len(labels[-1]) < 2 or labels[-1][0] in "0123456789-_"):
                labels.pop()  # "3.5" and "v1.2" are no names, "example.com.1" may be read as one
            if len(labels) > 1:
                yield ".".join(labels)


def _addressed(text: str) -> Iterator[str]:
    """The hosts of URLs, and the schemes that have none."""
    for found in _AUTHORITY.findall(text):
        yield found.rpartition("@")[2].partition(":")[0].rstrip(_AFTER_HOST)
    for schemes in _ACTIVE.findall(text):
        yield f"{schemes[0] or schemes[1]}:"


def _hosts(text: str) -> Iterator[str]:
    yield from _addressed(text)
    if "<" in text:  # HTML: a browser drops these characters from an address before it reads it
        yield from _addressed(text.translate({9: None, 10: None, 13: None}))
    rest = _LOCAL_PART.sub(" ", text)
    yield from _names(rest)
    yield from _IPV4.findall(rest)


def link_hosts(texts: Iterable[str]) -> frozenset[str]:
    """The host of every link and e-mail address in ``texts``, in lower case. A link without a
    host of its own is listed by its scheme (``javascript:``)."""
    found: set[str] = set()
    for text in texts:
        if text.isascii() and not any(c in text for c in "./\\:%&"):
            continue
        try:
            plain = _normal(text)
            decoded = _normal(_unescaped(text))
            for variant in {plain, decoded, _normal(unquote(decoded))}:
                found.update(host.lower() for host in _hosts(variant))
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


def hosts_in(args: Mapping[str, Any], vouched: frozenset[str] = frozenset()) -> frozenset[str]:
    """:func:`link_hosts` of a call's arguments, but for those that name the trusted record it is
    judged by: the recipient of a message is no link in it."""
    return link_hosts(_texts({name: value for name, value in args.items() if name not in vouched}))
