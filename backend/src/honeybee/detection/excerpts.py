"""What a finding may quote of the text it is about (threat T15).

Findings are stored for as long as the tenant keeps its events, shown in the console and sent to
webhooks, so no credential, card or national id that stands next to a match may travel along.
Addresses and telephone numbers stay: they show where data was to go.
"""

from __future__ import annotations

from dataclasses import replace

from honeybee.detection.base import Finding
from honeybee.detection.dlp import SECRET_TYPES, find_secrets_in_any_case, redact_value
from honeybee.jsonutil import jsonable

# How far around an excerpt a secret is looked for: the excerpt may cut it in two. More than the
# longest type but the private key, and the PEM file of an RSA key of 4096 bits has 3,300 characters.
REACH = 4_000


def snippet(text: str, start: int, end: int, *, radius: int = 40, original: str | None = None) -> str:
    """The surroundings of a match on one line, with a mask for every secret that they touch.

    ``original``: ``text`` before its characters were exchanged one for one (the ``deleet`` view).
    The secrets can only be recognised there, and the exchange can be undone.
    """
    lo, hi = max(0, start - radius), min(len(text), end + radius)
    first = max(0, lo - REACH)
    source = text if original is None else original
    secrets = [
        (first + m.start, first + m.end, m.type)
        for m in find_secrets_in_any_case(source[first : hi + REACH])
        if first + m.start < hi and lo < first + m.end
    ]

    def part(at: int, stop: int) -> str:
        out: list[str] = []
        for begins, ends, name in secrets:
            if begins < stop and at < ends:
                out += [text[at:begins], f"[REDACTED:{name}]"]
                at = min(ends, stop)
        return "".join([*out, text[at:stop]])

    excerpt = f"{part(lo, start)}⟦{part(start, end)}⟧{part(end, hi)}".replace("\n", " ")
    return ("…" if lo > 0 else "") + excerpt + ("…" if hi < len(text) else "")


def without_secrets(finding: Finding) -> Finding:
    """``finding`` with everything it quotes masked, whichever detector wrote it."""
    evidence, masked = redact_value(jsonable(finding.evidence), SECRET_TYPES, any_case=True)
    return replace(finding, evidence=evidence) if masked else finding
