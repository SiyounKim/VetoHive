"""How long it takes to set the refund workflow up in the console: an estimate, because nobody was timed.

The keystroke-level model (S. K. Card, T. P. Moran and A. Newell, "The keystroke-level model for user
performance time with interactive systems", Communications of the ACM 23, 1980) adds up what the hands of
somebody do who knows the way and makes no mistake: point, click, type, and a pause for thought before each
step. The times below are the usual ones, with those of an average typist.

What there is to do comes from the template, its starting points and the choices of this study
(:mod:`honeybee_eval.refund_shop`), step by step as in the console's form. There are two cases. In the first
the company's ticket fields and customer records are named as the template names them. In the second every one
of these names is another one, and has to be typed.

**Not in it:** to read and to decide anything, to create the restricted keys at the providers, and to have the
policy looked at by somebody else. All of that takes longer than the typing. And with the financial authority,
somebody has to build the answer that it signs, once (``docs/financial-authority.md``).
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from honeybee.integrations.onboarding import starting_point
from honeybee.integrations.refunds import REFUNDS, TEMPLATE
from honeybee_eval.refund_shop import LEVELS, Level, choices, differences

KEY, POINT, BUTTON, HANDS, THINK = 0.28, 1.1, 0.1, 0.4, 1.35  # seconds; a click presses and releases
CLICK = POINT + 2 * BUTTON

# What a starting point says that is no name in the company's own systems. What a company has to say about its
# financial authority in any case is among the choices.
FIXED = frozenset(
    {
        "provider",
        "id",
        "secret",
        "objects",
        "mode",
        "currency",
        "type",
        "issuer",
        "audience",
        "keys",
        "only_people_create",
    }
)


@dataclass(slots=True)
class Hands:
    clicks: int = 0
    keys: int = 0
    seconds: float = 0.0
    fields: int = 0

    def click(self, *, times: int = 1) -> None:
        """Think, point at something and click on it."""
        self.clicks += times
        self.seconds += times * (THINK + CLICK)

    def type(self, text: str) -> None:
        """Click into a field, mark what is there (two keys) and type something else."""
        self.click()
        self.fields += 1
        self.keys += 2 + len(text)
        self.seconds += 2 * HANDS + (2 + len(text)) * KEY

    def paste(self) -> None:
        """Fetch something from another window: go there, mark it with a double click, copy it, come back,
        click into the field and paste it."""
        self.click()
        self.fields += 1
        self.clicks += 4
        self.keys += 4
        self.seconds += CLICK + 2 * BUTTON + 2 * CLICK + 4 * HANDS + 4 * KEY


def leaves(value: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], str]]:
    """Every value in a form, as the text that somebody types."""
    if isinstance(value, Mapping):
        for name, inner in value.items():
            yield from leaves(inner, (*path, name))
    elif isinstance(value, list):
        yield path, ", ".join(map(str, value))
    else:
        yield path, str(value)


def names(sources: Mapping[str, Any]) -> list[str]:
    """The names in the company's own systems that the starting point has filled in."""
    return [
        text
        for path, text in leaves(sources)
        if "fields" in path or (path[-1] not in FIXED and path != ("authorization", "url"))
    ]


def set_up(wanted: Level, *, own_names: bool) -> Hands:
    """From the console's first page to a refund tool that is switched on."""
    assert wanted.start is not None
    start = starting_point(TEMPLATE, wanted.start)
    before, chosen = {"sources": start.sources, "settings": start.settings}, choices(wanted)
    hands = Hands()
    hands.click(times=2)  # Integrations, Set up customer refunds
    if wanted.start != REFUNDS.starting_points[0].id:
        hands.click()  # what do you have?
    there = {path for path, _ in leaves(before)}
    for name, value in differences(before, chosen).items():
        if tuple(name.split(".")) not in there:
            hands.click()  # it is behind "More settings"
        if isinstance(value, bool):
            hands.click()  # a switch
        elif name.endswith(".keys"):
            hands.paste()  # as the financial authority's operator has sent it
        else:
            hands.type(next(leaves(value))[1])
    if own_names:
        for text in names(start.sources):
            hands.type(text)
    hands.click()  # Preview
    for _ in credentials(chosen):
        hands.paste()
        hands.click()  # Store
    for _ in chosen["sources"]:  # one real case: the ids from the company's systems, and an amount
        hands.paste()
    hands.type("4500")
    hands.click()  # Read the records
    hands.click()  # Save the tool and a policy draft
    hands.click(times=3)  # the draft, Activate…, Activate
    hands.click(times=3)  # Integrations, Switch on…, Switch on
    return hands


def credentials(chosen: Mapping[str, Any]) -> list[str]:
    return sorted({text for path, text in leaves(chosen) if path[-1] == "secret"})


def estimate() -> dict[str, Any]:
    """For every level that is set up in the console."""
    out: dict[str, Any] = {}
    for wanted in LEVELS:
        if wanted.start is None:
            continue
        cases = {"named_alike": False, "names_of_its_own": True}
        done = {case: set_up(wanted, own_names=own) for case, own in cases.items()}
        out[wanted.key] = {
            "sources": len(choices(wanted)["sources"]),
            "credentials": len(credentials(choices(wanted))),
        } | {
            case: {
                "fields": h.fields,
                "clicks": h.clicks,
                "keys": h.keys,
                "minutes": round(h.seconds / 60, 1),
            }
            for case, h in done.items()
        }
    return out
