"""A shadow evaluation as files that a company can keep and pass on (ADR-0028).

They are written from the stored report and lines alone, so the console and the offline command give the
same ones. The page has no scripts and loads nothing. Whatever a person has typed (the study's name) is
escaped, and the table for spreadsheets holds numbers, days and words of ours only, so no cell of it can be a
formula.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping, Sequence
from html import escape
from typing import Any

from honeybee.shadow.verdicts import PERSON, REFUSED, RUNS, UNSAID, explain

TITLES = {
    RUNS: "Runs by itself",
    PERSON: "A person decides",
    UNSAID: "Your export does not say enough",
    REFUSED: "Refused",
}


def money(amount: int, decimals: int, currency: str | None = None) -> str:
    whole, part = divmod(amount, 10**decimals)
    written = f"{whole:,}" + (f".{part:0{decimals}}" if decimals else "")
    return f"{written} {currency.upper()}" if currency else written


def as_json(report: Mapping[str, Any], lines: Sequence[Mapping[str, Any]]) -> str:
    return json.dumps({"report": report, "lines": lines}, indent=1, sort_keys=True) + "\n"


def as_csv(report: Mapping[str, Any], lines: Iterable[Mapping[str, Any]]) -> str:
    """One row for each line that could be read. ``line`` is its number in the company's own file."""
    stages = [stage["id"] for stage in report["stages"]]
    out = io.StringIO()
    table = csv.writer(out, lineterminator="\r\n")
    each = [f"{stage}_{what}" for stage in stages for what in ("verdict", "why", "not_said")]
    table.writerow(["line", "day", "amount", "currency", "outcome", "by_a_person", *each])
    said = {None: "", True: "yes", False: "no"}
    for line in lines:
        cells = [
            cell
            for found in (line["verdicts"][stage] for stage in stages)
            for cell in (found["verdict"], " ".join(found["why"]), " ".join(found["lacks"]))
        ]
        amount = money(line["amount"], report["decimals"]).replace(",", "")
        by = said[line["by_a_person"]]
        table.writerow([line["line"], line["day"], amount, line["currency"], line["outcome"], by, *cells])
    return out.getvalue()


# ----------------------------------------------------------------------------------------- the page
_STYLE = """
:root{color-scheme:light dark;--page:#fff;--ink:#191919;--ink2:#666;--line:#e0e0e0;--runs:#257de0;
--person:#00b894;--unsaid:#c2c2c2;--refused:#f47230}
@media (prefers-color-scheme:dark){:root{--page:#191919;--ink:#efefef;--ink2:#9c9c9c;--line:#3a3a3a;
--runs:#338ced;--person:#00a888;--unsaid:#5c5c5c;--refused:#e76624}}
body{margin:0 auto;max-width:62rem;padding:2rem 1.25rem 4rem;background:var(--page);color:var(--ink);
font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
h1{font-size:1.6rem;margin:0 0 .25rem}h2{font-size:1.1rem;margin:2.25rem 0 .5rem}
p{margin:.5rem 0;max-width:46rem}.meta{color:var(--ink2)}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:.75rem 0;font-size:.9rem}
th,td{text-align:left;padding:.4rem .75rem .4rem 0;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--ink2);font-weight:600}.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.bar{display:flex;gap:2px;height:14px;margin:.35rem 0 .9rem}
.bar i{display:block;border-radius:2px;min-width:2px}
.runs{background:var(--runs)}.person{background:var(--person)}.unsaid{background:var(--unsaid)}
.refused{background:var(--refused)}.legend{display:flex;flex-wrap:wrap;gap:.25rem 1.25rem;padding:0;
list-style:none;font-size:.85rem}.legend b{display:inline-block;width:10px;height:10px;border-radius:2px;
margin-right:.4rem}code{font:.82em ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.stage{margin:0;font-weight:600}.d{white-space:nowrap}@media print{body{max-width:none;padding:0}
.bar,.legend b{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""


def _share(part: int, of: int) -> str:
    return f"{part:,} ({100 * part / of:.1f}%)" if of else "0"


TEXT, NUMBER, DAY = "", "n", "d"  # the kinds of columns


def _table(headers: Sequence[tuple[str, str]], rows: Iterable[Sequence[object]]) -> str:
    """``headers``: each with the kind of its column."""
    css = [kind for _, kind in headers]

    def cells(tag: str, values: Iterable[object]) -> str:
        return "".join(
            f'<{tag} class="{c}">{escape(str(v))}</{tag}>' if c else f"<{tag}>{escape(str(v))}</{tag}>"
            for c, v in zip(css, values, strict=True)
        )

    body = "".join(f"<tr>{cells('td', row)}</tr>" for row in rows)
    head = cells("th", (title for title, _ in headers))
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _amounts(found: Mapping[str, Any], decimals: int) -> str:
    return ", ".join(money(sum_, decimals, currency) for currency, sum_ in found["amounts"].items()) or "–"


def _bar(stage: Mapping[str, Any], of: int) -> str:
    shares = [(name, found["lines"]) for name, found in stage["verdicts"].items() if found["lines"]]
    said = ", ".join(f"{TITLES[name]}: {_share(n, of)}" for name, n in _ordered(shares))
    parts = "".join(f'<i class="{name}" style="flex:{n} 1 0"></i>' for name, n in _ordered(shares))
    return f'<div class="bar" role="img" aria-label="{escape(said)}">{parts}</div>'


def _ordered(shares: Iterable[tuple[str, int]]) -> list[tuple[str, int]]:
    return sorted(shares, key=lambda share: list(TITLES).index(share[0]))


def _reviews(report: Mapping[str, Any]) -> str:
    found = report["reviews"]
    timed = found["minutes_each"] is not None
    priced = timed and found["cost_per_hour"] is not None
    headers = [("", TEXT), ("Times a person looks", NUMBER)]
    headers += [("Hours", NUMBER)] if timed else []
    headers += [(f"Cost, {found['currency'].upper()}", NUMBER)] if priced else []

    def between(least: Mapping[str, Any], most: Mapping[str, Any], what: str) -> str:
        low, high = (each[what] for each in (least, most))
        if what == "minutes":
            low, high = f"{low / 60:,.1f}", f"{high / 60:,.1f}"
        elif what == "cost":
            low, high = f"{low:,.2f}", f"{high:,.2f}"
        else:
            low, high = f"{low:,}", f"{high:,}"
        return low if low == high else f"{low} to {high}"

    def row(title: str, least: Mapping[str, Any], most: Mapping[str, Any]) -> list[str]:
        whats = ["looks"] + (["minutes"] if timed else []) + (["cost"] if priced else [])
        return [title, *(between(least, most, what) for what in whats)]

    titles = {stage["id"]: stage["title"] for stage in report["stages"]}
    rows = [row("What your export says", found["at_the_time"], found["at_the_time"])]
    rows += [row(titles[one["stage"]], one["least"], one["most"]) for one in found["stages"]]
    text = ["<h2>Time that people spend on it</h2>"]
    if found["not_stated"]:
        text.append(
            f"<p>For {found['not_stated']:,} lines your export does not say whether a person decided. They "
            "are not counted in the first row, so it cannot be compared with the others.</p>"
        )
    text.append(_table(headers, rows))
    if timed:
        price = f" and {found['cost_per_hour']:,.2f} an hour" if priced else ""
        text.append(
            f'<p class="meta">With {found["minutes_each"]:,.1f} minutes for each look, from '
            f"{escape(found['minutes_from'])}{price}. A range where your export does not say enough.</p>"
        )
    return "".join(text)


def _to_look_at(report: Mapping[str, Any], name: str, title: str, about: str) -> str:
    found, decimals = report["to_look_at"][name], report["decimals"]
    if not found["lines"]:
        return f"<h2>{escape(title)}</h2><p>None.</p>"
    any_reason = any(one["why"] for one in found["listed"])
    rows = [
        [
            one["line"],
            one["day"],
            money(one["amount"], decimals, one["currency"]),
            *(["; ".join(explain(code) for code in one["why"])] if any_reason else []),
        ]
        for one in found["listed"]
    ]
    headers = [("Line", NUMBER), ("Day", DAY), ("Amount", NUMBER)] + ([("Why", TEXT)] if any_reason else [])
    more = found["lines"] - len(rows)
    return (
        f"<h2>{escape(title)}: {found['lines']:,}</h2><p>{escape(about)} Together "
        f"{escape(_amounts(found, decimals))}.</p>"
        + _table(headers, rows)
        + (f'<p class="meta">And {more:,} smaller ones: see the table of all lines.</p>' if more else "")
    )


def as_html(report: Mapping[str, Any], *, made_at: str | None = None, version: str = "") -> str:
    given, decimals, stages = report["input"], report["decimals"], report["stages"]
    of, limits = given["read"], report["limits"]
    parts = [
        f"<h1>{escape(report['name'])}</h1>",
        f'<p class="meta">Shadow evaluation of past refunds, {escape(given["from"] or "–")} to '
        f"{escape(given['until'] or '–')}</p>",
        f"<p>{escape(report['caveats'][0])}</p>",
        f"<p>Your export has {given['lines']:,} lines. {given['read']:,} could be read"
        + (f", and {given['left_out']:,} were left out (see below)" if given["left_out"] else "")
        + f". A person looks at refunds above {money(limits['person_above'], decimals, limits['currency'])}"
        f" and at those of payments older than {limits['refund_days']:,} days.</p>",
        "<h2>What would have happened</h2>",
        "<p>At each stage of connecting your systems. Each stage has the systems of the one before, and one "
        "more.</p>",
        '<ul class="legend">'
        + "".join(f'<li><b class="{name}"></b>{escape(title)}</li>' for name, title in TITLES.items())
        + "</ul>",
    ]
    for stage in stages:
        parts += [f'<p class="stage">{escape(stage["title"])}</p>', _bar(stage, of)]
    parts.append(
        _table(
            [("Connected", TEXT), *((title, NUMBER) for title in TITLES.values())],
            (
                [stage["title"], *(_share(stage["verdicts"][name]["lines"], of) for name in TITLES)]
                for stage in stages
            ),
        )
    )
    parts.append(_reviews(report))
    last = stages[-1]
    parts += [
        f"<h2>Why not by itself, with everything connected ({escape(last['title'])})</h2>",
        _table(
            [("Reason", TEXT), ("Refunds", NUMBER), ("Amount", NUMBER)],
            ([why["text"], _share(why["lines"], of), _amounts(why, decimals)] for why in last["why"]),
        )
        if last["why"]
        else "<p>Nothing spoke against any of them.</p>",
        '<p class="meta">A refund can have several reasons.</p>',
        _to_look_at(
            report,
            "refused_though_made",
            "Made then, and refused by these rules",
            "Look these up in your own file: either the refund was wrong, or the rule does not fit you.",
        ),
        _to_look_at(
            report,
            "runs_though_refused",
            "Refused then, and run by these rules",
            "Somebody at your company knew something that none of these records says.",
        ),
    ]
    if last["lacks"]:
        parts += [
            "<h2>What your export does not say</h2>",
            "<p>With these columns, more of the refunds would have an answer.</p>",
            _table(
                [("Column", TEXT), ("What it is", TEXT), ("Refunds", NUMBER)],
                ([one["column"], one["text"], _share(one["lines"], of)] for one in last["lacks"]),
            ),
        ]
    if given["problems_by_kind"]:
        parts += [
            "<h2>Lines that were left out</h2>",
            _table(
                [("Column", TEXT), ("What was wrong", TEXT), ("Lines", NUMBER)],
                ([one["column"], one["why"], f"{one['lines']:,}"] for one in given["problems_by_kind"]),
            ),
            '<p class="meta">The first ones: '
            + ", ".join(f"line {one['line']} ({escape(one['column'])})" for one in given["problems"][:20])
            + ".</p>",
        ]
    notes = [*report["caveats"][1:]]
    if given["for_all"]:
        stated = ", ".join(f"{name} = {value}" for name, value in sorted(given["for_all"].items()))
        notes.insert(0, f"Your company stated for every line that does not say otherwise: {stated}.")
    if given["day_only"]:
        notes.append(
            f"For {given['day_only']:,} refunds only the day is known. Whether another refund of the same "
            "payment came shortly before was not looked at for these."
        )
    parts += [
        "<h2>What this does not show</h2>",
        "<ul>" + "".join(f"<li>{escape(note)}</li>" for note in notes) + "</ul>",
        "<h2>How to check it</h2>",
        "<p>The same file with the same settings gives the same numbers below, in the console and with the "
        "offline command <code>honeybee shadow</code>.</p>",
        _table(
            [("Of", TEXT), ("SHA-256", TEXT)],
            [
                ["The lines as they were read, names replaced by numbers", given["sha256"]],
                ["All verdicts, and the rules", report["results_sha256"]],
                *([f"Rules: {stage['title']}", stage["rules_sha256"]] for stage in stages),
            ],
        ),
        f"<p>The rules are those of the policy for a tool called <code>{escape(report['tool'])}</code>, "
        "with the ready-made refund workflow and the limits of this evaluation.</p>",
        f'<p class="meta">{escape(" · ".join(x for x in (made_at and f"Made {made_at}", version) if x))}</p>',
    ]
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>{escape(report['name'])}</title><style>{_STYLE}</style></head><body>"
        + "\n".join(parts)
        + "</body></html>\n"
    )
