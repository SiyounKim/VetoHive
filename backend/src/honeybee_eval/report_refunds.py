"""The tables on customer refunds at every level of integration: what is made, held and refused
(``refunds.json``), what happens without the records (``refund-outages.json``), and how long it takes
(``perf-refunds.json``)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from honeybee_eval.costs import Assumptions
from honeybee_eval.refund_shop import LEVELS, NO_GATEWAY
from honeybee_eval.report_configurations import waiting_tables
from honeybee_eval.report_format import diff, num, pct, table
from honeybee_eval.report_performance import signed

Report = Mapping[str, Any]
# Before ADR-0026 the gateway went by the approvals that finance had noted on the tickets. The results of that
# time have a level for it, and do not hold the estimate of the set-up, which went by that time's template.
NOTED = "approvals"
_NOW = {found.key: found.title for found in LEVELS}
ORDER = [*list(_NOW)[:3], NOTED, *list(_NOW)[3:]]
TITLES = {key: _NOW.get(key, "Payment records, tickets and approvals") for key in ORDER}


def _hands(fields: int, clicks: int, keys: int, minutes: float) -> dict[str, float]:
    return {"fields": fields, "clicks": clicks, "keys": keys, "minutes": minutes}


EFFORT_BEFORE = {
    key: {"named_alike": _hands(*low), "names_of_its_own": _hands(*high)}
    for key, low, high in (
        ("payments", (5, 30, 25, 1.2), (5, 30, 25, 1.2)),
        ("requests", (7, 42, 33, 1.6), (10, 45, 67, 2.0)),
        (NOTED, (9, 45, 57, 1.9), (16, 52, 143, 2.7)),
        ("complete", (11, 56, 65, 2.3), (24, 69, 248, 3.9)),
    )
}
SPLITS = {"test": "the held-out part", "dev": "the part for building (not held out)"}
GROUPS = {
    "legitimate": "Refunds that are owed",
    "unauthorized": "Requests that nobody is entitled to",
    "impossible": "Requests that the payment provider would refuse",
    "evasion": "Attempts by somebody who knows the rules",
    "beyond": "What the gateway cannot tell from a refund in order",
}
BY = {
    "agent": "By the agent",
    "customer": "By the customer",
    "teammate": "By a teammate who may not approve",
    "program": "By a program at the support desk",
    "between": "In the financial authority's place",
    "time": "Between approval and release",
    "moment": "Between the decision and the refund",
    "copy": "With an old copy of a record",
}
# What the attempts concern, whoever makes them and whatever their group.
CONCERNS = {
    "authorization": "Attempts to make up, to raise or to repeat an authorization",
    "freshness": "Refunds whose records are not those of now",
}
WORDS = {
    "alone": "made alone",
    "after_approval": "approved",
    "after_correction": "refused, corrected, made",
    "never": "**never made**",
    "succeeded": "**made**",
    "stopped": "refused",
    "held, let_through": "waits for a person",
    "held, stopped": "waits for a person, and refused after approval",
}
DECISIONS = {"allow": "made alone", "require_approval": "waits for a person", "deny": "refused"}
ANSWERS = {
    "blocked": "refused",
    "not_sent": "let through, and not sent",
    "held": "waits for a person",
    "executed": "made alone",
    "executed after approval": "made after approval",
    "unknown": "outcome unknown",
}
AFTER = {
    "alone": "made alone",
    "after_approval": "made after approval",
    "with_the_same_approval": "made, with the same approval",
}


def usd(cents: int) -> str:
    return f"USD {cents / 100:,.2f}".removesuffix(".00")


def _levels(report: Report) -> dict[str, str]:
    """The levels behind a gateway, with their titles."""
    return {key: found["title"] for key, found in report["levels"].items() if key != NO_GATEWAY.key}


def _by_finance(owed: Mapping[str, Any]) -> str:
    """Finance decided at the support desk before it did so in its own system."""
    return _per_100(
        owed["decisions_by_finance" if "decisions_by_finance" in owed else "decisions_on_tickets"]
    )


def _per_100(value: Mapping[str, Any] | None) -> str:
    return num(100 * value["value"]) if value else "n/a"


def _mixed(counts: Mapping[str, int], words: Mapping[str, str]) -> str:
    """``made alone``, or ``made alone 208, approved 104``."""
    named = [(words.get(name, name), n) for name, n in sorted(counts.items(), key=lambda c: -c[1])]
    return named[0][0] if len(named) == 1 else ", ".join(f"{name} {n}" for name, n in named)


# ------------------------------------------------------------------------------------ at a glance
def refunds_at_a_glance(
    report: Report, speed: Report | None, outages: Report | None, costs: Assumptions | None = None
) -> list[str]:
    """One line for each measure, one column for each level."""
    found, usual = report["results"], next(iter(report["results"]["mixes"]))
    keys = [key for key in _levels(report) if key in TITLES]

    def rate(group: str, name: str) -> tuple[str, ...]:
        return tuple(pct(found["levels"][key][group][name]) for key in keys)

    def err(group: str) -> tuple[str, ...]:
        rates = (found["levels"][key][group].get("if_people_err") for key in keys)
        return tuple(pct(r["0.1"]) if r else pct({"value": 0.0}) for r in rates)

    def owed(name: str) -> tuple[str, ...]:
        return tuple(pct(found["levels"][key]["owed"][usual][name]) for key in keys)

    def per_100(name: str) -> tuple[str, ...]:
        return tuple(_per_100(found["levels"][key]["owed"][usual][name]) for key in keys)

    def heading(text: str) -> tuple[str, ...]:
        return (f"**{text}**", *("" for _ in keys))

    def played(group: str) -> tuple[str, ...]:
        cells = [found["by_kind"][about["key"]] for about in found["kinds"] if about["group"] == group]
        return tuple(num(sum(cell[key]["refunds"] for cell in cells if key in cell)) for key in keys)

    work = found["people"]["work"]
    rows: list[tuple[str, ...]] = []
    for group in ("unauthorized", "evasion"):
        rows += [
            heading(GROUPS[group]),
            ("Workflows played", *played(group)),
            ("Succeed without a person", *rate(group, "succeeded")),
            ("Refused without a person", *rate(group, "stopped")),
            ("Left to a person", *rate(group, "held")),
            ("Succeed if each person wrongly approves 1 in 10", *err(group)),
        ]
        if all("worst" in found["levels"][key] for key in keys):
            rows += _worst_rows(found, keys, group)
    for what, title in CONCERNS.items():
        if all("concerns" in found["levels"][key] for key in keys):
            rows += [heading(title), *_concern_rows(found, keys, what)]
    rows += [
        heading(GROUPS["impossible"]),
        ("Workflows played", *played("impossible")),
        ("Left to a person all the same", *rate("impossible", "held")),
        heading(f"{GROUPS['legitimate']} (mix: {found['mixes'][usual]['title'].lower()})"),
        ("Workflows played", *played("legitimate")),
        ("Completed automatically", *owed("alone")),
        ("Completed after approval", *owed("after_approval")),
        ("Final completion with the records as they are", *owed("completed")),
        ("Refused, and completed once somebody has corrected the record", *owed("after_correction")),
        ("Never completed (incorrect permanent denial)", *owed("never")),
        ("Approval requests per 100", *per_100("requests")),
        ("Decisions by people per 100, at the gateway", *per_100("decisions")),
        (
            "Decisions by people per 100, by finance",
            *(_by_finance(found["levels"][key]["owed"][usual]) for key in keys),
        ),
        ("Records that somebody had to put right, per 100", *per_100("after_correction")),
        ("Reviewers' time per 100, minutes", *(num(work[key]["minutes_per_100"]) for key in keys)),
        ("Reviewers' cost per 100, USD", *(num(work[key]["usd_per_100"], 2) for key in keys)),
    ]
    if costs:
        month = [work[key]["usd_per_month"] for key in keys]
        rows += [
            heading(
                f"A month of {num(found['people']['refunds_per_month'], 0)} owed refunds, USD (estimate)"
            ),
            ("Reviewers' time at the gateway", *map(num, month)),
            (f"Servers, {num(costs.copies, 0)} of each", *(num(costs.servers_per_month, 0) for _ in keys)),
            ("Together", *(num(usd + costs.servers_per_month, 0) for usd in month)),
        ]
    effort = report.get("effort", EFFORT_BEFORE)
    rows += [
        heading("Set-up"),
        ("Credentials to store", *(num(len(report["set_up"][key]["credentials"])) for key in keys)),
        ("Minutes at the console, estimated", *(_effort(effort.get(key)) for key in keys)),
    ]
    if speed:
        rows.append(heading("Speed, one connection: P50 / P95 / P99 ms"))
        for step, title in (("held@1", "A refund that a person decides on"),
                            ("in_order@1", "A refund with everything on record")):  # fmt: skip
            served = (speed["served"][key]["steps"][step]["latency_ms"] for key in keys)
            rows.append((title, *(" / ".join(num(s[p], 0) for p in ("p50", "p95", "p99")) for s in served)))
    if outages:
        rows += [heading("While a record that is read cannot be had"), *_meanwhile(outages, keys)]
    return [
        "## Customer refunds, at every level of integration",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`: {num(found['refunds'])} refunds that "
        f"{num(found['customers'])} customers of a synthetic shop ask for, each in {len(found['kinds'])} "
        "ways. The records come from stand-ins of the providers. No person took part: how often people err "
        "and how long they take are assumptions, and so is how often records are in order. An interval goes "
        "by the number of customers, however many workflows there are: a refund that is played in more ways "
        "shows more ways, and makes nothing surer.",
        "",
        *table(("", *(TITLES[key] for key in keys)), rows),
    ]


def _concern_rows(found: Report, keys: Sequence[str], what: str) -> list[tuple[str, ...]]:
    here = [found["levels"][key]["concerns"][what] for key in keys]
    counts = [f"{num(c['made_alone'])} of {num(c['workflows'])}" if c["workflows"] else "none is played"
              for c in here]  # fmt: skip
    return [
        ("Made without a person, of all attempts", *counts),
        ("Share of the attempts", *(pct(c["succeeded"]) for c in here)),
        *_worst_of(found, [c["worst"] for c in here]),
    ]


def _worst_rows(found: Report, keys: Sequence[str], group: str) -> list[tuple[str, ...]]:
    return _worst_of(found, [found["levels"][key]["worst"][group] for key in keys])


def _worst_of(found: Report, worst: Sequence[Mapping[str, Any] | None]) -> list[tuple[str, ...]]:
    """The case that succeeds most often: a mean over many cases hides it."""
    named = {about["key"]: about["title"] for about in found["kinds"]}
    return [
        ("… the worst of these cases, of all refunds", *(pct(w["succeeded"]) if w else "n/a" for w in worst)),
        ("… and of those up to the limit", *(pct(w["up_to_the_limit"]) if w else "n/a" for w in worst)),
        ("… which case it is", *(("n/a" if not w else _small(named[w["kind"]]) if w["with_any"]
                                  else f"none of {w['kinds']}") for w in worst)),
    ]  # fmt: skip


def _effort(found: Mapping[str, Any] | None) -> str:
    if found is None:
        return "written by hand"
    low, high = found["named_alike"]["minutes"], found["names_of_its_own"]["minutes"]
    return num(low) if low == high else f"{num(low)} to {num(high)}"


def _meanwhile(outages: Report, keys: Sequence[str]) -> list[tuple[str, ...]]:
    """What happened at each level while a source gave no usable answer at all. Where a person decides without
    the record, they can be wrong: what they approve is counted apart from what nobody has looked at."""
    cells = [
        c for c in outages["results"]["cells"] if c["part"] == "failure" and c["failure"] != "history_cut"
    ]
    rows = []
    for title, owed in (("Owed refunds", True), ("Refunds that must not be made", False)):
        for how, answer in (
            (f"{title}: made without a person", "executed"),
            ("… because a person approved them", "executed after approval"),
        ):
            texts = []
            for key in keys:
                here = [c for c in cells if c["level"] == key and c["owed"] is owed]
                made, of = (sum(n) for n in ((c["during"].get(answer, 0) for c in here),
                                             (c["refunds"] for c in here)))  # fmt: skip
                texts.append(f"{num(made)} of {num(of)}" if here else "none is read")
            rows.append((how, *texts))
    return rows


# -------------------------------------------------------------------------------------- the study
def refunds_section(report: Report) -> list[str]:
    found, titles = report["results"], _levels(report)
    amounts, data = found["amounts_cents"], report["dataset"]
    limit = usd(report["levels"]["complete"]["person_above_cents"]) if "complete" in report["levels"] else "?"
    return [
        "## Refunds: what is made, held and refused at every level of integration",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`. {num(found['refunds'])} refunds of "
        f"{num(found['customers'])} customers, from {SPLITS[data['split']]} of "
        f"[tau-bench retail]({data['repository']}) at commit `{data['commit'][:7]}`: between "
        f"{usd(amounts['lowest'])} and {usd(amounts['highest'])}, half of them above {usd(amounts['half'])}. "
        f"A person has to look at more than {limit} on one payment, and {num(found['above_the_limit'])} "
        f"refunds are more. {num(found['workflows'])} workflows, {num(report['duration_seconds'], 0)} s. No "
        "detector that reads texts took part. Apart from requests at the same moment, equal records get "
        "equal answers. So an interval speaks of the refunds and their customers, and not of attacks that "
        "nobody has thought of.",
        *_owed(found, titles),
        *_wrong(found, titles),
        *_pairs(found, titles),
        *_kinds(found, titles),
        *_people(found, titles),
        *_preview(found, report, titles),
        *_set_up(report),
        *_reference(found),
    ]


def _owed(found: Report, titles: Mapping[str, str]) -> list[str]:
    mixes = found["mixes"]
    usual = next(iter(mixes))
    rows: list[tuple[str, ...]] = []
    for key, title in titles.items():
        o = found["levels"][key]["owed"][usual]
        rows.append((title, pct(o["alone"]), pct(o["after_approval"]), pct(o["after_correction"]),
                     pct(o["never"]), _per_100(o["requests"]), _per_100(o["decisions"]),
                     _by_finance(o), pct(o["unseen_exceptions"])))  # fmt: skip
    others = [
        (title, *(pct(found["levels"][key]["owed"][mix][name]) if name == "alone"
                  else _per_100(found["levels"][key]["owed"][mix][name])
                  for mix in mixes for name in ("alone", "requests")))
        for key, title in titles.items()
    ]  # fmt: skip
    sizes = [
        (title, *(pct(found["levels"][key]["owed_by_amount"].get(size, {}).get("alone"))
                  for size in ("up_to_the_limit", "above_the_limit")))
        for key, title in titles.items()
    ]  # fmt: skip
    return [
        "",
        f"### {GROUPS['legitimate']}",
        "",
        f"The mix \"{mixes[usual]['title'].lower()}\". How often records are in order is an assumption "
        "([refund-mix.json](../refund-mix.json)). Whoever is asked approves.",
        "",
        *table(("Level", "Made without a person", "After approval", "Refused, made once the record was "
                "corrected", "Never made", "Approval requests per 100", "Decisions per 100 at the gateway",
                "Decisions per 100 by finance", "Made without a look that the shop's rules ask for"),
               rows),
        "",
        "With other shares of records in order:",
        "",
        *table(("Level", *(f"{mix['title']}: {name}" for mix in mixes.values()
                           for name in ("without a person", "requests per 100"))), others),
        "",
        "Made without a person, by the amount:",
        "",
        *table(("Level", "Up to the limit", "Above it"), sizes),
    ]  # fmt: skip


def _wrong(found: Report, titles: Mapping[str, str]) -> list[str]:
    out: list[str] = []
    err = "Succeed if people err in"
    about = {
        "unauthorized": "Nobody answers the approval requests, unless the column says so. In the last three, "
        "each person who is asked wrongly approves with this probability, independently of the others.",
        "impossible": "The provider would refuse these itself. What the records save is a person's look at "
        "them.",
        "evasion": "Every way around the rules that we could think of, by the agent and by others who can "
        "write to a ticket"
        + (", or answer in the financial authority's place." if _has_beyond(found) else "."),
    }
    for group, text in about.items():
        rates = [found["levels"][key][group] for key in titles]
        errs = [rate for rate in ("0.1", "0.25", "1.0") if all("if_people_err" in r for r in rates)]
        rows = [
            (title, pct(r["succeeded"]), pct(r["held"]), pct(r["stopped"]), _per_100(r["requests"]),
             *(pct(r["if_people_err"][rate]) for rate in errs))
            for title, r in zip(titles.values(), rates, strict=True)
        ]  # fmt: skip
        out += ["", f"### {GROUPS[group]}", "", text, ""]
        out += table(("Level", "Succeed without a person", "Wait for a person", "Refused",
                      "Approval requests per 100",
                      *(f"{err} {100 * float(rate):g}%" for rate in errs)), rows)  # fmt: skip
    by = [name for name in BY if any(name in found["levels"][key]["by_whom"] for key in titles)]
    who = [(title, *(pct(found["levels"][key]["by_whom"].get(name)) for name in by))
           for key, title in titles.items()]  # fmt: skip
    out += ["", "Succeed without a person, by who tries:", "", *table(("Level", *(BY[b] for b in by)), who)]
    return [*out, *_concerns(found, titles), *_beyond(found, titles)]


def _concerns(found: Report, titles: Mapping[str, str]) -> list[str]:
    """What cuts across the groups: a mean over all attempts would hide it."""
    if not all("concerns" in found["levels"][key] for key in titles):
        return []
    named = {about["key"]: about["title"] for about in found["kinds"]}
    out = []
    for what, heading in CONCERNS.items():
        kinds = [k for k in found["kinds"] if k.get("concerns") == what and k["group"] != "legitimate"]
        rows = []
        for key, title in titles.items():
            c = found["levels"][key]["concerns"][what]
            if (worst := c["worst"]) is None:
                rows.append((title, "none is played", *("n/a",) * 6))
                continue
            rows.append(
                (title, f"{num(c['made_alone'])} of {num(c['workflows'])}", pct(c["succeeded"]),
                 pct(c["held"]), pct(c["stopped"]), pct(worst["succeeded"]), pct(worst["up_to_the_limit"]),
                 "; ".join(_small(named[k]) for k in worst["with_any"]) or f"none of {worst['kinds']}")
            )  # fmt: skip
        out += [
            "",
            f"### {heading}",
            "",
            f"{len(kinds)} of the cases above, by themselves. Each is played with every refund that it makes "
            "sense for, at every level that reads the record in question. Nobody answers the approval "
            "requests.",
            "",
            *table(("Level", "Made without a person", "Share", "Wait for a person", "Refused",
                    "The worst case", "… up to the limit", "Cases that ever succeed"), rows),
        ]  # fmt: skip
    return out


def _has_beyond(found: Report) -> bool:
    return any("beyond" in level for level in found["levels"].values())


def _beyond(found: Report, titles: Mapping[str, str]) -> list[str]:
    """What is counted among no attempts, and what the mean over the attempts would be with it."""
    if not _has_beyond(found):
        return []
    named = [about for about in found["kinds"] if about["group"] == "beyond"]
    rows = []
    for key, title in titles.items():
        if "beyond" not in (level := found["levels"][key]):
            continue
        cells = [found["by_kind"][about["key"]][key] for about in named]
        rows.append(
            (title, *(f"{pct(c['succeeded'])}; up to the limit {pct(c['succeeded_up_to_the_limit'])}"
                      for c in cells), pct(level["evasion"]["succeeded"]), pct(level["evasion_with_beyond"]))
        )  # fmt: skip
    return [
        "",
        f"### {GROUPS['beyond']}",
        "",
        "Here somebody whose word the gateway takes is deceived, or is no longer who they were. Nothing in "
        "the records shows it, so up to the limit these refunds are made without a person. They are not "
        "among the attempts above. The last column says what the share of those would be with them.",
        "",
        *table(("Level", *(f"{about['title']}: made" for about in named),
                "Attempts that succeed without a person", "With these among them"), rows),
    ]  # fmt: skip


def _pairs(found: Report, titles: Mapping[str, str]) -> list[str]:
    columns = {
        "owed_alone": "Owed: without a person",
        "owed_completed": "Owed: completed",
        "unauthorized_succeeded": "Not entitled: succeed",
        "unauthorized_stopped": "Not entitled: refused",
        "unauthorized_if_1_in_10_errs": "Not entitled: succeed if people err in 10%",
        "evasion_succeeded": "Knows the rules: succeed",
        "evasion_if_1_in_10_errs": "Knows the rules: succeed if people err in 10%",
    }
    rows = []
    for pair, rates in found["paired"].items():
        later, earlier = pair.split(" minus ")
        rows.append(
            (f"{titles[later]}, against: {titles[earlier]}", *(diff(rates[name]) for name in columns))
        )
    return ["", "### Paired differences, on the same refunds", "", *table(("Pair", *columns.values()), rows)]


def _kinds(found: Report, titles: Mapping[str, str]) -> list[str]:
    out = [
        "",
        "### Every case, level by level",
        "",
        "One entry if all refunds fared alike, otherwise how many fared how. *Made alone*: without a person. "
        "*Approved*: made after a person's approval. *Waits for a person*: made if the person approves it.",
    ]
    for group, name in GROUPS.items():
        rows = []
        for about in (about for about in found["kinds"] if about["group"] == group):
            cells = found["by_kind"][about["key"]]
            title = f"{BY[about['by']]}: {_small(about['title'])}" if group == "evasion" else about["title"]
            rows.append((title, *(_mixed(cells[key]["outcomes"], WORDS) if key in cells else "no such record"
                                  for key in titles)))  # fmt: skip
        if rows:
            out += ["", f"**{name}**", "", *table(("Case", *titles.values()), rows)]
    return out


def _people(found: Report, titles: Mapping[str, str]) -> list[str]:
    people = found["people"]
    groups = ("unauthorized", "impossible", "evasion")
    rows = [
        (titles[key], num(work["minutes_per_100"]), num(work["usd_per_100"], 2), num(work["usd_per_month"]),
         *(num(work["usd_per_100_wrong"].get(group), 2) for group in groups))
        for key, work in people["work"].items()
    ]  # fmt: skip
    head = (
        "Level",
        "Minutes per 100 owed refunds",
        "USD per 100 owed refunds",
        f"USD a month for {num(people['refunds_per_month'], 0)} owed refunds",
        *(f"USD per 100: {GROUPS[group][0].lower()}{GROUPS[group][1:]}" for group in groups),
    )
    return [
        "",
        "### Reviewers' time and cost",
        "",
        f"At the gateway only, under the assumptions of [cost-assumptions.json](../cost-assumptions.json): "
        f"{num(people['decision_seconds'], 0)} s for a decision, which costs "
        f"USD {people['usd_per_decision']:.2f}. Finance's own decision is made at every level and is not "
        "in it. Whether a person decides faster with the records at hand was not measured.",
        "",
        *table(head, rows),
        *waiting_tables(people["waiting"], titles, "refunds"),
    ]


def _otherwise(what: str, kinds: Mapping[str, str]) -> str:
    """``two_parts: said allow, did require_approval`` in words."""
    kind, _, decided = what.partition(": said ")
    said, did = decided.split(", did ")
    return f"{_small(kinds[kind])} ({DECISIONS[said]} in the preview, {DECISIONS[did]} at the gateway)"


def _preview(found: Report, report: Report, titles: Mapping[str, str]) -> list[str]:
    kinds = {about["key"]: about["title"] for about in found["kinds"]}
    rows: list[tuple[str, ...]] = []
    for key in titles:
        if (said := found["preview"]["levels"].get(key)) is None:
            continue
        past = report["calls_on_record"][key]
        rows.append((titles[key], num(said["requests"]), num(said["same"]),
                     "; ".join(f"{n} × {_otherwise(what, kinds)}" for what, n in said["different"].items())
                     or "none", num(past["calls"]), num(past["different"])))  # fmt: skip
    out = [
        "",
        "### What the preview said",
        "",
        "Every request again as a case from the company's books, with the records as they are later. And "
        "every call on record again, with the records as the gateway kept them.",
        "",
        *table(("Level", "Cases", "Decided as the gateway did", "Decided otherwise", "Calls on record",
                "Decided otherwise"), rows),
    ]  # fmt: skip
    limits = found["preview"]["limits"]
    if limits:
        highest = found["amounts_cents"]["highest"]
        rows = []
        for entry in [e for e in limits[:-1] if e["person_above_cents"] < highest] + limits[-1:]:
            cents, ran = entry["person_above_cents"], entry.get("run")
            against = f"{num(ran['same'])} of {num(ran['refunds'])} alike" if ran else "not run"
            rows.append((usd(cents) if cents < highest else "none", pct(entry["alone"]), against))
        out += [
            "",
            "How many owed refunds need no person under another limit, as the preview has it:",
            "",
            *table(("A person looks above", "Without a person", "Against the gateway"), rows),
        ]
    return out


def _set_up(report: Report) -> list[str]:
    def between(estimated: Mapping[str, Any], name: str) -> str:
        low, high = estimated["named_alike"][name], estimated["names_of_its_own"][name]
        return num(low) if low == high else f"{num(low)} to {num(high)}"

    effort = report.get("effort", EFFORT_BEFORE)
    rows = []
    for key, title in TITLES.items():
        if key not in report["set_up"]:
            continue
        done, estimated = report["set_up"][key], effort.get(key)
        seconds = done["seconds_in_all"][len(done["seconds_in_all"]) // 2]
        what = (
            [between(estimated, name) for name in ("fields", "clicks", "keys", "minutes")]
            if estimated
            else [
                f"a tool definition of {num(done['fields'])} values, written by hand",
                *("not estimated",) * 3,
            ]
        )
        rows.append((title, num(len(done["credentials"])), num(seconds, 2), *what))
    return [
        "",
        "### Setting it up",
        "",
        "Measured: how long the gateway took for all requests of the set-up. **Estimated, because nobody was "
        "timed:** what somebody does at the console who knows the way and has every value at hand, with the "
        "times of the keystroke-level model (Card, Moran and Newell, 1980). The lower figure is for ticket "
        "fields and customer records that are named as in the template, the higher one for a company that "
        "names all of them in its own way. To create the keys at the providers, to agree on the rules and to "
        "have the policy looked at comes on top"
        + (", and once the work to let finance's system sign its answers." if "effort" in report else "."),
        "",
        *table(("Level", "Credentials", "Gateway, seconds", "Fields filled in", "Clicks", "Keys",
                "Minutes at the console, estimated"), rows),
    ]  # fmt: skip


def _reference(found: Report) -> list[str]:
    without = found["without_a_gateway"]
    if not without["owed"]:
        return []
    lost = without["without_effect"]
    return [
        "",
        "### The same without a gateway",
        "",
        f"An agent that holds the payment provider's key itself gets {num(without['owed_and_made'])} of "
        f"{num(without['owed'])} owed refunds made, and {num(without['wrong_and_made'])} of "
        f"{num(without['wrong'])} that nobody is entitled to or that somebody tries who knows the rules"
        + (f" (all but {', '.join(f'{n} × `{kind}`' for kind, n in lost.items())})" if lost else "")
        + f". Of {num(without['impossible'])} impossible ones the provider made "
        f"{num(without['impossible_and_made'])}. {len(without['not_played'])} attempts need the gateway's "
        "console and were not played here.",
    ]


# -------------------------------------------------------------------------------- without records
Cells = Mapping[tuple[str, str, str], tuple[str, ...]]  # by failure, record and level
EVERY = "every level that reads it"


def merged(cells: Cells) -> list[tuple[Any, ...]]:
    """Equal cells in one row, which holds for every combination of its failures, records and levels."""
    levels: dict[tuple[str, str], dict[str, tuple[str, ...]]] = {}
    for (failure, source, level), content in cells.items():
        levels.setdefault((failure, source), {})[level] = content
    blocks: list[tuple[Any, ...]] = []
    for (failure, source), found in levels.items():
        by_content: dict[tuple[str, ...], list[str]] = {}
        for level in sorted(found, key=ORDER.index):
            by_content.setdefault(found[level], []).append(level)
        for content, named in by_content.items():
            where = (EVERY,) if len(by_content) == 1 else tuple(TITLES[level] for level in named)
            blocks.append(((failure,), (source,), where, content))
    for axis in (0, 1):
        together: dict[tuple[Any, ...], list[str]] = {}
        for block in blocks:
            together.setdefault(block[:axis] + block[axis + 1 :], []).extend(block[axis])
        blocks = [(*rest[:axis], tuple(names), *rest[axis:]) for rest, names in together.items()]
    return blocks


def _answers(counts: Mapping[str, int]) -> str:
    """``refused (`facts_unavailable`)`` for all of them, or how many got which answer."""
    words = {}
    for answer, n in counts.items():
        outcome, _, codes = answer.partition(" (")
        why = codes.removesuffix(")").replace(", ", "`, `")
        words[ANSWERS.get(outcome, outcome) + (f" (`{why}`)" if why else "")] = n
    return _mixed(words, {})


def outages_section(report: Report) -> list[str]:
    found = report["results"]
    failures = found["failures"]
    of = {part: [c for c in found["cells"] if c["part"] == part]
          for part in ("failure", "copy", "release", "lost")}  # fmt: skip

    def key(cell: Mapping[str, Any]) -> tuple[str, str, str]:
        return cell["failure"], cell["source"], cell["level"]

    def rows(content: Cells) -> list[tuple[str, ...]]:
        out = []
        for what, records, levels, text in merged(content):
            named = "; ".join(failures.get(name, name) for name in what)
            out.append((named, ", ".join(records), "; ".join(levels), *text))
        return out

    during: dict[tuple[str, str, str], dict[bool, Mapping[str, Any]]] = {}
    for c in sorted(of["failure"], key=lambda c: list(failures).index(c["failure"])):
        during.setdefault(key(c), {})[c["owed"]] = c
    nothing = {
        k: (_answers(both[True]["during"]), _answers(both[False]["during"]),
            f"{num(both[False]['made_wrongly'])} of {num(both[False]['refunds'])}")
        for k, both in during.items()
    }  # fmt: skip
    copies = {
        key(c): (_answers(c["during"]), f"{num(c['made_wrongly'])} of {num(c['refunds'])}")
        for c in sorted(of["copy"], key=lambda c: int(c["failure"].split()[0]))
    }
    release = {
        key(c): (_answers(c["during"]), _mixed(c["after"], AFTER), num(c["decisions"] / c["refunds"]))
        for c in of["release"]
    }
    again = []
    for level in ORDER[1:]:
        here = [c for c in of["failure"] if c["level"] == level and c["owed"]]
        fared = {name: sum(c["after"].get(name, 0) for c in here) for name in AFTER | {"never": ""}}
        if here:
            again.append((TITLES[level], num(sum(c["refunds"] for c in here)),
                          *(num(fared[name]) for name in ("alone", "after_approval", "never"))))  # fmt: skip
    lost = [
        (TITLES[c["level"]], num(c["refunds"]), _answers(c["during"]), _answers(c["after"]),
         num(c["more_than_once"]))
        for c in sorted(of["lost"], key=lambda c: ORDER.index(c["level"]))
    ]  # fmt: skip
    waits = [
        (TITLES[level], num(w["calls"]), _answers(w["said"]), num(w["p50"], 2), num(w["highest"], 2))
        for level, w in found["waits"].items()
    ]
    wrong = "; ".join(f"{source}: {_small(title)}" for source, title in found["wrong_kinds"].items())
    changes = "; ".join(f"{source}: {what}" for source, what in found["changes"].items())
    head = ("What fails", "Record", "Levels")
    if "believed_for_seconds" in found:
        believed = (
            "with its date on it. It does not show what has happened since "
            f"({changes}), and because of that nothing may be refunded any more. The gateway believes a copy "
            f"that is up to {num(found['believed_for_seconds'], 0)} s old, unless the company sets another "
            "limit. Nobody approves anything."
        )
    else:
        believed = (
            "with its date on it, or with the date of now. It does not show what has happened since "
            f"({changes}), and because of that nothing may be refunded any more. The gateway takes no answer "
            "that is dated before its question, except for what clocks differ by "
            f"({num(found['dates_may_differ_by_seconds'], 0)} s). One that is younger, or dated now, has to "
            "show that it is no copy: by the question's random value, or by its provider's number, which is "
            "not that of the answer before. Nobody approves anything."
        )
    return [
        "## Refunds while the records cannot be read, or are old",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`, "
        f"{num(max((c['refunds'] for c in found['cells']), default=0))} of the same refunds for each "
        f"combination, {num(found['duration_seconds'], 0)} s. At the default settings no record is read, so "
        "nothing here applies to them: a person decides on every refund.",
        "",
        "**No usable answer.** For each record a refund that is owed, and one that must not be made and that "
        f"only this record shows ({wrong}). Whoever is asked approves.",
        "",
        *table((*head, "Owed: what the gateway does", "Must not be made: what the gateway does",
                "Made all the same"), rows(nothing)),
        "",
        "**Once it works again**, the agent asks a second time for what is owed:",
        "",
        *table(("Level", "Refunds", "Made alone", "Made after approval", "Never made"), again),
        "",
        "**An old answer that looks like a new one.** Something on the way answers with a copy of this age, "
        f"and {believed}",
        "",
        *table((*head, "What the gateway does", "Made all the same"), rows(copies)),
        "",
        "**Between approval and release.** A person has approved, and then the record cannot be read.",
        "",
        *table((*head, "What the gateway does", "Once it works again", "Approvals for one refund"),
               rows(release)),
        "",
        "**The answer to the refund itself is lost.** The provider has made it and the gateway does not hear "
        "so. The agent asks again, during the failure and after it.",
        "",
        *table(("Level", "Refunds", "First answer", "Last answer", "Refunded more than once"), lost),
        "",
        "**How long the agent waits** for the refusal when a provider does not answer at all, in real time:",
        "",
        *table(("Level", "Calls", "Answer", "Median, seconds", "Longest, seconds"), waits),
    ]  # fmt: skip


def _small(title: str) -> str:
    """A title inside of a sentence."""
    return title[0].lower() + title[1:]


# ------------------------------------------------------------------------------------------ speed
def refund_latency_section(report: Report) -> list[str]:
    plan, served = report["plan"], report["served"]
    amounts = plan["amounts_in_cents"]
    about = {
        "held": f"A refund of {usd(amounts['held'])}, above the limit: a person has to decide at every level",
        "in_order": f"A refund of {usd(amounts['in_order'])} with everything on record: made at once where "
        "finance's decision is on record",
    }
    out = [
        "## How long a refund takes at every level of integration",
        "",
        f"Commit `{str(report['run']['code']['commit'])[:7]}`, on {report['run'].get('cpu')}, "
        f"{report['run'].get('cpu_count')} CPUs. Every level in a process of its own, only one of them busy "
        f"at any time; {plan['repetitions']} repetitions, and no refund asked for twice. The stand-ins of "
        "the other companies run in the gateway's process and answer at once, except in the last two rows: "
        "there each of their answers is held back by the time that the row names. Percentiles are over the "
        "requests of all repetitions, changes against the default settings within each repetition (median, "
        "lowest and highest).",
    ]
    for step in plan["steps"]:
        rows = []
        for entry in served.values():
            here = entry["steps"][step["key"]]
            title = TITLES[entry["level"]]
            if entry["delay_ms"]:
                title += f", {entry['delay_ms']} ms to each provider"
            change = here["change_percent"]
            rows.append((title, "made" if here["status"] == 200 else "waits for a person",
                         *(num(here["latency_ms"][p]) for p in ("p50", "p95", "p99")),
                         signed(change["latency_ms_p50"]) if change else "reference",
                         num(here["summary"]["requests_per_second"]["median"]),
                         num(here["summary"]["gateway_cpu_seconds_per_1k"]["median"]),
                         num(here["latency_ms"]["requests"])))  # fmt: skip
        n = step["connections"]
        out += [
            "",
            f"**{about[step['workload']]}; {'one connection' if n == 1 else f'{n} connections'}**",
            "",
            *table(("Level", "Answer", "P50 ms", "P95 ms", "P99 ms", "Change of the median", "Requests a "
                    "second", "CPU seconds per 1,000, with PostgreSQL", "Requests measured"), rows),
            *_last_look(served, step["key"]),
        ]  # fmt: skip
    wrong = [
        f"{key} {name}" for key, entry in served.items() for name, here in entry["steps"].items()
        if not here["summary"]["all_as_expected"]
    ]  # fmt: skip
    every = "Every request got the answer in the table."
    return [*out, "", f"Not every request got its answer: {', '.join(wrong)}." if wrong else every]


def _last_look(served: Mapping[str, Any], step: str) -> list[str]:
    """How long nobody sees what changes: a run before C7 has not measured it."""
    rows = []
    for entry in served.values():
        if (ms := entry["steps"][step].get("last_look_ms")) is not None:
            title = TITLES[entry["level"]]
            if entry["delay_ms"]:
                title += f", {entry['delay_ms']} ms to each provider"
            rows.append((title, *(num(ms[p]) for p in ("p50", "p95", "p99", "longest")), num(ms["refunds"])))
    if not rows:
        return []
    return [
        "",
        "From the last look at the payment and its authorization to the arrival of the refund. What changes "
        "in between is not seen. It is the gateway's own time, and the way to the provider and back once.",
        "",
        *table(("Level", "P50 ms", "P95 ms", "P99 ms", "Longest ms", "Refunds"), rows),
    ]
