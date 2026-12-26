"""The results tables of the connection study (:mod:`honeybee_eval.partial_failures`)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from honeybee_eval.report_format import num, table, tally

_WHAT = {"database": "PostgreSQL", "redis": "Redis", "services": "The protected services"}


def _of_operation(found: Mapping[str, Any]) -> dict[str, Any]:
    results = list(found["breaks"].values())
    return {
        "runs": sum(r["runs"] for r in results),
        "wrong": sum(sum(r["violations"].values()) for r in results),
        "completed": sum(r["completed"] for r in results),
        "person": sum(r["left_to_a_person"] for r in results),
        "asked": max(r["asked_at_most"] for r in results),
        "seconds": max(r["seconds_until_first_answer"] for r in results),
    }


def wrong_runs(res: Mapping[str, Any]) -> str:
    found = [_of_operation(o) for o in res["operations"].values()]
    return f"{num(sum(o['wrong'] for o in found))} of {num(sum(o['runs'] for o in found))}"


def _by_break(res: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for key in res["breaks"]:
        hit = [found["breaks"][key] for found in res["operations"].values() if key in found["breaks"]]
        answers = Counter[str]()
        for r in hit:
            answers.update(r["first_answers"])
        out[key] = {
            "runs": sum(r["runs"] for r in hit),
            "wrong": sum(sum(r["violations"].values()) for r in hit),
            "person": sum(r["left_to_a_person"] for r in hit),
            "answers": dict(answers.most_common()),
        }
    return out


def _brief(call: Mapping[str, Any]) -> str:
    return f"`{call['answer']}` after {num(call['seconds'], 2)} s"


def connections_section(report: Mapping[str, Any], before: Mapping[str, Any] | None) -> list[str]:
    """Every operation and every kind of break; the version before the controls beside the one with them."""
    versions = [(f"`{str(r['run']['code']['commit'])[:7]}`", r["results"]) for r in (before, report) if r]
    res = report["results"]
    totals = {commit: [_of_operation(o) for o in r["operations"].values()] for commit, r in versions}
    runs = {commit: sum(t["runs"] for t in found) for commit, found in totals.items()}
    out = [
        "## Connections that break during a call, and outages",
        "",
        f"{num(sum(t['runs'] for t in totals[versions[-1][0]]))} runs on real connections: "
        f"{len(res['operations'])} operations, each with the connection broken at "
        + ("every request" if res["every"] == 1 else f"every {res['every']}th request")
        + " that the call makes to PostgreSQL, Redis and the protected services, one run for each. *Wrong*: "
        "an operation performed twice or without permission, or a disagreement between the service's books, "
        "the call log and the audit trail once the network works again. The points are enumerated, not "
        "sampled: counts, without intervals.",
        "",
    ]
    if before:
        out += [
            f"The earlier version is commit {versions[0][0]} ({num(runs[versions[0][0]])} runs). The study "
            'ran there with this harness laid over that commit\'s own (hence "uncommitted changes" in the '
            "table above), without what that version does not have: time limits for the database, and "
            "outcomes that the gateway keeps until it can record them. The gateway's code was not touched; "
            "the mock of the notes service got one line, so that a note names the call that wrote it.",
            "",
        ]
    rows: list[Sequence[object]] = []
    for key, found in res["operations"].items():
        for commit, r in versions:
            if key not in r["operations"]:
                continue
            t, chain = _of_operation(r["operations"][key]), r["operations"][key]["audit_chain_intact"]
            rows.append((
                found["title"], "allowed" if found["allowed"] else "refused or held", commit, num(t["runs"]),
                num(t["wrong"]), num(chain), num(t["completed"]) if found["allowed"] else "n/a",
                num(t["person"]), num(t["asked"]), num(t["seconds"]),
            ))  # fmt: skip
    out += table(("Operation", "Policy", "Version", "Runs", "Wrong", "Audit chain intact", "Completed",
                  "Left to a person", "Requests by the agent, at most",
                  "Longest wait for the first answer (s, short time limits)"), rows)  # fmt: skip
    earlier = _by_break(before["results"]) if before else {}
    rows = []
    for key, now in _by_break(res).items():
        if not now["runs"]:
            continue
        was = earlier.get(key)
        rows.append((
            _WHAT[res["breaks"][key]["where"]], res["breaks"][key]["title"], num(now["runs"]),
            num(now["wrong"]), f"{was['person']} of {was['runs']}" if was and was["runs"] else "n/a",
            f"{now['person']} of {now['runs']}", tally(now["answers"]),
        ))  # fmt: skip
    out += ["", "By what broke, all operations together:", ""]
    out += table(("Connection to", "What happens", "Runs", "Wrong", "Left to a person, earlier version",
                  "Left to a person", "First answer to the agent"), rows)  # fmt: skip
    return out + _outages(versions)


def _outages(versions: Sequence[tuple[str, Mapping[str, Any]]]) -> list[str]:
    rows: list[Sequence[object]] = []
    for n, row in enumerate(versions[-1][1]["outages"]["down"]):
        for commit, r in versions:
            down = r["outages"]["down"][n]
            calls = (_brief(down["first_call"]), _brief(down["next_call"]))
            after = f"call {down['calls_until_it_works']}: {_brief(down['after'])}"
            rows.append((_WHAT[row["what"]], row["title"], commit, *calls, after))
    out = [
        "",
        "### While something is down, with the shipped time limits",
        "",
        "One agent reads a document, twice during the outage and then until it works again.",
        "",
        *table(("What is down", "How", "Version", "First call", "Next call", "Afterwards"), rows),
        "",
        "### A gateway process that vanishes in the middle of a transaction",
        "",
        "One process falls silent when it sends a COMMIT, while it may hold the lock on the tenant's audit "
        "chain. The time that a call of the same tenant then takes at another process:",
        "",
    ]
    rows = []
    for commit, r in versions:
        for run in r["outages"]["a_process_vanishes"]:
            theirs, own = _brief(run["call_at_another_process"]), _brief(run["own_call"])
            rows.append((f"number {run['at_commit']}", commit, theirs, own))
    head = ("At COMMIT", "Version", "Call at another process", "The vanished one's own call")
    return [*out, *table(head, rows)]
