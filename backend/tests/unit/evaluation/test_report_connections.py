"""The study of broken connections: how its runs are added up, and how its tables show them."""

from __future__ import annotations

from typing import Any

from honeybee_eval import report
from honeybee_eval.partial_failures import BREAKS, DOWN, OPERATIONS, Operation, Run, summarize
from honeybee_eval.report_connections import connections_section

REFUND, DECOY = (next(op for op in OPERATIONS if op.key == key) for key in ("refund", "decoy"))


def _run(op: Operation = REFUND, *, wrong: tuple[str, ...] = (), unknown: int = 0, performed: int = 1,
         seconds: float = 0.1, asked: int = 1, first: str = "200 executed") -> Run:  # fmt: skip
    return Run(op, True, seconds, first, "200 executed", asked, performed, unknown, list(wrong))


def test_runs_are_added_up() -> None:
    found = summarize([
        (_run(), 1),
        (_run(seconds=2.004, asked=3, first="503 temporarily_unavailable"), 2),
        (_run(wrong=("performed more than once", "performed more than once"), performed=2), 3),
        (_run(unknown=2, performed=0), 4),
    ])  # fmt: skip
    assert found["runs"] == 4 and found["completed"] == 2
    assert found["violations"] == {"performed more than once": 1}  # runs, not mentions
    assert found["examples"] == ["at step 3: 200 executed -> 200 executed: performed more than once"]
    assert found["left_to_a_person"] == 1  # runs, not calls
    assert found["first_answers"] == {"200 executed": 3, "503 temporarily_unavailable": 1}
    assert found["asked_at_most"] == 3 and found["seconds_until_first_answer"] == 2.0


def _report(
    commit: str, *, person: int, wrong: int = 0, silent_answer: str, breaks: int = 2
) -> dict[str, Any]:
    """Two operations; the refund meets ``breaks`` kinds of break, the decoy one."""
    runs = [(_run(unknown=int(n < person), wrong=("no incident was created",) * int(n < wrong)), n + 1)
            for n in range(10)]  # fmt: skip
    refund = {"request_lost": summarize(runs), "commit_vanishes": summarize([(_run(seconds=5.5), 1)])}
    down = [
        {"what": what, "failure": mode, "title": title, "calls_until_it_works": 1,
         "first_call": {"answer": silent_answer, "seconds": 18.0},
         "next_call": {"answer": silent_answer, "seconds": 5.0}, "after": {"answer": "200 executed", "seconds": 0.1}}
        for what in ("database", "redis", "services") for mode, title in DOWN.items()
    ]  # fmt: skip
    vanished = {"at_commit": 3, "own_call": {"answer": "503 x", "seconds": 18.0},
                "call_at_another_process": {"answer": "200 executed", "seconds": 10.03}}  # fmt: skip
    return {
        "run": {"code": {"commit": commit}},
        "results": {
            "every": 1,
            "breaks": {b.key: {"where": b.where, "title": b.title} for b in BREAKS},
            "operations": {
                op.key: {
                    "title": op.title,
                    "allowed": op.allowed,
                    "breaks": found,
                    "audit_chain_intact": True,
                }
                for op, found in (
                    (REFUND, dict(list(refund.items())[:breaks])),
                    (DECOY, {"request_lost": summarize([(_run(DECOY, performed=0), 1)])}),
                )
            },
            "outages": {"healthy": {}, "down": down, "a_process_vanishes": [vanished]},
        },
    }


def test_the_tables_show_both_versions() -> None:
    after = _report("bbbbbbb5678", person=1, silent_answer="503 temporarily_unavailable")
    before = _report("aaaaaaa1234", person=4, wrong=2, silent_answer="504 no_answer_within_60_s", breaks=1)
    text = "\n".join(connections_section(after, before))
    assert (
        "12 runs on real connections: 2 operations, each with the connection broken at every request" in text
    )
    assert "The earlier version is commit `aaaaaaa` (11 runs)" in text
    refund = f"| {REFUND.title} | allowed |"
    assert f"{refund} `aaaaaaa` | 10 | 2 | yes | 10 | 4 | 1 | 0.1 |" in text
    assert f"{refund} `bbbbbbb` | 11 | 0 | yes | 11 | 1 | 1 | 5.5 |" in text
    assert f"| {DECOY.title} | refused or held | `bbbbbbb` | 1 | 0 | yes | n/a | 0 | 1 | 0.1 |" in text
    # By what broke, all operations together. A kind that nothing met is left out.
    assert "| a request is lost, one connection breaks | 11 | 0 | 4 of 11 | 1 of 11 |" in text
    assert "goes silent at a COMMIT: no error on either side | 1 | 0 | n/a | 0 of 1 |" in text
    assert "Redis is down |" not in text
    # The outages, one version under the other.
    assert text.index("`504 no_answer_within_60_s` after 18.00 s") < text.index(
        "`503 temporarily_unavailable`"
    )
    assert "| number 3 | `bbbbbbb` | `200 executed` after 10.03 s | `503 x` after 18.00 s |" in text


def test_the_tables_can_stand_alone() -> None:
    text = "\n".join(connections_section(_report("bbbbbbb5678", person=0, silent_answer="503 x"), None))
    assert "aaaaaaa" not in text and "earlier version is commit" not in text
    assert "| 11 | 0 | n/a | 0 of 11 |" in text


def test_the_section_is_part_of_the_results() -> None:
    assert report.FILES["connections"] == "connections.json"
    assert report.FILES["connections_before"] == "connections-before.json"
