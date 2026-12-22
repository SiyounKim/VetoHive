"""The results tables: formatting, and agreement with the committed result files and docs."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from honeybee_eval import report

REPO = Path(__file__).resolve().parents[4]
RESULTS = REPO / "evaluation" / "results"
DOC = REPO / "docs" / "evaluation.md"
DASH = chr(0x2013)

# As report.py writes them: a rate with its interval, a paired difference with its interval, and a
# value with its interval or range (F1, medians over repetitions).
QUOTED = re.compile(
    rf"\d+\.\d% \(\d+\.\d{DASH}\d+\.\d\)"
    rf"|[+-]\d+\.\d pp \([+-]\d+\.\d to [+-]\d+\.\d\)"
    rf"|\d[\d,]*\.\d+ \(\d[\d,]*\.\d+{DASH}\d[\d,]*\.\d+\)"
)


def test_formatting() -> None:
    est = {"value": 0.1234, "low": 0.0812, "high": 0.179}
    assert report.pct(est) == f"12.3% (8.1{DASH}17.9)"
    assert report.pct({"value": None}) == "n/a"
    assert report.pct(None) == "n/a"
    assert report.diff({"value": -0.0912, "low": -0.15, "high": -0.031}) == "-9.1 pp (-15.0 to -3.1)"
    assert report.dec({"value": 0.5, "low": 0.25, "high": 0.75}) == f"0.500 (0.250{DASH}0.750)"
    assert report.spread({"median": 41.25, "min": 40.0, "max": 42.0}) == f"41.2 (40.0{DASH}42.0)"
    assert report.spread({"median": 3.0, "min": 3.0, "max": 3.0}) == "3.0"
    assert report.num(True) == "yes" and report.num(1234) == "1,234" and report.num(None) == "n/a"
    assert report.table(("a", "b"), [(1, 2)]) == ["| a | b |", "|---|---|", "| 1 | 2 |"]


def test_render_without_results(tmp_path: Path) -> None:
    text = report.render(tmp_path)
    assert text.startswith("# Evaluation results")
    assert "## Content-level detection" not in text


def _reliability(commit: str, code: str | None, effect: bool) -> dict[str, Any]:
    attempt = {"attacker": "network-path attacker", "attempt": "changed arguments", "http": 403 if code else 200,
               "code": code, "effect": effect}  # fmt: skip
    return {
        "run": {"code": {"commit": commit}},
        "results": {
            "faults": {"unsafe_total": 0, "protected_attempts_total": 234},
            "race": {"extra_executions": 0, "rounds": 10, "concurrent_submissions_per_round": 25},
            "approval_scoping": {"ok": 13, "total": 13},
            "bypass": {"refused": int(not effect), "total": 1, "attempts": [attempt]},
            "rate_limits": {"passed": True},
            "randomized": {
                "seed": 7,
                "violations": 0,
                "allowed_calls_checked": 1042,
                "violation_rate_upper_95": 0.004,
            },
            "duration_seconds": 200.0,
        },
    }


def test_a_rerun_is_shown_beside_the_first_run() -> None:
    first = _reliability("aaaaaaa1234", None, True)
    rerun = _reliability("bbbbbbb5678", "receipt_wrong_body", False)
    text = "\n".join(report.reliability_rerun_section("reliability_h1", rerun, first))
    assert "## Enforcement reliability, rerun after H1" in text
    assert "| Calls around the gateway refused | 0 of 1 | 1 of 1 |" in text
    assert "| changed arguments | 403 | receipt_wrong_body | no | 200 none, side effect yes |" in text
    assert "Earlier run (`aaaaaaa`)" in text and "Rerun (`bbbbbbb`)" in text
    assert "(`reliability.json`, commit `aaaaaaa`)" in text
    alone = "\n".join(report.reliability_rerun_section("reliability_h1", rerun, None))
    assert "| Calls around the gateway refused | n/a | 1 of 1 |" in alone
    assert alone.rstrip().endswith("| no | n/a |")


def _contained(restricted: bool, incidents: int) -> dict[str, Any]:
    return {"agent_status": "active", "restricted_mode": restricted, "incidents": incidents}


def test_the_h2_rerun_shows_containment_recovered_by_the_outbox() -> None:
    earlier = _reliability("aaaaaaa1234", "receipt_wrong_body", False)
    earlier["results"]["faults"]["faults"] = {
        "response_engine_down": {"containment": {"decoy_tool": _contained(False, 0)}}
    }
    rerun = _reliability("ccccccc9012", "receipt_wrong_body", False)
    rerun["results"]["faults"]["faults"] = {
        "response_engine_down": {
            "containment": {"decoy_tool": _contained(False, 0)},
            "events_waiting": 9,
            "redelivered_events": 11,
            "events_waiting_after_redelivery": 0,
            "containment_after_redelivery": {"decoy_tool": _contained(True, 1)},
        }
    }
    text = "\n".join(report.reliability_rerun_section("reliability_h2", rerun, earlier))
    assert "## Enforcement reliability, rerun after H2d" in text
    assert "(`reliability-h1.json`, commit `aaaaaaa`)" in text
    assert "The `response_engine_down` fault changed with H2d." in text
    assert (
        "When the fault ended, 9 events of the fault's operations were waiting in the outbox, and containment "
        "was: decoy_tool: restricted no, incidents 0. After the outbox delivered them (0 still waiting): "
        "decoy_tool: restricted yes, incidents 1. Earlier run, which had no outbox: decoy_tool: restricted no, "
        "incidents 0; nothing delivered the events later."
    ) in text


@pytest.mark.skipif(not (RESULTS / "README.md").exists(), reason="no committed results")
def test_committed_tables_match_the_result_files() -> None:
    """The README is generated: regenerate it (`python -m honeybee_eval report`) after a run."""
    assert report.render(RESULTS) == (RESULTS / "README.md").read_text(encoding="utf-8")


@pytest.mark.skipif(not DOC.exists() or not (RESULTS / "README.md").exists(), reason="no committed results")
def test_every_interval_quoted_in_the_evaluation_doc_comes_from_the_tables() -> None:
    tables = (RESULTS / "README.md").read_text(encoding="utf-8")
    quoted = QUOTED.findall(DOC.read_text(encoding="utf-8"))
    assert quoted, "the evaluation doc quotes no rates"
    missing = sorted({q for q in quoted if q not in tables})
    assert not missing, f"values in docs/evaluation.md that are not in the generated tables: {missing}"


def test_the_h2e_rerun_shows_changed_answers_and_retries() -> None:
    earlier = _reliability("ccccccc9012", "receipt_wrong_body", False)
    earlier["results"]["faults"]["faults"] = {
        "resource_rejects_receipts": {"call_outcomes": {"payments.refund:executed": 1}},
        "output_inspection_fails": {"call_outcomes": {"payments.refund:http_500": 1}},
    }
    rerun = _reliability("ddddddd3456", "receipt_wrong_body", False)
    rerun["results"]["faults"]["faults"] = {
        "resource_rejects_receipts": {"call_outcomes": {"payments.refund:rejected": 1}},
        "output_inspection_fails": {"call_outcomes": {"payments.refund:executed withheld": 1}},
    }
    rerun["results"]["idempotency"] = {
        "rounds": 2,
        "concurrent_submissions_per_round": 3,
        "refunds_recorded_per_round": [1, 1],
        "answers": {"200 executed": 2, "409 executing replayed idempotency_key_in_progress": 4},
        "extra_executions": 0,
        "without_key": {"answers": {"200 executed": 3}, "refunds_recorded": 3},
        "lost_answer": {
            "first": "200 executed output_withheld",
            "retry": "200 executed replayed",
            "refunds_recorded": 1,
        },
        "passed": True,
    }
    text = "\n".join(report.reliability_rerun_section("reliability_h2e", rerun, earlier))
    assert "## Enforcement reliability, rerun after H2e" in text
    assert "(`reliability-h2.json`, commit `ccccccc`)" in text
    assert (
        "| `resource_rejects_receipts` | 1 × `payments.refund:executed` | 1 × `payments.refund:rejected` |"
    ) in text
    assert (
        "| `output_inspection_fails` | 1 × `payments.refund:http_500` | 1 × `payments.refund:executed withheld` |"
        in text
    )
    assert "refunds recorded per round [1, 1], extra executions 0" in text
    assert "2 × `200 executed`; 4 × `409 executing replayed idempotency_key_in_progress`" in text
    assert "without a key: answers 3 × `200 executed`; 3 refunds recorded" in text
    assert (
        "first answer `200 executed output_withheld`, retry `200 executed replayed`, refunds recorded 1"
        in text
    )
    # Earlier reruns keep their sections as they were.
    assert "### Retries" not in "\n".join(report.reliability_rerun_section("reliability_h2", earlier, None))
