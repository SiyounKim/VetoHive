"""The results tables: formatting, and agreement with the committed result files and docs."""

from __future__ import annotations

import re
from pathlib import Path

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
