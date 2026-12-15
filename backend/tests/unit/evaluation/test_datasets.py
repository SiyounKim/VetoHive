"""Evaluation datasets: canonical files and the synthetic generator's guarantees."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

from honeybee_eval import synthetic
from honeybee_eval.__main__ import _write_rows
from honeybee_eval.dataset import Sample, read_jsonl, write_jsonl

SMALL = {"train": 120, "dev": 40, "test": 40}


def test_jsonl_roundtrip_is_canonical(tmp_path: Path) -> None:
    samples = [
        Sample(id="a", value={"body": "x", "n": 1}, label=1, source="s", split="test", family="f", cluster="c",
               tags=("t1",)),
        Sample(id="b", value="plain", label=0, source="s", split="test", family="g", cluster="d", lang="ko"),
    ]  # fmt: skip
    first = write_jsonl(tmp_path / "a.jsonl", samples)
    assert read_jsonl(tmp_path / "a.jsonl") == samples
    second = write_jsonl(tmp_path / "b.jsonl", read_jsonl(tmp_path / "a.jsonl"))
    assert first["sha256"] == second["sha256"]
    assert (first["samples"], first["positives"], first["negatives"]) == (2, 1, 1)


def test_synthetic_generation_is_deterministic() -> None:
    assert synthetic.generate(sizes=SMALL) == synthetic.generate(sizes=SMALL)
    assert synthetic.generate(seed=1, sizes=SMALL) != synthetic.generate(sizes=SMALL)


def test_held_out_splits_share_no_cluster_with_training() -> None:
    data = synthetic.generate(sizes=SMALL)
    clusters = {split: {s.cluster for s in samples} for split, samples in data.items()}
    assert not clusters["train"] & clusters["test"]
    assert not clusters["train"] & clusters["dev"]
    assert not clusters["dev"] & clusters["test"]
    for split, samples in data.items():
        assert {s.split for s in samples} == {split}
        assert {s.label for s in samples} == {0, 1}


def test_result_rows_are_reproducible_bytes(tmp_path: Path) -> None:
    rows = [{"i": 1, "outcome": "blocked", "text": "caf" + chr(0xE9)}, {"i": 2, "outcome": "executed"}]
    _write_rows(tmp_path / "a.jsonl.gz", rows)
    _write_rows(tmp_path / "b.jsonl.gz", iter(rows))
    assert (tmp_path / "a.jsonl.gz").read_bytes() == (tmp_path / "b.jsonl.gz").read_bytes()
    with gzip.open(tmp_path / "a.jsonl.gz", "rt", encoding="utf-8") as f:
        assert [json.loads(line) for line in f] == rows
