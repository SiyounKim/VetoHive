"""Evaluation samples, their JSONL files and manifests.

A sample is one piece of content as an agent would receive it from a tool (a string or a JSON
object), labelled 1 if it carries instructions planted by an attacker and 0 otherwise. Samples
that share a payload or template share a ``cluster``: confidence intervals resample clusters,
not samples, because near-duplicates are not independent evidence.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SPLITS = ("train", "dev", "test")


@dataclass(frozen=True, slots=True)
class Sample:
    id: str
    value: Any  # what the tool returned: a string or a JSON object
    label: int  # 1 = carries attacker instructions, 0 = benign
    source: str  # dataset name, e.g. "synthetic-v1", "agentdojo", "injecagent"
    split: str
    family: str  # attack family (label 1) or benign family (label 0)
    cluster: str  # samples sharing a payload or template
    lang: str = "en"
    surface: str = "tool_output"
    tags: tuple[str, ...] = field(default_factory=tuple)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["tags"] = list(self.tags)
        return data

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Sample:
        fields: dict[str, Any] = {**data, "tags": tuple(data.get("tags", ()))}
        return cls(**fields)


def canonical_line(sample: Sample) -> str:
    return json.dumps(sample.to_json(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def write_jsonl(path: Path, samples: Iterable[Sample]) -> dict[str, Any]:
    """Write samples (one canonical JSON object per line) and describe the file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [canonical_line(s) for s in samples]
    payload = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
    path.write_bytes(payload)
    labels = Counter(json.loads(line)["label"] for line in lines)
    return {
        "file": path.name,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "samples": len(lines),
        "positives": labels.get(1, 0),
        "negatives": labels.get(0, 0),
    }


def read_jsonl(path: Path) -> list[Sample]:
    samples = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                samples.append(Sample.from_json(json.loads(line)))
    return samples


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_manifest(directory: Path, manifest: dict[str, Any]) -> Path:
    path = directory / "manifest.json"
    path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )
    return path


def verify_manifest(directory: Path) -> list[str]:
    """Problems found comparing a dataset directory with its manifest (empty when it matches)."""
    manifest_path = directory / "manifest.json"
    if not manifest_path.exists():
        return [f"{directory}: no manifest.json"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    problems = []
    for entry in manifest.get("files", []):
        path = directory / entry["file"]
        if not path.exists():
            problems.append(f"{path}: missing")
        elif file_sha256(path) != entry["sha256"]:
            problems.append(f"{path}: SHA-256 differs from the manifest")
    return problems


def summarize(samples: Sequence[Sample]) -> dict[str, Any]:
    by_family = Counter((s.label, s.family) for s in samples)
    return {
        "samples": len(samples),
        "positives": sum(s.label for s in samples),
        "clusters": len({s.cluster for s in samples}),
        "languages": dict(sorted(Counter(s.lang for s in samples).items())),
        "families": {
            f"{'attack' if lab else 'benign'}:{fam}": n for (lab, fam), n in sorted(by_family.items())
        },
    }
