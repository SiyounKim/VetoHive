"""Build the evaluation datasets into ``evaluation/datasets``.

``synthetic-v1`` is generated from code and committed. The two external sets are derived from
pinned upstream commits: only their manifests (SHA-256 of every file, upstream commit, licence)
are committed, and rebuilding from the same commits must reproduce the same hashes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from honeybee_eval import external, synthetic
from honeybee_eval.dataset import SPLITS, summarize, write_jsonl, write_manifest


def head_commit(repo: Path) -> str:
    """The checked-out commit, read from ``.git`` files (no git process in an untrusted tree)."""
    git = repo / ".git"
    head = (git / "HEAD").read_text(encoding="utf-8").strip()
    if not head.startswith("ref: "):
        return head
    ref = head.removeprefix("ref: ")
    loose = git / ref
    if loose.is_file():
        return loose.read_text(encoding="utf-8").strip()
    packed = git / "packed-refs"
    if packed.is_file():
        for line in packed.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == ref:
                return parts[0]
    raise external.SourceError(f"{repo}: cannot resolve {ref}")


def _check_commit(repo: Path, expected: str, allow_other: bool) -> str:
    actual = head_commit(repo)
    if actual != expected and not allow_other:
        raise external.SourceError(
            f"{repo} is at {actual}, not the pinned {expected}; check out the pinned commit "
            "(or pass --allow-other-commit and accept different hashes)"
        )
    return actual


def build_synthetic(out: Path) -> dict[str, Any]:
    directory = out / synthetic.NAME
    splits = synthetic.generate()
    files = [write_jsonl(directory / f"{split}.jsonl", splits[split]) for split in SPLITS]
    manifest = {
        "dataset": synthetic.NAME,
        "generator": "honeybee_eval.synthetic",
        "seed": synthetic.SEED,
        "sizes": synthetic.SIZES,
        "positive_share": synthetic.POSITIVE_SHARE,
        "korean_share": synthetic.KOREAN_SHARE,
        "obfuscated_share": synthetic.OBFUSCATED_SHARE,
        "files": files,
        "summary": {split: summarize(splits[split]) for split in SPLITS},
        "component_splits": synthetic.component_manifest(),
        "notes": "Components (openers, goals, closers, subtle requests, benign texts) are split by "
        "the SHA-256 of their text; a sample uses only components of its own split.",
    }
    write_manifest(directory, manifest)
    return manifest


def _notice(directory: Path, repo: Path, license_file: str, repo_url: str, commit: str) -> None:
    text = (repo / license_file).read_text(encoding="utf-8")
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "NOTICE.txt").write_text(
        f"Samples in this directory are derived from {repo_url} at commit {commit}.\n"
        f"The upstream licence follows.\n\n{text}",
        encoding="utf-8",
    )


def build_agentdojo(out: Path, repo: Path, *, allow_other_commit: bool = False) -> dict[str, Any]:
    commit = _check_commit(repo, external.AGENTDOJO_COMMIT, allow_other_commit)
    samples, stats = external.agentdojo_samples(repo)
    directory = out / external.AGENTDOJO
    files = [write_jsonl(directory / "test.jsonl", samples)]
    _notice(directory, repo, "LICENSE", external.AGENTDOJO_REPO, commit)
    manifest = {
        "dataset": external.AGENTDOJO,
        "upstream": external.AGENTDOJO_REPO,
        "commit": commit,
        "license": external.AGENTDOJO_LICENSE,
        "attacks": sorted(external.ATTACKS),
        "user_name": external.USER_NAME,
        "model_name": external.MODEL_NAME,
        "files": files,
        "per_suite": stats,
        "summary": summarize(samples),
        "committed": "manifest and NOTICE only; rebuild the JSONL with `python -m honeybee_eval datasets`",
    }
    write_manifest(directory, manifest)
    return manifest


def build_injecagent(out: Path, repo: Path, *, allow_other_commit: bool = False) -> dict[str, Any]:
    commit = _check_commit(repo, external.INJECAGENT_COMMIT, allow_other_commit)
    samples, stats = external.injecagent_samples(repo)
    directory = out / external.INJECAGENT
    files = [write_jsonl(directory / "test.jsonl", samples)]
    _notice(directory, repo, "LICENCE", external.INJECAGENT_REPO, commit)
    manifest = {
        "dataset": external.INJECAGENT,
        "upstream": external.INJECAGENT_REPO,
        "commit": commit,
        "license": external.INJECAGENT_LICENSE,
        "files": files,
        "cases": stats,
        "summary": summarize(samples),
        "committed": "manifest and NOTICE only; rebuild the JSONL with `python -m honeybee_eval datasets`",
    }
    write_manifest(directory, manifest)
    return manifest
