"""What a result was produced with: code revision, machine, interpreter, time."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import platform
import shutil

# only `git`, on Honeybee's own checkout
import subprocess  # nosec B404
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any


def git_revision(start: Path) -> dict[str, Any]:
    """Commit of Honeybee's own repository and whether tracked files had uncommitted changes."""
    git = shutil.which("git")
    if git is None:
        return {"commit": None, "dirty": None}
    try:
        commit = subprocess.run(  # noqa: S603 - fixed arguments, our own repository
            [git, "-C", str(start), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()
        status = subprocess.run(  # noqa: S603
            [git, "-C", str(start), "status", "--porcelain", "--untracked-files=no"],
            capture_output=True, text=True, check=True, timeout=10,
        ).stdout  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return {"commit": None, "dirty": None}
    return {"commit": commit, "dirty": bool(status.strip())}


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def kept_below(directory: Path, study: str, code: Mapping[str, Any], *about: Any) -> Path | None:
    """Where a long study keeps what it has finished, so that a run which was cut off goes on from there.
    Only the same code goes on with it, and with the same of everything that ``about`` names: the
    selection, the data, the number of workers. Nothing is kept of a checkout with changes that no commit
    has."""
    if code["dirty"] or not code["commit"]:
        return None
    told = hashlib.sha256(json.dumps(about).encode()).hexdigest()
    return directory / f"{study}-{code['commit'][:12]}-{told[:12]}"


def keep(file: Path, what: Any) -> None:
    """All of it or nothing: a file that is there is complete."""
    file.parent.mkdir(parents=True, exist_ok=True)
    draft = file.with_suffix(".tmp")
    draft.write_text(json.dumps(what, ensure_ascii=False), encoding="utf-8")
    draft.replace(file)


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds")


def describe(start: Path) -> dict[str, Any]:
    """Taken when a run starts, so the commit recorded is the code that was loaded."""
    return {
        "started_at": _now(),
        "code": git_revision(start),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "cpu": cpu_model(),
        "cpu_count": os.cpu_count(),
    }


def finish(run: dict[str, Any], start: Path) -> dict[str, Any]:
    """Close a record opened by :func:`describe`: the end time, and whether the checkout changed
    while the run went on (a commit or an edit), which would make the result unattributable."""
    return run | {"finished_at": _now(), "code_changed_during_run": git_revision(start) != run["code"]}
