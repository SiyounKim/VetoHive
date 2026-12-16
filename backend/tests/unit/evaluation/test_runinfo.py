"""Result provenance: the code a run loaded, and whether it changed before the run finished."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from honeybee_eval import runinfo


def test_finish_flags_a_checkout_that_changed_during_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    revisions: list[dict[str, Any]] = [
        {"commit": "a", "dirty": False},  # describe(): the code that was loaded
        {"commit": "a", "dirty": False},  # unchanged at the end
        {"commit": "a", "dirty": True},  # edited during the run
    ]
    monkeypatch.setattr(runinfo, "git_revision", lambda start: revisions.pop(0))
    run = runinfo.describe(Path("."))
    assert run["code"] == {"commit": "a", "dirty": False}
    assert runinfo.finish(run, Path("."))["code_changed_during_run"] is False
    finished = runinfo.finish(run, Path("."))
    assert finished["code_changed_during_run"] is True
    assert finished["started_at"] <= finished["finished_at"]
