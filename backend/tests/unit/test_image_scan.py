"""The image scan's rules (.github/ci/image_scan.py, H2, RR-29): what blocks, and what may be accepted."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import date, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / ".github" / "ci" / "image_scan.py"
TODAY = date(2026, 12, 22)


@pytest.fixture(scope="module")
def scan() -> ModuleType:
    spec = importlib.util.spec_from_file_location("image_scan", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["image_scan"] = module  # dataclasses look their module up while the class is built
    sys.path.insert(0, str(SCRIPT.parent))  # image_scan imports its neighbour image_pins
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(SCRIPT.parent))
    return module


def match(
    vuln: str = "CVE-2026-1", severity: str = "High", fix: str = "fixed", *, package: str = "libexample",
    path: str = "/usr/lib/libexample.so", related: tuple[dict[str, Any], ...] = (), **extra: Any,
) -> dict[str, Any]:  # fmt: skip
    """One match, in the shape of Grype's JSON report."""
    versions = ["1.0.1"] if fix == "fixed" else []
    return {
        "vulnerability": {
            "id": vuln, "severity": severity, "fix": {"versions": versions, "state": fix}, **extra,
        },
        "relatedVulnerabilities": list(related),
        "artifact": {"name": package, "version": "1.0.0", "type": "deb", "locations": [{"path": path}]},
    }  # fmt: skip


def exception(**changes: str) -> str:
    entry = {
        "image": '"example/app"', "packages": '["libexample"]', "ids": '["CVE-2026-1"]',
        "expires": "2027-01-31", "reason": '"Not reachable: the feature is off."',
    } | changes  # fmt: skip
    return "[[accepted]]\n" + "".join(f"{key} = {value}\n" for key, value in entry.items() if value)


@pytest.mark.parametrize(
    ("severity", "fix", "exploited", "blocks"),
    [
        ("Critical", "fixed", False, True),
        ("High", "fixed", False, True),
        ("Medium", "fixed", False, False),
        ("Critical", "not-fixed", False, False),  # nothing to update to yet
        ("Critical", "wont-fix", False, False),
        ("High", "", False, False),
        ("Low", "unknown", True, True),  # attackers use it: decide, fix or no fix
    ],
)
def test_what_needs_a_decision(
    scan: ModuleType, severity: str, fix: str, exploited: bool, blocks: bool
) -> None:
    extra = {"knownExploited": [{"cve": "CVE-2026-1"}]} if exploited else {}
    (finding,) = scan.findings({"matches": [match(severity=severity, fix=fix, **extra)]})
    assert finding.needs_decision is blocks


def test_one_finding_per_package_version_with_aliases_and_the_highest_rating(scan: ModuleType) -> None:
    cve = {"id": "CVE-2026-7", "severity": "Critical", "knownExploited": [{"cve": "CVE-2026-7"}]}
    report = {
        "matches": [
            match("GHSA-aaaa-bbbb-cccc", "Medium", path="/bin/one", related=(cve,)),
            match("GHSA-aaaa-bbbb-cccc", "Medium", path="/bin/two", related=(cve,)),
            match("CVE-2026-9", "Negligible", "wont-fix"),
        ]
    }
    first, second = scan.findings(report)
    assert first.ids == ("GHSA-aaaa-bbbb-cccc", "CVE-2026-7")
    assert (first.severity, first.exploited, first.fixed_in) == ("critical", True, "1.0.1")
    assert first.files == {"/bin/one", "/bin/two"}
    assert "in /bin/one and 1 more" in str(first)
    assert (second.severity, second.fixed_in) == ("negligible", None)


def test_what_has_no_fix_is_listed(scan: ModuleType, capsys: pytest.CaptureFixture[str]) -> None:
    report = {
        "matches": [
            match("CVE-2026-1", "Critical", "wont-fix", package="python3"),
            match("CVE-2026-1", "Critical", "wont-fix", package="libpython3"),
            match("CVE-2026-2", "High", "not-fixed", package="libc6"),
            match("CVE-2026-3", "Medium", "not-fixed", package="libc6"),
        ]
    }
    assert scan.judge("example/app", scan.findings(report), [], TODAY)
    summary, _, everything = capsys.readouterr().out.partition("::group::")
    assert "1 critical, 1 high, 1 medium; 0 findings need a decision" in summary  # each counted once
    assert "no fix: CVE-2026-1, critical: libpython3 1.0.0, python3 1.0.0\n" in summary
    assert "no fix: CVE-2026-2, high: libc6 1.0.0\n" in summary
    assert "CVE-2026-3" not in summary
    assert everything.count("its publisher will not fix it") == 2
    assert everything.count("no fix yet") == 2


def test_a_report_in_another_shape_is_an_error(scan: ModuleType) -> None:
    with pytest.raises(KeyError):
        scan.findings({"results": []})


def test_an_exception_covers_only_its_image_packages_ids_and_time(
    scan: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    found = scan.findings({"matches": [match("GHSA-x", related=({"id": "CVE-2026-1"},))]})  # by its alias

    def accepts(text: str, image: str = "example/app", today: date = TODAY) -> bool:
        return bool(scan.judge(image, found, scan.load_exceptions(text, TODAY), today))

    assert accepts(exception())
    output = capsys.readouterr().out
    assert (
        "accepted until 2027-01-31: GHSA-x\n    in libexample. Not reachable: the feature is off." in output
    )
    assert "::warning" not in output
    assert accepts(exception(), today=date(2027, 1, 31))
    assert not accepts(exception(), today=date(2027, 2, 1))
    assert "accepted until 2027-01-31, which has passed" in capsys.readouterr().out
    assert accepts(exception() + exception(expires="2027-02-28"), today=date(2027, 2, 1))  # one still holds
    assert not accepts(exception(), image="example/other")
    assert not accepts(exception(packages='["libother"]'))
    assert not accepts(exception(ids='["CVE-2026-2"]'))


def test_an_exception_without_ids_covers_its_packages_but_nothing_that_is_exploited(
    scan: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    used = {"knownExploited": [{"cve": "CVE-2026-2"}]}
    quiet = [match("CVE-2026-1"), match("CVE-2026-3", "Critical", package="shell")]
    exploited = match("CVE-2026-2", **used)
    unused = exception(packages='["libexample", "shell"]', ids="", reason='"No process runs it."')

    def accepts(matches: list[dict[str, Any]], text: str = unused) -> bool:
        return bool(scan.judge("example/app", scan.findings({"matches": matches}), accepted(text), TODAY))

    def accepted(text: str) -> Any:
        return scan.load_exceptions(text, TODAY)

    assert accepts(quiet)
    assert "CVE-2026-3, CVE-2026-1\n    in shell, libexample. No process runs it." in capsys.readouterr().out
    assert not accepts([*quiet, match(package="libother")])
    assert not accepts([*quiet, exploited])
    assert "CVE-2026-2, high, known to be exploited" in capsys.readouterr().out
    assert accepts([*quiet, exploited], unused + exception(ids='["CVE-2026-2"]'))


def test_what_an_exception_no_longer_needs_is_named(
    scan: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    entries = scan.load_exceptions(
        exception(packages='["libexample", "libgone"]', ids='["CVE-2026-1", "CVE-2026-9"]')
        + exception(packages='["shell"]', ids=""),
        TODAY,
    )
    assert scan.judge("example/app", scan.findings({"matches": [match()]}), entries, TODAY)
    output = capsys.readouterr().out
    assert "remove from the exceptions, nothing needs it: libgone, CVE-2026-9\n" in output
    assert "remove from the exceptions, nothing needs it: shell\n" in output


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        (exception(reason=""), "needs image, packages, expires and reason"),
        (exception(expires=""), "needs image, packages, expires and reason"),
        (exception(id='"CVE-2026-1"'), "needs image, packages, expires and reason"),
        (exception(ids="[]"), "lists and not empty"),  # would read as "every vulnerability"
        (exception(packages="[]"), "lists and not empty"),
        (exception(packages='"libexample"'), "lists and not empty"),
        (exception(ids='["CVE-2026-1", ""]'), "must be text and not empty"),
        (exception(packages="[1]"), "must be text and not empty"),
        (exception(reason='" "'), "must be text and not empty"),
        (exception(expires='"2027-01-31"'), "must be a date"),
        (exception(expires="2027-01-31T00:00:00Z"), "must be a date"),
        (exception(expires=str(TODAY + timedelta(days=91))), "more than 90 days"),
        ('[[acepted]]\nimage = "example/app"\n', "unknown keys: acepted"),
    ],
)
def test_malformed_exceptions_are_refused(scan: ModuleType, text: str, problem: str) -> None:
    with pytest.raises(ValueError, match=problem):
        scan.load_exceptions(text, TODAY)


def test_the_committed_exceptions_are_well_formed(scan: ModuleType) -> None:
    scan.load_exceptions(scan.EXCEPTIONS.read_text(encoding="utf-8"), date.today())


class Docker:
    """Stands in for the docker command: writes the reports the scanner would write."""

    def __init__(self, matches: list[dict[str, Any]], packages: int = 3, fails: str = "") -> None:
        self.matches, self.packages, self.fails = matches, packages, fails
        self.runs: list[tuple[str, ...]] = []

    def __call__(self, *arguments: str) -> str:
        self.runs.append(arguments)
        if self.fails and self.fails in arguments:
            raise RuntimeError(f"docker {arguments[0]} failed: no space left")
        if arguments[0] == "save":
            Path(arguments[1].removeprefix("--output=")).write_bytes(b"image")
        if "docker-archive:/images/image.tar" in arguments:
            out = next(a for a in arguments if a.endswith(":/out"))
            out = Path(out.removeprefix("--volume=").removesuffix(":/out"))
            database = {"status": {"built": "2026-12-22T01:00:00Z"}}
            components = [{"type": "library"}] * self.packages + [{"type": "operating-system"}]
            report = {"matches": self.matches, "descriptor": {"db": database}}
            (out / "report.json").write_text(json.dumps(report), encoding="utf-8")
            (out / "sbom.json").write_text(json.dumps({"components": components}), encoding="utf-8")
        return "sha256:abc\n"


@pytest.mark.parametrize(
    ("docker", "status"),
    [
        (Docker([]), 0),
        (Docker([match(severity="Medium")]), 0),
        (Docker([match()]), 1),
        (Docker([], packages=0), 1),  # nothing recognised is not the same as nothing wrong
        (Docker([], fails="update"), 1),
        (Docker([], fails="docker-archive:/images/image.tar"), 1),
    ],
)
def test_the_run_fails_unless_the_scan_worked_and_nothing_is_open(
    scan: ModuleType, monkeypatch: pytest.MonkeyPatch, docker: Docker, status: int
) -> None:
    monkeypatch.setattr(scan, "docker", docker)
    assert scan.main(["honeybee-api:local"]) == status


def test_only_the_database_download_has_a_network(scan: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    docker = Docker([])
    monkeypatch.setattr(scan, "docker", docker)
    assert scan.main(["--services"]) == 0
    pulled = [run[-1] for run in docker.runs if run[0] == "pull"]
    assert {ref.partition(":")[0] for ref in pulled} == {
        "postgres", "valkey/valkey", "prom/prometheus", "grafana/grafana", "jaegertracing/jaeger",
    }  # fmt: skip
    update, *scans = [run for run in docker.runs if run[0] == "run"]
    assert "--network=bridge" in update
    assert "--network=none" not in update
    assert len(scans) == len(pulled)
    for run in (update, *scans):
        assert {"--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges"} <= set(run)
        assert any("anchore/grype:" in argument and "@sha256:" in argument for argument in run)
    assert all("--network=none" in run and any(a.endswith(":/db:ro") for a in run) for run in scans)
