"""The image scan's rules (.github/ci/image_scan.py, H2, RR-29): what blocks, and what may be accepted."""

from __future__ import annotations

import importlib.util
import json
import re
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
    sys.path.insert(0, str(SCRIPT.parent))  # image_scan imports its neighbours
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


OWN_LIST = SCRIPT.parents[2] / "backend" / "runtime" / "python.cdx.json"


class Docker:
    """Stands in for the docker command: writes the reports the scanner would write.

    ``listed`` is what the image lists itself, and ``known`` which flaws the scanner knows in it, as
    {source: {(name as that source has it, version): (flaw, severity, fixed in)}}."""

    def __init__(
        self, matches: list[dict[str, Any]], packages: int = 3, fails: str = "",
        listed: str | None = None, known: dict[str, dict[tuple[str, str], tuple[str, str, str]]] | None = None,
    ) -> None:  # fmt: skip
        self.matches, self.packages, self.fails = matches, packages, fails
        self.listed = listed if listed is not None else OWN_LIST.read_text(encoding="utf-8")
        self.known = known if known is not None else OLD_FLAWS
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
        if arguments[0] == "cp":
            if not self.listed:
                raise RuntimeError("docker cp failed: Could not find the file in container")
            Path(arguments[2]).write_text(self.listed, encoding="utf-8")
        if "--output=json=/out/listed.json" in arguments:
            self.look_up(*(argument for argument in arguments if argument.endswith((":/out", ":/images:ro"))))
        return "sha256:abc\n"

    def look_up(self, images_volume: str, out_volume: str) -> None:
        images = Path(images_volume.removeprefix("--volume=").removesuffix(":/images:ro"))
        source = self.runs[-1][-2].rpartition("/")[2]
        if source == "listed.cdx.json":
            components = json.loads((images / source).read_text(encoding="utf-8"))["components"]
            installed = [
                (c["name"], c["version"])
                for c in components
                if "cpe" in c and c["type"] in ("application", "library")  # the scanner skips other types
            ]
        else:
            status = (images / source / "var/lib/dpkg/status").read_text(encoding="utf-8")
            installed = re.findall(r"Package: (\S+)\n[^\n]+\nVersion: (\S+)\n", status)
        matches = [
            match(
                flaw,
                severity,
                "fixed" if fixed_in else "not-fixed",
                package=name,
                path="/var/lib/dpkg/status",
            )
            for (name, version), (flaw, severity, fixed_in) in self.known[source].items()
            if (name, version) in installed
        ]
        out = Path(out_volume.removeprefix("--volume=").removesuffix(":/out"))
        (out / "listed.json").write_text(json.dumps({"matches": matches}), encoding="utf-8")


OLD_FLAWS = {
    "listed.cdx.json": {
        ("bzip2", "1.0.6"): ("CVE-2019-12900", "Critical", ""),
        ("expat", "2.4.4"): ("CVE-2022-25235", "Critical", ""),
        ("libffi", "3.1"): ("CVE-2017-1000376", "High", ""),
        ("openssl", "3.0.6"): ("CVE-2022-3602", "High", ""),
        ("python", "3.13.0"): ("CVE-2024-9287", "High", ""),
        ("sqlite", "3.39.1"): ("CVE-2022-35737", "High", ""),
        ("xz", "5.6.1"): ("CVE-2024-3094", "Critical", ""),
        ("zlib", "1.2.11"): ("CVE-2022-37434", "Critical", ""),
    },
    "debian-13": {("openssl", "3.0.6-1~deb13u1"): ("CVE-2022-3602", "High", "3.0.7-1")},
    "debian-unstable": {
        ("bzip2", "1.0.6-1"): ("CVE-2019-12900", "Critical", "1.0.6-9.1"),
        ("expat", "2.4.4-1"): ("CVE-2022-25235", "Critical", "2.4.5-1"),
        ("libffi", "3.1-1"): ("CVE-2017-1000376", "High", "3.2.1-4"),
        ("sqlite3", "3.39.1-1"): ("CVE-2022-35737", "High", "3.39.2-1"),
        ("xz-utils", "5.6.1-1"): ("CVE-2024-3094", "Critical", "5.6.1+really5.4.5-1"),
        ("zlib", "1:1.2.11-1"): ("CVE-2022-37434", "Critical", "1:1.2.11.dfsg-4.1"),
    },
}


def also(source: str, package: str, version: str, flaw: str, severity: str, fixed_in: str = "") -> Any:
    """What the scanner knows, and one more flaw."""
    return OLD_FLAWS | {source: OLD_FLAWS[source] | {(package, version): (flaw, severity, fixed_in)}}


def without(source: str, package: str, version: str) -> Any:
    known = dict(OLD_FLAWS[source])
    del known[(package, version)]
    return OLD_FLAWS | {source: known}


def listed_versions() -> dict[str, str]:
    return {c["name"]: c["version"] for c in json.loads(OWN_LIST.read_text(encoding="utf-8"))["components"]}


def test_a_flaw_in_a_library_inside_python_is_found(
    scan: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two sources: the one names the flaw first, and only the other says that there is a fix."""
    expat = listed_versions()["expat"]
    by_product = also("listed.cdx.json", "expat", expat, "CVE-2026-1", "High")
    monkeypatch.setattr(scan, "docker", Docker([], known=by_product))
    assert scan.main(["honeybee-api:local"]) == 0  # nothing to update to yet
    said = capsys.readouterr().out
    assert f"no fix: CVE-2026-1, high: expat {expat}\n" in said
    assert f"on its own list: python 3.13.18, bzip2 1.0.8, expat {expat}, " in said
    assert (
        "no flaw is known to try the look-up with for mpdecimal, libuuid, hacl-star, libb2, mimalloc" in said
    )

    by_both = by_product | also(
        "debian-unstable", "expat", f"{expat}-1", "CVE-2026-1", "Medium", f"{expat}-2"
    )
    by_both["listed.cdx.json"] = by_product["listed.cdx.json"]
    monkeypatch.setattr(scan, "docker", Docker([], known=by_both))
    assert scan.main(["honeybee-api:local"]) == 1
    said = capsys.readouterr().out
    assert said.count("::error") == 1  # one finding, however many sources name it
    assert f"CVE-2026-1, high: expat {expat} in /usr/share/sbom/python.cdx.json, fixed in 1.0.1" in said


@pytest.mark.parametrize(
    ("source", "package", "version", "name"),
    [
        ("listed.cdx.json", "expat", "2.4.4", "expat: looked up by product, CVE-2022-25235"),
        ("listed.cdx.json", "python", "3.13.0", "python: looked up by product, CVE-2024-9287"),
        ("debian-unstable", "sqlite3", "3.39.1-1", "sqlite: looked up by Debian unstable, CVE-2022-35737"),
        ("debian-13", "openssl", "3.0.6-1~deb13u1", "openssl: looked up by Debian 13, CVE-2022-3602"),
    ],
)
def test_a_scan_that_would_find_nothing_fails(
    scan: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    source: str, package: str, version: str, name: str,
) -> None:  # fmt: skip
    monkeypatch.setattr(scan, "docker", Docker([], known=without(source, package, version)))
    assert scan.main(["honeybee-api:local"]) == 1
    assert f"the scan is blind for {name} is not found in" in capsys.readouterr().out


def test_what_the_scanner_would_skip_is_noticed(
    scan: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """It reads applications and libraries. Python itself was on the list as a platform once."""
    listed = json.loads(OWN_LIST.read_text(encoding="utf-8"))
    listed["metadata"]["component"]["type"] = "platform"
    listed["components"][0]["type"] = "file"
    monkeypatch.setattr(scan, "docker", Docker([], listed=json.dumps(listed)))
    assert scan.main(["honeybee-api:local"]) == 1
    said = capsys.readouterr().out
    assert "blind for python: looked up by product, CVE-2024-9287 is not found in 3.13.0; bzip2: " in said


def test_our_image_without_its_list_or_with_half_of_it_fails(
    scan: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(scan, "docker", Docker([], listed=""))
    assert scan.main(["honeybee-api:local"]) == 1
    assert "Could not find the file" in capsys.readouterr().out
    assert scan.main(["honeybee-dashboard:local"]) == 0  # Node is a package like any other

    half = json.loads(OWN_LIST.read_text(encoding="utf-8"))
    half["components"] = [c for c in half["components"] if c["name"] not in ("expat", "zlib")]
    monkeypatch.setattr(scan, "docker", Docker([], listed=json.dumps(half)))
    assert scan.main(["honeybee-api:local"]) == 1
    assert "its list has no expat, zlib" in capsys.readouterr().out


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
