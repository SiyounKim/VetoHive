#!/usr/bin/env python3
"""Known vulnerabilities in the container images: Grype finds them, the rules here judge them (RR-29).

    python3 .github/ci/image_scan.py honeybee-api:local honeybee-dashboard:local  # built here
    python3 .github/ci/image_scan.py --services    # the third-party images the Compose files run

A finding needs a decision if the vulnerability is known to be exploited (CISA's catalogue), or if
it is rated high or critical and a fixed version exists. The run then fails until the package is
updated, or the finding is accepted for at most 90 days in vulnerability-exceptions.toml. Every
other finding is only listed.

The scanner is pinned by digest (deploy/scanner). The containers that read the images have no
network; only the download of the vulnerability database does.

Needs Docker; otherwise the standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import image_pins

SCANNER = "ghcr.io/anchore/grype"
EXCEPTIONS = Path(__file__).with_name("vulnerability-exceptions.toml")
LONGEST_EXCEPTION = timedelta(days=90)
SEVERITIES = ("critical", "high", "medium", "low", "negligible", "unknown")
SEVERE = ("critical", "high")


@dataclass(frozen=True)
class Finding:
    ids: tuple[str, ...]  # the scanner's ID first, then its aliases (the CVE behind a GHSA)
    package: str
    version: str
    severity: str
    exploited: bool
    fixed_in: str | None
    declined: bool = False  # the publisher says it will not fix it
    files: frozenset[str] = field(default_factory=frozenset)

    @property
    def needs_decision(self) -> bool:
        return self.exploited or (self.severity in SEVERE and self.fixed_in is not None)

    def __str__(self) -> str:
        aliases = f" ({', '.join(self.ids[1:])})" if self.ids[1:] else ""
        exploited = ", known to be exploited" if self.exploited else ""
        no_fix = "its publisher will not fix it" if self.declined else "no fix yet"
        fix = f"fixed in {self.fixed_in}" if self.fixed_in is not None else no_fix
        path, *others = sorted(self.files) or ["?"]
        more = f" and {len(others)} more" if others else ""
        return (
            f"{self.ids[0]}{aliases}, {self.severity}{exploited}: "
            f"{self.package} {self.version} in {path}{more}, {fix}"
        )


@dataclass(frozen=True)
class Accepted:
    image: str
    packages: tuple[str, ...]
    expires: date
    reason: str
    ids: tuple[str, ...] = ()  # none: whatever is found in the packages, unless it is being exploited

    def covers(self, finding: Finding) -> bool:
        listed = bool(set(self.ids) & set(finding.ids)) if self.ids else not finding.exploited
        return listed and finding.package in self.packages


def findings(report: dict[str, Any]) -> list[Finding]:
    """One finding per vulnerability and package version, however many files hold that package."""
    merged: dict[tuple[str, str, str], Finding] = {}
    for match in report["matches"]:
        vulnerability, artifact = match["vulnerability"], match["artifact"]
        sources = [vulnerability, *match["relatedVulnerabilities"]]
        ratings = {source.get("severity", "unknown").lower() for source in sources}
        fix = vulnerability["fix"]
        files = {location["path"] for location in artifact["locations"]}
        key = (vulnerability["id"], artifact["name"], artifact["version"])
        known = merged.get(key)
        merged[key] = Finding(
            ids=tuple(dict.fromkeys(source["id"] for source in sources)),
            package=artifact["name"],
            version=artifact["version"],
            severity=next((s for s in SEVERITIES if s in ratings), "unknown"),  # the highest rating
            exploited=any(source.get("knownExploited") for source in sources),
            fixed_in=(", ".join(fix["versions"]) or "a later version") if fix["state"] == "fixed" else None,
            declined=fix["state"] == "wont-fix",
            files=frozenset(files | (known.files if known else set())),
        )
    return sorted(merged.values(), key=lambda f: (SEVERITIES.index(f.severity), f.package, f.ids))


def load_exceptions(text: str, today: date) -> list[Accepted]:
    """The accepted findings. Expired entries stay in the list; malformed ones are an error."""
    document = tomllib.loads(text)
    if unknown := document.keys() - {"accepted"}:
        raise ValueError(f"unknown keys: {', '.join(sorted(unknown))}")
    accepted = []
    for number, entry in enumerate(document.get("accepted", []), 1):
        where = f"accepted entry {number} ({entry.get('image', 'no image')})"
        if entry.keys() - {"ids"} != {"image", "packages", "expires", "reason"}:
            raise ValueError(f"{where}: needs image, packages, expires and reason, and may have ids")
        lists = {name: entry[name] for name in ("packages", "ids") if name in entry}
        if not all(isinstance(names, list) and names for names in lists.values()):
            raise ValueError(f"{where}: packages and ids must be lists and not empty")
        texts = [entry["image"], entry["reason"], *(name for names in lists.values() for name in names)]
        if not all(isinstance(value, str) and value.strip() for value in texts):
            raise ValueError(f"{where}: image, reason and every listed name must be text and not empty")
        if type(entry["expires"]) is not date:
            raise ValueError(f"{where}: expires must be a date, such as 2027-01-31")
        if entry["expires"] > today + LONGEST_EXCEPTION:
            raise ValueError(f"{where}: expires more than {LONGEST_EXCEPTION.days} days from today")
        accepted.append(Accepted(**(entry | {name: tuple(names) for name, names in lists.items()})))
    return accepted


def judge(image: str, found: Iterable[Finding], accepted: Iterable[Accepted], today: date) -> bool:
    """Print what the findings mean for ``image``; True if none of them needs a decision."""
    found = list(found)
    covered: dict[Accepted, list[Finding]] = {entry: [] for entry in accepted if entry.image == image}
    undecided = 0
    for finding in (f for f in found if f.needs_decision):
        entries = [entry for entry in covered if entry.covers(finding)]
        for entry in entries:
            covered[entry].append(finding)
        expires = max((entry.expires for entry in entries), default=None)
        if expires is None or expires < today:
            undecided += 1
            expired = f" (accepted until {expires}, which has passed)" if expires else ""
            print(f"::error title={image}::{finding}{expired}")
    for entry, matched in covered.items():
        if matched and entry.expires >= today:
            print(f"  accepted until {entry.expires}: {', '.join(dict.fromkeys(f.ids[0] for f in matched))}")
            print(f"    in {', '.join(dict.fromkeys(f.package for f in matched))}. {entry.reason}")
        needed = {name for finding in matched for name in (finding.package, *finding.ids)}
        if idle := [name for name in (*entry.packages, *entry.ids) if name not in needed]:
            print(f"::warning title={image}::remove from the exceptions, nothing needs it: {', '.join(idle)}")
    summarise(image, found, undecided)
    return undecided == 0


def summarise(image: str, found: list[Finding], undecided: int) -> None:
    """Print the counts, what is severe but has no fix, and (folded in CI's log) everything."""
    vulnerabilities: dict[str, list[Finding]] = {}  # one can affect several packages
    for finding in found:  # the most severe first
        vulnerabilities.setdefault(finding.ids[0], []).append(finding)
    counts = Counter(findings[0].severity for findings in vulnerabilities.values())
    rated = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s]) or "none"
    print(f"  known vulnerabilities: {rated}; {undecided} findings need a decision")
    for name, findings in vulnerabilities.items():
        if findings[0].severity in SEVERE and all(finding.fixed_in is None for finding in findings):
            packages = ", ".join(sorted({f"{finding.package} {finding.version}" for finding in findings}))
            print(f"  no fix: {name}, {findings[0].severity}: {packages}")
    print(f"::group::{image}: every finding")
    for finding in found:
        print(f"  {finding}")
    print("::endgroup::")


def docker(*arguments: str) -> str:
    # Fixed commands; the image names come from this repository's files or the command line.
    result = subprocess.run(  # noqa: S603
        ["docker", *arguments],  # noqa: S607
        capture_output=True, text=True, timeout=1200, check=False,
    )  # fmt: skip
    if result.returncode != 0:
        raise RuntimeError(f"docker {arguments[0]} failed: {result.stderr.strip()[-2000:]}")
    return result.stdout


def grype(scanner: str, work: Path, *arguments: str, update: bool = False) -> str:
    """Run the scanner: with a network and a writable database to update it, else with neither."""
    return docker(
        "run", "--rm", f"--network={'bridge' if update else 'none'}", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", f"--user={os.getuid()}:{os.getgid()}",
        f"--volume={work / 'db'}:/db:{'rw' if update else 'ro'}", f"--volume={work / 'images'}:/images:ro",
        f"--volume={work / 'out'}:/out", f"--volume={work / 'tmp'}:/tmp",
        "--env=GRYPE_DB_CACHE_DIR=/db", "--env=GRYPE_DB_AUTO_UPDATE=false",
        "--env=GRYPE_CHECK_FOR_APP_UPDATE=false",
        scanner, *arguments,
    )  # fmt: skip


def scan(image: str, scanner: str, work: Path) -> list[Finding]:
    """The findings for an image that Docker already has."""
    archive = work / "images" / "image.tar"
    docker("save", f"--output={archive}", docker("image", "inspect", "--format={{.Id}}", image).strip())
    grype(scanner, work, "docker-archive:/images/image.tar",
          "--output=json=/out/report.json", "--output=cyclonedx-json=/out/sbom.json")  # fmt: skip
    archive.unlink()
    report = json.loads((work / "out" / "report.json").read_text(encoding="utf-8"))
    components = json.loads((work / "out" / "sbom.json").read_text(encoding="utf-8")).get("components", [])
    packages = sum(component["type"] in ("application", "library") for component in components)
    print(f"{image}: {packages} packages, database of {report['descriptor']['db']['status']['built']}")
    if packages == 0:  # nothing recognised is not the same as nothing wrong
        raise RuntimeError(f"{image}: the scanner recognised no packages")
    return findings(report)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("images", nargs="*", help="images Docker already has, such as honeybee-api:local")
    parser.add_argument("--services", action="store_true", help="pull and scan the Compose files' images")
    args = parser.parse_args(argv)

    today = datetime.now(UTC).date()
    accepted = load_exceptions(EXCEPTIONS.read_text(encoding="utf-8"), today)
    pins = [ref for ref in image_pins.find_refs() if ref.pin]
    scanner = next(ref.text for ref in pins if ref.text.startswith(f"{SCANNER}:"))
    services = list(dict.fromkeys(ref.text for ref in pins if ref.path.suffix == ".yaml" and args.services))
    if not args.images and not services:
        parser.error("name an image, or use --services")

    clean = True
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        for name in ("db", "images", "out", "tmp"):
            (work / name).mkdir()
        try:
            grype(scanner, work, "db", "update", update=True)
            for image in [*args.images, *services]:
                if image in services:
                    docker("pull", "--quiet", image)
                name = re.sub(r"(:\w[\w.-]*)?(@sha256:\w+)?$", "", image)
                clean &= judge(name, scan(image, scanner, work), accepted, today)
        except RuntimeError as exc:
            print(f"::error title=Image scan::{exc}")
            return 1
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
