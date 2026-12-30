#!/usr/bin/env python3
"""Known vulnerabilities in the container images: Grype finds them, the rules here judge them (RR-29).

    python3 .github/ci/image_scan.py honeybee-api:local honeybee-dashboard:local  # built here
    python3 .github/ci/image_scan.py --services    # the third-party images the Compose files run

A finding needs a decision if the vulnerability is known to be exploited (CISA's catalogue), or if
it is rated high or critical and a fixed version exists. The run then fails until the package is
updated, or the finding is accepted for at most 90 days in vulnerability-exceptions.toml. Every
other finding is only listed.

It cannot see the libraries that are linked into a program, such as the OpenSSL in the API image's
Python. That image brings a list of them (python_runtime.py), and they are looked up by the names on
the list, in two sources. First an old version of each is, in which a flaw is known. If that is not
found, the scan is blind, and the run fails.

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
import python_runtime

SCANNER = "ghcr.io/anchore/grype"
EXCEPTIONS = Path(__file__).with_name("vulnerability-exceptions.toml")
LONGEST_EXCEPTION = timedelta(days=90)
SEVERITIES = ("critical", "high", "medium", "low", "negligible", "unknown")
SEVERE = ("critical", "high")
WITH_LIST = ("honeybee-api",)  # our images that have to bring a list of what is linked into their Python
KNOWN_FLAWS = {  # {library: (an old version, a flaw in it that every source has to name)}
    "bzip2": ("1.0.6", "CVE-2019-12900"),
    "expat": ("2.4.4", "CVE-2022-25235"),
    "libffi": ("3.1", "CVE-2017-1000376"),
    "openssl": ("3.0.6", "CVE-2022-3602"),
    "python": ("3.13.0", "CVE-2024-9287"),
    "sqlite": ("3.39.1", "CVE-2022-35737"),
    "xz": ("5.6.1", "CVE-2024-3094"),
    "zlib": ("1.2.11", "CVE-2022-37434"),
}
OS_RELEASE = {
    "13": 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n',
    "unstable": 'PRETTY_NAME="Debian GNU/Linux forky/sid"\nID=debian\nVERSION_CODENAME=forky\n',
}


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
    """One finding per vulnerability and package version, however many files hold that package and however
    many sources name it."""
    merged: dict[tuple[str, str, str], Finding] = {}
    for match in report["matches"]:
        vulnerability, artifact = match["vulnerability"], match["artifact"]
        sources = [vulnerability, *match["relatedVulnerabilities"]]
        ratings = {source.get("severity", "unknown").lower() for source in sources}
        fix = vulnerability["fix"]
        files = {location["path"] for location in artifact["locations"]}
        key = (vulnerability["id"], artifact["name"], artifact["version"])
        known = merged.get(key)
        fixed_in = (", ".join(fix["versions"]) or "a later version") if fix["state"] == "fixed" else None
        ratings |= {known.severity} if known else set()
        merged[key] = Finding(
            ids=tuple(dict.fromkeys([*(known.ids if known else ()), *(source["id"] for source in sources)])),
            package=artifact["name"],
            version=artifact["version"],
            severity=next((s for s in SEVERITIES if s in ratings), "unknown"),  # the highest rating
            exploited=any(source.get("knownExploited") for source in sources)
            or bool(known and known.exploited),
            fixed_in=(known.fixed_in if known else None) or fixed_in,
            declined=fix["state"] == "wont-fix" and (known is None or known.declined),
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


def scan(image: str, scanner: str, work: Path) -> list[dict[str, Any]]:
    """What the scanner finds in an image that Docker already has."""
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
    return list(report["matches"])


def own_list(image: str, work: Path) -> list[dict[str, Any]]:
    """Python and what is linked into it, as the image itself lists it. Without a list it is an error."""
    copy = work / "images" / "own.cdx.json"
    container = docker("create", image).strip()
    try:
        docker("cp", f"{container}:{python_runtime.IN_IMAGE}", str(copy))
    finally:
        docker("rm", container)
    document = json.loads(copy.read_text(encoding="utf-8"))
    return [document["metadata"]["component"], *document["components"]]


def debian_name(component: dict[str, Any]) -> tuple[str, str, str] | None:
    """(release, package, version): as which package of Debian the list says it can be looked up."""
    named = [p["value"].split(" ") for p in component["properties"] if p["name"] == "honeybee:debian"]
    return tuple(named[0]) if named else None


def look_up(components: list[dict[str, Any]], scanner: str, work: Path) -> dict[str, list[dict[str, Any]]]:
    """{source: matches}: what is known about these versions by the name of the product (which is how the
    American database lists flaws), and by Debian, as if the packages of that name were installed there."""
    images = work / "images"
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}
    (images / "listed.cdx.json").write_text(json.dumps(document), encoding="utf-8")
    sources = {"product": "sbom:/images/listed.cdx.json"}
    called = {component["name"]: component for component in components}
    for release, os_release in OS_RELEASE.items():
        root = images / f"debian-{release}"
        for directory in ("etc", "var/lib/dpkg"):
            (root / directory).mkdir(parents=True, exist_ok=True)
        (root / "etc/os-release").write_text(os_release, encoding="utf-8")
        status = ""
        for component in components:
            if (known := debian_name(component)) and known[0] == release:
                _, package, version = known
                called[package] = component
                status += f"Package: {package}\nStatus: install ok installed\nVersion: {version}\n"
                status += "Architecture: amd64\nMaintainer: nobody\nDescription: for the scan only\n\n"
        (root / "var/lib/dpkg/status").write_text(status, encoding="utf-8")
        sources[f"Debian {release}"] = f"dir:/images/debian-{release}"
    found = {}
    for source, target in sources.items():
        grype(scanner, work, target, "--output=json=/out/listed.json")
        found[source] = json.loads((work / "out" / "listed.json").read_text(encoding="utf-8"))["matches"]
        for match in found[source]:  # by our name for it, and where the reader can look it up
            component = called[match["artifact"]["name"]]
            match["artifact"] |= {name: component[name] for name in ("name", "version")}
            match["artifact"]["locations"] = [{"path": python_runtime.IN_IMAGE}]
    return found


def scan_list(image: str, scanner: str, work: Path) -> list[dict[str, Any]]:
    """What is known about the libraries on an image's own list, after a look whether anything would be."""
    listed = own_list(image, work)
    if missing := KNOWN_FLAWS.keys() - {component["name"] for component in listed}:
        raise RuntimeError(f"{image}: its list has no {', '.join(sorted(missing))}")
    old = [
        json.loads(json.dumps(component).replace(component["version"], KNOWN_FLAWS[component["name"]][0]))
        for component in listed
        if component["name"] in KNOWN_FLAWS
    ]
    blind = []
    for source, matches in look_up(old, scanner, work).items():
        seen = {(finding.package, name) for finding in findings({"matches": matches}) for name in finding.ids}
        for component in old:
            asked = source == "product" or source == f"Debian {(debian_name(component) or ('',))[0]}"
            name, version = component["name"], component["version"]
            if asked and (name, KNOWN_FLAWS[name][1]) not in seen:
                blind.append(
                    f"{name}: looked up by {source}, {KNOWN_FLAWS[name][1]} is not found in {version}"
                )
    if blind:
        raise RuntimeError(f"{image}: the scan is blind for {'; '.join(blind)}")
    names = [f"{component['name']} {component['version'][:12]}" for component in listed]
    print(f"  on its own list: {', '.join(names)}")
    if unknown := [component["name"] for component in listed if component["name"] not in KNOWN_FLAWS]:
        print(f"  no flaw is known to try the look-up with for {', '.join(unknown)}")
    return [match for matches in look_up(listed, scanner, work).values() for match in matches]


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
                matches = scan(image, scanner, work)
                if name in WITH_LIST:
                    matches += scan_list(image, scanner, work)
                clean &= judge(name, findings({"matches": matches}), accepted, today)
        except RuntimeError as exc:
            print(f"::error title=Image scan::{exc}")
            return 1
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
