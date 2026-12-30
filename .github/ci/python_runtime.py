#!/usr/bin/env python3
"""The Python in the API image: a build of python-build-standalone, pinned by digest (ADR-0025, RR-29).

    python3 .github/ci/python_runtime.py                      # everything about the pin fits together
    python3 .github/ci/python_runtime.py --install DIRECTORY  # this machine's build, checked, as in the
                                                              # image: what CI runs the tests on
    python3 .github/ci/python_runtime.py --image NAME         # a built image has what the list says
    python3 .github/ci/python_runtime.py --provenance         # its publisher's own workflow made the files
    python3 .github/ci/python_runtime.py --latest             # does a newer release bring anything new?
                                         --latest --fail-stale  # and fails if so: the weekly job
    python3 .github/ci/python_runtime.py --update RELEASE     # pin another one: writes the files below

``backend/runtime/`` holds the pin (python.json), the list of the libraries that are linked into this
Python, where no scanner sees them (python.cdx.json, CycloneDX), their licences, and what is left out of
the image (trim.sh). ``backend/Dockerfile`` names the same files with the same digests. The list comes
from the publisher's recipe for exactly this release, and from the descriptions that its builds carry.

Standard library only. ``--image`` needs Docker, ``--provenance`` GitHub's command line tool with a token,
and ``--update`` the programs git and zstd.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "backend" / "runtime"
PIN, LIST, LICENSES, TRIM = (RUNTIME / n for n in ("python.json", "python.cdx.json", "licenses", "trim.sh"))
DOCKERFILE = ROOT / "backend" / "Dockerfile"
IN_IMAGE, LICENSES_IN_IMAGE = "/usr/share/sbom/python.cdx.json", "/usr/share/doc/python-runtime"
REPOSITORY = "astral-sh/python-build-standalone"
SIGNED_BY = f"{REPOSITORY}/.github/workflows/release.yml"
RAW = f"https://raw.githubusercontent.com/{REPOSITORY}"
MACHINES = ("aarch64", "x86_64")

# By the names in the publisher's recipe: what the library is called, as which product the American
# vulnerability database (NVD) lists flaws in it, and as which package Debian does, in the release of Debian
# that has the same line of versions. image_scan.py looks it up by both, because NVD often says only weeks
# later in which versions a flaw is.
LIBRARIES: dict[str, tuple[str, str | None, str | None]] = {
    "openssl": ("openssl", "openssl:openssl", "13 openssl {}-1~deb13u1"),  # both stay on 3.5
    "sqlite": ("sqlite", "sqlite:sqlite", "unstable sqlite3 {}-1"),
    "expat": ("expat", "libexpat_project:libexpat", "unstable expat {}-1"),
    "zlib": ("zlib", "zlib:zlib", "unstable zlib 1:{}-1"),
    "xz": ("xz", "tukaani:xz", "unstable xz-utils {}-1"),
    "bzip2": ("bzip2", "bzip:bzip2", "unstable bzip2 {}-1"),
    "libffi": ("libffi", "libffi_project:libffi", "unstable libffi {}-1"),
    "mpdecimal": ("mpdecimal", "bytereef:mpdecimal", "unstable mpdecimal {}-1"),
    "uuid": ("libuuid", None, None),  # a copy from 2013 of a part of util-linux: nobody reports flaws for it
}
# What Python's own source contains of others: the licence, and the file there that has the notice.
# Python's own list of them (Misc/sbom.spdx.json) names neither, and does not name mimalloc.
VENDORED = {
    "hacl-star": ("MIT", "Modules/_hacl/Hacl_Hash_SHA2.c"),
    "libb2": ("CC0-1.0", "Modules/_blake2/impl/blake2b.c"),
    "mimalloc": ("MIT", "Doc/license.rst"),
}
# The modules that trim.sh takes out because of what they are linked with.
LEFT_OUT = ("_curses", "_curses_panel", "_dbm", "_tkinter", "readline")

# What the running interpreter says about itself. Three libraries have no way to be asked for their version.
ASK = """
import decimal, importlib.util, json, platform, pyexpat, sqlite3, ssl, sys, zlib
import bz2, ctypes, lzma, uuid
print(json.dumps({
    "python": platform.python_version(),
    "openssl": ssl.OPENSSL_VERSION.split()[1],
    "sqlite": sqlite3.sqlite_version,
    "expat": pyexpat.EXPAT_VERSION.removeprefix("expat_"),
    "zlib": zlib.ZLIB_RUNTIME_VERSION,
    "mpdecimal": decimal.__libmpdec_version__,
    "importable": [n for n in LEFT_OUT if importlib.util.find_spec(n)],
    "authorities": ssl.create_default_context().cert_store_stats()["x509_ca"],
    "build": sys.version,
}))
""".replace("LEFT_OUT", repr(LEFT_OUT))


def pin() -> dict[str, Any]:
    return dict(json.loads(PIN.read_text(encoding="utf-8")))


def archive(pinned: dict[str, Any], machine: str, kind: str = "install_only_stripped.tar.gz") -> str:
    name = f"cpython-{pinned['python']}+{pinned['release']}-{machine}-unknown-linux-gnu-{kind}"
    base = f"https://github.com/{REPOSITORY}/releases/download/{pinned['release']}"
    return f"{base}/{name.replace('+', '%2B')}"


def fetch(url: str, sha256: str | None = None) -> bytes:
    with urllib.request.urlopen(url, timeout=300) as response:  # noqa: S310 - https, from this file
        data = bytes(response.read())
    if sha256 is not None and (found := hashlib.sha256(data).hexdigest()) != sha256:
        raise SystemExit(f"{url}: its digest is {found}, and not {sha256}")
    return data


def components() -> dict[str, dict[str, Any]]:
    listed = json.loads(LIST.read_text(encoding="utf-8"))["components"]
    return {component["name"]: component for component in listed}


def licence_of(component: dict[str, Any]) -> str:
    [name] = [p["value"] for p in component["properties"] if p["name"] == "honeybee:licence"]
    return str(name)


# ---------------------------------------------------------------- does everything fit together
def problems() -> Iterator[str]:
    pinned, dockerfile = pin(), DOCKERFILE.read_text(encoding="utf-8")
    for machine in MACHINES:
        named = f"--checksum=sha256:{pinned['sha256'][machine]} \\\n    {archive(pinned, machine)} \\\n"
        if dockerfile.count(named) != 1:
            yield f"backend/Dockerfile does not name the build for {machine} that python.json names"
    if dockerfile.count(f"/{REPOSITORY}/") != len(MACHINES):
        yield "backend/Dockerfile names another build of Python as well"
    document = json.loads(LIST.read_text(encoding="utf-8"))
    about = document["metadata"]["component"]
    if (about["version"], about["purl"]) != (pinned["python"], purl_of_python(pinned)):
        yield "python.cdx.json describes another build than python.json names"
    texts = {path.name for path in LICENSES.iterdir()}
    wanted = {licence_of(component) for component in (about, *document["components"])}
    if texts != wanted:
        yield f"licences and list differ: {', '.join(sorted(texts ^ wanted))}"
    if set(pinned["left_out"]) != set(LEFT_OUT):
        yield "python.json and python_runtime.py do not agree on what is left out"
    trimmed = TRIM.read_text(encoding="utf-8")
    taken = [
        word.rstrip("*").rstrip(".")
        for line in trimmed.splitlines()
        if line[:3] == "rm "
        for word in line.split()
    ]
    for module in LEFT_OUT:
        if not any(name and module.startswith(name) for name in taken):
            yield f"trim.sh leaves {module} in, which is linked with {', '.join(pinned['left_out'][module])}"


def answers_differ(said: dict[str, Any], where: str) -> list[str]:
    """What an interpreter says of itself, and what the list says of it."""
    listed = {name: component["version"] for name, component in components().items()}
    expected = listed | {"python": pin()["python"]}
    wrong = [
        f"{where} has {name} {said[name]}, and the list says {expected[name]}"
        for name in ("python", "openssl", "sqlite", "expat", "zlib", "mpdecimal")
        if said[name] != expected[name]
    ]
    return wrong + [f"{where} still has {module}" for module in said["importable"]]


# ------------------------------------------------------------------------------- the same for tests
def install(directory: Path) -> Path:
    pinned, machine = pin(), platform.machine()
    data = fetch(archive(pinned, machine), pinned["sha256"][machine])
    with tempfile.NamedTemporaryFile(suffix=".tar.gz") as file:
        file.write(data)
        file.flush()
        with tarfile.open(file.name) as packed:
            packed.extractall(directory, filter="data")
    subprocess.run(["/bin/sh", str(TRIM), str(directory / "python")], check=True)  # noqa: S603
    python = directory / "python" / "bin" / "python3"
    said = json.loads(run(str(python), "-I", "-c", ASK))
    if wrong := answers_differ(said, str(python)):
        raise SystemExit("\n".join(wrong))
    print(f"Python {said['build']}\n{python}")
    return python


def run(*command: str) -> str:
    # Fixed commands with this repository's own values.
    result = subprocess.run(command, capture_output=True, text=True, timeout=600, check=False)  # noqa: S603
    if result.returncode != 0:
        raise SystemExit(f"{' '.join(command[:3])} failed: {result.stderr.strip()[-2000:]}")
    return result.stdout


def check_image(image: str) -> list[str]:
    inside = ("run", "--rm", "--network=none", "--entrypoint=/app/venv/bin/python", image, "-c")
    said = json.loads(run("docker", *inside, ASK))
    wrong = answers_differ(said, image)
    look = f"import os; print(open({IN_IMAGE!r}).read()); print(os.listdir({LICENSES_IN_IMAGE!r}))"
    listed, names = run("docker", *inside, look).rsplit("\n", 2)[:2]
    if listed.strip() != LIST.read_text(encoding="utf-8").strip():
        wrong.append(f"{image} has another list of its libraries than the repository")
    if missing := [path.name for path in LICENSES.iterdir() if path.name not in names]:
        wrong.append(f"{image} comes without {', '.join(missing)}")
    if said["authorities"] < 100:  # it looks for them where its publisher's build does, unless told otherwise
        wrong.append(f"{image} trusts {said['authorities']} certificate authorities, and not the usual ones")
    print(f"{image}: Python {said['build']}, with {len(components())} libraries on its list")
    return wrong


# ------------------------------------------------------------------------------------- who made it
def provenance() -> None:
    pinned = pin()
    for machine in MACHINES:
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "python.tar.gz"
            file.write_bytes(fetch(archive(pinned, machine), pinned["sha256"][machine]))
            said = run(
                "gh", "attestation", "verify", str(file), "--repo", REPOSITORY,
                "--signer-workflow", SIGNED_BY, "--source-ref", "refs/heads/main",
                "--source-digest", pinned["commit"], "--format", "json",
            )  # fmt: skip
        signed = json.loads(said)[0]["verificationResult"]["signature"]["certificate"]
        print(f"{machine}: {pinned['sha256'][machine]}")
        for what in ("buildSignerURI", "sourceRepositoryDigest", "runInvocationURI", "runnerEnvironment"):
            print(f"  {what}: {signed.get(what)}")


# --------------------------------------------------------------------------------- is there a newer one
def recipe(release: str) -> dict[str, Any]:
    return dict(json.loads(fetch(f"{RAW}/{release}/pythonbuild/downloads.json")))


def versions(downloads: dict[str, Any], python: str) -> dict[str, str]:
    """What a release makes this line of Python from: {library: version}."""
    line = python.rpartition(".")[0]
    found = {"python": downloads[f"cpython-{line}"]["version"]}
    return found | {key: plain(entry_of(downloads, key)) for key in LIBRARIES}


def plain(entry: dict[str, Any]) -> str:
    """SQLite is listed as 3550000 and as 3.55.0.0, and calls itself 3.55.0."""
    if "actual_version" in entry:
        return str(entry["actual_version"]).removesuffix(".0")
    return str(entry["version"])


def entry_of(downloads: dict[str, Any], key: str) -> dict[str, Any]:
    """OpenSSL is listed with its line of versions, as openssl-3.5."""
    lines = [name for name in downloads if name == key or re.fullmatch(rf"{key}-[\d.]+", name)]
    return dict(downloads[max(lines, key=numbers)])


def numbers(version: str) -> list[int]:
    return [int(part) for part in re.findall(r"\d+", version)]


def latest() -> list[str]:
    """What a newer release would bring. A release that builds the same once more brings nothing."""
    pinned = pin()
    newest = json.loads(fetch(f"{RAW}/latest-release/latest-release.json"))["tag"]
    if newest == pinned["release"]:
        print(f"{newest} is the newest release")
        return []
    ours, theirs = (versions(recipe(release), pinned["python"]) for release in (pinned["release"], newest))
    news = [f"{name} {ours[name]} -> {theirs[name]}" for name in ours if ours[name] != theirs[name]]
    print(f"{newest} is newer than {pinned['release']}: {', '.join(news) or 'nothing in it is new for us'}")
    return news


# ------------------------------------------------------------------------------------ pin another one
def purl_of_python(pinned: dict[str, Any]) -> str:
    return f"pkg:generic/python@{pinned['python']}?download_url={archive(pinned, 'x86_64')}"


def described(pinned: dict[str, Any], machine: str) -> dict[str, list[str]]:
    """{extension module: libraries}, as the publisher describes its full build of the same release."""
    data = fetch(archive(pinned, machine, "pgo+lto-full.tar.zst"))
    with tempfile.NamedTemporaryFile(suffix=".tar.zst") as file:
        file.write(data)
        file.flush()
        listing = ("tar", "--use-compress-program=zstd", "-xOf", file.name, "python/PYTHON.json")
        extensions = json.loads(run(*listing))["build_info"]["extensions"]
    return {
        module: sorted(
            {li["name"] for one in variants for li in one.get("links", []) if not li.get("system")}
        )
        for module, variants in extensions.items()
    }


def update(release: str) -> None:
    downloads = recipe(release)
    line = pin()["python"] if PIN.exists() else "3.13.0"
    pinned: dict[str, Any] = {"python": versions(downloads, line)["python"], "release": release}
    tags = run("git", "ls-remote", f"https://github.com/{REPOSITORY}", f"refs/tags/{release}*")
    commits = {name: commit for commit, name in (tag.split() for tag in tags.splitlines())}
    name = f"refs/tags/{release}"
    pinned["commit"] = commits.get(f"{name}^{{}}") or commits[name]
    sums = fetch(f"https://github.com/{REPOSITORY}/releases/download/{release}/SHA256SUMS").decode()
    digests = {file.lstrip("*"): digest for digest, file in (entry.split() for entry in sums.splitlines())}
    files = {machine: archive(pinned, machine).rpartition("/")[2] for machine in MACHINES}
    pinned["sha256"] = {machine: digests[file.replace("%2B", "+")] for machine, file in files.items()}
    modules, other = (described(pinned, machine) for machine in MACHINES)
    if modules != other:
        raise SystemExit(f"the builds for {' and '.join(MACHINES)} are not linked with the same libraries")
    # Libraries by the names that the linker knows them by.
    owner = {name: key for key, entry in downloads.items() for name in entry.get("library_names", [])}
    owner |= {name: key for key in LIBRARIES for name in entry_of(downloads, key)["library_names"]}
    pinned["left_out"] = {m: sorted({owner.get(n, n) for n in modules[m]}) for m in LEFT_OUT}
    used: dict[str, list[str]] = {}
    for module in sorted(modules.keys() - set(LEFT_OUT)):
        for key in {owner.get(library, library) for library in modules[module]}:
            used.setdefault(key, []).append(module)
    if unknown := used.keys() - LIBRARIES.keys():
        raise SystemExit(f"linked with {', '.join(sorted(unknown))}: say in LIBRARIES what that is")
    write(pinned, downloads, used)


def vendored(python: str) -> list[dict[str, Any]]:
    """What Python's own source contains of others. It has copies of Expat and mpdecimal as well, but this
    build has those from their own releases, and macholib is for macOS alone and left out (trim.sh)."""
    source = f"https://raw.githubusercontent.com/python/cpython/v{python}"
    parts = {part["name"]: part for part in json.loads(fetch(f"{source}/Misc/sbom.spdx.json"))["packages"]}
    if parts.keys() - {"expat", "mpdecimal", "macholib"} != VENDORED.keys() - {"mimalloc"}:
        raise SystemExit(f"Python's own list has {', '.join(parts)}: say in VENDORED what that is")
    [number] = re.findall(
        r"^#define MI_MALLOC_VERSION (\d)(\d)(\d)\b",
        fetch(f"{source}/Include/internal/mimalloc/mimalloc.h").decode(), re.MULTILINE,
    )  # fmt: skip
    listed = []
    for name, (licence, file) in VENDORED.items():
        text = fetch(f"{source}/{file}").decode()
        if file.endswith(".c"):  # the comment that the file begins with
            comment = text[text.index("/*") + 2 : text.index("*/")]
            text = "\n".join(line.strip().removeprefix("*").strip() for line in comment.splitlines()) + "\n"
        (LICENSES / f"LICENSE.{name}.txt").write_text(text, encoding="utf-8")
        version = parts[name]["versionInfo"] if name in parts else ".".join(number)
        listed.append({
            "type": "library", "bom-ref": name, "name": name, "version": version,
            "cpe": parts[name]["externalRefs"][0]["referenceLocator"] if name in parts
                   else f"cpe:2.3:a:microsoft:mimalloc:{version}:*:*:*:*:*:*:*",
            "licenses": [{"expression": licence}],
            "properties": [
                {"name": "honeybee:licence", "value": f"LICENSE.{name}.txt"},
                {"name": "honeybee:part-of", "value": "python"},
            ],
        })  # fmt: skip
    return listed


def write(pinned: dict[str, Any], downloads: dict[str, Any], used: dict[str, list[str]]) -> None:
    LICENSES.mkdir(parents=True, exist_ok=True)
    for path in LICENSES.iterdir():
        path.unlink()

    def licence(entry: dict[str, Any]) -> dict[str, Any]:
        name = entry["license_file"]
        (LICENSES / name).write_bytes(fetch(f"{RAW}/{pinned['release']}/{name}"))
        ids = entry["licenses"] or ["LicenseRef-public-domain"]
        return {
            "licenses": [{"expression": " AND ".join(ids)}],
            "properties": [{"name": "honeybee:licence", "value": name}],
        }

    line = pinned["python"].rpartition(".")[0]
    listed = []
    for key, modules in sorted(used.items()):
        entry, (name, product, debian) = entry_of(downloads, key), LIBRARIES[key]
        version = plain(entry)
        component = {
            "type": "library", "bom-ref": name, "name": name, "version": version,
            "purl": f"pkg:generic/{name}@{version}?download_url={entry.get('upstream_url', entry['url'])}"
                    f"&checksum=sha256:{entry['sha256']}",
        } | licence(entry)  # fmt: skip
        component["properties"].append({"name": "honeybee:linked-into", "value": ", ".join(modules)})
        if product:
            component["cpe"] = f"cpe:2.3:a:{product}:{version}:*:*:*:*:*:*:*"
        if debian:
            component["properties"].append({"name": "honeybee:debian", "value": debian.format(version)})
        listed.append(component)
    listed += vendored(pinned["python"])
    about = {  # "platform" would say it better, but scanners read only applications and libraries
        "type": "application", "bom-ref": "python", "name": "python", "version": pinned["python"],
        "purl": purl_of_python(pinned), "cpe": f"cpe:2.3:a:python:python:{pinned['python']}:*:*:*:*:*:*:*",
    } | licence(downloads[f"cpython-{line}"])  # fmt: skip
    document = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": about, "properties": [
            {"name": "honeybee:source", "value": f"https://github.com/{REPOSITORY}/tree/{pinned['commit']}"},
        ]},
        "components": listed,
        "dependencies": [{"ref": "python", "dependsOn": [component["bom-ref"] for component in listed]}],
    }  # fmt: skip
    old = DOCKERFILE.read_text(encoding="utf-8")
    before = pin() if PIN.exists() else None
    LIST.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    PIN.write_text(json.dumps(pinned, indent=2) + "\n", encoding="utf-8")
    if before:
        for machine in MACHINES:
            old = old.replace(archive(before, machine), archive(pinned, machine))
            old = old.replace(before["sha256"][machine], pinned["sha256"][machine])
        DOCKERFILE.write_text(old, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    wanted = parser.add_mutually_exclusive_group()
    wanted.add_argument("--install", metavar="DIRECTORY", type=Path)
    wanted.add_argument("--image", metavar="NAME")
    wanted.add_argument("--provenance", action="store_true")
    wanted.add_argument("--latest", action="store_true")
    wanted.add_argument("--update", metavar="RELEASE")
    parser.add_argument("--fail-stale", action="store_true", help="with --latest: news is an error")
    args = parser.parse_args(argv)
    if args.update:
        update(args.update)
    found = list(problems())
    if args.install and not found:
        install(args.install)
    if args.image and not found:
        found = check_image(args.image)
    if args.provenance and not found:
        provenance()
    if args.latest and not found and (news := latest()):
        told = f"a newer Python is there for the API image: {', '.join(news)}"
        if args.fail_stale:
            found = [told]
        else:
            print(f"::warning file=backend/runtime/python.json::{told}")
    for problem in found:
        print(f"::error file=backend/runtime/python.json::{problem}")
    if not found and not any(vars(args).values()):
        print(
            f"Python {pin()['python']} ({pin()['release']}): {len(components())} libraries, all with licences"
        )
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
