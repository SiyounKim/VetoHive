"""The Python in the API image (.github/ci/python_runtime.py, ADR-0025, RR-29): what is pinned, listed and
passed on fits together, the tests run on the same build, and a newer one or a wrong one is noticed."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / ".github" / "ci" / "python_runtime.py"
# Nothing here wants the source of what uses it to be open. A new one has to be read before it is added.
LICENCES = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "LicenseRef-public-domain", "MIT",
    "Python-2.0 AND CNRI-Python", "Zlib", "bzip2-1.0.6",
}  # fmt: skip


@pytest.fixture
def runtime(tmp_path: Path) -> ModuleType:
    """The script, working on a copy of the files that it looks after."""
    spec = importlib.util.spec_from_file_location("python_runtime", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shutil.copytree(module.RUNTIME, tmp_path / "runtime")
    shutil.copy(module.DOCKERFILE, tmp_path / "Dockerfile")
    for name in ("PIN", "LIST", "LICENSES", "TRIM"):
        setattr(module, name, tmp_path / "runtime" / getattr(module, name).name)
    module.DOCKERFILE = tmp_path / "Dockerfile"
    return module


def replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_everything_about_the_pin_fits_together(runtime: ModuleType) -> None:
    assert list(runtime.problems()) == []


def test_ci_runs_the_tests_on_the_python_of_the_image(runtime: ModuleType) -> None:
    if not os.environ.get("CI"):
        pytest.skip("on a developer's machine it may be another one")
    ask = [sys.executable, "-I", "-c", runtime.ASK]
    said = subprocess.run(ask, capture_output=True, check=True)  # noqa: S603 - the script's own question
    assert runtime.answers_differ(json.loads(said.stdout), "the tests' Python") == []


def test_every_library_is_listed_so_that_it_can_be_looked_up(runtime: ModuleType) -> None:
    listed = runtime.components()
    assert {name for name, _, _ in runtime.LIBRARIES.values()} <= listed.keys()
    for component in listed.values():
        assert component["version"]
        assert component.keys() & {"cpe", "purl"}
        assert (runtime.LICENSES / runtime.licence_of(component)).stat().st_size > 100
    for name, product, debian in runtime.LIBRARIES.values():
        version = listed[name]["version"]
        assert listed[name].get("cpe") == (product and f"cpe:2.3:a:{product}:{version}:*:*:*:*:*:*:*")
        named = [p["value"] for p in listed[name]["properties"] if p["name"] == "honeybee:debian"]
        assert named == ([debian.format(version)] if debian else [])


def test_no_library_comes_under_a_licence_that_reaches_our_own_source(runtime: ModuleType) -> None:
    document = json.loads(runtime.LIST.read_text(encoding="utf-8"))
    for component in (document["metadata"]["component"], *document["components"]):
        assert component["licenses"][0]["expression"] in LICENCES, component["name"]
    assert runtime.pin()["left_out"]["_dbm"] == ["bdb"]  # Berkeley DB, under the Sleepycat licence
    # What is linked with something else than the libraries on the list is left out of the image.
    assert "bdb" not in runtime.LIBRARIES


def test_the_documentation_names_every_library_with_its_version(runtime: ModuleType) -> None:
    text = (ROOT / "docs" / "dependencies.md").read_text(encoding="utf-8")
    rows = dict(re.findall(r"^\| ([\w.*-]+) \| `?([\w.]+)`? \|", text, re.MULTILINE))
    assert rows["CPython"] == runtime.pin()["python"]
    for name, component in runtime.components().items():
        assert rows[name] == component["version"][:12], name


@pytest.mark.parametrize(
    ("file", "old", "new", "problem"),
    [
        ("DOCKERFILE", "sha256:ff74eb4c", "sha256:0000eb4c", "does not name the build for x86_64"),
        ("DOCKERFILE", "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl", "the build for aarch64"),
        ("PIN", '"release": "20261215"', '"release": "20261001"', "describes another build"),
        ("LIST", "LICENSE.expat.txt", "LICENSE.other.txt", "LICENSE.expat.txt, LICENSE.other.txt"),
        ("PIN", '"readline"', '"another"', "do not agree on what is left out"),
        ("TRIM", " _dbm.*", "", "leaves _dbm in, which is linked with bdb"),
        ("TRIM", " _curses*", "", "leaves _curses in, which is linked with ncurses"),
    ],
)
def test_what_does_not_fit_is_named(
    runtime: ModuleType, file: str, old: str, new: str, problem: str, capsys: pytest.CaptureFixture[str]
) -> None:
    replace(getattr(runtime, file), old, new)
    assert any(problem in found for found in runtime.problems())
    assert runtime.main([]) == 1
    assert "::error file=backend/runtime/python.json::" in capsys.readouterr().out


def test_a_licence_that_is_missing_or_too_many_is_named(runtime: ModuleType) -> None:
    (runtime.LICENSES / "LICENSE.zlib.txt").unlink()
    (runtime.LICENSES / "LICENSE.bdb.txt").write_text("the Sleepycat licence", encoding="utf-8")
    assert list(runtime.problems()) == ["licences and list differ: LICENSE.bdb.txt, LICENSE.zlib.txt"]


def answers(runtime: ModuleType, **changes: Any) -> dict[str, Any]:
    """What the image's Python says of itself."""
    versions = {name: component["version"] for name, component in runtime.components().items()}
    said = {name: versions[name] for name in ("openssl", "sqlite", "expat", "zlib", "mpdecimal")}
    known = {"python": runtime.pin()["python"], "importable": [], "authorities": 140, "build": "3.13 (main)"}
    return said | known | changes


@pytest.mark.parametrize(
    ("changes", "listed", "names", "problem"),
    [
        ({}, None, None, None),
        ({"openssl": "3.5.9"}, None, None, "has openssl 3.5.9, and the list says 3.5.10"),
        ({"python": "3.13.5"}, None, None, "has python 3.13.5, and the list says 3.13.18"),
        ({"importable": ["_dbm"]}, None, None, "still has _dbm"),
        ({"authorities": 0}, None, None, "trusts 0 certificate authorities"),
        ({}, "{}", None, "has another list of its libraries"),
        ({}, None, "[]", "comes without "),
    ],
)
def test_an_image_has_what_the_list_says(
    runtime: ModuleType, monkeypatch: pytest.MonkeyPatch, changes: dict[str, Any], listed: str | None,
    names: str | None, problem: str | None,
) -> None:  # fmt: skip
    ran = []

    def docker(*command: str) -> str:
        ran.append(command)
        if command[-1] == runtime.ASK:
            return json.dumps(answers(runtime, **changes)) + "\n"
        licences = names or repr([path.name for path in runtime.LICENSES.iterdir()])
        return f"{listed or runtime.LIST.read_text(encoding='utf-8')}\n{licences}\n"

    monkeypatch.setattr(runtime, "run", docker)
    found = runtime.check_image("honeybee-api:local")
    assert problem in found[0] if problem else found == []
    assert all(command[:4] == ("docker", "run", "--rm", "--network=none") for command in ran)


def test_only_the_pinned_file_is_used(runtime: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runtime.urllib.request, "urlopen", lambda url, timeout: io.BytesIO(b"another file"))
    with pytest.raises(SystemExit, match="its digest is"):
        runtime.install(runtime.PIN.parent / "python")
    assert (
        runtime.fetch("https://example.org/", hashlib.sha256(b"another file").hexdigest()) == b"another file"
    )


def test_who_made_it_is_asked_for_both_builds(runtime: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    asked = []

    def gh(*command: str) -> str:
        asked.append(command)
        certificate = {"sourceRepositoryDigest": "e71e6429", "runnerEnvironment": "self-hosted"}
        return json.dumps([{"verificationResult": {"signature": {"certificate": certificate}}}])

    monkeypatch.setattr(runtime, "fetch", lambda url, sha256: sha256.encode())
    monkeypatch.setattr(runtime, "run", gh)
    assert runtime.main(["--provenance"]) == 0
    assert len(asked) == 2
    for command in asked:
        assert command[:3] == ("gh", "attestation", "verify")
        options = dict(zip(command[4::2], command[5::2], strict=True))
        assert options["--repo"] == "astral-sh/python-build-standalone"
        assert options["--signer-workflow"].endswith("/.github/workflows/release.yml")
        assert options["--source-ref"] == "refs/heads/main"
        assert options["--source-digest"] == runtime.pin()["commit"]


def test_a_file_that_its_publisher_has_not_signed_ends_the_run(
    runtime: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    gh = tmp_path / "gh"
    gh.write_text("#!/bin/sh\necho 'no attestations found' >&2\nexit 1\n", encoding="utf-8")
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(runtime, "fetch", lambda url, sha256: b"")
    with pytest.raises(SystemExit, match="gh attestation verify failed: no attestations found"):
        runtime.main(["--provenance"])


@pytest.mark.parametrize(
    ("newest", "changes", "news"),
    [
        ("20261215", {}, None),
        ("20270105", {}, None),  # the same built once more
        ("20270105", {"cpython-3.14": {"version": "3.14.9"}}, None),  # not our line
        ("20270105", {"cpython-3.13": {"version": "3.13.19"}}, "python 3.13.18 -> 3.13.19"),
        (
            "20270105",
            {"sqlite": {"version": "3550100", "actual_version": "3.55.1.0"}},
            "sqlite 3.55.0 -> 3.55.1",
        ),
        ("20270105", {"openssl-3.5": {"version": "3.5.11"}}, "openssl 3.5.10 -> 3.5.11"),
        ("20270105", {"bdb": {"version": "6.0.20"}}, None),  # left out
    ],
)
def test_a_newer_release_is_named_if_it_brings_anything_new(
    runtime: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], newest: str,
    changes: dict[str, Any], news: str | None,
) -> None:  # fmt: skip
    versions = {key: runtime.components()[name]["version"] for key, (name, _, _) in runtime.LIBRARIES.items()}
    ours = {
        key: {"version": version} for key, version in versions.items() if key not in ("openssl", "sqlite")
    }
    ours |= {
        "bdb": {"version": "6.0.19"}, "cpython-3.13": {"version": "3.13.18"},
        "cpython-3.14": {"version": "3.14.8"}, "openssl-1.1": {"version": "1.1.1w"},
        "openssl-3.5": {"version": "3.5.10"}, "sqlite": {"version": "3550000", "actual_version": "3.55.0.0"},
    }  # fmt: skip

    def fetch(url: str) -> bytes:
        if url.endswith("/latest-release.json"):
            return json.dumps({"tag": newest}).encode()
        return json.dumps(ours if "/20261215/" in url else ours | changes).encode()

    monkeypatch.setattr(runtime, "fetch", fetch)
    assert runtime.main(["--latest"]) == 0
    said = capsys.readouterr().out
    assert (
        f"::warning file=backend/runtime/python.json::a newer Python is there for the API image: {news}\n"
        in said
    ) is (news is not None)
    assert runtime.main(["--latest", "--fail-stale"]) == (1 if news else 0)
    assert ("::error" in capsys.readouterr().out) is (news is not None)
