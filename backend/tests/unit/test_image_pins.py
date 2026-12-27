"""The image pin check (.github/ci/image_pins.py, H1): it must catch every unpinned image."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / ".github" / "ci" / "image_pins.py"
DIGEST = "sha256:" + "a" * 64
MOVED = "sha256:" + "b" * 64


@pytest.fixture(scope="module")
def pins() -> ModuleType:
    spec = importlib.util.spec_from_file_location("image_pins", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["image_pins"] = module  # dataclasses look their module up while the class is built
    spec.loader.exec_module(module)
    return module


def test_every_third_party_image_in_the_repository_is_pinned(pins: ModuleType) -> None:
    refs = pins.find_refs()
    assert pins.static_problems(refs) == []
    names = {ref.pin.group("name") for ref in refs if ref.pin}
    assert {
        "postgres",
        "valkey/valkey",
        "prom/prometheus",
        "grafana/grafana",
        "jaegertracing/jaeger",
    } <= names
    assert {"gcr.io/distroless/python3-debian13", "gcr.io/distroless/nodejs22-debian13"} <= names
    assert "ghcr.io/anchore/grype" in names  # the scanner (deploy/scanner)
    unpinned = {ref.text for ref in refs if not ref.pin}
    assert unpinned == {
        "${HONEYBEE_API_IMAGE:-honeybee-api:local}",
        "${HONEYBEE_DASHBOARD_IMAGE:-honeybee-dashboard:local}",
    }


def test_unpinned_and_hidden_references_are_caught(pins: ModuleType, tmp_path: Path) -> None:
    compose = tmp_path / "compose.yaml"
    compose.write_text(
        "services:\n"
        f"  ok: {{image: postgres:16-trixie@{DIGEST}}}\n"
        "  a:\n    image: postgres:16-trixie\n"  # a tag can be moved
        f"  b:\n    image: postgres@{DIGEST}  # no tag: which release is it?\n"
        f"  c:\n    image: ${{PG_IMAGE:-postgres:16@{DIGEST}}}\n"  # cannot be checked or updated
        f'  d:\n    image: "valkey/valkey:8.1@{DIGEST}"\n',
        encoding="utf-8",
    )
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        f"ARG TARGETARCH\nFROM gcr.io/distroless/base:debug@{DIGEST} AS build-base\n"
        "FROM build-base AS uv-amd64\nFROM uv-${TARGETARCH} AS build\nFROM ${BASE}\n"
        "FROM --platform=$BUILDPLATFORM python:3.13 AS tool\nFROM scratch\n",
        encoding="utf-8",
    )
    refs = pins.compose_refs(compose) + pins.dockerfile_refs(dockerfile)
    # Inline mappings ({image: ...}) are not read; every block-style reference is.
    assert [ref.text for ref in refs] == [
        "postgres:16-trixie", f"postgres@{DIGEST}", f"${{PG_IMAGE:-postgres:16@{DIGEST}}}",
        f"valkey/valkey:8.1@{DIGEST}", f"gcr.io/distroless/base:debug@{DIGEST}", "${BASE}", "python:3.13",
    ]  # fmt: skip
    flagged = [ref.text for ref, _ in pins.static_problems(refs)]
    assert flagged == ["postgres:16-trixie", f"postgres@{DIGEST}", f"${{PG_IMAGE:-postgres:16@{DIGEST}}}",
                       "${BASE}", "python:3.13"]  # fmt: skip


def test_an_image_has_one_pin_in_all_compose_files(pins: ModuleType, tmp_path: Path) -> None:
    """The backup overlay names PostgreSQL's image again. An update of only one of the two is caught."""
    compose, overlay = tmp_path / "compose.yaml", tmp_path / "compose.backup.yaml"
    compose.write_text(f"services:\n  db:\n    image: postgres:16-trixie@{DIGEST}\n", encoding="utf-8")
    overlay.write_text(f"services:\n  backup:\n    image: postgres:16-trixie@{DIGEST}\n", encoding="utf-8")
    assert pins.static_problems(pins.compose_refs(compose) + pins.compose_refs(overlay)) == []

    overlay.write_text(f"services:\n  backup:\n    image: postgres:16-trixie@{MOVED}\n", encoding="utf-8")
    [(ref, message)] = pins.static_problems(pins.compose_refs(compose) + pins.compose_refs(overlay))
    assert ref.path == overlay
    assert "compose.yaml:3" in message


def index(
    digest: str, *platforms: str, media_type: str = "application/vnd.oci.image.index.v1+json"
) -> dict[str, Any]:
    manifests = [
        {"platform": dict(zip(("os", "architecture"), p.split("/"), strict=True))} for p in platforms
    ]
    return {"mediaType": media_type, "digest": digest, "manifests": manifests}


@pytest.mark.parametrize(
    ("pinned", "current", "errors", "stale"),
    [
        (index(DIGEST, "linux/amd64", "linux/arm64"), index(DIGEST), 0, 0),
        (index(DIGEST, "linux/amd64", "linux/arm64"), index(MOVED), 0, 1),  # rebuilt since: warn
        (index(DIGEST, "linux/amd64"), index(DIGEST), 1, 0),  # arm64 hosts could not run it
        (index(DIGEST, media_type="application/vnd.oci.image.manifest.v1+json"), index(DIGEST), 1, 0),
        (index(MOVED, "linux/amd64", "linux/arm64"), index(DIGEST), 1, 0),  # not what was asked for
    ],
)
def test_pins_are_checked_against_the_registry(
    pins: ModuleType, pinned: dict[str, Any], current: dict[str, Any], errors: int, stale: int
) -> None:
    ref = pins.Ref(Path("compose.yaml"), 1, f"valkey/valkey:8.1@{DIGEST}")
    answers = {f"valkey/valkey@{DIGEST}": pinned, "valkey/valkey:8.1": current}
    found_errors, found_stale = pins.registry_problems([ref], inspect=answers.__getitem__)
    assert (len(found_errors), len(found_stale)) == (errors, stale)


def test_a_registry_that_cannot_be_asked_is_an_error(pins: ModuleType) -> None:
    def unreachable(reference: str) -> dict[str, Any]:
        raise RuntimeError("connection refused")

    ref = pins.Ref(Path("compose.yaml"), 1, f"valkey/valkey:8.1@{DIGEST}")
    errors, stale = pins.registry_problems([ref], inspect=unreachable)
    assert [message for _, message in errors] == ["cannot inspect valkey/valkey: connection refused"]
    assert stale == []
