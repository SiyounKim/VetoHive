#!/usr/bin/env python3
"""Third-party container images are pinned by digest: ``name:tag@sha256:<digest>`` (RR-29).

    python3 .github/ci/image_pins.py                          # every reference is pinned
    python3 .github/ci/image_pins.py --registry               # and each pin is a multi-platform
                                                              # index; warn about moved tags
    python3 .github/ci/image_pins.py --registry --fail-stale  # weekly: a moved tag fails
    python3 .github/ci/image_pins.py --print postgres         # the pinned reference, for CI

The tag says which release is meant (and lets Dependabot find the next one); the digest fixes
which image is pulled, so a moved or re-pushed tag cannot change what runs. The images built
from this repository (HONEYBEE_API_IMAGE, HONEYBEE_DASHBOARD_IMAGE) are the only references
without one. A pin whose tag has moved on is behind a rebuild of the same release (fixes to its
base packages, typically): review the change and update the pin (docs/deployment.md).

Standard library only. ``--registry`` asks the registries through ``docker buildx imagetools``.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
OWN_IMAGES = ("${HONEYBEE_API_IMAGE:-", "${HONEYBEE_DASHBOARD_IMAGE:-")
PIN = re.compile(r"(?P<name>[a-z0-9][a-z0-9._/-]*):(?P<tag>\w[\w.-]{0,127})@(?P<digest>sha256:[0-9a-f]{64})")
INDEX_TYPES = frozenset(
    {"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"}
)
PLATFORMS = ("linux/amd64", "linux/arm64")
Inspect = Callable[[str], dict[str, Any]]


@dataclass(frozen=True)
class Ref:
    path: Path
    line: int
    text: str

    @property
    def where(self) -> str:
        path = self.path.relative_to(ROOT) if self.path.is_relative_to(ROOT) else self.path
        return f"{path}:{self.line}"

    @property
    def pin(self) -> re.Match[str] | None:
        return PIN.fullmatch(self.text)


def compose_refs(path: Path) -> list[Ref]:
    refs = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if match := re.match(r"\s*image:\s*(\S+?)\s*(?:#.*)?$", line):
            refs.append(Ref(path, number, match.group(1).strip("'\"")))
    return refs


VARIABLE = re.compile(r"\$\{[^}]*\}|\$\w+")


def _is_stage(image: str, stages: list[str]) -> bool:
    """``uv-${TARGETARCH}`` names an earlier stage if some value of the variable does."""
    literal = VARIABLE.split(image.lower())
    if not "".join(literal):  # nothing but a variable: it could name any image
        return False
    return any(re.fullmatch(".+".join(map(re.escape, literal)), stage) for stage in stages)


def dockerfile_refs(path: Path) -> list[Ref]:
    refs, stages = [], ["scratch"]
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", line, re.IGNORECASE)
        if not match:
            continue
        image, stage = match.groups()
        if not _is_stage(image, stages):
            refs.append(Ref(path, number, image))
        if stage:
            stages.append(stage.lower())
    return refs


def find_refs(root: Path = ROOT) -> list[Ref]:
    refs = [r for path in sorted((root / "deploy").glob("compose*.yaml")) for r in compose_refs(path)]
    dockerfiles = [*sorted(root.glob("*/Dockerfile*")), *sorted(root.glob("deploy/*/Dockerfile"))]
    return refs + [r for path in dockerfiles for r in dockerfile_refs(path)]


def static_problems(refs: Iterable[Ref]) -> list[tuple[Ref, str]]:
    problems = []
    deployed: dict[str, Ref] = {}  # where each image is named first in the Compose files
    for ref in refs:
        if ref.text.startswith(OWN_IMAGES):
            continue
        if "$" in ref.text:
            problems.append((ref, f"{ref.text}: write the pinned reference itself, not a variable"))
        elif ref.pin is None:
            problems.append((ref, f"{ref.text}: not pinned; write name:tag@sha256:<digest of the index>"))
        elif ref.path.suffix == ".yaml":
            # The backup overlay names the database's image again: the tools have to be of its version.
            first = deployed.setdefault(ref.pin.group("name"), ref)
            if ref.text != first.text:
                problems.append((ref, f"{ref.text}: another pin than {first.where} has; use one everywhere"))
    return problems


def inspect(reference: str) -> dict[str, Any]:
    """The manifest (or index) ``reference`` names, as the registry serves it now."""
    command = ["docker", "buildx", "imagetools", "inspect", reference, "--format", "{{json .Manifest}}"]
    for attempt in (1, 2, 3):
        # A fixed command; the reference comes from this repository's own files.
        result = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)  # noqa: S603
        if result.returncode == 0:
            return dict(json.loads(result.stdout))
        if attempt < 3:
            time.sleep(5 * attempt)
    raise RuntimeError(f"{reference}: {result.stderr.strip() or 'inspect failed'}")


def registry_problems(
    refs: Iterable[Ref], inspect: Inspect = inspect
) -> tuple[list[tuple[Ref, str]], list[tuple[Ref, str]]]:
    """(errors, stale): pins that are not multi-platform indexes, and pins whose tag moved."""
    errors, stale = [], []
    for ref in refs:
        if (pin := ref.pin) is None:
            continue
        name, tag, digest = pin.group("name", "tag", "digest")
        try:
            pinned, current = inspect(f"{name}@{digest}"), inspect(f"{name}:{tag}")
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            errors.append((ref, f"cannot inspect {name}: {exc}"))
            continue
        platforms = {
            f"{p.get('os')}/{p.get('architecture')}"
            for m in pinned.get("manifests", [])
            if (p := m.get("platform"))
        }
        if pinned.get("digest") != digest:
            errors.append((ref, f"{name}@{digest}: the registry answered with {pinned.get('digest')}"))
        elif pinned.get("mediaType") not in INDEX_TYPES:
            errors.append((ref, f"{ref.text}: a single-platform manifest; pin the index ({name}:{tag})"))
        elif missing := [p for p in PLATFORMS if p not in platforms]:
            errors.append((ref, f"{ref.text}: no image for {', '.join(missing)}"))
        if current.get("digest") != digest:
            stale.append((ref, f"{name}:{tag} has moved to {current.get('digest')}; the pin is {digest}"))
    return errors, stale


def annotate(level: str, ref: Ref, message: str) -> None:
    path = ref.path.relative_to(ROOT) if ref.path.is_relative_to(ROOT) else ref.path
    print(f"::{level} file={path},line={ref.line}::{message}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--registry", action="store_true", help="also check each pin against its registry")
    parser.add_argument("--fail-stale", action="store_true", help="with --registry: a moved tag is an error")
    parser.add_argument("--print", metavar="NAME", dest="name", help="print the pinned reference of NAME")
    args = parser.parse_args(argv)
    refs = find_refs()

    if args.name:
        pins = [ref.text for ref in refs if ref.pin and ref.pin.group("name") == args.name]
        if not pins:
            print(f"no pinned image named {args.name}", file=sys.stderr)
            return 1
        print(pins[0])
        return 0

    problems = static_problems(refs)
    stale: list[tuple[Ref, str]] = []
    if args.registry and not problems:
        problems, stale = registry_problems(refs)
    for ref, message in problems:
        annotate("error", ref, message)
    for ref, message in stale:
        annotate("error" if args.fail_stale else "warning", ref, message)
    pinned = sum(ref.pin is not None for ref in refs)
    checked = " (index, platforms and freshness checked)" if args.registry else ""
    print(
        f"{len(refs)} image references: {pinned} pinned by digest{checked}, {len(refs) - pinned} built here"
    )
    return 1 if problems or (stale and args.fail_stale) else 0


if __name__ == "__main__":
    sys.exit(main())
