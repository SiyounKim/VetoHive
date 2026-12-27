"""``docker compose`` for the deployments of ``deployment.py``: it runs on this machine what the scripts in
``deploy/backup`` ask for, with the environment that the Compose files give each service.

It knows only what those scripts use and refuses the rest, so that it cannot hide a mistake in a command. What
the real Compose makes of the same commands is shown by ``deploy/smoke-test.sh``.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

import yaml

STATE = Path(os.environ["STAND_IN_STATE"])  # what this deployment is, which services run, and what was asked
SERVER = json.loads((STATE / "server.json").read_text())
FLAGS = {"--rm", "-T", "--no-deps", "-d", "--wait"}
OPTIONS = {"--user", "--cap-add", "--entrypoint", "-v", "--status"}


def load() -> dict[str, dict[str, Any]]:
    services: dict[str, dict[str, Any]] = {}
    for name in os.environ["COMPOSE_FILE"].split(":"):
        services |= yaml.safe_load(Path(name).read_text())["services"]
    return services


def parse(args: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    """The options that come before the first other word, and the rest."""
    options: dict[str, list[str]] = {}
    while args and args[0].startswith("-"):
        name = args.pop(0)
        if name in FLAGS:
            options.setdefault(name, [])
        elif name in OPTIONS:
            options.setdefault(name, []).append(args.pop(0))
        else:
            sys.exit(f"the stand-in for docker compose does not know the option {name}")
    return options, args


def value(text: Any) -> str:
    """``${NAME:-default}`` as Compose reads it."""
    return re.sub(r"\$\{(\w+):-([^}]*)\}", lambda m: os.environ.get(m[1]) or m[2], str(text))


def here(text: str, mounts: list[tuple[str, str]]) -> str:
    """The same path outside the container."""
    for outside, inside in mounts:
        if text == inside or text.startswith(inside + "/"):
            return outside + text[len(inside) :]
    return text


def run(service: str, definition: dict[str, Any], options: dict[str, list[str]], args: list[str]) -> None:
    volumes = [*map(value, definition.get("volumes", [])), *options.get("-v", [])]
    mounts = [(os.path.abspath("secrets"), "/run/secrets")] if definition.get("secrets") else []
    for volume in volumes:
        outside, inside, *_ = volume.split(":")
        mounts.insert(0, (os.path.abspath(outside), inside))
    env = {name: os.environ[name] for name in ("PATH", "TMPDIR") if name in os.environ}
    for name, text in definition.get("environment", {}).items():
        env[name] = here(value(text), mounts)
    if service == "postgres":  # by the socket, as inside the container
        env |= {"PGHOST": SERVER["socket"], "PGPORT": SERVER["port"]}
    elif env.get("PGHOST") == "postgres":
        env |= {"PGHOST": "localhost", "PGPORT": SERVER["port"]}
    for name in ("HONEYBEE_DATABASE_URL", "HONEYBEE_DATABASE_OWNER_URL"):
        if path := env.pop(f"{name}_FILE", None):
            url = Path(path).read_text().strip()
            env[name] = url.replace("@postgres:5432/", f"@localhost:{SERVER['port']}/")
    entrypoint = options.get("--entrypoint") or definition.get("entrypoint") or []
    if service in ("migrate", "ops"):
        entrypoint = [sys.executable, "-m", "honeybee.cli"]
        os.chdir(Path(__file__).resolve().parents[2])  # where the migrations are, as in the image
    argv = [here(word, mounts) for word in (*entrypoint, *args)]
    if argv[0] == "chown":
        return  # needs root. Whoever runs the tests owns the directory anyway
    os.execvpe(argv[0], argv, env)  # noqa: S606 - the tests' own arguments


def main() -> None:
    args = sys.argv[1:]
    with (STATE / "asked").open("a") as asked:
        asked.write(shlex.join(args) + "\n")
    services = load()
    if args.pop(0) != "compose":
        sys.exit("the stand-in for docker knows docker compose only")
    profiles = set()
    while args[0] == "--profile":
        profiles.add(args[1])
        del args[:2]
    enabled = [name for name, s in services.items() if set(s.get("profiles", [])) <= profiles]
    running = set((STATE / "running").read_text().split())
    command = args.pop(0)
    if command == "config" and args == ["--services"]:
        print("\n".join(enabled))
    elif command == "ps" and args == ["--services", "--status", "running"]:
        print("\n".join(sorted(running)))
    elif command in ("up", "stop"):
        _, names = parse(args)
        unknown = set(names) - set(services)
        if unknown:
            sys.exit(f"no such service: {unknown}")
        chosen = set(names or enabled)
        running = running | chosen if command == "up" else running - chosen
        (STATE / "running").write_text("\n".join(sorted(running)))
    elif command in ("run", "exec"):
        options, (service, *rest) = parse(args)
        if command == "exec":
            if service not in running:
                sys.exit(f"service {service} is not running")
            options["--entrypoint"] = [rest.pop(0)]
        elif not rest:
            rest = [value(word) for word in services[service]["command"]]
        run(service, services[service], options, rest)
    else:
        sys.exit(f"the stand-in for docker compose does not know: {command} {args}")


if __name__ == "__main__":
    main()
