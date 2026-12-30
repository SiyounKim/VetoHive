"""A deployment without containers, for the scripts that look after one (``deploy/backup``).

A copy of ``deploy/`` with secrets of its own, a PostgreSQL server of its own that is set up with what is in
there (roles, certificate, ``pg_hba.conf``), and a ``docker`` on the path that runs on this machine what the
scripts ask of Compose (``compose_stand_in.py``). Roles and whole databases come and go here, so the server that
the other tests share cannot be used.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from honeybee.config import Settings
from tests.conftest import DEPLOY_DIR, REQUIRE_DB
from tests.integration.processes import free_port

STAND_IN = Path(__file__).with_name("compose_stand_in.py")
COMPOSE_FILE = "compose.yaml:compose.backup.yaml"

Done = subprocess.CompletedProcess[str]


def server_programs() -> Path | None:
    """Where initdb and pg_ctl are. Debian and Ubuntu do not put them on the path."""
    found = [Path(path) for name in ("initdb",) if (path := shutil.which(name))]
    found += sorted(Path("/usr/lib/postgresql").glob("*/bin/initdb"), key=lambda p: int(p.parts[4]))
    return found[-1].parent if found else None


@dataclass
class Standby:
    """A second database server that has whatever the first one has."""

    deployment: Deployment
    data: Path
    port: int

    def start(self) -> None:
        self.deployment.pg_ctl(self.data, "-l", str(self.data / "log"), "start")

    def stop(self) -> None:
        self.deployment.pg_ctl(self.data, "-m", "immediate", "stop", check=False)

    def promote(self) -> None:
        self.deployment.pg_ctl(self.data, "promote")

    def superuser(self, sql: str, database: str = "honeybee") -> str:
        return self.deployment.superuser(sql, database, port=self.port)


class Deployment:
    def __init__(self, directory: Path, programs: Path) -> None:
        self.directory = directory
        self.root = directory / "deploy"
        self.home = directory / "home"  # where somebody calls the scripts from
        self.secrets = self.root / "secrets"
        self.port = free_port()
        self._socket = directory / "socket"
        self._data = directory / "data"
        self._standby: Standby | None = None
        self._programs = programs
        # PostgreSQL refuses to run as root.
        self._server_user: dict[str, Any] = (
            {"user": "postgres", "group": "postgres"} if os.geteuid() == 0 else {}
        )
        state = directory / "state"
        self.env = {
            "PATH": f"{directory / 'bin'}:{programs}:{os.environ['PATH']}",
            "TMPDIR": str(directory / "tmp"),
            "HOME": str(self.home),
            "LC_ALL": "C.UTF-8",
            "COMPOSE_FILE": COMPOSE_FILE,
            "STAND_IN_STATE": str(state),
        }
        directory.chmod(0o755)
        for path in (self.home, self._socket, state, directory / "bin", directory / "tmp"):
            path.mkdir()
        shutil.copytree(DEPLOY_DIR, self.root, ignore=shutil.ignore_patterns("secrets", "backups"))
        docker = directory / "bin" / "docker"
        docker.write_text(f'#!/bin/sh\nexec {sys.executable} {STAND_IN} "$@"\n')
        docker.chmod(0o755)
        (state / "server.json").write_text(json.dumps({"socket": str(self._socket), "port": str(self.port)}))
        (state / "running").write_text("")

    def run(
        self, *argv: str | Path, cwd: Path | None = None, check: bool = True, stdin: str = "", **env: str
    ) -> Done:
        done = subprocess.run(  # noqa: S603 - the deployment's own scripts
            list(map(str, argv)), cwd=cwd or self.root, env=self.env | env, input=stdin,
            capture_output=True, text=True, timeout=120, check=False,
        )  # fmt: skip
        assert done.returncode == 0 or not check, f"{argv}: {done.returncode}\n{done.stdout}\n{done.stderr}"
        return done

    def script(self, name: str, *args: str | Path, check: bool = True, **env: str) -> Done:
        """``deploy/backup/<name>``, called from somewhere else."""
        return self.run(self.root / "backup" / name, *args, cwd=self.home, check=check, **env)

    def compose(self, *args: str, check: bool = True, **env: str) -> Done:
        return self.run("docker", "compose", *args, check=check, **env)

    def asked(self) -> list[str]:
        """What was asked of Docker so far."""
        return (Path(self.env["STAND_IN_STATE"]) / "asked").read_text().splitlines()

    def running(self) -> set[str]:
        return set((Path(self.env["STAND_IN_STATE"]) / "running").read_text().split())

    # --- the database ---

    def start_database(self) -> None:
        """What the services postgres and migrate do at the first start."""
        own = {**self._server_user, "check": True, "capture_output": True, "timeout": 60}
        for path in (self._socket, self.directory):
            if self._server_user and path is self._socket:
                shutil.chown(path, "postgres", "postgres")
        self._data.mkdir()
        if self._server_user:
            shutil.chown(self._data, "postgres", "postgres")
        env = {"PATH": self.env["PATH"], "LC_ALL": "C.UTF-8"}
        subprocess.run(  # noqa: S603
            [self._programs / "initdb", "-D", self._data, "--username=postgres", "--auth=trust",
             "--encoding=UTF8", "--locale=C.UTF-8", "--no-sync"],
            cwd="/", env=env, **own,
        )  # fmt: skip
        for name in ("postgres_tls.crt", "postgres_tls.key"):
            copy = self._data / name
            shutil.copyfile(self.secrets / name, copy)
            copy.chmod(0o600)
            if self._server_user:
                shutil.chown(copy, "postgres", "postgres")
        shutil.copyfile(self.root / "postgres" / "pg_hba.conf", self._data / "pg_hba.conf")
        with (self._data / "postgresql.conf").open("a") as conf:
            conf.write(
                f"listen_addresses = 'localhost'\nport = {self.port}\n"
                f"unix_socket_directories = '{self._socket}'\n"
                "ssl = on\nssl_cert_file = 'postgres_tls.crt'\nssl_key_file = 'postgres_tls.key'\n"
                "fsync = off\nfull_page_writes = off\nshared_buffers = 32MB\nmax_connections = 60\n"
            )
        self.pg_ctl(self._data, "-l", str(self._data / "log"), "start")
        self.run(
            "sh", "postgres/init/01-roles.sh", POSTGRES_USER="postgres", HONEYBEE_DB_NAME="honeybee",
            PGHOST=str(self._socket), PGPORT=str(self.port),
            HONEYBEE_OWNER_PASSWORD_FILE="secrets/db_owner_password",
            HONEYBEE_APP_PASSWORD_FILE="secrets/db_app_password",
        )  # fmt: skip
        self.compose("up", "-d", "--wait", "postgres")

    def pg_ctl(self, data: Path, *args: str, check: bool = True) -> None:
        subprocess.run(  # noqa: S603
            [self._programs / "pg_ctl", "-D", data, "-w", *args], cwd="/", check=check, timeout=60,
            env={"PATH": self.env["PATH"], "LC_ALL": "C.UTF-8"}, capture_output=True, **self._server_user,
        )  # fmt: skip

    def stop_database(self) -> None:
        """As if the machine had lost its power."""
        self.pg_ctl(self._data, "-m", "immediate", "stop", check=False)

    def add_standby(self) -> Standby:
        """Copies the server while it runs, and starts the copy, which follows the original from then on."""
        with (self._data / "pg_hba.conf").open("a") as rules:
            rules.write("local replication postgres trust\n")
        self.superuser("SELECT pg_reload_conf()")
        self._standby = Standby(self, self.directory / "standby", free_port())
        self._standby.data.mkdir(mode=0o700)
        if self._server_user:
            shutil.chown(self._standby.data, "postgres", "postgres")
        subprocess.run(  # noqa: S603
            [self._programs / "pg_basebackup", "-h", self._socket, "-p", str(self.port), "-U", "postgres",
             "-D", self._standby.data, "-R", "-X", "stream", "--checkpoint=fast", "--no-sync"],
            cwd="/", env={"PATH": self.env["PATH"], "LC_ALL": "C.UTF-8"}, check=True, capture_output=True,
            timeout=60, **self._server_user,
        )  # fmt: skip
        with (self._standby.data / "postgresql.conf").open("a") as conf:
            conf.write(f"port = {self._standby.port}\n")
        self._standby.start()
        return self._standby

    def superuser(self, sql: str, database: str = "honeybee", *, port: int | None = None) -> str:
        argv = [
            "psql",
            "-X",
            "-q",
            "-At",
            "-U",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "-d",
            database,
            "-c",
            sql,
        ]
        return self.run(*argv, PGHOST=str(self._socket), PGPORT=str(port or self.port)).stdout.strip()

    def databases(self) -> set[str]:
        names = self.superuser("SELECT datname FROM pg_database WHERE NOT datistemplate", "postgres")
        return set(names.split()) - {"postgres"}

    def dump(self, database: str = "honeybee") -> str:
        """Everything in it as text: definitions, owners, rights, policies, functions and rows."""
        done = self.run(
            "pg_dump", "-U", "postgres", "-d", database, PGHOST=str(self._socket), PGPORT=str(self.port)
        )
        # Newer versions put a random word around it.
        return re.sub(r"^\\(un)?restrict .*$", "", done.stdout, flags=re.MULTILINE)

    def url(self, role: str = "app", database: str = "honeybee", *, port: int | None = None) -> str:
        password = (self.secrets / f"db_{role}_password").read_text().strip()
        return f"postgresql+asyncpg://honeybee_{role}:{password}@localhost:{port or self.port}/{database}"

    def settings(self, *, port: int | None = None) -> Settings:
        """For an API in the test's own process: this database, at this port, and these keys."""
        keys = ("api_key_pepper", "audit_hmac_key", "honeytoken_hmac_key", "encryption_keys")
        values: dict[str, Any] = {name: (self.secrets / name).read_text().strip() for name in keys}
        return Settings(
            env="test",
            database_url=self.url(port=port),
            database_owner_url=self.url("owner", port=port),
            database_tls="verify-full",
            database_ca_file=self.secrets / "data_ca.crt",
            redis_url=None,
            verbose_agent_errors=True,
            **values,
        )


@contextlib.contextmanager
def new_deployment(*, secrets: bool = True) -> Iterator[Deployment]:
    """``secrets=False``: a new machine, where nothing has been set up yet."""
    programs = server_programs()
    missing = [name for name in ("gpg", "openssl", "bash") if shutil.which(name) is None]
    if programs is None or missing:
        message = f"not installed: {', '.join([*missing, *(() if programs else ('a PostgreSQL server',))])}"
        if REQUIRE_DB:
            pytest.fail(message)
        pytest.skip(message)
    directory = Path(tempfile.mkdtemp(prefix="honeybee-deployment-"))  # short, because sockets are in it
    deployment = Deployment(directory, programs)
    try:
        if secrets:
            deployment.run("sh", "gen-secrets.sh")
        yield deployment
    finally:
        if deployment._standby is not None:
            deployment._standby.stop()
        deployment.stop_database()
        shutil.rmtree(directory)
