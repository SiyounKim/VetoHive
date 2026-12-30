"""deploy/update.sh: to another version, and back when that one does not become healthy.

Git is the real one. Docker is a stand-in that remembers which images run; ``deploy/recovery-test.sh`` does
the same with containers.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.conftest import DEPLOY_DIR

# What the images are is the content of the file "program" at the moment of the build. "broken" does not become
# healthy, "unbuildable" cannot be built.
DOCKER = """\
import json, os, pathlib, sys
state_file = pathlib.Path(os.environ["DOCKER_STATE"])
state = json.loads(state_file.read_text())
args = sys.argv[1:]
state["asked"].append(" ".join(args))
status, program = 0, pathlib.Path("../program").read_text().strip()
images, runs = state["images"], state["runs"]
match args:
    case ["tag", source, target]:
        images[target] = images.get(source, source)
    case ["inspect", "--format", what, container]:
        name = f"honeybee-{'dashboard' if container == 'dashboard' else 'api'}:local"
        print(name if "Config" in what else runs[container])
    case ["compose", "config", "--services"]:
        print("postgres\\nmigrate\\napi-gateway\\ndashboard\\nbackup" + "\\nretention" * (program != "one"))
    case ["compose", "ps", "--services", *_]:
        print("\\n".join(runs))
    case ["compose", "ps", "-a", "-q", service]:
        print(service)
    case ["compose", "exec", "-T", "backup", _]:
        status = state["backup"]
    case ["compose", "build"]:
        images["honeybee-api:local"] = f"api {program}"
        if program == "unbuildable":
            status = 1
        else:
            images["honeybee-dashboard:local"] = f"dashboard {program}"
    case ["compose", "stop", "api-gateway", "api-admin"]:
        pass
    case ["compose", "up", *options]:
        for service in options[options.index("900") + 1 :]:
            if not service.startswith("-"):
                runs[service] = images[f"honeybee-{'dashboard' if service == 'dashboard' else 'api'}:local"]
        status = int("broken" in runs["api-gateway"])
    case ["compose", "run", "--rm", "-T", "ops", "check-rollback", "--to", schema]:
        status = state["opens"]
    case ["compose", "run", "--rm", "--no-deps", "-T", "ops", "check-policies"]:
        state["checked_by"] = images["honeybee-api:local"]
        status = state["outdated"]
    case ["compose", "ps", "-a"] | ["compose", "logs", *_]:
        pass
    case _:
        sys.exit(f"unexpected: {args}")
state_file.write_text(json.dumps(state))
sys.exit(status)
"""


class Deployed:
    """A checkout with the versions "one", "two" (of the same schema's generation) and others, running "one"."""

    def __init__(self, root: Path) -> None:
        self.root = root / "checkout"
        self.state_file = root / "state.json"
        tools = root / "bin"
        for directory in (self.root / "deploy", self.root / "backend" / "migrations" / "versions", tools):
            directory.mkdir(parents=True)
        shutil.copy(DEPLOY_DIR / "update.sh", self.root / "deploy" / "update.sh")
        self._program(self.root / "deploy" / "gen-secrets.sh", "#!/bin/sh\ntrue\n")
        self._program(tools / "docker", f"#!{sys.executable} -I\n{DOCKER}")
        self.env = {
            "PATH": f"{tools}:{os.environ['PATH']}",
            "HOME": str(root),
            "DOCKER_STATE": str(self.state_file),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
        }  # fmt: skip
        self.git("init", "-q")
        self.migration("0017_people.py")
        self.version("zero")
        self.migration("0018_runs.py")
        self.version("one")
        self.migration("0019_more.py")
        self.version("two")
        self.version("broken")
        self.version("unbuildable")
        self.migration("1001_other.py")
        self.version("incompatible")
        self.git("checkout", "-q", "one")
        now = {"honeybee-api:local": "api one", "honeybee-dashboard:local": "dashboard one"}
        services = ("postgres", "api-gateway", "backup")
        self.state_file.write_text(
            json.dumps(
                {
                    "asked": [],
                    "images": now,
                    "runs": dict.fromkeys(services, "api one") | {"dashboard": "dashboard one"},
                    "backup": 0,
                    "opens": 0,
                    "outdated": 0,
                }
            )
        )

    @staticmethod
    def _program(path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def git(self, *args: str) -> str:
        done = subprocess.run(  # noqa: S603 - fixed program, the tests' own arguments
            ["git", *args],  # noqa: S607
            cwd=self.root, env=self.env, capture_output=True, text=True, check=True
        )  # fmt: skip
        return done.stdout.strip()

    def migration(self, name: str) -> None:
        (self.root / "backend" / "migrations" / "versions" / name).write_text("", encoding="utf-8")

    def version(self, name: str) -> None:
        (self.root / "program").write_text(name + "\n", encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", name)
        self.git("tag", name)

    def update(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - the script under test
            [str(self.root / "deploy" / "update.sh"), *args],
            cwd="/", env=self.env, capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip

    @property
    def state(self) -> dict[str, object]:
        state: dict[str, object] = json.loads(self.state_file.read_text())
        return state

    def set(self, **values: object) -> None:
        self.state_file.write_text(json.dumps(self.state | values))

    @property
    def runs(self) -> tuple[str, str]:
        runs = self.state["runs"]
        assert isinstance(runs, dict)
        return runs["api-gateway"], runs["dashboard"]

    @property
    def checked_out(self) -> str:
        return self.git("describe", "--tags", "--exact-match")

    @property
    def asked(self) -> list[str]:
        asked = self.state["asked"]
        assert isinstance(asked, list)
        return asked


@pytest.fixture
def deployed(tmp_path: Path) -> Deployed:
    return Deployed(tmp_path)


def test_an_update_begins_with_a_backup_and_can_be_taken_back(deployed: Deployed) -> None:
    done = deployed.update("two")
    assert done.returncode == 0, done.stderr
    assert (deployed.checked_out, deployed.runs) == ("two", ("api two", "dashboard two"))
    order = [next(i for i, asked in enumerate(deployed.asked) if asked.startswith(start)) for start in (
        "compose exec -T backup", "tag", "compose build", "compose run --rm --no-deps -T ops check-policies",
        "compose stop", "compose up")]  # fmt: skip
    assert deployed.state["checked_by"] == "api two"
    assert order == sorted(order)
    [up] = [asked for asked in deployed.asked if asked.startswith("compose up")]
    assert "retention" in up.split() and "migrate" not in up.split() and "--no-deps" not in up
    assert "--force-recreate" in up  # what is mounted may have changed, and Compose would not notice

    done = deployed.update("--back")
    assert done.returncode == 0, done.stderr
    assert (deployed.checked_out, deployed.runs) == ("one", ("api one", "dashboard one"))
    assert "compose run --rm -T ops check-rollback --to 0018" in deployed.asked  # what "one" was written for
    # The older version has no migration to the newer schema, so it must not wait for one to succeed.
    assert "--no-deps" in deployed.asked[-1] and "retention" not in deployed.asked[-1].split()
    assert "no update on record" in deployed.update("--back").stderr


def test_a_version_that_does_not_become_healthy_is_taken_back(deployed: Deployed) -> None:
    done = deployed.update("broken")
    assert done.returncode == 1
    assert "broken did not become healthy" in done.stderr
    assert (deployed.checked_out, deployed.runs) == ("one", ("api one", "dashboard one"))
    assert any(asked.startswith("compose logs") for asked in deployed.asked)
    # It is back already, and the images of a version before that one are no longer there.
    assert "no update on record" in deployed.update("--back").stderr


def test_a_version_that_cannot_be_built_changes_nothing(deployed: Deployed) -> None:
    done = deployed.update("unbuildable")
    assert done.returncode == 1 and "Nothing that runs has changed" in done.stderr
    assert (deployed.checked_out, deployed.runs) == ("one", ("api one", "dashboard one"))
    # The build had replaced the first of the two images before it failed.
    images = deployed.state["images"]
    assert isinstance(images, dict)
    assert (images["honeybee-api:local"], images["honeybee-dashboard:local"]) == ("api one", "dashboard one")
    assert not any(asked.startswith(("compose up", "compose stop")) for asked in deployed.asked)
    assert "no update on record" in deployed.update("--back").stderr


def test_what_runs_is_kept_and_not_what_was_built_last(deployed: Deployed) -> None:
    deployed.set(
        images={"honeybee-api:local": "api never started", "honeybee-dashboard:local": "dashboard one"}
    )
    assert deployed.update("broken").returncode == 1
    assert deployed.runs == ("api one", "dashboard one")


def test_going_back_stops_where_it_would_open_a_door(deployed: Deployed) -> None:
    assert deployed.update("two").returncode == 0
    deployed.set(opens=2)
    refused = deployed.update("--back")
    assert refused.returncode == 1 and "nothing has changed" in refused.stderr
    assert (deployed.checked_out, deployed.runs) == ("two", ("api two", "dashboard two"))
    assert deployed.update("--back", "--anyway").returncode == 0
    assert (deployed.checked_out, deployed.runs) == ("one", ("api one", "dashboard one"))
    # Whoever names the older version goes back as well.
    refused = deployed.update("zero")
    assert refused.returncode == 1 and "nothing has changed" in refused.stderr
    assert deployed.asked[-1] == "compose run --rm -T ops check-rollback --to 0017"
    assert deployed.update("zero", "--anyway").returncode == 0
    assert (deployed.checked_out, deployed.runs) == ("zero", ("api zero", "dashboard zero"))


def test_nobody_can_want_a_version_that_would_break_the_audit_trail(deployed: Deployed) -> None:
    assert deployed.update("two").returncode == 0
    deployed.set(opens=3)
    for wanted in (["--back"], ["--back", "--anyway"], ["zero", "--anyway"]):
        refused = deployed.update(*wanted)
        assert refused.returncode == 1 and "cannot be used with this database" in refused.stderr
        assert (deployed.checked_out, deployed.runs) == ("two", ("api two", "dashboard two"))


def test_an_update_stops_where_a_policy_would_lose_its_effect(deployed: Deployed) -> None:
    deployed.set(outdated=2)
    refused = deployed.update("two")
    assert refused.returncode == 1 and "nothing that runs has changed" in refused.stderr
    assert (deployed.checked_out, deployed.runs) == ("one", ("api one", "dashboard one"))
    assert deployed.state["images"]["honeybee-api:local"] == "api one"  # type: ignore[index]
    assert not any(asked.startswith(("compose up", "compose stop")) for asked in deployed.asked)
    assert "no update on record" in deployed.update("--back").stderr
    assert deployed.update("two", "--anyway").returncode == 0
    assert (deployed.checked_out, deployed.runs) == ("two", ("api two", "dashboard two"))
    # An older version goes by what it always went by, and does not know the question.
    asked = len(deployed.asked)
    assert deployed.update("zero", "--anyway").returncode == 0
    assert not any("check-policies" in question for question in deployed.asked[asked:])


def test_an_update_with_no_way_back_has_to_be_wanted(deployed: Deployed) -> None:
    refused = deployed.update("incompatible")
    assert refused.returncode == 1 and "cannot work with the database of incompatible" in refused.stderr
    assert deployed.asked == []
    assert deployed.update("incompatible", "--anyway").returncode == 0
    back = deployed.update("--back", "--anyway")  # nobody can want what cannot work
    assert back.returncode == 1 and "Restore the backup from before the update" in back.stderr


def no_backups(deployed: Deployed) -> None:
    deployed.set(runs={"api-gateway": "api one", "dashboard": "dashboard one"})


def full_disk(deployed: Deployed) -> None:
    deployed.set(backup=1)


def own_changes(deployed: Deployed) -> None:
    (deployed.root / "program").write_text("changed here\n", encoding="utf-8")


@pytest.mark.parametrize(
    ("prepare", "args", "says"),
    [
        (no_backups, ("two",), "nothing here makes backups"),
        (full_disk, ("two",), "that failed, and nothing has changed"),
        (own_changes, ("two",), "changes of its own"),
        (own_changes, ("--back",), "changes of its own"),
        (None, ("three",), "there is no version three here"),
        (None, ("one",), "one is checked out already"),
        (None, ("--back",), "no update on record"),
        (None, (), "usage"),
        (None, ("two", "--force"), "usage"),
        (None, ("two", "one"), "usage"),
    ],
)
def test_it_refuses_before_anything_changes(
    deployed: Deployed, prepare: Callable[[Deployed], None] | None, args: tuple[str, ...], says: str
) -> None:
    if prepare:
        prepare(deployed)
    refused = deployed.update(*args)
    assert refused.returncode == 1 and says in refused.stderr
    assert deployed.runs == ("api one", "dashboard one")
    assert not any(asked.startswith(("tag", "compose build", "compose up")) for asked in deployed.asked)


def test_a_backup_made_by_other_means_is_taken_at_its_word(deployed: Deployed) -> None:
    no_backups(deployed)
    assert deployed.update("--without-backup", "two").returncode == 0
    assert deployed.runs == ("api two", "dashboard two")
