"""Demo command line (M10): secrets from ``<NAME>_FILE`` and the network segmentation check."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from honeybee_demo.__main__ import _env, main
from honeybee_demo.netcheck import parse_target, probe, run_checks


def test_secrets_can_come_from_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = tmp_path / "token"
    secret.write_text("from-a-file\n", encoding="utf-8")
    monkeypatch.delenv("DEMO_SERVICE_TOKEN", raising=False)
    monkeypatch.setenv("DEMO_SERVICE_TOKEN_FILE", str(secret))
    assert _env("DEMO_SERVICE_TOKEN") == "from-a-file"  # trailing newline stripped

    monkeypatch.setenv("DEMO_SERVICE_TOKEN", "from-the-environment")  # set directly: wins
    assert _env("DEMO_SERVICE_TOKEN") == "from-the-environment"

    monkeypatch.delenv("DEMO_SERVICE_TOKEN")
    monkeypatch.delenv("DEMO_SERVICE_TOKEN_FILE")
    assert _env("DEMO_SERVICE_TOKEN", required=False) is None
    with pytest.raises(SystemExit, match="DEMO_SERVICE_TOKEN_FILE"):
        _env("DEMO_SERVICE_TOKEN")


@pytest.fixture
def listener() -> object:
    with socket.create_server(("127.0.0.1", 0)) as server:
        yield server


def _closed_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as server:
        return int(server.getsockname()[1])  # nothing listens once the server closes


def test_netcheck_tells_open_from_closed_ports(listener: socket.socket) -> None:
    open_port = listener.getsockname()[1]
    closed = _closed_port()
    results = run_checks([f"127.0.0.1:{open_port}"], [f"127.0.0.1:{closed}"], timeout=1.0)
    assert [(r.outcome, r.passed) for r in results] == [("open", True), ("refused", True)]

    # The same targets with the expectations swapped both fail.
    results = run_checks([f"127.0.0.1:{closed}"], [f"127.0.0.1:{open_port}"], timeout=1.0)
    assert [(r.outcome, r.passed) for r in results] == [("refused", False), ("open", False)]
    assert results[1].render().startswith("FAIL 127.0.0.1:")


@pytest.mark.parametrize(
    ("error", "outcome"),
    [
        (socket.gaierror(-2, "Name or service not known"), "no-dns"),  # not on a shared network
        (TimeoutError(), "timeout"),
        (OSError(113, "No route to host"), "unreachable"),
    ],
)
def test_netcheck_counts_every_failure_to_connect_as_unreachable(error: OSError, outcome: str) -> None:
    def connect(address: tuple[str, int], timeout: float) -> socket.socket:
        raise error

    result = probe("postgres:5432", expect_reachable=False, connect=connect)
    assert (result.outcome, result.reachable, result.passed) == (outcome, False, True)


@pytest.mark.parametrize("target", ["postgres", "postgres:", ":5432", "postgres:http", "postgres:70000"])
def test_netcheck_rejects_malformed_targets(target: str) -> None:
    with pytest.raises(ValueError, match="host:port"):
        parse_target(target)


def test_netcheck_exit_status(listener: socket.socket, capsys: pytest.CaptureFixture[str]) -> None:
    open_target = f"127.0.0.1:{listener.getsockname()[1]}"
    closed_target = f"127.0.0.1:{_closed_port()}"
    assert main(["netcheck", "--reachable", open_target, "--unreachable", closed_target]) == 0
    assert "2/2 expectations held" in capsys.readouterr().out
    assert main(["netcheck", "--unreachable", open_target]) == 1
    assert "0/1 expectations held" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["netcheck"])


def test_run_without_a_credentials_file_says_to_seed_first(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["run", "--credentials", str(tmp_path / "missing.json")]) == 2
    assert "run `seed` first" in capsys.readouterr().err
