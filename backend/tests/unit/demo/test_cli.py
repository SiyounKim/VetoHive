"""Demo command line: secrets from ``<NAME>_FILE`` and the network segmentation check (M10), TLS (H1)."""

from __future__ import annotations

import errno
import socket
import ssl
import sys
from pathlib import Path
from typing import Any

import pytest
import uvicorn

from honeybee_demo import netcheck, receipts
from honeybee_demo.__main__ import (
    FINANCE_ISSUER,
    FINANCE_KEY_ID,
    _env,
    _verify,
    finance_key,
    finance_public_key,
    main,
)
from honeybee_demo.authority import Signer
from honeybee_demo.client import DemoError
from honeybee_demo.netcheck import RAW_SOCKETS, parse_target, probe, raw_socket_checks, run_checks
from honeybee_demo.seed import SeededTenant
from tests.tls_helpers import CA_NAME, https_server, make_pki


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


def refuse(family: int, kind: int, protocol: int) -> socket.socket:
    raise PermissionError(errno.EPERM, "Operation not permitted")  # no CAP_NET_RAW


def test_netcheck_expects_raw_sockets_to_be_refused() -> None:
    asked: list[tuple[int, int, int]] = []

    def record(family: int, kind: int, protocol: int) -> socket.socket:
        asked.append((family, kind, protocol))
        return refuse(family, kind, protocol)

    results = raw_socket_checks(record)
    assert [(r.outcome, r.passed) for r in results] == [("denied", True)] * len(RAW_SOCKETS)
    assert asked == list(RAW_SOCKETS.values())
    if sys.platform == "linux":  # a packet socket (every frame) and a raw IP socket (forged packets)
        assert asked == [
            (socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)),
            (socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW),
        ]


def test_netcheck_fails_when_a_raw_socket_opens() -> None:
    opened: list[socket.socket] = []

    def allow(family: int, kind: int, protocol: int) -> socket.socket:
        opened.append(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))  # stands in for a raw socket
        return opened[-1]

    results = raw_socket_checks(allow)
    assert [(r.outcome, r.passed) for r in results] == [("open", False)] * len(RAW_SOCKETS)
    assert all(s.fileno() == -1 for s in opened)  # closed at once, nothing sent
    assert results[0].render().startswith("FAIL raw socket")


@pytest.mark.parametrize(
    ("error", "outcome", "passed"),
    [
        (OSError(errno.EAFNOSUPPORT, "Address family not supported"), "unsupported", True),
        (OSError(errno.EMFILE, "Too many open files"), "error:OSError", False),  # cannot tell
    ],
)
def test_netcheck_counts_only_refusals_as_proof(error: OSError, outcome: str, passed: bool) -> None:
    def fail(family: int, kind: int, protocol: int) -> socket.socket:
        raise error

    assert {(r.outcome, r.passed) for r in raw_socket_checks(fail)} == {(outcome, passed)}


@pytest.mark.skipif(sys.platform != "linux", reason="capabilities are read from /proc")
def test_netcheck_raw_socket_outcome_follows_cap_net_raw() -> None:
    status = Path("/proc/self/status").read_text(encoding="utf-8")
    effective = int(next(line.split()[1] for line in status.splitlines() if line.startswith("CapEff:")), 16)
    expected = "open" if effective & (1 << 13) else "denied"  # CAP_NET_RAW is capability 13
    assert {r.outcome for r in raw_socket_checks()} == {expected}


def test_netcheck_raw_socket_exit_status(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    n = len(RAW_SOCKETS)
    monkeypatch.setattr(netcheck, "_open_socket", refuse)
    assert main(["netcheck", "--no-raw-sockets"]) == 0
    assert f"{n}/{n} expectations held" in capsys.readouterr().out
    monkeypatch.setattr(
        netcheck, "_open_socket", lambda *spec: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    )
    assert main(["netcheck", "--no-raw-sockets"]) == 1
    assert f"0/{n} expectations held" in capsys.readouterr().out


@pytest.mark.parametrize(("asked", "profile"), [([], "balanced"), (["--profile", "strict"], "strict")])
def test_the_seed_command_passes_the_profile_on(
    asked: list[str], profile: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chosen: list[str] = []

    async def seed(*_: Any, **kw: Any) -> SeededTenant:
        chosen.append(kw["profile"])
        raise DemoError("not in this test")

    monkeypatch.setattr("honeybee_demo.__main__.seed", seed)
    monkeypatch.setenv("HONEYBEE_DEMO_ADMIN_PASSWORD", "x")
    monkeypatch.setenv("DEMO_SERVICE_TOKEN", "x")
    command = ["seed", "--tenant", "acme", "--admin-email", "a@acme.example", "--services-url", "http://s",
               "--finance-url", "http://f"]  # fmt: skip
    monkeypatch.delenv("DEMO_FINANCE_PUBLIC_KEY_FILE", raising=False)
    with pytest.raises(SystemExit, match="DEMO_FINANCE_PUBLIC_KEY_FILE"):
        main([*command, "--out", str(tmp_path / "c.json"), *asked])
    finance_key(tmp_path / "finance.pem")
    monkeypatch.setenv("DEMO_FINANCE_PUBLIC_KEY_FILE", str(tmp_path / "finance.pem.pub"))
    assert main([*command, "--out", str(tmp_path / "c.json"), *asked]) == 2
    assert chosen == [profile] and not (tmp_path / "c.json").exists()
    with pytest.raises(SystemExit):
        main([*command, "--profile", "lenient"])


def test_finances_key_is_made_once_and_its_public_half_is_what_the_seed_enters(tmp_path: Path) -> None:
    where = tmp_path / "keys" / "finance.pem"
    made = Signer(FINANCE_ISSUER, FINANCE_KEY_ID, finance_key(where)).public()
    assert Signer(FINANCE_ISSUER, FINANCE_KEY_ID, finance_key(where)).public() == made, "made once"
    assert where.stat().st_mode & 0o777 == 0o600
    assert finance_public_key(where.with_name("finance.pem.pub")) == made
    assert "d" not in made, "nothing that could sign"
    with pytest.raises(ValueError, match="public key"):  # the private half is not taken for the public one
        finance_public_key(where)


def test_finance_serves_with_its_own_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    served: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: served.update(kwargs, app=app))
    monkeypatch.setenv("DEMO_ADMIN_TOKEN", "a" * 16)
    for name in ("DEMO_FINANCE_KEY_FILE", "DEMO_TLS_CERT_FILE", "DEMO_TLS_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(SystemExit, match="DEMO_FINANCE_KEY_FILE"):
        main(["finance"])
    monkeypatch.setenv("DEMO_FINANCE_KEY_FILE", str(tmp_path / "finance.pem"))
    assert main(["finance"]) == 0
    assert (served["host"], served["port"], served["ssl_certfile"]) == ("127.0.0.1", 8200, None)
    signer = Signer(FINANCE_ISSUER, FINANCE_KEY_ID, finance_key(tmp_path / "finance.pem"))
    assert served["app"].state.config.signer.public() == signer.public()


def test_run_without_a_credentials_file_says_to_seed_first(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["run", "--credentials", str(tmp_path / "missing.json")]) == 2
    assert "run `seed` first" in capsys.readouterr().err


def test_tls_verification_trusts_the_deployment_ca_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DEMO_CA_FILE", raising=False)
    assert _verify() is True  # httpx's default: the public roots
    pki = make_pki(tmp_path, "api-gateway")
    monkeypatch.setenv("DEMO_CA_FILE", str(pki.ca_file))
    context = _verify()
    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    names = [dict(field[0] for field in ca["subject"])["commonName"] for ca in context.get_ca_certs()]
    assert names == [CA_NAME]  # with a CA file, the public roots are not trusted as well


async def test_the_services_serve_https_and_fetch_receipt_keys_over_verified_tls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pki = make_pki(tmp_path, "localhost")
    env = {"DEMO_RECEIPT_KEYS_URL": "https://localhost/v1/gateway/receipt-keys", "DEMO_SERVICE_TOKEN": "s" * 16,
           "DEMO_ADMIN_TOKEN": "a" * 16, "DEMO_CA_FILE": str(pki.ca_file), "DEMO_TLS_CERT_FILE": str(pki.cert_file)}  # fmt: skip
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("DEMO_TLS_KEY_FILE", raising=False)
    with pytest.raises(SystemExit, match="set together"):
        main(["services"])

    served: dict[str, Any] = {}
    verifiers: list[dict[str, Any]] = []
    real_verifier = receipts.ReceiptVerifier

    def recording_verifier(**kwargs: Any) -> receipts.ReceiptVerifier:
        verifiers.append(kwargs)
        return real_verifier(**kwargs)

    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: served.update(kwargs))
    monkeypatch.setattr(receipts, "ReceiptVerifier", recording_verifier)
    monkeypatch.setenv("DEMO_TLS_KEY_FILE", str(pki.key_file))
    main(["services"])
    assert (served["ssl_certfile"], served["ssl_keyfile"]) == (str(pki.cert_file), str(pki.key_file))
    assert served["ssl_ciphers"] == "ECDHE+AESGCM:ECDHE+CHACHA20"

    # The client that fetches the gateway's receipt keys trusts the deployment's CA. (It is
    # closed before the server stops, or the server would wait for its TLS close.)
    async with https_server(pki) as port, verifiers[0]["http"] as keys_client:
        assert (await keys_client.get(f"https://localhost:{port}/")).status_code == 200
