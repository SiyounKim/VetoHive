"""deploy/gen-secrets.sh: the certificates of the Compose deployment do what the gateway asks of them."""

from __future__ import annotations

import shutil
import ssl
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml
from pydantic import SecretStr

from honeybee.config import audit_key_ring, check_redis_url
from honeybee.security.certificates import client_certificate
from honeybee.security.issuers import signing_key
from honeybee.tls import outbound_ssl_context, store_ssl_context
from honeybee_demo.__main__ import finance_key, finance_public_key
from honeybee_demo.authority import Signer
from honeybee_demo.platform import CERTIFICATE_NAME

SCRIPT = Path(__file__).resolve().parents[3] / "deploy" / "gen-secrets.sh"
SERVERS = {  # certificate -> (its CA, the name that clients connect to)
    "gateway_tls": ("tls_ca.crt", "api-gateway"),
    "demo_services_tls": ("tls_ca.crt", "demo-services"),
    "postgres_tls": ("data_ca.crt", "postgres"),
    "valkey_tls": ("data_ca.crt", "valkey"),
    "demo_finance_tls": ("demo_finance_ca.crt", "demo-finance"),
}
FINANCE = {"demo_finance_ca.crt", "demo_finance_tls.crt", "demo_finance_tls.key", "demo_finance_key.pem",
           "demo_finance_key.pem.pub"}  # fmt: skip

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="the script needs openssl")


@pytest.fixture
def generate(tmp_path: Path) -> Callable[[], tuple[Path, str]]:
    """Runs a copy of the script in a directory of its own."""
    shutil.copy(SCRIPT, tmp_path)

    def run(*options: str) -> tuple[Path, str]:
        argv = ["/bin/sh", str(tmp_path / SCRIPT.name), *options]
        done = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=True)  # noqa: S603
        return tmp_path / "secrets", done.stderr

    return run


def handshake(
    client: ssl.SSLContext, secrets: Path, certificate: str, name: str, *, client_ca: Path | None = None
) -> bytes | None:
    """Raises unless ``client``, on its way to the server ``name``, accepts this certificate, and unless
    the server accepts the client's, if it asks for one of ``client_ca``. Returns what the client showed."""
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(secrets / f"{certificate}.crt", secrets / f"{certificate}.key")
    if client_ca is not None:
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(client_ca)
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    server_side = server.wrap_bio(to_server, to_client, server_side=True)
    ends = [client.wrap_bio(to_client, to_server, server_hostname=name), server_side]
    for _ in range(4):
        for end in list(ends):
            try:
                end.do_handshake()
            except ssl.SSLWantReadError:
                continue
            ends.remove(end)
    assert not ends
    return server_side.getpeercert(binary_form=True)


def test_a_new_version_of_the_audit_key_is_added_to_those_that_are_there(
    generate: Callable[..., tuple[Path, str]],
) -> None:
    secrets, _ = generate()
    file = secrets / "audit_hmac_key"

    def ring() -> dict[int, bytes]:
        return audit_key_ring(SecretStr(file.read_text().strip()))

    first, mode = ring(), file.stat().st_mode
    assert set(first) == {1}
    generate()
    assert ring() == first  # it is there already
    _, said = generate("--new-audit-key")
    assert said.startswith("added version 2 to ") and set(ring()) == {1, 2}
    second = ring()
    generate("--new-audit-key")
    third = ring()
    assert set(third) == {1, 2, 3} and {**third, **second, **first} == third
    assert file.stat().st_mode == mode and not list(secrets.glob("*.tmp"))
    # Once version 1 is not needed any more, whoever looks after it takes it out.
    file.write_text(f"3:{third[3].decode()}\n")
    generate("--new-audit-key")
    assert set(ring()) == {3, 4} and ring()[3] == third[3]


def test_every_server_shows_a_certificate_that_its_clients_accept(
    generate: Callable[[], tuple[Path, str]],
) -> None:
    secrets, _ = generate()
    for certificate, (ca, name) in SERVERS.items():
        own = store_ssl_context(secrets / ca)
        for host in (name, "localhost", "127.0.0.1"):  # the latter two for health checks
            handshake(own, secrets, certificate, host)
        other = next(host for _, host in SERVERS.values() if host != name)
        with pytest.raises(ssl.SSLCertVerificationError, match="not valid for"):
            handshake(own, secrets, certificate, other)
        # Agents and resources have tls_ca.crt. It vouches for no store and not for finance, and the other CAs
        # for nothing else either.
        others = [store_ssl_context(secrets / one) for one in {ca for ca, _ in SERVERS.values()} - {ca}]
        for stranger in (*others, outbound_ssl_context()):
            with pytest.raises(ssl.SSLCertVerificationError):
                handshake(stranger, secrets, certificate, name)
    assert not list(secrets.glob("*ca*.key"))  # nobody can issue another one


def test_an_agent_of_the_demo_has_a_certificate_with_the_name_that_its_key_is_bound_to(
    generate: Callable[[], tuple[Path, str]],
) -> None:
    secrets, _ = generate()

    def agent(certificate: str) -> ssl.SSLContext:
        context = outbound_ssl_context(secrets / "tls_ca.crt")
        context.load_cert_chain(secrets / f"{certificate}.crt", secrets / f"{certificate}.key")
        return context

    for_clients = secrets / "demo_agents_ca.crt"
    shown = handshake(agent("demo_agent_tls"), secrets, "gateway_tls", "api-gateway", client_ca=for_clients)
    assert shown is not None
    seen = client_certificate(
        {"extensions": {"tls": {"client_cert_chain": [ssl.DER_cert_to_PEM_cert(shown)]}}}
    )
    assert seen is not None and seen.names == {CERTIFICATE_NAME}
    # Neither the servers' certificates nor a server's own CA say who an agent is.
    for certificate, ca in (("demo_services_tls", for_clients), ("demo_agent_tls", secrets / "tls_ca.crt")):
        with pytest.raises(ssl.SSLError):
            handshake(agent(certificate), secrets, "gateway_tls", "api-gateway", client_ca=ca)


def test_the_demos_finance_has_a_key_that_nobody_else_gets_and_the_gateway_reads_the_other_half(
    generate: Callable[[], tuple[Path, str]],
) -> None:
    secrets, _ = generate()
    both = outbound_ssl_context(secrets / "demo_cas.crt")  # for those who talk to the services and to finance
    handshake(both, secrets, "demo_services_tls", "demo-services")
    handshake(both, secrets, "demo_finance_tls", "demo-finance")
    signer = Signer(key=finance_key(secrets / "demo_finance_key.pem"))
    public = finance_public_key(secrets / "demo_finance_key.pem.pub")
    assert public == signer.public() | {"kid": public["kid"]}
    assert signing_key(public) is not None
    demo = yaml.safe_load((SCRIPT.parent / "compose.demo.yaml").read_text())["services"]
    holders = {name for name, service in demo.items() if "demo_finance_key.pem" in service.get("secrets", [])}
    assert holders == {"demo-finance"}


def test_an_installation_from_before_the_demo_had_finance_keeps_its_certificates(
    generate: Callable[[], tuple[Path, str]],
) -> None:
    """An update runs the script. The agents of an installation must not have to learn about another CA because
    the demo has got another service."""
    secrets, _ = generate()
    first = {path.name: path.read_bytes() for path in secrets.iterdir()}
    for name in FINANCE | {"demo_cas.crt"}:
        (secrets / name).unlink()
    generate()
    second = {path.name: path.read_bytes() for path in secrets.iterdir()}
    assert {name for name in first if first[name] != second[name]} == FINANCE | {"demo_cas.crt"}


def test_what_exists_is_kept_and_what_is_missing_comes_with_its_own_ca(
    generate: Callable[[], tuple[Path, str]],
) -> None:
    """A deployment from before the stores had certificates gets them, and its agents keep the CA they trust."""
    secrets, _ = generate()
    first = {path.name: path.read_bytes() for path in secrets.iterdir()}
    assert generate()[1] == "" and {path.name: path.read_bytes() for path in secrets.iterdir()} == first

    for name in ("data_ca.crt", "postgres_tls.crt", "postgres_tls.key", "valkey_tls.crt", "valkey_tls.key"):
        (secrets / name).unlink()
    before = (secrets / "redis_url").read_text().replace("rediss://", "redis://")
    (secrets / "redis_url").write_text(before)
    _, said = generate()
    assert said.splitlines() == [
        "changed secrets/redis_url to rediss://",
        "created secrets/data_ca.crt and the certificates it signed, valid for 397 days",
    ]
    second = {path.name: path.read_bytes() for path in secrets.iterdir()}
    assert {name for name in first if first[name] != second[name]} == {
        "data_ca.crt", "postgres_tls.crt", "postgres_tls.key", "valkey_tls.crt", "valkey_tls.key",
    }  # fmt: skip
    assert check_redis_url((secrets / "redis_url").read_text().strip())
