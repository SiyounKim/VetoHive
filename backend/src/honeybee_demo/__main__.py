"""Command line for the demo: ``python -m honeybee_demo {services,finance,seed,run,netcheck}``.

Secrets come from environment variables (or a prompt), never from arguments, which other
local users can read in the process list. Each variable can instead name a file with
``<NAME>_FILE`` (Docker secrets); a variable that is set directly wins:

* ``DEMO_SERVICE_TOKEN``: the demo services' credential; the seed stores it in Honeybee as a
  connector secret, so only the gateway can call the services.
* ``DEMO_ADMIN_TOKEN``: operator access to the demo services (plant documents, read state).
* ``HONEYBEE_DEMO_ADMIN_PASSWORD``: the tenant administrator's password (``seed`` only).
* ``DEMO_FINANCE_KEY_FILE``: the key with which Acme's finance signs what it authorizes (``finance`` only;
  Ed25519 or P-256, PEM). A file that does not exist is created, with the public key beside it (``.pub``).
* ``DEMO_FINANCE_PUBLIC_KEY_FILE``: that public key, which ``seed`` enters in Honeybee.
* ``DEMO_RECEIPT_KEYS_URL``: the gateway's ``/v1/gateway/receipt-keys`` (``services`` only).
* ``DEMO_TENANT_ID`` (optional): accept receipts issued for this tenant only.
* ``DEMO_ORIGIN`` (optional): this service's own scheme, host and port as the gateway reaches it;
  receipts issued for a request to any other are refused.
* ``DEMO_LEDGER_FILE`` (optional): where the payment service records what it has performed; without
  it, the record is lost when the service stops.
* ``DEMO_USED_RECEIPTS`` (optional): where the services remember which receipts they have used: the path
  of a file (it survives a restart, and all processes on one machine can share it), or a
  ``postgresql://`` URL (all replicas share it). Without it, each process remembers its own.

TLS (all optional; certificates are always verified):

* ``DEMO_TLS_CERT_FILE`` and ``DEMO_TLS_KEY_FILE``: ``services`` serves HTTPS with these PEM files.
* ``DEMO_CA_FILE``: verify the gateway's and the services' certificates against these CA
  certificates (the Compose deployment's private CA) instead of the public roots.
* ``DEMO_CLIENT_CERT_FILE`` and ``DEMO_CLIENT_KEY_FILE``: ``run`` shows this client certificate where
  support-bot uses the key that is bound to it. Without them, that step is skipped.

``seed`` writes the agents' keys and the SOC analyst's password to a credentials file created
with mode 0600 (default ``.demo/<tenant>.json``, which git ignores).

``netcheck`` takes no secrets: it checks which ``host:port`` targets this container can open a
TCP connection to (see :mod:`honeybee_demo.netcheck`).
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import ssl
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import httpx

from honeybee_demo.authority import SigningKey
from honeybee_demo.client import DemoError, FinanceOperator, ServicesOperator
from honeybee_demo.seed import BALANCED, DEFAULT_LLM_MODEL, PROFILES, SeededTenant, seed
from honeybee_demo.shop import Finance
from honeybee_demo.used_receipts import UsedReceipts

FINANCE_ISSUER, FINANCE_KEY_ID = "https://finance.acme-retail.example", "acme-finance-1"


def _env(name: str, *, required: bool = True) -> str | None:
    value = os.environ.get(name)
    path = os.environ.get(f"{name}_FILE")
    if not value and path:
        value = Path(path).read_text(encoding="utf-8").strip()
    if required and not value:
        raise SystemExit(f"{name} (or {name}_FILE) must be set")
    return value


# TLS 1.2 cipher suites the services accept (forward-secret AEAD only); TLS 1.3 is preferred.
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"


def _verify(certificate: tuple[str, str] | None = None) -> ssl.SSLContext | bool:
    """Certificate verification: against DEMO_CA_FILE when set, else the public roots. ``certificate``: the
    files of the client certificate to show."""
    ca_file = os.environ.get("DEMO_CA_FILE")
    if ca_file is None and certificate is None:
        return True
    context = ssl.create_default_context(cafile=ca_file)
    if certificate is not None:
        context.load_cert_chain(*certificate)
    return context


def _client(base_url: str, certificate: tuple[str, str] | None = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=base_url, timeout=30.0, follow_redirects=False, trust_env=False, verify=_verify(certificate)
    )


def write_private_json(path: Path, data: dict[str, Any]) -> None:
    """Create (or replace) a file only its owner can read, then write ``data`` to it."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    os.replace(tmp, path)


def _used_receipts() -> UsedReceipts:
    """The memory of used receipts, with its table. Without it the services do not start: they would
    refuse every call."""
    from honeybee_demo.used_receipts import InPostgres, MemoryUnavailableError, open_memory

    where = _env("DEMO_USED_RECEIPTS", required=False)
    memory = open_memory(where)
    if isinstance(memory, InPostgres):

        async def prepare() -> None:  # with connections of its own: the server has another event loop
            first = InPostgres(str(where), wait_seconds=10)
            try:
                await first.create_table()
            finally:
                await first.close()

        try:
            asyncio.run(prepare())
        except MemoryUnavailableError as exc:
            raise SystemExit(f"DEMO_USED_RECEIPTS: the database cannot be used ({exc})") from exc
    return memory


def cmd_services(args: argparse.Namespace) -> None:
    import uvicorn

    from honeybee_demo.ledger import Ledger
    from honeybee_demo.receipts import ReceiptVerifier
    from honeybee_demo.services import ServicesConfig, create_app

    keys_url, tls = _env("DEMO_RECEIPT_KEYS_URL"), _server_tls()
    # The receipt keys are fetched over this client, so the gateway's certificate is verified.
    keys_client = httpx.AsyncClient(follow_redirects=False, trust_env=False, verify=_verify())
    verifier = ReceiptVerifier(
        keys_url=keys_url,
        http=keys_client,
        used=_used_receipts(),
        tenant_id=_env("DEMO_TENANT_ID", required=False),
        origin=_env("DEMO_ORIGIN", required=False),
    )
    config = ServicesConfig(
        service_token=str(_env("DEMO_SERVICE_TOKEN")),
        admin_token=str(_env("DEMO_ADMIN_TOKEN")),
        verifier=verifier,
        ledger=Ledger(_env("DEMO_LEDGER_FILE", required=False) or ":memory:"),
    )
    uvicorn.run(
        create_app(config),
        host=args.host,
        port=args.port,
        log_level="info",
        access_log=True,
        **tls,
    )


def finance_key(path: Path) -> SigningKey:
    """The signing key in a PEM file, which is made if it does not exist."""
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, EllipticCurvePrivateKey
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if not path.exists():
        made = Ed25519PrivateKey.generate()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        pem = made.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
            handle.write(pem)
        public = made.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo)
        path.with_name(path.name + ".pub").write_bytes(public)
        print(f"created {path} and {path}.pub", file=sys.stderr)
    key = s.load_pem_private_key(path.read_bytes(), password=None)
    if isinstance(key, Ed25519PrivateKey):
        return key
    if isinstance(key, EllipticCurvePrivateKey) and isinstance(key.curve, SECP256R1):
        return key
    raise SystemExit(f"{path} holds no Ed25519 or P-256 key")


def finance_public_key(path: Path) -> dict[str, str]:
    from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    from honeybee_demo.authority import public_jwk

    key = load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey | EllipticCurvePublicKey):
        raise SystemExit(f"{path} holds no Ed25519 or P-256 public key")
    return public_jwk(key, FINANCE_KEY_ID)


def cmd_finance(args: argparse.Namespace) -> None:
    import uvicorn

    from honeybee_demo.authority import Signer
    from honeybee_demo.finance import FinanceConfig, create_app

    where = os.environ.get("DEMO_FINANCE_KEY_FILE")
    if not where:
        raise SystemExit("DEMO_FINANCE_KEY_FILE must be set")
    signer = Signer(FINANCE_ISSUER, FINANCE_KEY_ID, finance_key(Path(where)))
    uvicorn.run(
        create_app(FinanceConfig(signer, str(_env("DEMO_ADMIN_TOKEN")))),
        host=args.host,
        port=args.port,
        log_level="info",
        access_log=True,
        **_server_tls(),
    )


def _server_tls() -> dict[str, Any]:
    cert_file, key_file = os.environ.get("DEMO_TLS_CERT_FILE"), os.environ.get("DEMO_TLS_KEY_FILE")
    if bool(cert_file) != bool(key_file):
        raise SystemExit("DEMO_TLS_CERT_FILE and DEMO_TLS_KEY_FILE must be set together")
    return {
        "ssl_certfile": cert_file or None,
        "ssl_keyfile": key_file or None,
        "ssl_ciphers": TLS12_CIPHERS,
    }


def cmd_netcheck(args: argparse.Namespace) -> int:
    from honeybee_demo.netcheck import Probe, RawSocketProbe, raw_socket_checks, run_checks

    if not args.reachable and not args.unreachable and not args.no_raw_sockets:
        raise SystemExit("give at least one --reachable or --unreachable target, or --no-raw-sockets")
    try:
        probes: list[Probe | RawSocketProbe] = [
            *run_checks(args.reachable, args.unreachable, timeout=args.timeout)
        ]
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    if args.no_raw_sockets:
        probes += raw_socket_checks()
    for result in probes:
        print(result.render())
    failed = sum(not result.passed for result in probes)
    print(f"{len(probes) - failed}/{len(probes)} expectations held")
    return 1 if failed else 0


async def _seed(args: argparse.Namespace, password: str) -> SeededTenant:
    public = os.environ.get("DEMO_FINANCE_PUBLIC_KEY_FILE")
    if not public:
        raise SystemExit("DEMO_FINANCE_PUBLIC_KEY_FILE must be set")
    finance = Finance(args.finance_url, FINANCE_ISSUER, finance_public_key(Path(public)))
    async with (
        _client(args.admin_url or args.gateway) as admin,
        _client(args.services_admin_url or args.services_url) as services,
    ):
        return await seed(
            admin,
            services,
            tenant=args.tenant,
            admin_email=args.admin_email,
            admin_password=password,
            services_url=args.services_url,
            services_token=str(_env("DEMO_SERVICE_TOKEN")),
            finance=finance,
            services_admin_token=_env("DEMO_ADMIN_TOKEN", required=False),
            llm_model=None if args.no_llm else args.llm_model,
            deception=not args.no_deception,
            profile=args.profile,
        )


async def _run(args: argparse.Namespace, seeded: SeededTenant) -> bool:
    from honeybee_demo.scenario import run_scenario

    token = _env("DEMO_ADMIN_TOKEN", required=False)
    async with AsyncExitStack() as stack:
        gateway = await stack.enter_async_context(_client(args.gateway))
        admin = await stack.enter_async_context(_client(args.admin_url)) if args.admin_url else None
        operator, finance = None, None
        if args.services_admin_url and token:
            services = await stack.enter_async_context(_client(args.services_admin_url))
            operator = ServicesOperator(services, token)
        if args.finance_admin_url and token:
            books = await stack.enter_async_context(_client(args.finance_admin_url))
            finance = FinanceOperator(books, token)
        certified = None
        shown = os.environ.get("DEMO_CLIENT_CERT_FILE"), os.environ.get("DEMO_CLIENT_KEY_FILE")
        if shown[0] and shown[1]:
            certified = await stack.enter_async_context(_client(args.gateway, (shown[0], shown[1])))
        report = await run_scenario(
            gateway, seeded, admin=admin, operator=operator, finance=finance, certified=certified
        )
    print(report.render())
    return report.passed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="honeybee_demo", description="Honeybee enterprise demo")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("services", help="run the synthetic Acme Retail services")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8100)

    p = sub.add_parser("finance", help="run Acme's finance system, which signs what it authorizes")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8200)

    admin_help = "Honeybee admin API base URL, when served apart from the gateway (default: --gateway)"
    p = sub.add_parser("seed", help="configure a freshly provisioned tenant for the demo")
    p.add_argument("--gateway", default="http://127.0.0.1:8000", help="Honeybee API base URL")
    p.add_argument("--admin-url", help=admin_help + "; the seed uses only the admin API")
    p.add_argument("--tenant", required=True, help="tenant slug (from `honeybee create-tenant`)")
    p.add_argument("--admin-email", required=True)
    p.add_argument("--services-url", required=True, help="demo services URL as the gateway reaches it")
    p.add_argument("--services-admin-url", help="demo services URL from here (default: --services-url)")
    p.add_argument("--finance-url", required=True, help="the finance system's URL as the gateway reaches it")
    p.add_argument("--llm-model", default=DEFAULT_LLM_MODEL, help="provider:model the assistant may use")
    p.add_argument("--no-llm", action="store_true", help="leave the LLM proxy disabled")
    p.add_argument("--no-deception", action="store_true", help="plant no decoys")
    p.add_argument(
        "--profile", choices=PROFILES, default=BALANCED,
        help="how often a person has to look (default: balanced, the one the scenario expects)",
    )  # fmt: skip
    p.add_argument("--out", help="credentials file (default .demo/<tenant>.json)")

    p = sub.add_parser("run", help="run the scenario against a seeded tenant")
    p.add_argument("--gateway", default="http://127.0.0.1:8000", help="Honeybee gateway base URL (agents)")
    p.add_argument("--admin-url", help=admin_help + "; used by the SOC analyst")
    p.add_argument("--credentials", required=True, help="file written by `seed`")
    p.add_argument("--services-admin-url", help="demo services URL from here, for the impact check")
    p.add_argument("--finance-admin-url", help="the finance system's URL from here, to play finance")

    p = sub.add_parser("netcheck", help="check which host:port targets this container can reach")
    p.add_argument("--reachable", nargs="*", default=[], metavar="HOST:PORT", help="must accept TCP")
    p.add_argument("--unreachable", nargs="*", default=[], metavar="HOST:PORT", help="must not")
    p.add_argument("--timeout", type=float, default=2.0, help="seconds per connection attempt")
    p.add_argument(
        "--no-raw-sockets", action="store_true", help="opening raw sockets must be refused (no CAP_NET_RAW)"
    )

    args = parser.parse_args(argv)
    if args.command == "netcheck":
        return cmd_netcheck(args)
    try:
        if args.command == "services":
            cmd_services(args)
        elif args.command == "finance":
            cmd_finance(args)
        elif args.command == "seed":
            password = _env("HONEYBEE_DEMO_ADMIN_PASSWORD", required=False) or getpass.getpass(
                "Tenant admin password: "
            )
            seeded = asyncio.run(_seed(args, password))
            out = Path(args.out or f".demo/{args.tenant}.json")
            write_private_json(out, seeded.to_json())
            for note in seeded.notes:
                print(f"note: {note}")
            print(f"Seeded {args.tenant}. Credentials (keep private): {out}")
        else:
            try:
                data = json.loads(Path(args.credentials).read_text(encoding="utf-8"))
            except FileNotFoundError:
                raise DemoError(f"no credentials file at {args.credentials}; run `seed` first") from None
            return 0 if asyncio.run(_run(args, SeededTenant.from_json(data))) else 1
    except DemoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
