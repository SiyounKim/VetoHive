"""Command line for the demo: ``python -m honeybee_demo {services,seed,run}``.

Secrets come from environment variables (or a prompt), never from arguments, which other
local users can read in the process list:

* ``DEMO_SERVICE_TOKEN``: the demo services' credential; the seed stores it in Honeybee as a
  connector secret, so only the gateway can call the services.
* ``DEMO_ADMIN_TOKEN``: operator access to the demo services (plant documents, read state).
* ``HONEYBEE_DEMO_ADMIN_PASSWORD``: the tenant administrator's password (``seed`` only).
* ``DEMO_RECEIPT_KEYS_URL``: the gateway's ``/v1/gateway/receipt-keys`` (``services`` only).
* ``DEMO_TENANT_ID`` (optional): accept receipts issued for this tenant only.

``seed`` writes the agents' keys and the SOC analyst's password to a credentials file created
with mode 0600 (default ``.demo/<tenant>.json``, which git ignores).
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import httpx

from honeybee_demo.client import DemoError, ServicesOperator
from honeybee_demo.seed import DEFAULT_LLM_MODEL, SeededTenant, seed


def _env(name: str, *, required: bool = True) -> str | None:
    value = os.environ.get(name)
    if required and not value:
        raise SystemExit(f"{name} must be set")
    return value


def _client(base_url: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=base_url, timeout=30.0, follow_redirects=False, trust_env=False)


def write_private_json(path: Path, data: dict[str, Any]) -> None:
    """Create (or replace) a file only its owner can read, then write ``data`` to it."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    os.replace(tmp, path)


def cmd_services(args: argparse.Namespace) -> None:
    import uvicorn

    from honeybee_demo.receipts import ReceiptVerifier
    from honeybee_demo.services import ServicesConfig, create_app

    keys_url = _env("DEMO_RECEIPT_KEYS_URL")
    config = ServicesConfig(
        service_token=str(_env("DEMO_SERVICE_TOKEN")),
        admin_token=str(_env("DEMO_ADMIN_TOKEN")),
        verifier=ReceiptVerifier(keys_url=keys_url, tenant_id=_env("DEMO_TENANT_ID", required=False)),
    )
    uvicorn.run(create_app(config), host=args.host, port=args.port, log_level="info", access_log=True)


async def _seed(args: argparse.Namespace, password: str) -> SeededTenant:
    async with (
        _client(args.gateway) as gateway,
        _client(args.services_admin_url or args.services_url) as services,
    ):
        return await seed(
            gateway,
            services,
            tenant=args.tenant,
            admin_email=args.admin_email,
            admin_password=password,
            services_url=args.services_url,
            services_token=str(_env("DEMO_SERVICE_TOKEN")),
            services_admin_token=_env("DEMO_ADMIN_TOKEN", required=False),
            llm_model=None if args.no_llm else args.llm_model,
            deception=not args.no_deception,
        )


async def _run(args: argparse.Namespace, seeded: SeededTenant) -> bool:
    from honeybee_demo.scenario import run_scenario

    token = _env("DEMO_ADMIN_TOKEN", required=False)
    async with AsyncExitStack() as stack:
        gateway = await stack.enter_async_context(_client(args.gateway))
        operator = None
        if args.services_admin_url and token:
            services = await stack.enter_async_context(_client(args.services_admin_url))
            operator = ServicesOperator(services, token)
        report = await run_scenario(gateway, seeded, operator=operator)
    print(report.render())
    return report.passed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="honeybee_demo", description="Honeybee enterprise demo")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("services", help="run the synthetic Acme Retail services")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8100)

    p = sub.add_parser("seed", help="configure a freshly provisioned tenant for the demo")
    p.add_argument("--gateway", default="http://127.0.0.1:8000", help="Honeybee API base URL")
    p.add_argument("--tenant", required=True, help="tenant slug (from `honeybee create-tenant`)")
    p.add_argument("--admin-email", required=True)
    p.add_argument("--services-url", required=True, help="demo services URL as the gateway reaches it")
    p.add_argument("--services-admin-url", help="demo services URL from here (default: --services-url)")
    p.add_argument("--llm-model", default=DEFAULT_LLM_MODEL, help="provider:model the assistant may use")
    p.add_argument("--no-llm", action="store_true", help="leave the LLM proxy disabled")
    p.add_argument("--no-deception", action="store_true", help="plant no decoys")
    p.add_argument("--out", help="credentials file (default .demo/<tenant>.json)")

    p = sub.add_parser("run", help="run the scenario against a seeded tenant")
    p.add_argument("--gateway", default="http://127.0.0.1:8000")
    p.add_argument("--credentials", required=True, help="file written by `seed`")
    p.add_argument("--services-admin-url", help="demo services URL from here, for the impact check")

    args = parser.parse_args(argv)
    try:
        if args.command == "services":
            cmd_services(args)
        elif args.command == "seed":
            password = os.environ.get("HONEYBEE_DEMO_ADMIN_PASSWORD") or getpass.getpass(
                "Tenant admin password: "
            )
            seeded = asyncio.run(_seed(args, password))
            out = Path(args.out or f".demo/{args.tenant}.json")
            write_private_json(out, seeded.to_json())
            for note in seeded.notes:
                print(f"note: {note}")
            print(f"Seeded {args.tenant}. Credentials (keep private): {out}")
        else:
            data = json.loads(Path(args.credentials).read_text(encoding="utf-8"))
            return 0 if asyncio.run(_run(args, SeededTenant.from_json(data))) else 1
    except DemoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
