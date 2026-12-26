"""The real server process (``honeybee serve``), for what cannot be seen inside a test's own process."""

from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import ssl
import sys
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import httpx

from tests.conftest import TEST_DB_URL

BACKEND = Path(__file__).resolve().parents[2]


@dataclass
class ServerProcess:
    process: asyncio.subprocess.Process
    url: str


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextlib.asynccontextmanager
async def gateway_process(
    *, tls: ssl.SSLContext | None = None, **settings: str
) -> AsyncIterator[ServerProcess]:
    """A gateway with these settings (``HONEYBEE_...``), once it answers. ``tls``: what a client connects
    with, if the settings give the server a certificate."""
    port = free_port()
    url = f"https://localhost:{port}" if tls else f"http://127.0.0.1:{port}"
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HONEYBEE_ENV": "test",
        "HONEYBEE_DATABASE_URL": TEST_DB_URL,
        "HONEYBEE_BACKGROUND_TASKS_ENABLED": "false",
        **settings,
    }
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "honeybee.cli", "serve", "--surface", "gateway", "--port", str(port),
        cwd=BACKEND, env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )  # fmt: skip
    try:
        async with httpx.AsyncClient(verify=tls or True, timeout=5) as client, asyncio.timeout(30):
            while True:
                assert process.returncode is None, "the gateway did not start"
                try:
                    if (await client.get(f"{url}/healthz")).status_code == 200:
                        break
                except httpx.TransportError:
                    await asyncio.sleep(0.1)
        yield ServerProcess(process, url)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
