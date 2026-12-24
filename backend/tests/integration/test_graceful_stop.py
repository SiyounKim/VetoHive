"""A gateway process told to stop finishes the calls under way (RR-25).

A process that is killed while a resource works on a call leaves an outcome nobody knows. SIGTERM is
how an orchestrator announces the stop, and ``stop_grace_period`` in Compose gives it the time that
the longest call may take. This is the real server process (``honeybee serve``) with a real resource.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import sys
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from honeybee.db.models import ToolCall
from honeybee.services import Services
from tests.conftest import TEST_DB_URL
from tests.integration.conftest import (
    Session,
    TenantInfo,
    call,
    create_agent,
    publish_policy,
    tool_def,
)

pytestmark = pytest.mark.db

BACKEND = Path(__file__).resolve().parents[2]


@dataclass
class SlowResource:
    """Answers a request only once the test lets it."""

    port: int = 0
    got_request: asyncio.Event = field(default_factory=asyncio.Event)
    may_answer: asyncio.Event = field(default_factory=asyncio.Event)
    requests: int = 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        self.requests += 1
        self.got_request.set()
        await self.may_answer.wait()
        body = json.dumps({"saved": True}).encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n"
            + f"content-length: {len(body)}\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()


@pytest.fixture
async def resource() -> AsyncIterator[SlowResource]:
    slow = SlowResource()
    async with await asyncio.start_server(slow.handle, "127.0.0.1", 0) as server:
        slow.port = server.sockets[0].getsockname()[1]
        yield slow
        slow.may_answer.set()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def test_a_gateway_told_to_stop_finishes_the_call_under_way(
    admin: Session, services: Services, tenant: TenantInfo, resource: SlowResource
) -> None:
    connector = {"type": "http", "method": "POST", "url": f"http://127.0.0.1:{resource.port}/notes",
                 "timeout_seconds": 30}  # fmt: skip
    await admin.ok(
        "post", "/v1/admin/tools", tool_def("notes.save", side_effect="write", connector=connector)
    )
    await publish_policy(admin, {"agent_roles": {"clerk": {"capabilities": [{"tools": ["notes.*"]}]}}})
    agent = await create_agent(admin, ["clerk"])

    port = free_port()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HONEYBEE_ENV": "test",
        "HONEYBEE_DATABASE_URL": TEST_DB_URL,
        "HONEYBEE_CONNECTOR_PRIVATE_HOSTS": '["127.0.0.1"]',
        "HONEYBEE_BACKGROUND_TASKS_ENABLED": "false",
    }
    server = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "honeybee.cli", "serve", "--surface", "gateway", "--port", str(port),
        cwd=BACKEND, env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )  # fmt: skip
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=30) as client:
            async with asyncio.timeout(30):
                while True:
                    assert server.returncode is None, "the gateway did not start"
                    try:
                        if (await client.get("/healthz")).status_code == 200:
                            break
                    except httpx.TransportError:
                        await asyncio.sleep(0.1)
            pending = asyncio.create_task(call(client, agent, "notes.save", {}))
            async with asyncio.timeout(10):
                await resource.got_request.wait()

            server.send_signal(signal.SIGTERM)
            await asyncio.sleep(1)
            assert server.returncode is None  # it waits for the resource
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as other:
                with pytest.raises(httpx.TransportError):
                    await other.get("/healthz")  # and takes no new work meanwhile
            resource.may_answer.set()

            answer = await pending
            assert (answer.status_code, answer.json()["status"]) == (200, "executed"), answer.text
            assert await asyncio.wait_for(server.wait(), 15) in (0, -signal.SIGTERM)
    finally:
        if server.returncode is None:
            server.kill()
            await server.wait()
    assert resource.requests == 1
    async with services.db.tenant_tx(tenant.id) as tx:
        row = (await tx.execute(select(ToolCall))).scalar_one()
    assert row.status == "executed"
    assert row.completed_at is not None
