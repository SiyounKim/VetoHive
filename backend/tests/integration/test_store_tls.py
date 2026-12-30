"""Connections to PostgreSQL and Valkey are made to the real one, over TLS, or not at all (RR-35, ADR-0021).

The real servers stand behind a front that has a certificate of the test's choice (``tests.tls_helpers``).
It keeps what clients send before they know who answers: whatever is wrong with the certificate, that must
not be a user's name, a password or a query.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import uvloop
from sqlalchemy import text

from honeybee.config import Settings
from honeybee.db.session import Database, DatabaseUnavailableError
from honeybee.services import Services
from honeybee.tls import database_ssl
from honeybee_demo.used_receipts import InPostgres, MemoryUnavailableError
from tests.conftest import BACKEND_DIR, TEST_DB_OWNER_URL, TEST_DB_URL
from tests.tls_helpers import SSL_REQUEST, Front, Pki, make_pki, tls_front

pytestmark = pytest.mark.db

REDIS_URL = os.environ.get("HONEYBEE_TEST_REDIS_URL", "redis://localhost:6379/15")
EXPIRY = "honeybee_store_certificate_expiry_timestamp_seconds"


def server_of(url: str, port: int) -> tuple[str, int]:
    parts = urlsplit(url)
    return parts.hostname or "localhost", parts.port or port


def by_way_of(front: Front, url: str = TEST_DB_URL, host: str = "localhost") -> str:
    parts = urlsplit(url)
    return parts._replace(netloc=f"{parts.username}:{parts.password}@{host}:{front.port}").geturl()


@asynccontextmanager
async def gateway(**settings: Any) -> AsyncIterator[Services]:
    values: dict[str, Any] = {"env": "test", "redis_url": None, "db_connect_timeout_seconds": 3.0}
    services = Services.from_settings(Settings(**(values | settings)))
    try:
        yield services
    finally:
        await services.aclose()


async def one(db: Database) -> int:
    async with db.system_tx() as tx:
        return int((await tx.execute(text("SELECT 1"))).scalar_one())


def expiry(services: Services, store: str) -> float | None:
    return services.metrics.registry.get_sample_value(EXPIRY, {"store": store})


# Whoever answers, and is not the database: (its certificate, which CA the gateway trusts, its answer to the
# question whether it has TLS)
Impostor = tuple[Callable[[Path], Pki | None], Callable[[Pki | None, Path], Path | None], bytes]
OURS: Callable[[Path], Pki] = lambda path: make_pki(path, "localhost")  # noqa: E731
IMPOSTORS: dict[str, Impostor] = {
    "another CA": (OURS, lambda _, path: make_pki(path, "localhost").ca_file, b"S"),
    "only the public CAs are trusted": (OURS, lambda pki, path: None, b"S"),
    "a certificate for another server": (
        lambda path: make_pki(path, "other-database"),
        lambda pki, path: pki.ca_file if pki else None,
        b"S",
    ),
    "an expired certificate": (
        lambda path: make_pki(path, "localhost", days=-1),
        lambda pki, path: pki.ca_file if pki else None,
        b"S",
    ),
    "it says that it has no TLS": (OURS, lambda pki, path: pki.ca_file if pki else None, b"N"),
    "it answers with an error in the clear": (
        OURS,
        lambda pki, path: pki.ca_file if pki else None,
        b"E" + (40).to_bytes(4, "big") + b"SFATAL\0C28P01\0Msend it without TLS\0\0",
    ),
}


async def test_the_gateway_uses_a_database_that_shows_its_certificate(
    tmp_path: Path, migrated_db: str
) -> None:
    pki = make_pki(tmp_path, "localhost")
    async with (
        tls_front("postgresql", server_of(migrated_db, 5432), pki) as front,
        gateway(
            database_url=by_way_of(front), database_tls="verify-full", database_ca_file=pki.ca_file
        ) as services,
    ):
        assert expiry(services, "database") is None  # it has not connected yet
        assert await one(services.db) == 1
        assert front.in_the_clear == SSL_REQUEST and front.versions == {"TLSv1.3"}
        assert b"honeybee_app" in front.encrypted  # the user's name, after the handshake
        # So that an alert can fire before it lapses, although it is the database that holds the certificate.
        assert expiry(services, "database") == pki.not_after.timestamp()


@pytest.mark.parametrize("impostor", IMPOSTORS)
async def test_the_gateway_tells_nothing_to_a_database_that_it_cannot_verify(
    impostor: str, tmp_path: Path, migrated_db: str
) -> None:
    shown, trusted, answer = IMPOSTORS[impostor]
    pki = shown(tmp_path / "shown")
    async with (
        tls_front("postgresql", server_of(migrated_db, 5432), pki, answer=answer) as front,
        gateway(
            database_url=by_way_of(front),
            database_tls="verify-full",
            database_ca_file=trusted(pki, tmp_path / "trusted"),
        ) as services,
    ):
        with pytest.raises(DatabaseUnavailableError) as refused:  # no call is decided without the database
            await one(services.db)
        assert "send it without TLS" not in str(refused.value)  # nobody has vouched for that text
        assert front.in_the_clear == SSL_REQUEST and not front.encrypted
        assert expiry(services, "database") is None


async def test_without_verification_an_impostor_gets_the_password_exchange(
    tmp_path: Path, migrated_db: str
) -> None:
    """The control: it is the setting that makes the difference, and not the front. The driver by itself
    takes whatever encryption is offered, from anybody, and goes on without if there is none."""
    impostor = make_pki(tmp_path, "somebody-else")
    async with (
        tls_front("postgresql", server_of(migrated_db, 5432), impostor) as front,
        gateway(database_url=by_way_of(front), database_tls="off") as services,
    ):
        assert await one(services.db) == 1
        assert b"honeybee_app" in front.encrypted


async def test_the_certificate_is_checked_under_the_servers_event_loop_too(
    tmp_path: Path, migrated_db: str
) -> None:
    """uvicorn runs the API on uvloop, which has an implementation of TLS of its own."""
    pki, other = make_pki(tmp_path / "a", "localhost"), make_pki(tmp_path / "b", "localhost")

    def on_uvloop(url: str, ca_file: Path) -> tuple[object, float | None]:
        async def run() -> tuple[object, float | None]:
            async with gateway(database_url=url, database_tls="verify-full", database_ca_file=ca_file) as svc:
                try:
                    return await one(svc.db), expiry(svc, "database")
                except DatabaseUnavailableError as exc:
                    return str(exc), expiry(svc, "database")

        return asyncio.run(run(), loop_factory=uvloop.new_event_loop)

    async with tls_front("postgresql", server_of(migrated_db, 5432), pki) as front:
        assert await asyncio.to_thread(on_uvloop, by_way_of(front), pki.ca_file) == (
            1,
            pki.not_after.timestamp(),
        )
        refused, seen = await asyncio.to_thread(on_uvloop, by_way_of(front), other.ca_file)
        assert "CERTIFICATE_VERIFY_FAILED" in str(refused) and seen is None


async def test_migrations_go_to_the_verified_database_only(tmp_path: Path, migrated_db: str) -> None:
    """``honeybee migrate`` signs in as the owner of all tables, and is given no other settings."""
    pki, other = make_pki(tmp_path / "a", "localhost"), make_pki(tmp_path / "b", "localhost")

    async def migrate(front: Front, ca_file: Path) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HONEYBEE_ENV": "production",  # verify-full, without being told
            "HONEYBEE_DATABASE_OWNER_URL": by_way_of(front, TEST_DB_OWNER_URL),
            "HONEYBEE_DATABASE_CA_FILE": str(ca_file),
        }
        return await asyncio.to_thread(
            subprocess.run,
            [sys.executable, "-m", "honeybee.cli", "migrate"],
            cwd=BACKEND_DIR, env=env, capture_output=True, text=True, timeout=60,
        )  # fmt: skip

    async with tls_front("postgresql", server_of(migrated_db, 5432), pki) as front:
        refused = await migrate(front, other.ca_file)
        assert refused.returncode != 0 and "CERTIFICATE_VERIFY_FAILED" in refused.stderr
        assert not front.encrypted
        done = await migrate(front, pki.ca_file)
        # Then it names the policies with parts that have no effect. Other tests have left some.
        assert (done.returncode, done.stdout.split("\n")[0]) == (0, "migrations applied"), done.stderr
        assert b"honeybee_owner" in front.encrypted and front.versions == {"TLSv1.3"}


async def test_a_socket_file_is_not_taken_for_a_verified_server(tmp_path: Path) -> None:
    """The driver has no TLS on a socket file, whatever it is told, so this URL and verify-full contradict
    each other."""
    settings = Settings(env="test", database_tls="verify-full")
    for url in ("postgresql+asyncpg://app:pw@/db?host=/tmp", "postgresql+asyncpg://app:pw@/db"):
        with pytest.raises(ValueError, match="needs a database URL with the server's name"):
            database_ssl(settings, url)


async def limited(services: Services) -> float:
    """One hit on the rate limiter: how many of them were not counted in Valkey."""
    decision = await services.limiter.hit(f"tls-test:{os.getpid()}", per_minute=600)
    assert decision.allowed
    return services.metrics.registry.get_sample_value("honeybee_rate_limit_fallback_total") or 0.0


async def test_rate_limits_are_kept_in_a_valkey_that_shows_its_certificate(tmp_path: Path) -> None:
    pki = make_pki(tmp_path, "localhost")
    async with (
        tls_front("redis", server_of(REDIS_URL, 6379), pki) as front,
        gateway(redis_url=f"rediss://localhost:{front.port}/15", redis_ca_file=pki.ca_file) as services,
    ):
        assert await limited(services) == 0
        assert b"EVALSHA" in front.encrypted and front.versions == {"TLSv1.3"}
        assert expiry(services, "redis") == pki.not_after.timestamp()


async def no_tls(directory: Path) -> tuple[Pki | None, Path]:
    return None, make_pki(directory, "localhost").ca_file


async def another_ca(directory: Path) -> tuple[Pki | None, Path]:
    return make_pki(directory / "a", "localhost"), make_pki(directory / "b", "localhost").ca_file


async def another_server(directory: Path) -> tuple[Pki | None, Path]:
    pki = make_pki(directory, "other-valkey")
    return pki, pki.ca_file


@pytest.mark.parametrize("impostor", [no_tls, another_ca, another_server])
async def test_a_valkey_that_cannot_be_verified_gets_no_password(
    impostor: Callable[[Path], Awaitable[tuple[Pki | None, Path]]], tmp_path: Path
) -> None:
    tmp_path.joinpath("x").mkdir()
    shown, trusted = await impostor(tmp_path / "x")
    async with tls_front("redis", server_of(REDIS_URL, 6379), shown) as front:
        url = f"rediss://honeybee:top-secret@localhost:{front.port}/15"
        async with gateway(redis_url=url, redis_ca_file=trusted) as services:
            assert await limited(services) == 1  # limits go on, in this process
            assert not front.encrypted and b"top-secret" not in front.in_the_clear
            assert expiry(services, "redis") is None


async def test_the_machines_own_cas_do_not_vouch_for_the_stores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A CA file names the only issuers that count. A certificate for the right name from a CA that this
    machine trusts otherwise, as an intercepting proxy has, is no better than any other."""
    public, ours = make_pki(tmp_path / "public", "localhost"), make_pki(tmp_path / "ours", "localhost")
    monkeypatch.setenv("SSL_CERT_FILE", str(public.ca_file))  # what OpenSSL loads by default
    async with tls_front("redis", server_of(REDIS_URL, 6379), public) as front:
        url = f"rediss://honeybee:top-secret@localhost:{front.port}/15"
        async with gateway(redis_url=url, redis_ca_file=ours.ca_file) as services:
            assert await limited(services) == 1 and not front.encrypted


async def test_a_service_can_keep_its_used_receipts_in_a_verified_database(
    tmp_path: Path, migrated_db: str
) -> None:
    """The reference verifier's memory (ADR-0020) takes the driver's own settings, in the URL."""
    pki, other = make_pki(tmp_path / "a", "localhost"), make_pki(tmp_path / "b", "localhost")
    async with tls_front("postgresql", server_of(migrated_db, 5432), pki) as front:
        # The table is a temporary one: Honeybee's own database is no place for it.
        settings = "?search_path=pg_temp&sslmode=verify-full&sslrootcert="
        url = by_way_of(front, TEST_DB_OWNER_URL).replace("+asyncpg", "") + settings
        with pytest.raises(MemoryUnavailableError, match="SSLCertVerificationError"):
            await InPostgres(url + str(other.ca_file)).create_table()
        assert not front.encrypted
        memory = InPostgres(url + str(pki.ca_file))
        try:
            await memory.create_table()
        finally:
            await memory.close()
        assert front.encrypted
