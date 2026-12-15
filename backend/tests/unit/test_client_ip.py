"""Client address used for per-IP sign-in throttling and recorded on tool calls (threat T65)."""

from types import SimpleNamespace

import pytest
from starlette.requests import Request

from honeybee.api.deps import client_ip


def _request(trusted_proxy_count: int, forwarded_for: str | None, peer: str | None = "10.0.0.9") -> Request:
    app = SimpleNamespace(
        state=SimpleNamespace(
            services=SimpleNamespace(settings=SimpleNamespace(trusted_proxy_count=trusted_proxy_count))
        )
    )
    headers = [(b"x-forwarded-for", forwarded_for.encode())] if forwarded_for is not None else []
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/v1/auth/login",
        "headers": headers,
        "client": (peer, 52000) if peer else None,
        "app": app,
    }
    return Request(scope)


def test_forwarded_for_is_ignored_without_trusted_proxies() -> None:
    # A browser or script can send any X-Forwarded-For; without a trusted proxy it must not
    # choose the throttling bucket.
    assert client_ip(_request(0, "203.0.113.7")) == "10.0.0.9"


def test_one_trusted_proxy_takes_the_address_it_appended() -> None:
    # The client prepended a forged entry; the trusted proxy appended the real peer address.
    assert client_ip(_request(1, "198.51.100.66, 203.0.113.7")) == "203.0.113.7"


def test_two_trusted_proxies_take_the_second_entry_from_the_right() -> None:
    assert client_ip(_request(2, "198.51.100.66, 203.0.113.7, 10.1.1.1")) == "203.0.113.7"


@pytest.mark.parametrize("header", [None, "", " , ", "203.0.113.7"])
def test_too_few_entries_fall_back_to_the_peer(header: str | None) -> None:
    assert client_ip(_request(2, header)) == "10.0.0.9"


def test_overlong_entries_are_truncated() -> None:
    assert client_ip(_request(1, "a" * 500)) == "a" * 64


def test_no_peer_and_no_trusted_header_gives_none() -> None:
    assert client_ip(_request(0, "203.0.113.7", peer=None)) is None
