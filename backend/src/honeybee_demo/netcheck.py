"""Check network segmentation from inside a container: ``python -m honeybee_demo netcheck``.

Every ``--reachable`` target must accept a TCP connection. Every ``--unreachable`` target must
not: its name does not resolve, or the connection is refused or times out. The probe is a TCP
handshake and nothing else; no data is sent. Exit status 0 means every expectation held.

The Compose demo runs it on the ``agents`` network, where an agent can reach the gateway and
nothing behind it (threat T19).
"""

from __future__ import annotations

import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass

Connect = Callable[[tuple[str, int], float], socket.socket]


@dataclass(frozen=True)
class Probe:
    target: str
    expect_reachable: bool
    outcome: str  # open | no-dns | refused | timeout | unreachable | error:<type>

    @property
    def reachable(self) -> bool:
        return self.outcome == "open"

    @property
    def passed(self) -> bool:
        return self.reachable == self.expect_reachable

    def render(self) -> str:
        expected = "reachable" if self.expect_reachable else "unreachable"
        verdict = "ok  " if self.passed else "FAIL"
        return f"{verdict} {self.target:<28} expected {expected:<11} got {self.outcome}"


def parse_target(target: str) -> tuple[str, int]:
    host, sep, port = target.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"expected host:port, got {target!r}")
    return host, int(port)


def _connect(address: tuple[str, int], timeout: float) -> socket.socket:
    return socket.create_connection(address, timeout=timeout)


def probe(target: str, *, expect_reachable: bool, timeout: float = 2.0, connect: Connect = _connect) -> Probe:
    address = parse_target(target)
    try:
        connect(address, timeout).close()
        outcome = "open"
    except socket.gaierror:
        outcome = "no-dns"
    except ConnectionRefusedError:
        outcome = "refused"
    except TimeoutError:
        outcome = "timeout"
    except OSError as exc:
        outcome = "unreachable" if exc.errno is not None else f"error:{type(exc).__name__}"
    return Probe(target, expect_reachable, outcome)


def run_checks(
    reachable: Sequence[str],
    unreachable: Sequence[str],
    *,
    timeout: float = 2.0,
    connect: Connect = _connect,
) -> list[Probe]:
    return [probe(t, expect_reachable=True, timeout=timeout, connect=connect) for t in reachable] + [
        probe(t, expect_reachable=False, timeout=timeout, connect=connect) for t in unreachable
    ]
