"""Check network segmentation from inside a container: ``python -m honeybee_demo netcheck``.

Every ``--reachable`` target must accept a TCP connection. Every ``--unreachable`` target must
not: its name does not resolve, or the connection is refused or times out. The probe is a TCP
handshake and nothing else; no data is sent.

With ``--no-raw-sockets``, opening a raw socket must be refused as well: a packet socket (every
frame on the container's networks: sniffing, ARP spoofing the other containers there) and a raw
IP socket (hand-made packets with forged source addresses). Both need ``CAP_NET_RAW``, which
Docker grants by default. A socket that opens is closed at once; nothing is sent or received.

Exit status 0 means every expectation held. The Compose demo runs it on the ``agents`` network,
where an agent can reach the gateway and nothing behind it (threat T19) and cannot intercept the
other agents' traffic there (T75).
"""

from __future__ import annotations

import errno
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass

Connect = Callable[[tuple[str, int], float], socket.socket]
OpenSocket = Callable[[int, int, int], socket.socket]

ETH_P_ALL = 0x0003  # every protocol: what a sniffer asks for
# name -> (family, type, protocol); AF_PACKET exists on Linux only, where the containers run.
RAW_SOCKETS: dict[str, tuple[int, int, int]] = {
    "raw socket AF_INET": (socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW),
}
if hasattr(socket, "AF_PACKET"):
    RAW_SOCKETS = {
        "raw socket AF_PACKET": (socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    } | RAW_SOCKETS
_UNSUPPORTED = {errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.ESOCKTNOSUPPORT}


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


@dataclass(frozen=True)
class RawSocketProbe:
    name: str
    outcome: str  # denied | unsupported | open | error:<type>

    @property
    def passed(self) -> bool:
        # Only a refusal shows the capability is missing; any other error says nothing about it.
        return self.outcome in ("denied", "unsupported")

    def render(self) -> str:
        verdict = "ok  " if self.passed else "FAIL"
        return f"{verdict} {self.name:<28} expected {'denied':<11} got {self.outcome}"


def _open_socket(family: int, kind: int, protocol: int) -> socket.socket:
    return socket.socket(family, kind, protocol)


def probe_raw_socket(
    name: str, family: int, kind: int, protocol: int, *, open_socket: OpenSocket
) -> RawSocketProbe:
    try:
        open_socket(family, kind, protocol).close()
        outcome = "open"
    except PermissionError:
        outcome = "denied"
    except OSError as exc:
        outcome = "unsupported" if exc.errno in _UNSUPPORTED else f"error:{type(exc).__name__}"
    return RawSocketProbe(name, outcome)


def raw_socket_checks(open_socket: OpenSocket | None = None) -> list[RawSocketProbe]:
    opener = open_socket or _open_socket
    return [probe_raw_socket(name, *spec, open_socket=opener) for name, spec in RAW_SOCKETS.items()]
