"""One place that opens and reads outgoing connections for the live probes."""

from __future__ import annotations

import socket
import time


class DeadlineSocket:
    """A socket whose reads and writes share one deadline.

    A socket timeout restarts with every byte, so a server that sends one byte every
    few seconds could hold a probe for hours. Here the whole exchange has to finish
    in the time allowed for it.
    """

    def __init__(self, sock: socket.socket, seconds: float) -> None:
        self._sock = sock
        self._end = time.monotonic() + seconds

    def _arm(self) -> None:
        left = self._end - time.monotonic()
        if left <= 0:
            raise TimeoutError("timed out")
        self._sock.settimeout(left)

    def recv(self, size: int) -> bytes:
        self._arm()
        return self._sock.recv(size)

    def sendall(self, data: bytes) -> None:
        self._arm()
        self._sock.sendall(data)


def open_socket(
    host: str,
    port: int,
    timeout: float,
    addresses: tuple[str, ...] | None = None,
) -> socket.socket:
    """Open a TCP connection to host, or to one of the already-checked addresses for it.

    Passing addresses pins the connection to what the caller checked, so a second
    DNS lookup cannot send it somewhere else.
    """
    if addresses is None:
        return socket.create_connection((host, port), timeout=timeout)
    last: OSError | None = None
    for address in addresses:
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            last = exc
    raise last if last is not None else OSError(f"no address to connect to for {host}")
