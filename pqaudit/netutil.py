"""One place that opens outgoing connections for the live probes."""

from __future__ import annotations

import socket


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
