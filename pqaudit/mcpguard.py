"""Limits on what the MCP server will read and connect to.

The tools are called by an AI agent, and an agent can be talked into things by the
text it reads. So the server decides for itself which folders and which hosts are
in bounds, from how it was started, and never from a tool argument.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import socket


class MCPAccessError(ValueError):
    """A tool call asked for a file or host outside what this server allows."""


# Reachable as an ordinary public address, but only ever answered by the cloud
# platform itself. Every other metadata service sits in a link-local, unique-local
# or shared range, which the address checks already refuse.
_CLOUD_PLATFORM_ADDRESSES = frozenset({ipaddress.ip_address("168.63.129.16")})
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """Return the IPv4 address an IPv6 address leads to, when it carries one."""
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address.sixtofour is not None:
        return address.sixtofour
    if address in _NAT64 or (address in _IPV4_COMPATIBLE and int(address) > 1):
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return None


def blocked_address_kind(raw: str) -> str | None:
    """Describe why an address is not a public one, or return None when it is."""
    address = ipaddress.ip_address(raw)
    if isinstance(address, ipaddress.IPv6Address):
        inner = _embedded_ipv4(address)
        if inner is not None:
            return blocked_address_kind(str(inner))
    if address.is_loopback:
        return "a loopback address"
    if address.is_link_local:
        return "a link-local or cloud metadata address"
    if address in _CLOUD_PLATFORM_ADDRESSES:
        return "a cloud platform address"
    if address.is_multicast or address.is_unspecified or address.is_reserved:
        return "not a unicast internet address"
    if not address.is_global:
        return "a private network address"
    return None


@dataclass(frozen=True)
class MCPAccess:
    """Folders the file tools may read, and whether probes may reach private networks."""

    roots: tuple[Path, ...]
    allow_private: bool = False

    @classmethod
    def for_server(cls, extra_roots: Iterable[str | Path] = (), allow_private: bool = False) -> MCPAccess:
        """Build the limits for ``pqaudit mcp``: the start folder plus every --root folder.

        Some desktop apps start their servers in the root of the disk. That would put
        every file in bounds without anyone having chosen it, so it does not count as
        a start folder, and the file tools stay off until a --root is given.
        """
        start = Path.cwd().resolve()
        roots = [] if start == Path(start.anchor) else [start]
        for raw in extra_roots:
            root = Path(raw).expanduser().resolve()
            if not root.is_dir():
                raise ValueError(f"--root is not a folder: {raw}")
            roots.append(root)
        return cls(roots=tuple(dict.fromkeys(roots)), allow_private=allow_private)

    def check_path(self, raw: str) -> str:
        """Return raw unchanged when it is inside an allowed folder, following symlinks first."""
        if not self.roots:
            raise MCPAccessError(
                "file tools are off because this server was started in the root of the disk; "
                "start it as `pqaudit mcp --root /path/to/project`"
            )
        resolved = Path(raw).resolve()
        if any(resolved == root or root in resolved.parents for root in self.roots):
            return raw
        raise MCPAccessError(
            f"{raw} is outside the folders this server may read "
            f"({', '.join(str(r) for r in self.roots)}); add it with `pqaudit mcp --root <folder>`"
        )

    def root_of(self, raw: str) -> Path | None:
        """The allowed folder a path is in, which nothing read along with it may leave."""
        resolved = Path(raw).resolve()
        return next((root for root in self.roots if root in (resolved, *resolved.parents)), None)

    def check_host(self, host: str, port: int) -> tuple[str, ...] | None:
        """Resolve host once and return the addresses a probe may use.

        The caller connects to exactly these, so the name cannot be pointed somewhere
        else between this check and the connection. Returns None when private
        networks are allowed and no pinning is needed.
        """
        if self.allow_private:
            return None
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = tuple(dict.fromkeys(str(entry[4][0]) for entry in found))
        if not addresses:
            raise MCPAccessError(f"{host} does not resolve to an address")
        for address in addresses:
            kind = blocked_address_kind(address)
            if kind is not None:
                raise MCPAccessError(
                    f"{host} resolves to {kind}, which this server does not probe; "
                    "start it as `pqaudit mcp --allow-private` to probe internal hosts"
                )
        return addresses
