"""Opt-in live SSHv2 endpoint prober using pure Python stdlib sockets (RFC 4253).

Reads the server's SSH-2.0 identification banner and binary SSH_MSG_KEXINIT
algorithm negotiation packet, then immediately disconnects without attempting
authentication or login.
"""

from __future__ import annotations

from dataclasses import dataclass
import socket
import struct
from typing import Any

from .inventory import DiscoveryItem, make_discovery


_SSH_MSG_KEXINIT = 20
_PQ_KEX_MARKERS: tuple[str, ...] = ("mlkem", "sntrup", "kyber")


def is_pq_ssh_kex(name: str) -> bool:
    """Return True if an SSH KEX algorithm name is hybrid or pure post-quantum."""
    low = name.lower()
    return any(marker in low for marker in _PQ_KEX_MARKERS)


@dataclass(frozen=True)
class SSHProbeResult:
    host: str
    port: int
    banner: str | None
    kex_algorithms: tuple[str, ...] = ()
    host_key_algorithms: tuple[str, ...] = ()
    ciphers: tuple[str, ...] = ()
    macs: tuple[str, ...] = ()
    pq_kex_supported: bool = False
    pq_kex_algorithms: tuple[str, ...] = ()
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "banner": self.banner,
            "kex_algorithms": list(self.kex_algorithms),
            "host_key_algorithms": list(self.host_key_algorithms),
            "ciphers": list(self.ciphers),
            "macs": list(self.macs),
            "pq_kex_supported": self.pq_kex_supported,
            "pq_kex_algorithms": list(self.pq_kex_algorithms),
            "error": self.error,
        }


def parse_ssh_target(target: str) -> tuple[str, int]:
    """Parse 'host', 'host:port', or 'ssh://host[:port]' into (host, port)."""
    cleaned = target.strip()
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    if "@" in cleaned:
        cleaned = cleaned.rsplit("@", 1)[1]
    cleaned = cleaned.split("/", 1)[0]
    if cleaned.startswith("["):
        host_part, _, rest = cleaned[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") and rest[1:] else 22
    elif ":" in cleaned:
        host_part, port_str = cleaned.rsplit(":", 1)
        port = int(port_str)
    else:
        host_part = cleaned
        port = 22
    if not host_part:
        raise ValueError("empty SSH host")
    if port < 1 or port > 65535:
        raise ValueError(f"SSH port out of range: {port}")
    return (host_part, port)


def parse_ssh_kexinit_payload(
    payload: bytes,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Parse an RFC 4253 SSH_MSG_KEXINIT payload into (kex, host_keys, ciphers, macs)."""
    if len(payload) < 17 or payload[0] != _SSH_MSG_KEXINIT:
        raise ValueError("not an SSH_MSG_KEXINIT payload")
    pos = 17  # 1 byte msg type + 16 bytes random cookie
    lists: list[tuple[str, ...]] = []
    for _ in range(6):
        if pos + 4 > len(payload):
            break
        nlen = struct.unpack("!I", payload[pos : pos + 4])[0]
        pos += 4
        if pos + nlen > len(payload):
            break
        raw = payload[pos : pos + nlen].decode("ascii", errors="ignore")
        pos += nlen
        entries = tuple(tok.strip() for tok in raw.split(",") if tok.strip())
        lists.append(entries)
    while len(lists) < 6:
        lists.append(())
    kex = lists[0]
    host_keys = lists[1]
    # Deduplicate client->server and server->client lists preserving order
    ciphers = tuple(dict.fromkeys((*lists[2], *lists[3])))
    macs = tuple(dict.fromkeys((*lists[4], *lists[5])))
    return (kex, host_keys, ciphers, macs)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _read_ssh_banner(sock: socket.socket) -> str:
    """Read lines until the RFC 4253 'SSH-...' identification string arrives."""
    for _ in range(32):
        chunks: list[bytes] = []
        while True:
            ch = sock.recv(1)
            if not ch:
                break
            chunks.append(ch)
            if ch == b"\n" or len(chunks) > 512:
                break
        line = b"".join(chunks).decode("latin1", errors="replace").strip()
        if line.startswith("SSH-"):
            return line
        if not chunks:
            break
    raise RuntimeError("did not receive SSH-2.0 banner")


def probe_ssh_endpoint(
    host: str,
    port: int = 22,
    timeout: float = 5.0,
) -> SSHProbeResult:
    """Connect to an SSHv2 server, inspect its KEXINIT algorithms, and disconnect cleanly."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = _read_ssh_banner(sock)
            sock.sendall(b"SSH-2.0-pqaudit_1.5\r\n")
            header = _recv_exact(sock, 5)
            if len(header) < 5:
                raise RuntimeError("SSH server closed connection before KEXINIT")
            pkt_len, pad_len = struct.unpack("!IB", header)
            if pkt_len < 2 or pkt_len > 65536:
                raise RuntimeError(f"unexpected SSH packet length: {pkt_len}")
            remaining = _recv_exact(sock, pkt_len - 1)
            payload_len = pkt_len - 1 - pad_len
            payload = remaining[:payload_len]
            kex, host_keys, ciphers, macs = parse_ssh_kexinit_payload(payload)
    except Exception as exc:
        return SSHProbeResult(host=host, port=port, banner=None, error=str(exc))

    pq_kex = tuple(alg for alg in kex if is_pq_ssh_kex(alg))
    return SSHProbeResult(
        host=host,
        port=port,
        banner=banner,
        kex_algorithms=kex,
        host_key_algorithms=host_keys,
        ciphers=ciphers,
        macs=macs,
        pq_kex_supported=bool(pq_kex),
        pq_kex_algorithms=pq_kex,
    )


def _map_ssh_kex_primitive(alg: str) -> str | None:
    low = alg.lower()
    if low.startswith("ext-info") or low.startswith("kex-strict"):
        return None
    if "mlkem" in low or "sntrup" in low or "kyber" in low:
        return "x25519mlkem768"
    if "sha1" in low or low.endswith("group1-sha1"):
        return "sha-1"
    if "curve25519" in low:
        return "x25519"
    if "curve448" in low:
        return "x448"
    if "ecdh-" in low:
        return "ecdh"
    if "diffie-hellman" in low:
        return "dh"
    return None


def _map_ssh_hostkey_primitive(alg: str) -> str | None:
    low = alg.lower()
    if "ml-dsa" in low or "mldsa" in low:
        return "ml-dsa"
    if "ed25519" in low:
        return "ed25519"
    if "ed448" in low:
        return "ed448"
    if "ecdsa" in low:
        return "ecdsa"
    if "ssh-dss" in low:
        return "dsa"
    if "rsa" in low:
        return "rsa"
    return None


def _map_ssh_cipher_primitive(alg: str) -> str | None:
    low = alg.lower()
    if "3des" in low:
        return "3des"
    if "arcfour" in low or "rc4" in low:
        return "rc4"
    if "chacha20" in low:
        return "chacha20-poly1305"
    if "aes256" in low:
        return "aes-256"
    if "aes192" in low:
        return "aes-192"
    if "aes128" in low:
        return "aes-128"
    return None


def _map_ssh_mac_primitive(alg: str) -> str | None:
    low = alg.lower()
    if "md5" in low:
        return "md5"
    if "sha1" in low:
        return "sha-1"
    if "sha2-512" in low:
        return "sha-512"
    if "sha2-256" in low:
        return "sha-256"
    return None


def discoveries_from_ssh_probe(probe: SSHProbeResult) -> tuple[DiscoveryItem, ...]:
    """Convert an SSHProbeResult into deduplicated, classified DiscoveryItem findings."""
    if probe.error:
        return ()

    loc = f"ssh://{probe.host}:{probe.port}"
    banner_note = f" ({probe.banner})" if probe.banner else ""
    items: list[DiscoveryItem] = []
    seen: set[tuple[str, str]] = set()

    def _add(section: str, primitive: str | None, detail: str) -> None:
        if not primitive or (section, primitive) in seen:
            return
        seen.add((section, primitive))
        items.append(
            make_discovery(
                source="ssh_endpoint",
                location=loc,
                primitive=primitive,
                detail=detail,
                internet_facing=True,
            )
        )

    # KEX algorithms: highlight hybrid PQC if supported, plus any legacy/classical KEX offered
    if probe.pq_kex_supported:
        _add(
            "kex",
            "x25519mlkem768",
            f"SSHv2 server advertises hybrid PQC KEX `{', '.join(probe.pq_kex_algorithms)}`{banner_note}",
        )
    else:
        for alg in probe.kex_algorithms:
            prim = _map_ssh_kex_primitive(alg)
            if prim:
                _add(
                    "kex",
                    prim,
                    f"SSHv2 server KEX `{alg}`{banner_note} (no hybrid ML-KEM KEX advertised; upgrade to OpenSSH 9.9+)",
                )
    # Always flag broken SHA-1 KEX even when hybrid PQC is also enabled
    for alg in probe.kex_algorithms:
        if _map_ssh_kex_primitive(alg) == "sha-1":
            _add("kex", "sha-1", f"SSHv2 server still advertises legacy SHA-1 KEX `{alg}`{banner_note}")

    for alg in probe.host_key_algorithms:
        prim = _map_ssh_hostkey_primitive(alg)
        if prim:
            _add("hostkey", prim, f"SSHv2 server host key algorithm `{alg}`{banner_note}")

    for alg in probe.ciphers:
        prim = _map_ssh_cipher_primitive(alg)
        if prim:
            _add("cipher", prim, f"SSHv2 server cipher `{alg}`{banner_note}")

    for alg in probe.macs:
        prim = _map_ssh_mac_primitive(alg)
        if prim:
            _add("mac", prim, f"SSHv2 server MAC `{alg}`{banner_note}")

    return tuple(items)


def discover_ssh_endpoint(
    target: str,
    timeout: float = 5.0,
) -> tuple[SSHProbeResult, tuple[DiscoveryItem, ...]]:
    """Probe a live SSHv2 target and return (SSHProbeResult, DiscoveryItems)."""
    host, port = parse_ssh_target(target)
    probe = probe_ssh_endpoint(host, port, timeout=timeout)
    return (probe, discoveries_from_ssh_probe(probe))
