"""Opt-in live TLS & STARTTLS endpoint scanner (pure Python stdlib).

Includes a raw TLS 1.3 ClientHello wire prober offering hybrid ML-KEM groups
(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00)
so hybrid PQC readiness and middlebox intolerance can be detected accurately
even when the local host's OpenSSL is older than 3.5.

The raw probe runs first and owns the key exchange verdict. Python's own TLS
library only adds what the raw probe cannot see: the certificate, and whether
this machine trusts it. A certificate this machine does not trust, or a group
the local library has never heard of, therefore never hides the key exchange.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import os
import ssl
import struct
from typing import Any

from .classify import pq_group_primitive
from .filescan import parse_x509_metadata
from .hybridgap import HybridGap, tls_gap
from .inventory import PREFERS_CLASSICAL_NOTE, DiscoveryItem, make_discovery
from .netutil import DeadlineSocket, open_socket as _open_socket
from .quic import exchange_hello, transport_parameters


_HYBRID_PQC_GROUP_MARKERS: tuple[str, ...] = (
    "mlkem",
    "kyber",
    "sntrup",
)

# IANA / IETF TLS NamedGroup codepoints
TLS_NAMED_GROUPS: dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x001D: "X25519",
    0x001E: "X448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
}

# Key exchange verdicts, from the point of view of a client that offers hybrid
# groups first and classical groups as a fallback, which is what browsers send.
PQ_STATUS_NEGOTIATED = "negotiated"
PQ_STATUS_SUPPORTED_NOT_PREFERRED = "supported_not_preferred"
PQ_STATUS_NOT_FOUND = "not_found"
PQ_STATUS_BLOCKED = "blocked"
PQ_STATUS_UNKNOWN = "unknown"

# Everything post-quantum this module can name, most widely deployed first. Used
# to ask a server that picked a classical group whether it supports a hybrid one.
# 0x6399 is left out: a server that only speaks the withdrawn Kyber draft does
# not support ML-KEM.
_PQ_ONLY_GROUPS: tuple[int, ...] = (0x11EC, 0x11EB, 0x11ED, 0x0202, 0x0201, 0x0200)
_DEFAULT_GROUPS: tuple[int, ...] = (0x11EC, 0x11EB, 0x11ED, 0x6399, 0x001D, 0x0017, 0x0018)
_CLASSICAL_GROUPS: tuple[int, ...] = (0x001D, 0x0017, 0x0018)

_TLS13_CIPHER_SUITES: dict[int, tuple[str, int]] = {
    0x1301: ("TLS_AES_128_GCM_SHA256", 128),
    0x1302: ("TLS_AES_256_GCM_SHA384", 256),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", 256),
    0x1304: ("TLS_AES_128_CCM_SHA256", 128),
    0x1305: ("TLS_AES_128_CCM_8_SHA256", 128),
}

_ALERT_PROTOCOL_VERSION = 70

_SCHEME_DEFAULTS: dict[str, tuple[int, str | None]] = {
    "https": (443, None),
    "tls": (443, None),
    "smtps": (465, None),
    "imaps": (993, None),
    "pop3s": (995, None),
    "smtp": (587, "smtp"),
    "imap": (143, "imap"),
    "pop3": (110, "pop3"),
    "postgres": (5432, "postgres"),
    "postgresql": (5432, "postgres"),
    "mysql": (3306, "mysql"),
    "mariadb": (3306, "mysql"),
    "ldap": (389, "ldap"),
    "ldaps": (636, None),
    "h3": (443, "h3"),
    "quic": (443, "h3"),
    "doq": (853, "doq"),
}
# Not an upgrade of a plain connection like the others, but another road for the same handshake.
_QUIC_PROTOCOLS = {"h3": b"h3", "doq": b"doq"}

_STARTTLS_SERVER = {"postgres": "PostgreSQL", "mysql": "MySQL"}

_PORT_STARTTLS: dict[int, str] = {
    25: "smtp",
    587: "smtp",
    143: "imap",
    110: "pop3",
    5432: "postgres",
    3306: "mysql",
    389: "ldap",
}


def is_hybrid_pqc_group(group: str | None) -> bool:
    """Return True if a negotiated TLS group name indicates hybrid or pure PQC key exchange."""
    if not group:
        return False
    low = group.lower()
    return any(marker in low for marker in _HYBRID_PQC_GROUP_MARKERS)


@dataclass(frozen=True)
class TLSProbeResult:
    host: str
    port: int
    protocol: str | None
    cipher_name: str | None
    cipher_bits: int | None
    cert_subject: str | None
    cert_not_after: str | None
    cert_key_algorithm: str | None
    cert_key_bits: int | None
    cert_sig_hash: str | None
    error: str | None = None
    negotiated_group: str | None = None
    cert_days_remaining: int | None = None
    cert_expired: bool = False
    cert_chain_length: int | None = None
    starttls: str | None = None
    hybrid_pqc_supported: bool | None = None
    middlebox_intolerance: bool = False
    server_hint: str | None = None
    pq_status: str | None = None
    pq_group_supported: str | None = None
    cert_trusted: bool | None = None
    cert_trust_error: str | None = None
    server_software: str | None = None

    @property
    def hybrid_gap(self) -> HybridGap | None:
        """The one reason this server gave no hybrid key exchange, or None when it did."""
        if self.error:
            return None
        return tls_gap(
            protocol=self.protocol,
            hybrid=self.mlkem_kex_negotiated,
            blocked=self.middlebox_intolerance or self.pq_status == PQ_STATUS_BLOCKED,
            supported_group=self.pq_group_supported,
            determined=self.pq_status not in (None, PQ_STATUS_UNKNOWN),
            server=self.server_hint,
            software=self.server_software,
        )

    @property
    def pq_kex_negotiated(self) -> bool:
        """True when a client offering both hybrid and classical groups gets a post-quantum one.

        Stricter than ``hybrid_pqc_supported``: a server that can do hybrid but
        picks a classical group anyway leaves today's traffic open to
        harvest-now-decrypt-later, so gates and policies ask this question.
        """
        if self.pq_status is not None:
            return self.pq_status == PQ_STATUS_NEGOTIATED
        return self.hybrid_pqc_supported is True or is_hybrid_pqc_group(self.negotiated_group)

    @property
    def mlkem_kex_negotiated(self) -> bool:
        """True when the negotiated group uses FIPS 203 ML-KEM, not the withdrawn Kyber draft."""
        return self.pq_kex_negotiated and "kyber" not in (self.negotiated_group or "").lower()

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "starttls": self.starttls,
            "protocol": self.protocol,
            "cipher_name": self.cipher_name,
            "cipher_bits": self.cipher_bits,
            "negotiated_group": self.negotiated_group,
            "hybrid_pqc_supported": self.hybrid_pqc_supported,
            "pq_status": self.pq_status,
            "pq_group_supported": self.pq_group_supported,
            "middlebox_intolerance": self.middlebox_intolerance,
            "hybrid_gap": self.hybrid_gap.to_dict() if self.hybrid_gap else None,
            "server_hint": self.server_hint,
            "server_software": self.server_software,
            "cert_subject": self.cert_subject,
            "cert_not_after": self.cert_not_after,
            "cert_days_remaining": self.cert_days_remaining,
            "cert_expired": self.cert_expired,
            "cert_chain_length": self.cert_chain_length,
            "cert_key_algorithm": self.cert_key_algorithm,
            "cert_key_bits": self.cert_key_bits,
            "cert_sig_hash": self.cert_sig_hash,
            "cert_trusted": self.cert_trusted,
            "cert_trust_error": self.cert_trust_error,
            "error": self.error,
        }


def parse_endpoint_target(target: str) -> tuple[str, int, str | None]:
    """Parse host[:port] or scheme://host[:port] into (host, port, starttls_mode)."""
    cleaned = target.strip()
    scheme: str | None = None
    if "://" in cleaned:
        scheme_raw, cleaned = cleaned.split("://", 1)
        scheme = scheme_raw.lower()
    cleaned = cleaned.split("/", 1)[0]

    default_port, starttls = _SCHEME_DEFAULTS.get(scheme or "", (443, None))
    explicit_port = False

    if cleaned.startswith("["):
        host_part, _, rest = cleaned[1:].partition("]")
        if rest.startswith(":") and rest[1:]:
            port = int(rest[1:])
            explicit_port = True
        else:
            port = default_port
    elif ":" in cleaned:
        host_part, port_str = cleaned.rsplit(":", 1)
        port = int(port_str)
        explicit_port = True
    else:
        host_part = cleaned
        port = default_port

    if not host_part:
        raise ValueError("empty host")
    if port < 1 or port > 65535:
        raise ValueError(f"port out of range: {port}")

    if scheme is None and explicit_port and port in _PORT_STARTTLS:
        starttls = _PORT_STARTTLS[port]

    return (host_part, port, starttls)


def parse_host_port(target: str) -> tuple[str, int]:
    """Parse 'host', 'host:port', or 'https://host[:port]/...' into (host, port)."""
    host, port, _ = parse_endpoint_target(target)
    return (host, port)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_tls13_client_hello(
    host: str,
    offer_hybrid_pqc: bool = True,
    *,
    pq_only: bool = False,
    quic: tuple[bytes, bytes] | None = None,
) -> bytes:
    """Build a spec-compliant RFC 8446 TLS 1.3 ClientHello record.

    When offer_hybrid_pqc is True, advertises X25519MLKEM768 (0x11ec),
    SecP256r1MLKEM768 (0x11eb), SecP384r1MLKEM1024 (0x11ed), and
    X25519Kyber768Draft00 (0x6399) with a FIPS 203 modulus-valid 1216-byte
    X25519MLKEM768 key_share alongside an X25519 fallback key_share.

    With pq_only, no classical group is offered at all, so any group the server
    selects proves post-quantum support. A HelloRetryRequest naming one of the
    groups sent without a key_share is proof too.

    With quic, given as (protocol name, transport parameters), the message is made for QUIC:
    TLS 1.3 only, no session id, and no record around it.
    """
    client_random = os.urandom(32)
    session_id = b"" if quic else os.urandom(32)

    suites = [
        0x1302,  # TLS_AES_256_GCM_SHA384
        0x1303,  # TLS_CHACHA20_POLY1305_SHA256
        0x1301,  # TLS_AES_128_GCM_SHA256
        0xC02C,  # TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    ][: 3 if quic else 6]
    cipher_suites = struct.pack(f"!{len(suites)}H", *suites)

    extensions: list[bytes] = []

    # 1. server_name (SNI, 0x0000)
    if host and not _is_ip_literal(host):
        host_bytes = host.encode("idna")
        sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
        sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
        extensions.append(struct.pack("!HH", 0x0000, len(sni_list)) + sni_list)

    # 2. supported_versions (0x002b): TLS 1.3 (0x0304)
    sv_body = b"\x02\x03\x04"
    extensions.append(struct.pack("!HH", 0x002B, len(sv_body)) + sv_body)

    # 3. signature_algorithms (0x000d)
    sig_algs = struct.pack("!8H", 0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501)
    sig_body = struct.pack("!H", len(sig_algs)) + sig_algs
    extensions.append(struct.pack("!HH", 0x000D, len(sig_body)) + sig_body)

    # 4. supported_groups (0x000a)
    if pq_only:
        groups = _PQ_ONLY_GROUPS
    elif offer_hybrid_pqc:
        groups = _DEFAULT_GROUPS
    else:
        groups = _CLASSICAL_GROUPS
    groups_raw = struct.pack(f"!{len(groups)}H", *groups)
    groups_body = struct.pack("!H", len(groups_raw)) + groups_raw
    extensions.append(struct.pack("!HH", 0x000A, len(groups_body)) + groups_body)

    # 5. key_share (0x0033)
    # X25519 basepoint (32 bytes, RFC 7748)
    x25519_pub = b"\x09" + b"\x00" * 31
    shares: list[bytes] = []
    if offer_hybrid_pqc or pq_only:
        # X25519MLKEM768 = ML-KEM-768 ek (1152 zero bytes < q=3329 + 32-byte rho) || X25519 pub (32B)
        mlkem768_ek = (b"\x00" * 1152) + os.urandom(32)
        hybrid_share = mlkem768_ek + x25519_pub
        shares.append(struct.pack("!HH", 0x11EC, len(hybrid_share)) + hybrid_share)
    if not pq_only:
        shares.append(struct.pack("!HH", 0x001D, len(x25519_pub)) + x25519_pub)
    shares_raw = b"".join(shares)
    ks_body = struct.pack("!H", len(shares_raw)) + shares_raw
    extensions.append(struct.pack("!HH", 0x0033, len(ks_body)) + ks_body)

    # 6. psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    extensions.append(struct.pack("!HH2B", 0x002D, 2, 1, 1))

    # 7. for QUIC: the protocol (ALPN, 0x0010) and quic_transport_parameters (0x0039)
    if quic:
        name = bytes([len(quic[0])]) + quic[0]
        extensions.append(struct.pack("!HHH", 0x0010, len(name) + 2, len(name)) + name)
        extensions.append(struct.pack("!HH", 0x0039, len(quic[1])) + quic[1])

    ext_block = b"".join(extensions)
    body = (
        b"\x03\x03"
        + client_random
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", len(cipher_suites))
        + cipher_suites
        + b"\x01\x00"  # compression methods: null
        + struct.pack("!H", len(ext_block))
        + ext_block
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    if quic:
        return handshake
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


@dataclass(frozen=True)
class _HelloReply:
    """What came back after one raw ClientHello."""

    outcome: str  # selected | alert | silent | unreachable | unrecognised
    group: str | None = None
    cipher_id: int | None = None
    tls13: bool = False
    alert: int | None = None
    error: str | None = None


def _parse_hello_reply(data: bytes) -> _HelloReply:
    """Parse the first TLS record a server sends in answer to a ClientHello."""
    if len(data) < 5:
        return _HelloReply("unrecognised")
    content_type = data[0]
    rec_len = struct.unpack("!H", data[3:5])[0]
    payload = data[5 : 5 + rec_len]
    if content_type == 0x15:  # TLS Alert record
        return _HelloReply("alert", alert=payload[1] if len(payload) >= 2 else None)
    if content_type != 0x16:  # Not a Handshake record
        return _HelloReply("unrecognised")
    if len(payload) < 4 or payload[0] != 0x02:  # ServerHello
        return _HelloReply("unrecognised")

    hs_len = int.from_bytes(payload[1:4], "big")
    sh = payload[4 : 4 + hs_len]
    if len(sh) < 38:
        return _HelloReply("unrecognised")

    pos = 2 + 32  # legacy_version + random (a HelloRetryRequest differs only in the random)
    sid_len = sh[pos]
    pos += 1 + sid_len
    if pos + 3 > len(sh):
        return _HelloReply("unrecognised")
    cipher_id = struct.unpack("!H", sh[pos : pos + 2])[0]
    pos += 3  # cipher_suite (2) + compression_method (1)

    group: str | None = None
    tls13 = False
    if pos + 2 <= len(sh):
        ext_total = struct.unpack("!H", sh[pos : pos + 2])[0]
        pos += 2
        ext_end = min(pos + ext_total, len(sh))
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", sh[pos : pos + 4])
            pos += 4
            ext_data = sh[pos : pos + ext_len]
            pos += ext_len
            if ext_type == 0x0033 and len(ext_data) >= 2:  # key_share
                # In both ServerHello and HelloRetryRequest, the first 2 bytes are NamedGroup
                group_id = struct.unpack("!H", ext_data[:2])[0]
                group = TLS_NAMED_GROUPS.get(group_id, f"0x{group_id:04x}")
            elif ext_type == 0x002B and ext_data[:2] == b"\x03\x04":  # supported_versions
                tls13 = True
    # A server older than TLS 1.3 ignores supported_versions and answers with a
    # TLS 1.2 ServerHello carrying no key_share. That is an answer, not silence.
    return _HelloReply("selected", group=group, cipher_id=cipher_id, tls13=tls13 or group is not None)


def parse_tls_server_hello(data: bytes) -> tuple[str | None, bool]:
    """Parse raw TLS record bytes and return (selected_group_name, is_alert).

    Handles both normal TLS 1.3 ServerHello and HelloRetryRequest messages.
    """
    reply = _parse_hello_reply(data)
    return (reply.group, reply.outcome == "alert")


def _read_line(sock: DeadlineSocket) -> str:
    chunks: list[bytes] = []
    while True:
        ch = sock.recv(1)
        if not ch:
            break
        chunks.append(ch)
        if ch == b"\n":
            break
        if len(chunks) > 4096:
            break
    return b"".join(chunks).decode("latin1", errors="replace").strip()


def _negotiate_starttls(sock: DeadlineSocket, mode: str, host: str) -> None:
    """Perform explicit STARTTLS plaintext upgrade on an open TCP socket."""
    if mode == "smtp":
        banner = _read_line(sock)
        if not banner.startswith("220"):
            raise RuntimeError(f"SMTP greeting failed: {banner or 'EOF'}")
        while len(banner) >= 4 and banner[3] == "-":
            banner = _read_line(sock)
        sock.sendall(f"EHLO {host or 'pqaudit.local'}\r\n".encode("ascii", errors="ignore"))
        resp = _read_line(sock)
        if not resp.startswith("250"):
            raise RuntimeError(f"SMTP EHLO failed: {resp or 'EOF'}")
        while len(resp) >= 4 and resp[3] == "-":
            resp = _read_line(sock)
        sock.sendall(b"STARTTLS\r\n")
        st = _read_line(sock)
        if not st.startswith("220"):
            raise RuntimeError(f"SMTP STARTTLS rejected: {st or 'EOF'}")
    elif mode == "imap":
        greeting = _read_line(sock)
        if not greeting.startswith("*"):
            raise RuntimeError(f"IMAP greeting failed: {greeting or 'EOF'}")
        sock.sendall(b"a001 STARTTLS\r\n")
        for _ in range(10):
            line = _read_line(sock)
            if line.startswith("a001 "):
                if "OK" not in line.upper():
                    raise RuntimeError(f"IMAP STARTTLS rejected: {line}")
                return
            if not line:
                break
        raise RuntimeError("IMAP STARTTLS timed out or closed")
    elif mode == "pop3":
        greeting = _read_line(sock)
        if not greeting.startswith("+OK"):
            raise RuntimeError(f"POP3 greeting failed: {greeting or 'EOF'}")
        sock.sendall(b"STLS\r\n")
        resp = _read_line(sock)
        if not resp.startswith("+OK"):
            raise RuntimeError(f"POP3 STLS rejected: {resp or 'EOF'}")
    elif mode == "postgres":
        sock.sendall(struct.pack("!II", 8, 80877103))  # SSLRequest
        answer = sock.recv(1)
        if answer != b"S":
            why = "TLS is turned off on this PostgreSQL server" if answer == b"N" else "no answer to SSLRequest"
            raise RuntimeError(why)
    elif mode == "mysql":
        _negotiate_mysql(sock)
    elif mode == "ldap":
        # An extended request for StartTLS, 1.3.6.1.4.1.1466.20037. A resultCode of 0 agrees.
        sock.sendall(b"\x30\x1d\x02\x01\x01\x77\x18\x80\x16" + b"1.3.6.1.4.1.1466.20037")
        if b"\x0a\x01\x00" not in sock.recv(1024)[:24]:
            raise RuntimeError("LDAP StartTLS rejected")


_MYSQL_SSL = 0x0800


def _negotiate_mysql(sock: DeadlineSocket) -> None:
    """Read MySQL's greeting and ask for TLS, as a client does before it logs in."""
    header = _recv_exactly(sock, 4)
    greeting = _recv_exactly(sock, int.from_bytes(header[:3], "little"))
    if greeting[:1] == b"\xff":
        raise RuntimeError(f"MySQL refused the connection: {greeting[9:120].decode('utf-8', 'replace')}")
    # Protocol 10: version, NUL, thread id (4), first part of the salt (8), filler (1), flags (2).
    flags_at = greeting.find(b"\0") + 14
    if greeting[:1] != b"\x0a" or len(greeting) < flags_at + 2:
        raise RuntimeError("no MySQL greeting")
    if not int.from_bytes(greeting[flags_at : flags_at + 2], "little") & _MYSQL_SSL:
        raise RuntimeError("TLS is turned off on this MySQL server")
    wanted = _MYSQL_SSL | 0x0001 | 0x0200 | 0x8000  # long password, protocol 4.1, secure connection
    body = struct.pack("<IIB23x", wanted, 1 << 24, 45)
    sock.sendall(len(body).to_bytes(3, "little") + b"\x01" + body)


def _recv_exactly(sock: DeadlineSocket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(min(4096, size - len(data)))
        if not chunk:
            raise RuntimeError("the server closed the connection before TLS started")
        data += chunk
    return data


def _recv_tls_record(sock: DeadlineSocket) -> bytes:
    header = b""
    while len(header) < 5:
        chunk = sock.recv(5 - len(header))
        if not chunk:
            return header
        header += chunk
    rec_len = struct.unpack("!H", header[3:5])[0]
    body = b""
    while len(body) < rec_len:
        chunk = sock.recv(min(4096, rec_len - len(body)))
        if not chunk:
            break
        body += chunk
    return header + body


def _send_client_hello(
    host: str,
    port: int,
    timeout: float,
    starttls: str | None,
    hello: bytes,
    addresses: tuple[str, ...] | None = None,
) -> _HelloReply:
    """Send one ClientHello on a fresh connection and describe the reply.

    ``silent`` is reserved for a ClientHello that was delivered and never
    answered. Failing to connect, or failing before TLS starts, is ``unreachable``.
    """
    try:
        sock = _open_socket(host, port, timeout, addresses)
    except Exception as exc:
        return _HelloReply("unreachable", error=str(exc) or type(exc).__name__)
    with sock:
        conn = DeadlineSocket(sock, timeout)
        try:
            if starttls:
                _negotiate_starttls(conn, starttls, host)
        except Exception as exc:
            return _HelloReply("unreachable", error=str(exc) or type(exc).__name__)
        try:
            conn.sendall(hello)
            raw = _recv_tls_record(conn)
        except OSError as exc:  # includes timeouts, resets and broken pipes
            return _HelloReply("silent", error=str(exc) or type(exc).__name__)
    if not raw:
        return _HelloReply("silent", error="connection closed without a reply")
    return _parse_hello_reply(raw)


def _send_quic_hello(
    host: str, port: int, timeout: float, protocol: bytes, addresses: tuple[str, ...] | None, **offer: bool
) -> _HelloReply:
    """Send one ClientHello over QUIC and describe the reply, in the same terms as over TCP."""
    source = os.urandom(8)
    hello = build_tls13_client_hello(host, quic=(protocol, transport_parameters(source)), **offer)
    answer = exchange_hello(host, port, timeout, hello, source, addresses)
    if answer.message:
        return _parse_hello_reply(b"\x16\x03\x03" + struct.pack("!H", len(answer.message)) + answer.message)
    if answer.alert is not None:
        return _HelloReply("alert", alert=answer.alert)
    return _HelloReply("silent" if answer.silent else "unreachable", error=answer.error)


@dataclass(frozen=True)
class KeyExchangeProbe:
    """Key exchange verdict for one endpoint, taken from raw handshakes only.

    negotiated_group is what a client offering hybrid and classical groups gets.
    supported_group is the post-quantum group the server accepted when it was
    offered nothing else, and is set only when that differs.
    """

    status: str
    negotiated_group: str | None = None
    supported_group: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    middlebox_drop: bool = False
    reachable: bool = True
    error: str | None = None


def probe_key_exchange(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    starttls: str | None = None,
    *,
    addresses: tuple[str, ...] | None = None,
) -> KeyExchangeProbe:
    """Find out which key exchange a TLS 1.3 server picks, and what else it supports.

    One handshake is enough when the server picks a post-quantum group. When it
    picks a classical one, a second handshake offers only post-quantum groups, to
    tell "does not support it" from "supports it but prefers the old group". Those
    need different fixes. No handshake is ever completed and no data is sent.
    """

    def send(**offer: bool) -> _HelloReply:
        if starttls in _QUIC_PROTOCOLS:
            return _send_quic_hello(host, port, timeout, _QUIC_PROTOCOLS[starttls], addresses, **offer)
        return _send_client_hello(
            host, port, timeout, starttls, build_tls13_client_hello(host, **offer), addresses
        )

    def verdict(status: str, reply: _HelloReply | None = None, **extra: Any) -> KeyExchangeProbe:
        name: str | None = None
        bits: int | None = None
        if reply is not None and reply.cipher_id is not None and reply.tls13:
            name, bits = _TLS13_CIPHER_SUITES.get(
                reply.cipher_id, (f"TLS_UNKNOWN_0x{reply.cipher_id:04X}", None)
            )
        return KeyExchangeProbe(
            status=status,
            negotiated_group=reply.group if reply is not None else None,
            cipher_name=name,
            cipher_bits=bits,
            **extra,
        )

    try:
        first = send()
    except UnicodeError as exc:  # not a name that can be put in SNI
        return verdict(PQ_STATUS_UNKNOWN, reachable=False, error=f"invalid host name: {exc}")

    if first.outcome == "unreachable":
        return verdict(PQ_STATUS_UNKNOWN, reachable=False, error=first.error)

    if first.outcome == "selected":
        if is_hybrid_pqc_group(first.group):
            return verdict(PQ_STATUS_NEGOTIATED, first)
        if not first.tls13:
            return verdict(PQ_STATUS_NOT_FOUND)  # TLS 1.2 or older: no hybrid groups exist there
        second = send(pq_only=True)
        if second.outcome == "selected" and is_hybrid_pqc_group(second.group):
            return verdict(PQ_STATUS_SUPPORTED_NOT_PREFERRED, first, supported_group=second.group)
        if second.outcome == "unreachable":
            return verdict(PQ_STATUS_UNKNOWN, first)
        # The same server just answered a ClientHello of the same size, so an alert
        # or a closed connection here is a refusal, not a dropped packet.
        return verdict(PQ_STATUS_NOT_FOUND, first)

    if first.outcome == "alert":
        if first.alert == _ALERT_PROTOCOL_VERSION:
            return verdict(PQ_STATUS_NOT_FOUND)
        # Refused, although classical groups were on offer. Some servers accept only
        # a group the first offer does not include, such as pure ML-KEM-1024.
        second = send(pq_only=True)
        if second.outcome == "selected" and is_hybrid_pqc_group(second.group):
            return verdict(PQ_STATUS_NEGOTIATED, second)
        if second.outcome == "alert":
            return verdict(PQ_STATUS_NOT_FOUND)
        return verdict(PQ_STATUS_UNKNOWN)

    if first.outcome == "silent":
        # Only a small classical ClientHello that does get through can show that the
        # large one was the problem. Ask for the large one twice, so that one lost
        # connection is not reported as a broken firewall.
        control = send(offer_hybrid_pqc=False)
        if control.outcome == "selected" and control.tls13:
            again = send()
            if again.outcome == "silent":
                return verdict(PQ_STATUS_BLOCKED, control, middlebox_drop=True)
            if again.outcome == "selected" and is_hybrid_pqc_group(again.group):
                return verdict(PQ_STATUS_NEGOTIATED, again)
            return verdict(PQ_STATUS_UNKNOWN, control)
        if control.outcome == "selected":
            return verdict(PQ_STATUS_NOT_FOUND)
        return verdict(PQ_STATUS_UNKNOWN, error=first.error)

    return verdict(PQ_STATUS_UNKNOWN, error="the server's reply was not a TLS handshake")


def probe_tls13_hybrid_group(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    starttls: str | None = None,
) -> tuple[str | None, bool]:
    """Send a raw TLS 1.3 hybrid ML-KEM ClientHello and return (selected_group, middlebox_drop).

    Works independently of the local system's OpenSSL version. middlebox_drop is
    True only when the hybrid ClientHello went unanswered twice while a small
    classical one was answered; a TLS alert is a refusal and does not set it.
    ``probe_key_exchange`` returns the fuller verdict.
    """
    result = probe_key_exchange(host, port, timeout=timeout, starttls=starttls)
    if result.middlebox_drop:
        return (None, True)
    return (result.negotiated_group, False)


def _detect_server(tls_sock: ssl.SSLSocket, host: str) -> tuple[str | None, str | None]:
    """Ask an HTTPS server what it is, with one HEAD request.

    Returns the CDN or web server for tailored advice, and its own `Server` header, which
    may name versions.
    """
    try:
        tls_sock.settimeout(2.0)
        req = (
            f"HEAD / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: pqaudit\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        tls_sock.sendall(req)
        data = tls_sock.recv(2048).decode("latin1", errors="replace")
    except Exception:
        return None, None
    if not data.startswith("HTTP/"):
        return None, None
    headers: dict[str, str] = {}
    for line in data.splitlines()[1:]:
        if not line.strip():
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    # The server chose this text and it ends up on a terminal.
    server = "".join(c for c in headers.get("server", "") if c.isprintable())[:200]
    return _name_server(headers, server), server or None


def _name_server(headers: dict[str, str], server: str) -> str | None:
    low = server.lower()
    if "cf-ray" in headers or "cloudflare" in low:
        return "Cloudflare"
    if "x-amz-cf-id" in headers or "cloudfront" in low:
        return "AWS CloudFront"
    if "x-served-by" in headers and "fastly" in headers.get("via", "").lower():
        return "Fastly"
    if "caddy" in low:
        return "Caddy"
    if "nginx" in low:
        return "Nginx"
    if "apache" in low:
        return "Apache"
    if "envoy" in low:
        return "Envoy"
    return server or None


def parse_cipher_primitives(
    cipher_name: str,
    protocol: str | None = None,
    negotiated_group: str | None = None,
    supported_group: str | None = None,
) -> list[tuple[str, str]]:
    """Extract (primitive, explanation) pairs from an OpenSSL/IANA cipher suite name.

    supported_group names a post-quantum group the server accepts but did not pick.
    """
    upper = cipher_name.upper()
    findings: list[tuple[str, str]] = []

    # Key exchange & authentication
    if upper.startswith("TLS_"):
        if is_hybrid_pqc_group(negotiated_group):
            kind = "PQC" if str(negotiated_group).upper().startswith("MLKEM") else "hybrid PQC"
            findings.append((
                pq_group_primitive(negotiated_group),
                f"{protocol or 'TLSv1.3'} negotiated {kind} key share `{negotiated_group}` "
                f"with cipher {cipher_name}",
            ))
        else:
            group_note = f" (group: {negotiated_group})" if negotiated_group else ""
            advice = (
                f"{PREFERS_CLASSICAL_NOTE} `{supported_group}`; list the hybrid group first"
                if supported_group
                else "enable hybrid X25519MLKEM768 key share"
            )
            findings.append((
                "ecdh",
                f"{protocol or 'TLSv1.3'} negotiated classical key exchange{group_note} "
                f"with cipher {cipher_name} ({advice})",
            ))
    else:
        if "ECDHE" in upper:
            findings.append(("ecdh", f"TLS key exchange in {cipher_name}"))
        elif "DHE" in upper or "EDH" in upper:
            findings.append(("dh", f"TLS finite-field Diffie-Hellman key exchange in {cipher_name}"))
        elif "RSA" in upper:
            findings.append(("rsa", f"Static RSA key exchange in {cipher_name}"))

        if "-ECDSA-" in upper:
            findings.append(("ecdsa", f"TLS server authentication in {cipher_name}"))
        elif "-RSA-" in upper:
            findings.append(("rsa", f"TLS server authentication in {cipher_name}"))

    # Symmetric cipher
    if "CHACHA20" in upper:
        findings.append(("chacha20-poly1305", f"TLS bulk cipher in {cipher_name}"))
    elif "AES_256" in upper or "AES256" in upper:
        findings.append(("aes-256", f"TLS bulk cipher in {cipher_name}"))
    elif "AES_128" in upper or "AES128" in upper:
        findings.append(("aes-128", f"TLS bulk cipher in {cipher_name}"))
    elif "3DES" in upper or "DES-CBC3" in upper or "DES_EDE3" in upper:
        findings.append(("3des", f"Legacy 3DES bulk cipher in {cipher_name}"))
    elif "RC4" in upper:
        findings.append(("rc4", f"Broken RC4 bulk cipher in {cipher_name}"))

    # Hash / PRF
    if upper.endswith("SHA384"):
        findings.append(("sha-384", f"TLS PRF/MAC digest in {cipher_name}"))
    elif upper.endswith("SHA256"):
        findings.append(("sha-256", f"TLS PRF/MAC digest in {cipher_name}"))
    elif upper.endswith("SHA") or upper.endswith("SHA1"):
        findings.append(("hmac-sha-1", f"Legacy SHA-1 MAC in {cipher_name}"))

    return findings


def _format_subject(cert_dict: dict[str, Any] | None) -> str | None:
    if not cert_dict:
        return None
    parts: list[str] = []
    for rdn in cert_dict.get("subject", ()):
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else None


def _extract_negotiated_group(tls_sock: ssl.SSLSocket) -> str | None:
    """Best-effort extraction of negotiated TLS key-exchange group when exposed by Python/OpenSSL."""
    for attr in ("group", "shared_group"):
        getter = getattr(tls_sock, attr, None)
        if callable(getter):
            try:
                value = getter()
                if value:
                    return str(value)
            except Exception:
                pass
    return None


def _create_ssl_context() -> ssl.SSLContext:
    """Create a verifying SSLContext, falling back to standard OS CA bundles on macOS/Linux."""
    ctx = ssl.create_default_context()
    try:
        ca_count = ctx.cert_store_stats().get("x509_ca", 0)
    except Exception:
        ca_count = 1
    if ca_count == 0:
        for ca_path in (
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ):
            if os.path.isfile(ca_path):
                try:
                    ctx.load_verify_locations(cafile=ca_path)
                    break
                except Exception:
                    continue
    return ctx


@dataclass(frozen=True)
class _LibraryHandshake:
    """What Python's TLS library saw on one completed handshake."""

    protocol: str | None
    cipher_name: str | None
    cipher_bits: int | None
    group: str | None
    cert: dict[str, Any]
    der_cert: bytes | None
    chain_length: int | None
    server_hint: str | None
    server_software: str | None


def _library_handshake(
    host: str,
    port: int,
    timeout: float,
    starttls: str | None,
    context: ssl.SSLContext,
    addresses: tuple[str, ...] | None,
    *,
    verified: bool,
) -> _LibraryHandshake:
    with _open_socket(host, port, timeout, addresses) as sock:
        if starttls:
            _negotiate_starttls(DeadlineSocket(sock, timeout), starttls, host)
        sock.settimeout(timeout)
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            cipher = tls_sock.cipher()
            chain_fn = getattr(tls_sock, "get_verified_chain", None)
            asks_http = verified and starttls is None and port in (443, 8443)
            hint, software = _detect_server(tls_sock, host) if asks_http else (None, None)
            return _LibraryHandshake(
                protocol=tls_sock.version(),
                cipher_name=cipher[0] if cipher else None,
                cipher_bits=cipher[2] if cipher else None,
                group=_extract_negotiated_group(tls_sock),
                cert=tls_sock.getpeercert() or {},
                der_cert=tls_sock.getpeercert(binary_form=True),
                chain_length=len(chain_fn()) if verified and callable(chain_fn) else None,
                server_hint=hint,
                server_software=software,
            )


def _certificate_reading_context() -> ssl.SSLContext:
    """Context for reading a certificate that has already failed verification.

    Used only after a verifying handshake was refused, to describe the certificate
    that was refused. Nothing is sent over the resulting connection.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _trust_error_text(exc: ssl.SSLCertVerificationError) -> str:
    message = getattr(exc, "verify_message", "") or str(exc)
    return message.strip().rstrip(".")


def _failed_probe(host: str, port: int, starttls: str | None, error: str) -> TLSProbeResult:
    return TLSProbeResult(
        host=host,
        port=port,
        starttls=starttls,
        protocol=None,
        cipher_name=None,
        cipher_bits=None,
        cert_subject=None,
        cert_not_after=None,
        cert_key_algorithm=None,
        cert_key_bits=None,
        cert_sig_hash=None,
        pq_status=PQ_STATUS_UNKNOWN,
        error=error,
    )


def probe_tls_endpoint(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    starttls: str | None = None,
    *,
    addresses: tuple[str, ...] | None = None,
) -> TLSProbeResult:
    """Connect to a live TLS or STARTTLS endpoint and inspect protocol, hybrid ML-KEM, and cert.

    ``error`` is set only when nothing could be learned about the key exchange. An
    untrusted certificate is reported in ``cert_trusted`` and ``cert_trust_error``.
    With addresses, connections go to those IPs while host is still used for SNI
    and certificate checks.
    """
    kex = probe_key_exchange(host, port, timeout=timeout, starttls=starttls, addresses=addresses)
    if not kex.reachable:
        return _failed_probe(host, port, starttls, kex.error or "could not connect")

    seen: _LibraryHandshake | None = None
    trusted: bool | None = None
    trust_error: str | None = None
    library_error: str | None = None
    try:
        # Python's TLS library speaks no QUIC, so nothing is learned about the certificate there.
        if starttls not in _QUIC_PROTOCOLS:
            seen = _library_handshake(
                host, port, timeout, starttls, _create_ssl_context(), addresses, verified=True
            )
            trusted = True
    except ssl.SSLCertVerificationError as exc:
        trusted = False
        trust_error = _trust_error_text(exc)
        try:
            seen = _library_handshake(
                host,
                port,
                timeout,
                starttls,
                _certificate_reading_context(),
                addresses,
                verified=False,
            )
        except Exception as retry_exc:
            library_error = str(retry_exc) or type(retry_exc).__name__
    except Exception as exc:
        library_error = str(exc) or type(exc).__name__

    if seen is None and kex.negotiated_group is None:
        return _failed_probe(host, port, starttls, library_error or kex.error or "no TLS handshake")

    status = kex.status
    negotiated_group = kex.negotiated_group
    supported_group = kex.supported_group
    if seen is not None:
        protocol, cipher_name, cipher_bits = seen.protocol, seen.cipher_name, seen.cipher_bits
        if negotiated_group is not None and "1.3" not in (protocol or ""):
            # This machine's library cannot do what the server just did on the wire.
            protocol, cipher_name, cipher_bits = "TLSv1.3", kex.cipher_name, kex.cipher_bits
        elif is_hybrid_pqc_group(seen.group):
            # A completed hybrid handshake outranks anything inferred from half of one.
            status, negotiated_group, supported_group = PQ_STATUS_NEGOTIATED, seen.group, None
        elif negotiated_group is None:
            negotiated_group = seen.group
            if status == PQ_STATUS_UNKNOWN and "1.3" not in (protocol or ""):
                status = PQ_STATUS_NOT_FOUND
    else:
        protocol, cipher_name, cipher_bits = "TLSv1.3", kex.cipher_name, kex.cipher_bits

    hybrid_supported: bool | None = None
    if status in (PQ_STATUS_NEGOTIATED, PQ_STATUS_SUPPORTED_NOT_PREFERRED):
        hybrid_supported = True
    elif status in (PQ_STATUS_NOT_FOUND, PQ_STATUS_BLOCKED):
        hybrid_supported = False

    cert_dict = seen.cert if seen is not None else {}
    der_cert = seen.der_cert if seen is not None else None
    info = parse_x509_metadata(der_cert) if der_cert else None
    not_after_text = cert_dict.get("notAfter")
    not_after_dt: datetime | None = None
    if info and info.not_after is not None:
        not_after_dt = info.not_after
    elif not_after_text:
        try:
            ts = ssl.cert_time_to_seconds(not_after_text)
            not_after_dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        except Exception:
            pass
    days_remaining: int | None = None
    expired = False
    if not_after_dt is not None:
        now = datetime.now(timezone.utc)
        days_remaining = (not_after_dt - now).days
        expired = not_after_dt < now
        if not_after_text is None:
            # The library withholds the decoded certificate when it did not verify it.
            not_after_text = not_after_dt.strftime("%b %d %H:%M:%S %Y GMT")

    return TLSProbeResult(
        host=host,
        port=port,
        starttls=starttls,
        protocol=protocol,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        negotiated_group=negotiated_group,
        hybrid_pqc_supported=hybrid_supported,
        middlebox_intolerance=kex.middlebox_drop and status == PQ_STATUS_BLOCKED,
        server_hint=(seen.server_hint if seen is not None else None) or _STARTTLS_SERVER.get(starttls or ""),
        server_software=seen.server_software if seen is not None else None,
        pq_status=status,
        pq_group_supported=supported_group,
        cert_subject=_format_subject(cert_dict) or (info.subject if info else None),
        cert_not_after=not_after_text,
        cert_days_remaining=days_remaining,
        cert_expired=expired,
        cert_chain_length=seen.chain_length if seen is not None else None,
        cert_key_algorithm=info.pubkey_primitive if info else None,
        cert_key_bits=info.key_bits if info else None,
        cert_sig_hash=info.sig_hash if info else None,
        cert_trusted=trusted,
        cert_trust_error=trust_error,
    )


def describe_tls_probe(probe: TLSProbeResult) -> str:
    """One-line summary of a successful probe, shared by every text output."""
    parts = [f"{probe.protocol or 'unknown'} / {probe.cipher_name or 'unknown'}"]
    if probe.negotiated_group:
        parts.append(f"group: {probe.negotiated_group}")
    if probe.pq_status == PQ_STATUS_SUPPORTED_NOT_PREFERRED:
        parts.append(f"supports {probe.pq_group_supported} but prefers the classical group")
    elif probe.pq_status == PQ_STATUS_NOT_FOUND:
        parts.append("no hybrid support found")
    elif probe.pq_status == PQ_STATUS_UNKNOWN:
        parts.append("hybrid support not determined")
    if probe.cert_key_algorithm:
        parts.append(f"cert: {probe.cert_key_algorithm}")
    elif probe.cert_trusted is None:
        parts.append("cert: not read")
    if probe.cert_trusted is False:
        parts.append(f"cert not trusted: {probe.cert_trust_error or 'verification failed'}")
    if probe.server_hint:
        parts.append(f"server: {probe.server_hint}")
    if probe.middlebox_intolerance:
        parts.append("WARNING: hybrid ML-KEM ClientHello dropped by a middlebox")
    return " | ".join(parts)


def discoveries_from_tls_probe(probe: TLSProbeResult) -> tuple[DiscoveryItem, ...]:
    """Convert a TLSProbeResult into classified DiscoveryItem findings."""
    if probe.error:
        return ()

    prefix = f"{probe.starttls}://" if probe.starttls else ""
    loc = f"{prefix}{probe.host}:{probe.port}"
    items: list[DiscoveryItem] = []

    if probe.protocol and probe.protocol.upper() in ("SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"):
        items.append(
            make_discovery(
                source="tls_endpoint",
                location=loc,
                primitive="sha-1",
                detail=f"Deprecated TLS protocol `{probe.protocol}` negotiated; upgrade to TLSv1.3",
                internet_facing=True,
            )
        )

    if probe.cipher_name:
        hint_note = f" [server: {probe.server_hint}]" if probe.server_hint else ""
        drop_note = (
            " [WARNING: large hybrid ML-KEM ClientHello was dropped or reset by firewall/middlebox]"
            if probe.middlebox_intolerance
            else ""
        )
        for idx, (primitive, detail) in enumerate(
            parse_cipher_primitives(
                probe.cipher_name,
                probe.protocol,
                probe.negotiated_group,
                probe.pq_group_supported,
            )
        ):
            extra = (hint_note + drop_note) if idx == 0 else ""
            items.append(
                make_discovery(
                    source="tls_endpoint",
                    location=loc,
                    primitive=primitive,
                    detail=detail + extra,
                    internet_facing=True,
                )
            )

    if probe.cert_key_algorithm:
        bits_note = f"-{probe.cert_key_bits}" if probe.cert_key_bits else ""
        if probe.cert_expired:
            expiry_note = f"; EXPIRED ({probe.cert_not_after})"
        elif probe.cert_days_remaining is not None and probe.cert_days_remaining <= 30:
            expiry_note = f"; EXPIRING SOON ({probe.cert_days_remaining}d remaining, {probe.cert_not_after})"
        elif probe.cert_not_after:
            expiry_note = f", expires {probe.cert_not_after}"
        else:
            expiry_note = ""
        if probe.cert_trusted is False:
            expiry_note += f"; not trusted by this machine: {probe.cert_trust_error or 'verification failed'}"
        items.append(
            make_discovery(
                source="tls_endpoint",
                location=loc,
                primitive=probe.cert_key_algorithm,
                detail=(
                    f"TLS leaf certificate public key "
                    f"({probe.cert_key_algorithm.upper()}{bits_note}{expiry_note})"
                ),
                internet_facing=True,
            )
        )

    if probe.cert_sig_hash in ("md5", "sha-1"):
        items.append(
            make_discovery(
                source="tls_endpoint",
                location=loc,
                primitive=probe.cert_sig_hash,
                detail=f"TLS leaf certificate signed with {probe.cert_sig_hash.upper()}",
                internet_facing=True,
            )
        )

    return tuple(items)


def discover_tls_endpoint(
    target: str,
    timeout: float = 5.0,
    *,
    addresses: tuple[str, ...] | None = None,
) -> tuple[TLSProbeResult, tuple[DiscoveryItem, ...]]:
    """Probe a target host[:port] or scheme://host[:port] and return (TLSProbeResult, DiscoveryItems)."""
    host, port, starttls = parse_endpoint_target(target)
    probe = probe_tls_endpoint(host, port, timeout=timeout, starttls=starttls, addresses=addresses)
    return (probe, discoveries_from_tls_probe(probe))
