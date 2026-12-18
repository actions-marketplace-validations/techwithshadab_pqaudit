"""Opt-in live TLS & STARTTLS endpoint scanner (pure Python stdlib).

Includes a raw TLS 1.3 ClientHello wire prober offering hybrid ML-KEM groups
(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00)
so hybrid PQC readiness and middlebox intolerance can be detected accurately
even when the local host's OpenSSL is older than 3.5.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import os
import socket
import ssl
import struct
from typing import Any

from .filescan import parse_x509_metadata
from .inventory import DiscoveryItem, make_discovery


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

# RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random
_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

_SCHEME_DEFAULTS: dict[str, tuple[int, str | None]] = {
    "https": (443, None),
    "tls": (443, None),
    "smtps": (465, None),
    "imaps": (993, None),
    "pop3s": (995, None),
    "smtp": (587, "smtp"),
    "imap": (143, "imap"),
    "pop3": (110, "pop3"),
}

_PORT_STARTTLS: dict[int, str] = {
    25: "smtp",
    587: "smtp",
    143: "imap",
    110: "pop3",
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
            "middlebox_intolerance": self.middlebox_intolerance,
            "server_hint": self.server_hint,
            "cert_subject": self.cert_subject,
            "cert_not_after": self.cert_not_after,
            "cert_days_remaining": self.cert_days_remaining,
            "cert_expired": self.cert_expired,
            "cert_chain_length": self.cert_chain_length,
            "cert_key_algorithm": self.cert_key_algorithm,
            "cert_key_bits": self.cert_key_bits,
            "cert_sig_hash": self.cert_sig_hash,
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
) -> bytes:
    """Build a spec-compliant RFC 8446 TLS 1.3 ClientHello record.

    When offer_hybrid_pqc is True, advertises X25519MLKEM768 (0x11ec),
    SecP256r1MLKEM768 (0x11eb), SecP384r1MLKEM1024 (0x11ed), and
    X25519Kyber768Draft00 (0x6399) with a FIPS 203 modulus-valid 1216-byte
    X25519MLKEM768 key_share alongside an X25519 fallback key_share.
    """
    client_random = os.urandom(32)
    session_id = os.urandom(32)

    cipher_suites = struct.pack(
        "!6H",
        0x1302,  # TLS_AES_256_GCM_SHA384
        0x1303,  # TLS_CHACHA20_POLY1305_SHA256
        0x1301,  # TLS_AES_128_GCM_SHA256
        0xC02C,  # TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    )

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
    if offer_hybrid_pqc:
        groups = (0x11EC, 0x11EB, 0x11ED, 0x6399, 0x001D, 0x0017, 0x0018)
    else:
        groups = (0x001D, 0x0017, 0x0018)
    groups_raw = struct.pack(f"!{len(groups)}H", *groups)
    groups_body = struct.pack("!H", len(groups_raw)) + groups_raw
    extensions.append(struct.pack("!HH", 0x000A, len(groups_body)) + groups_body)

    # 5. key_share (0x0033)
    # X25519 basepoint (32 bytes, RFC 7748)
    x25519_pub = b"\x09" + b"\x00" * 31
    shares: list[bytes] = []
    if offer_hybrid_pqc:
        # X25519MLKEM768 = ML-KEM-768 ek (1152 zero bytes < q=3329 + 32-byte rho) || X25519 pub (32B)
        mlkem768_ek = (b"\x00" * 1152) + os.urandom(32)
        hybrid_share = mlkem768_ek + x25519_pub
        shares.append(struct.pack("!HH", 0x11EC, len(hybrid_share)) + hybrid_share)
    shares.append(struct.pack("!HH", 0x001D, len(x25519_pub)) + x25519_pub)
    shares_raw = b"".join(shares)
    ks_body = struct.pack("!H", len(shares_raw)) + shares_raw
    extensions.append(struct.pack("!HH", 0x0033, len(ks_body)) + ks_body)

    # 6. psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    extensions.append(struct.pack("!HH2B", 0x002D, 2, 1, 1))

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
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def parse_tls_server_hello(data: bytes) -> tuple[str | None, bool]:
    """Parse raw TLS record bytes and return (selected_group_name, is_alert).

    Handles both normal TLS 1.3 ServerHello and HelloRetryRequest messages.
    """
    if len(data) < 5:
        return (None, False)
    content_type = data[0]
    if content_type == 0x15:  # TLS Alert record
        return (None, True)
    if content_type != 0x16:  # Not a Handshake record
        return (None, False)

    rec_len = struct.unpack("!H", data[3:5])[0]
    payload = data[5 : 5 + rec_len]
    if len(payload) < 4 or payload[0] != 0x02:  # ServerHello
        return (None, False)

    hs_len = int.from_bytes(payload[1:4], "big")
    sh = payload[4 : 4 + hs_len]
    if len(sh) < 38:
        return (None, False)

    pos = 2  # legacy_version
    server_random = sh[pos : pos + 32]
    is_hrr = server_random == _HRR_RANDOM
    pos += 32

    if pos >= len(sh):
        return (None, False)
    sid_len = sh[pos]
    pos += 1 + sid_len
    pos += 3  # cipher_suite (2) + compression_method (1)

    if pos + 2 > len(sh):
        return (None, False)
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
            group_name = TLS_NAMED_GROUPS.get(group_id, f"0x{group_id:04x}")
            _ = is_hrr
            return (group_name, False)

    return (None, False)


def _read_line(sock: socket.socket) -> str:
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


def _negotiate_starttls(sock: socket.socket, mode: str, host: str) -> None:
    """Perform explicit STARTTLS plaintext upgrade on an open TCP socket."""
    if mode == "smtp":
        banner = _read_line(sock)
        if not banner.startswith("220"):
            raise RuntimeError(f"SMTP greeting failed: {banner or 'EOF'}")
        while len(banner) >= 4 and banner[3] == "-":
            banner = _read_line(sock)
        sock.sendall(f"EHLO {host or 'pqcheck.local'}\r\n".encode("ascii", errors="ignore"))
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


def _recv_tls_record(sock: socket.socket) -> bytes:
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


def probe_tls13_hybrid_group(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    starttls: str | None = None,
) -> tuple[str | None, bool]:
    """Send a raw TLS 1.3 hybrid ML-KEM ClientHello and return (selected_group, middlebox_drop).

    Works independently of the local system's OpenSSL version.
    """
    hello = build_tls13_client_hello(host, offer_hybrid_pqc=True)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if starttls:
                _negotiate_starttls(sock, starttls, host)
            sock.sendall(hello)
            raw = _recv_tls_record(sock)
            if not raw:
                return (None, True)
            group, is_alert = parse_tls_server_hello(raw)
            return (group, is_alert)
    except (socket.timeout, TimeoutError, ConnectionResetError, BrokenPipeError):
        return (None, True)
    except Exception:
        return (None, False)


def _detect_server_hint(tls_sock: ssl.SSLSocket, host: str) -> str | None:
    """Best-effort HTTP HEAD probe on HTTPS sockets to identify CDN/web server for tailored advice."""
    try:
        tls_sock.settimeout(2.0)
        req = (
            f"HEAD / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: pqcheck\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        tls_sock.sendall(req)
        data = tls_sock.recv(2048).decode("latin1", errors="replace")
    except Exception:
        return None
    if not data.startswith("HTTP/"):
        return None
    headers: dict[str, str] = {}
    for line in data.splitlines()[1:]:
        if not line.strip():
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    server = headers.get("server", "")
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
) -> list[tuple[str, str]]:
    """Extract (primitive, explanation) pairs from an OpenSSL/IANA cipher suite name."""
    upper = cipher_name.upper()
    findings: list[tuple[str, str]] = []

    # Key exchange & authentication
    if upper.startswith("TLS_"):
        if is_hybrid_pqc_group(negotiated_group):
            findings.append((
                "x25519mlkem768",
                f"{protocol or 'TLSv1.3'} negotiated hybrid PQC key share `{negotiated_group}` "
                f"with cipher {cipher_name}",
            ))
        else:
            group_note = f" (group: {negotiated_group})" if negotiated_group else ""
            findings.append((
                "ecdh",
                f"{protocol or 'TLSv1.3'} negotiated classical key exchange{group_note} "
                f"with cipher {cipher_name} (enable hybrid X25519MLKEM768 key share)",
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
        findings.append(("sha-1", f"Legacy SHA-1 MAC digest in {cipher_name}"))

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


def probe_tls_endpoint(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    starttls: str | None = None,
) -> TLSProbeResult:
    """Connect to a live TLS or STARTTLS endpoint and inspect protocol, hybrid ML-KEM, and cert."""
    context = _create_ssl_context()
    server_hint: str | None = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if starttls:
                _negotiate_starttls(sock, starttls, host)
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                protocol = tls_sock.version()
                cipher = tls_sock.cipher()
                cipher_name = cipher[0] if cipher else None
                cipher_bits = cipher[2] if cipher else None
                negotiated_group = _extract_negotiated_group(tls_sock)
                cert_dict = tls_sock.getpeercert()
                der_cert = tls_sock.getpeercert(binary_form=True)
                chain_fn = getattr(tls_sock, "get_verified_chain", None)
                chain_len = len(chain_fn()) if callable(chain_fn) else None
                if starttls is None and port in (443, 8443):
                    server_hint = _detect_server_hint(tls_sock, host)
    except Exception as exc:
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
            error=str(exc),
        )

    # Always run the raw TLS 1.3 hybrid ML-KEM wire probe when TLS 1.3 is negotiated
    # (or when local OpenSSL did not expose the negotiated group) so OpenSSL < 3.5
    # clients still accurately detect server-side X25519MLKEM768 support.
    middlebox_drop = False
    hybrid_supported: bool | None = is_hybrid_pqc_group(negotiated_group) if negotiated_group else None
    if not hybrid_supported and protocol and "1.3" in protocol:
        wire_group, drop_detected = probe_tls13_hybrid_group(
            host, port, timeout=timeout, starttls=starttls
        )
        if wire_group:
            negotiated_group = wire_group
            hybrid_supported = is_hybrid_pqc_group(wire_group)
        elif drop_detected:
            middlebox_drop = True
            hybrid_supported = False
    elif hybrid_supported is None:
        hybrid_supported = False

    info = parse_x509_metadata(der_cert) if der_cert else None
    days_remaining: int | None = None
    expired = False
    now = datetime.now(timezone.utc)
    if info and info.not_after is not None:
        days_remaining = (info.not_after - now).days
        expired = info.not_after < now
    elif cert_dict and cert_dict.get("notAfter"):
        try:
            ts = ssl.cert_time_to_seconds(cert_dict["notAfter"])
            not_after_dt = datetime.fromtimestamp(ts, tz=timezone.utc)
            days_remaining = (not_after_dt - now).days
            expired = not_after_dt < now
        except Exception:
            pass

    return TLSProbeResult(
        host=host,
        port=port,
        starttls=starttls,
        protocol=protocol,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        negotiated_group=negotiated_group,
        hybrid_pqc_supported=hybrid_supported,
        middlebox_intolerance=middlebox_drop,
        server_hint=server_hint,
        cert_subject=_format_subject(cert_dict),
        cert_not_after=cert_dict.get("notAfter") if cert_dict else None,
        cert_days_remaining=days_remaining,
        cert_expired=expired,
        cert_chain_length=chain_len,
        cert_key_algorithm=info.pubkey_primitive if info else None,
        cert_key_bits=info.key_bits if info else None,
        cert_sig_hash=info.sig_hash if info else None,
    )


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
) -> tuple[TLSProbeResult, tuple[DiscoveryItem, ...]]:
    """Probe a target host[:port] or scheme://host[:port] and return (TLSProbeResult, DiscoveryItems)."""
    host, port, starttls = parse_endpoint_target(target)
    probe = probe_tls_endpoint(host, port, timeout=timeout, starttls=starttls)
    return (probe, discoveries_from_tls_probe(probe))
