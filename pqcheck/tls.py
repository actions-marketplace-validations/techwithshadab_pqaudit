"""Opt-in live TLS endpoint scanner using Python's standard library ssl module."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import socket
import ssl
from typing import Any

from .filescan import parse_x509_metadata
from .inventory import DiscoveryItem, make_discovery


_HYBRID_PQC_GROUP_MARKERS: tuple[str, ...] = (
    "mlkem",
    "kyber",
    "sntrup",
)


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "cipher_name": self.cipher_name,
            "cipher_bits": self.cipher_bits,
            "negotiated_group": self.negotiated_group,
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


def parse_host_port(target: str) -> tuple[str, int]:
    """Parse 'host', 'host:port', or 'https://host[:port]/...' into (host, port)."""
    cleaned = target.strip()
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0]
    if cleaned.startswith("["):
        # IPv6 literal [::1]:443
        host_part, _, rest = cleaned[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") and rest[1:] else 443
        return (host_part, port)
    if ":" in cleaned:
        host_part, port_str = cleaned.rsplit(":", 1)
        return (host_part, int(port_str))
    return (cleaned, 443)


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
                f"{protocol or 'TLSv1.3'} negotiated cipher {cipher_name}{group_note} "
                "(verify whether hybrid X25519MLKEM768 key share is enabled on the server)",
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


def probe_tls_endpoint(host: str, port: int = 443, timeout: float = 5.0) -> TLSProbeResult:
    """Connect to a live TLS endpoint and inspect protocol, cipher, group, and leaf certificate."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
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
    except Exception as exc:
        return TLSProbeResult(
            host=host,
            port=port,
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
        protocol=protocol,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        negotiated_group=negotiated_group,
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

    loc = f"{probe.host}:{probe.port}"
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
        for primitive, detail in parse_cipher_primitives(
            probe.cipher_name,
            probe.protocol,
            probe.negotiated_group,
        ):
            items.append(
                make_discovery(
                    source="tls_endpoint",
                    location=loc,
                    primitive=primitive,
                    detail=detail,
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
    """Probe a target host[:port] and return (TLSProbeResult, DiscoveryItems)."""
    host, port = parse_host_port(target)
    probe = probe_tls_endpoint(host, port, timeout=timeout)
    return (probe, discoveries_from_tls_probe(probe))
