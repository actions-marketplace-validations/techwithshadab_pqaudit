"""Opt-in live TLS endpoint scanner using Python's standard library ssl module."""

from __future__ import annotations

from dataclasses import dataclass
import socket
import ssl
from typing import Any

from .filescan import parse_x509_der
from .inventory import DiscoveryItem, make_discovery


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "cipher_name": self.cipher_name,
            "cipher_bits": self.cipher_bits,
            "cert_subject": self.cert_subject,
            "cert_not_after": self.cert_not_after,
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
) -> list[tuple[str, str]]:
    """Extract (primitive, explanation) pairs from an OpenSSL/IANA cipher suite name."""
    upper = cipher_name.upper()
    findings: list[tuple[str, str]] = []

    # Key exchange & authentication
    if upper.startswith("TLS_"):
        # TLS 1.3 cipher suites do not encode KEX in the suite name; default is ECDHE unless hybrid PQC.
        findings.append((
            "ecdh",
            f"{protocol or 'TLSv1.3'} negotiated cipher {cipher_name} "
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


def probe_tls_endpoint(host: str, port: int = 443, timeout: float = 5.0) -> TLSProbeResult:
    """Connect to a live TLS endpoint and inspect protocol, cipher, and leaf certificate."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                protocol = tls_sock.version()
                cipher = tls_sock.cipher()
                cipher_name = cipher[0] if cipher else None
                cipher_bits = cipher[2] if cipher else None
                cert_dict = tls_sock.getpeercert()
                der_cert = tls_sock.getpeercert(binary_form=True)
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

    pk_algo, key_bits, sig_hash = parse_x509_der(der_cert) if der_cert else (None, None, None)
    return TLSProbeResult(
        host=host,
        port=port,
        protocol=protocol,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        cert_subject=_format_subject(cert_dict),
        cert_not_after=cert_dict.get("notAfter") if cert_dict else None,
        cert_key_algorithm=pk_algo,
        cert_key_bits=key_bits,
        cert_sig_hash=sig_hash,
    )


def discoveries_from_tls_probe(probe: TLSProbeResult) -> tuple[DiscoveryItem, ...]:
    """Convert a TLSProbeResult into classified DiscoveryItem findings."""
    if probe.error:
        return ()

    loc = f"{probe.host}:{probe.port}"
    items: list[DiscoveryItem] = []

    if probe.cipher_name:
        for primitive, detail in parse_cipher_primitives(probe.cipher_name, probe.protocol):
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
        expiry_note = f", expires {probe.cert_not_after}" if probe.cert_not_after else ""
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
