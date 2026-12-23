"""Filesystem scanner for SSH keys, X.509 certificates, and dependency manifests."""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from functools import partial
import json
import mmap
from pathlib import Path
import re
import struct
import warnings

from .aiscan import is_supported_ai_file, scan_ai_text
from .archivescan import (
    MAX_ARCHIVE_BYTES,
    MAX_IMAGE_BYTES,
    is_supported_archive_file,
    is_tar,
    scan_archive_file,
    scan_oci_folder,
)
from .binaries import is_binary, scan_binary
from .cloudscan import is_supported_cloud_file, scan_cloud_text
from .codescan import is_supported_code_file, is_test_source_path, scan_project, scan_source_text
from .configs import is_supported_config_file, scan_config_text
from .images import is_image_folder
from .inventory import DiscoveryItem, SuppressedFinding, make_discovery
from .project import Project
from .rulefiles import RuleSet
from .rules import LANGUAGES
from .scan import CRYPTO_PACKAGE_HINTS, _normalize_name

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".tox",
        "dist",
        "build",
        "target",
        # Generated output. A docs build embeds the prose of the documentation,
        # including the insecure examples a security project documents on purpose,
        # so scanning it reports a project's own teaching material as findings.
        "site",
        "_site",
        "_build",
        ".docusaurus",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".angular",
        "storybook-static",
        "htmlcov",
        ".cache",
        ".parcel-cache",
        ".turbo",
    }
)

_MAX_FILE_BYTES = 1_048_576  # 1 MiB safety limit
_MAX_LOCKFILE_BYTES = 4_194_304  # 4 MiB limit for dependency lockfiles
_LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "uv.lock",
        "poetry.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "cargo.lock",
        "go.sum",
    }
)

_PUBKEY_OIDS: dict[str, str] = {
    "1.2.840.113549.1.1.1": "rsa",
    "1.2.840.113549.1.1.10": "rsa-pss",
    "1.2.840.10045.2.1": "ecdsa",
    "1.2.840.10040.4.1": "dsa",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
    "1.3.101.110": "x25519",
    "1.3.101.111": "x448",
    "2.16.840.1.101.3.4.3.17": "ml-dsa-44",
    "2.16.840.1.101.3.4.3.18": "ml-dsa-65",
    "2.16.840.1.101.3.4.3.19": "ml-dsa-87",
    # NIST registers ML-KEM under kems.1-3, the twelve SLH-DSA parameter sets under
    # sigAlgs.20-31, and the pre-hash variants under sigAlgs.32-34 and 35-46.
    "2.16.840.1.101.3.4.4.1": "ml-kem-512",
    "2.16.840.1.101.3.4.4.2": "ml-kem-768",
    "2.16.840.1.101.3.4.4.3": "ml-kem-1024",
    "2.16.840.1.101.3.4.3.32": "ml-dsa-44",
    "2.16.840.1.101.3.4.3.33": "ml-dsa-65",
    "2.16.840.1.101.3.4.3.34": "ml-dsa-87",
    **{f"2.16.840.1.101.3.4.3.{n}": "slh-dsa" for n in (*range(20, 32), *range(35, 47))},
    # RFC 10073: one key made of an ML-DSA key and a classical one, 1.3.6.1.5.5.7.6.37 to .54.
    **{f"1.3.6.1.5.5.7.6.{n}": "composite-ml-dsa-44" for n in range(37, 41)},
    **{f"1.3.6.1.5.5.7.6.{n}": "composite-ml-dsa-65" for n in range(41, 49)},
    **{f"1.3.6.1.5.5.7.6.{n}": "composite-ml-dsa-87" for n in range(49, 55)},
}

_SUBJECT_ATTRIBUTES: dict[str, str] = {
    "2.5.4.3": "commonName",
    "2.5.4.6": "countryName",
    "2.5.4.7": "localityName",
    "2.5.4.8": "stateOrProvinceName",
    "2.5.4.10": "organizationName",
    "2.5.4.11": "organizationalUnitName",
}

_SIG_HASH_OIDS: dict[str, str] = {
    "1.2.840.113549.1.1.4": "md5",
    "1.2.840.113549.1.1.5": "sha-1",
    "1.2.840.113549.1.1.11": "sha-256",
    "1.2.840.113549.1.1.12": "sha-384",
    "1.2.840.113549.1.1.13": "sha-512",
    "1.2.840.10045.4.1": "sha-1",
    "1.2.840.10045.4.3.2": "sha-256",
    "1.2.840.10045.4.3.3": "sha-384",
    "1.2.840.10045.4.3.4": "sha-512",
}

_SSH_KEY_TYPES: dict[str, str] = {
    "ssh-rsa": "rsa",
    "ssh-dss": "dsa",
    "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
    "ssh-ed25519": "ed25519",
    "sk-ssh-ed25519@openssh.com": "ed25519",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ecdsa",
}

_PEM_KEY_HEADERS: dict[str, tuple[str, str]] = {
    "-----BEGIN RSA PRIVATE KEY-----": ("rsa", "PEM RSA private key file"),
    "-----BEGIN RSA PUBLIC KEY-----": ("rsa", "PEM RSA public key file"),
    "-----BEGIN EC PRIVATE KEY-----": ("ecdsa", "PEM EC private key file"),
    "-----BEGIN DSA PRIVATE KEY-----": ("dsa", "PEM DSA private key file"),
}

# Multi-ecosystem dependency hints
_JS_CRYPTO_DEPS: dict[str, tuple[str, str]] = {
    "jsonwebtoken": ("rsa", "Node JWT signing library; review RS*/ES* asymmetric token algorithms"),
    "jws": ("rsa", "Node JWS signing library; review RS*/ES* asymmetric signature algorithms"),
    "jwa": ("rsa", "Node JWA algorithm library; review RS*/ES* asymmetric signature algorithms"),
    "jose": ("rsa", "Node JOSE library; review RSA/EC key exchange and signature algorithms"),
    "node-rsa": ("rsa", "Node RSA library; vulnerable to Shor's algorithm"),
    "node-forge": ("rsa", "Pure-JS TLS/RSA/X.509 library; audit RSA and classical TLS usage"),
    "elliptic": ("ecdsa", "Pure-JS elliptic curve library; broken by Shor's algorithm"),
    "ssh2": ("ecdh", "Node SSH2 client/server; check for hybrid post-quantum key exchange"),
    "tweetnacl": ("ed25519", "NaCl bindings (Curve25519/Ed25519); plan asymmetric migration"),
    "crypto-js": ("aes-128", "JS symmetric/hash library; audit AES key lengths and MD5/SHA-1 usage"),
    "ethers": ("secp256k1", "Ethereum JS SDK using secp256k1 ECDSA signing"),
    "viem": ("secp256k1", "TypeScript Ethereum library using secp256k1 ECDSA signing"),
    "web3": ("secp256k1", "Ethereum web3.js SDK using secp256k1 ECDSA signing"),
    "@noble/secp256k1": ("secp256k1", "Noble secp256k1 elliptic-curve library"),
    "@noble/curves": ("ecdsa", "Noble elliptic-curve cryptography library"),
    "bitcoinjs-lib": ("secp256k1", "Bitcoin JS library using secp256k1 ECDSA/Schnorr"),
    "tiny-secp256k1": ("secp256k1", "Native secp256k1 bindings for Bitcoin/Web3"),
}

_GO_CRYPTO_DEPS: dict[str, tuple[str, str]] = {
    "golang.org/x/crypto": ("ecdh", "Go extended crypto/SSH library; ensure Go 1.24+ ML-KEM support"),
    "github.com/cloudflare/circl": ("x25519mlkem768", "Cloudflare CIRCL post-quantum crypto library"),
    "github.com/golang-jwt/jwt": ("rsa", "Go JWT library; audit RSA/ECDSA token signing"),
    "github.com/decred/dcrd/dcrec/secp256k1": ("secp256k1", "Go secp256k1 library (Bitcoin/Ethereum ECC)"),
    "github.com/btcsuite/btcd": ("secp256k1", "Go Bitcoin cryptography/secp256k1 library"),
    "github.com/supranational/blst": ("bls12-381", "Go BLS12-381 pairing-based signature library"),
    "github.com/consensys/gnark-crypto": ("bls12-381", "Go elliptic-curve / pairing cryptography library"),
}

_RUST_CRYPTO_DEPS: dict[str, tuple[str, str]] = {
    "rsa": ("rsa", "Rust RSA crate; vulnerable to Shor's algorithm"),
    "p256": ("ecdsa", "Rust NIST P-256 crate; broken by Shor's algorithm"),
    "p384": ("ecdsa", "Rust NIST P-384 crate; broken by Shor's algorithm"),
    "k256": ("secp256k1", "Rust secp256k1 crate; broken by Shor's algorithm"),
    "secp256k1": ("secp256k1", "Rust libsecp256k1 bindings; broken by Shor's algorithm"),
    "blst": ("bls12-381", "Rust BLS12-381 pairing signature crate; broken by Shor's algorithm"),
    "bls12_381": ("bls12-381", "Rust BLS12-381 pairing curve crate; broken by Shor's algorithm"),
    "ed25519-dalek": ("ed25519", "Rust Ed25519 crate; broken by Shor's algorithm"),
    "x25519-dalek": ("x25519", "Rust X25519 crate; vulnerable to harvest-now-decrypt-later"),
    "ring": ("ecdh", "Rust crypto crate; audit classical ECC/RSA usage"),
    "rustls": ("ecdh", "Rust TLS stack; enable rustls post-quantum hybrid X25519MLKEM768 provider"),
    "rustls-post-quantum": ("x25519mlkem768", "Rustls post-quantum hybrid X25519MLKEM768 provider crate"),
    "aws-lc-rs": (
        "x25519mlkem768",
        "AWS-LC Rust crypto provider with native NIST ML-KEM / hybrid PQC support",
    ),
    "openssl": ("ecdh", "Rust OpenSSL bindings; upgrade OpenSSL to 3.5+ for native PQC"),
    "ml-kem": ("ml-kem", "Rust ML-KEM (FIPS 203) post-quantum crate"),
    "ml-dsa": ("ml-dsa", "Rust ML-DSA (FIPS 204) post-quantum crate"),
    "pqcrypto": ("ml-kem", "Rust pqcrypto post-quantum crate"),
}

_JAVA_CRYPTO_DEPS: dict[str, tuple[str, str]] = {
    "bcprov-": ("rsa", "Java Bouncy Castle provider; upgrade to BC 1.79+ for NIST FIPS 203/204/205"),
    "bcpkix-": ("rsa", "Java Bouncy Castle PKIX/CMS library; audit RSA/ECDSA certs and enable PQC"),
    "jjwt": ("rsa", "Java JJWT library; audit RS*/ES* asymmetric token signing"),
    "nimbus-jose-jwt": ("rsa", "Java Nimbus JOSE/JWT library; audit RSA/ECDSA signing"),
    "web3j": ("secp256k1", "Java Ethereum Web3j SDK using secp256k1"),
}

_DOTNET_CRYPTO_DEPS: dict[str, tuple[str, str]] = {
    "BouncyCastle": (".NET BouncyCastle crypto package; upgrade for ML-KEM/ML-DSA support", "rsa"),
    "System.IdentityModel.Tokens.Jwt": (".NET JWT library; audit RS*/ES* asymmetric token signing", "rsa"),
    "Microsoft.IdentityModel.Tokens": (".NET IdentityModel token library; audit RSA/ECDSA signing", "rsa"),
    "NBitcoin": (".NET Bitcoin library using secp256k1 ECDSA/Schnorr", "secp256k1"),
    "Nethereum": (".NET Ethereum library using secp256k1 ECDSA", "secp256k1"),
}

_RUBY_CRYPTO_DEPS: dict[str, tuple[str, str]] = {
    "jwt": ("rsa", "Ruby JWT gem; review RS*/ES* asymmetric token algorithms"),
    "net-ssh": ("ecdh", "Ruby SSH2 gem; check hybrid post-quantum key exchange support"),
    "rbnacl": ("ed25519", "Ruby NaCl bindings (Curve25519/Ed25519)"),
}

_PHP_CRYPTO_DEPS: dict[str, tuple[str, str]] = {
    "firebase/php-jwt": ("rsa", "PHP JWT library; audit RS*/ES* asymmetric token signing"),
    "phpseclib/phpseclib": ("rsa", "Pure-PHP RSA/EC/SSH library; review asymmetric algorithms"),
    "lcobucci/jwt": ("rsa", "PHP JWT library; audit RSA/ECDSA signing"),
}


# --- Minimal ASN.1 DER parser (pure stdlib) ---


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one ASN.1 DER (tag, value_bytes, next_offset) element."""
    if offset >= len(data):
        raise ValueError("Unexpected end of DER data")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated DER length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or offset + num_octets > len(data):
            raise ValueError("Unsupported or truncated DER length")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets
    end = offset + length
    if end > len(data):
        raise ValueError("DER element exceeds buffer")
    return tag, data[offset:end], end


def _iter_der_children(seq_bytes: bytes) -> list[tuple[int, bytes]]:
    children: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(seq_bytes):
        tag, val, offset = _read_der_tlv(seq_bytes, offset)
        children.append((tag, val))
    return children


def _decode_oid(oid_bytes: bytes) -> str:
    if not oid_bytes:
        raise ValueError("Empty OID")
    first = oid_bytes[0]
    arcs = [first // 40, first % 40]
    value = 0
    for b in oid_bytes[1:]:
        value = (value << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(value)
            value = 0
    return ".".join(str(a) for a in arcs)


@dataclass(frozen=True)
class X509Info:
    pubkey_primitive: str | None
    key_bits: int | None
    sig_hash: str | None
    not_before: datetime | None = None
    not_after: datetime | None = None
    is_self_signed: bool | None = None
    subject: str | None = None


def _format_der_name(name_body: bytes) -> str | None:
    """Render an X.501 name as `commonName=example.com, organizationName=Example`."""
    parts: list[str] = []
    for set_tag, set_body in _iter_der_children(name_body):
        if set_tag != 0x31:
            continue
        for seq_tag, seq_body in _iter_der_children(set_body):
            fields = _iter_der_children(seq_body) if seq_tag == 0x30 else []
            if len(fields) < 2 or fields[0][0] != 0x06:
                continue
            label = _SUBJECT_ATTRIBUTES.get(_decode_oid(fields[0][1]))
            if label:
                encoding = "utf-16-be" if fields[1][0] == 0x1E else "utf-8"
                value = fields[1][1].decode(encoding, errors="replace")
                parts.append(f"{label}={''.join(c for c in value if c.isprintable())}")
    return ", ".join(parts) or None


def _parse_asn1_time(tag: int, raw: bytes) -> datetime | None:
    try:
        text = raw.decode("ascii").strip()
        if tag == 0x17:  # UTCTime: YYMMDDHHMMSSZ
            if text.endswith("Z"):
                text = text[:-1]
            dt = datetime.strptime(text, "%y%m%d%H%M%S")
            # RFC 5280: 00-49 -> 2000-2049, 50-99 -> 1950-1999
            year = dt.year
            if year >= 2050:
                year -= 100
            return dt.replace(year=year, tzinfo=timezone.utc)
        if tag == 0x18:  # GeneralizedTime: YYYYMMDDHHMMSSZ
            if text.endswith("Z"):
                text = text[:-1]
            return datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except Exception:
        return None
    return None


def parse_x509_metadata(der: bytes) -> X509Info:
    """Extract public key, signature hash, validity dates, and self-signed status from X.509 DER."""
    try:
        tag, cert_body, _ = _read_der_tlv(der, 0)
        if tag != 0x30:
            return X509Info(None, None, None)
        cert_fields = _iter_der_children(cert_body)
        if len(cert_fields) < 2:
            return X509Info(None, None, None)

        tbs_tag, tbs_body = cert_fields[0]
        sig_alg_tag, sig_alg_body = cert_fields[1]

        sig_hash: str | None = None
        if sig_alg_tag == 0x30:
            sig_children = _iter_der_children(sig_alg_body)
            if sig_children and sig_children[0][0] == 0x06:
                sig_oid = _decode_oid(sig_children[0][1])
                sig_hash = _SIG_HASH_OIDS.get(sig_oid)

        pubkey_primitive: str | None = None
        key_bits: int | None = None
        not_before: datetime | None = None
        not_after: datetime | None = None
        is_self_signed: bool | None = None
        subject: str | None = None

        if tbs_tag == 0x30:
            tbs_fields = _iter_der_children(tbs_body)
            offset = 1 if (tbs_fields and tbs_fields[0][0] == 0xA0) else 0
            issuer_idx = offset + 2
            validity_idx = offset + 3
            subject_idx = offset + 4
            spki_idx = offset + 5

            if len(tbs_fields) > subject_idx:
                issuer_bytes = tbs_fields[issuer_idx][1]
                subject_bytes = tbs_fields[subject_idx][1]
                subject = _format_der_name(subject_bytes)
                if issuer_bytes and subject_bytes:
                    is_self_signed = issuer_bytes == subject_bytes

            if len(tbs_fields) > validity_idx and tbs_fields[validity_idx][0] == 0x30:
                val_children = _iter_der_children(tbs_fields[validity_idx][1])
                if len(val_children) >= 2:
                    not_before = _parse_asn1_time(val_children[0][0], val_children[0][1])
                    not_after = _parse_asn1_time(val_children[1][0], val_children[1][1])

            if len(tbs_fields) > spki_idx and tbs_fields[spki_idx][0] == 0x30:
                spki_fields = _iter_der_children(tbs_fields[spki_idx][1])
                if spki_fields and spki_fields[0][0] == 0x30:
                    alg_children = _iter_der_children(spki_fields[0][1])
                    if alg_children and alg_children[0][0] == 0x06:
                        pk_oid = _decode_oid(alg_children[0][1])
                        pubkey_primitive = _PUBKEY_OIDS.get(pk_oid, pk_oid)
                        if pubkey_primitive == "rsa" and len(spki_fields) >= 2 and spki_fields[1][0] == 0x03:
                            key_bits = _extract_rsa_bit_length(spki_fields[1][1])

        return X509Info(
            pubkey_primitive=pubkey_primitive,
            key_bits=key_bits,
            sig_hash=sig_hash,
            not_before=not_before,
            not_after=not_after,
            is_self_signed=is_self_signed,
            subject=subject,
        )
    except ValueError:
        return X509Info(None, None, None)


def parse_x509_der(der: bytes) -> tuple[str | None, int | None, str | None]:
    """Extract (public_key_primitive, key_bits, signature_hash_primitive) from X.509 DER."""
    info = parse_x509_metadata(der)
    return (info.pubkey_primitive, info.key_bits, info.sig_hash)


def _extract_rsa_bit_length(bit_string_bytes: bytes) -> int | None:
    if len(bit_string_bytes) < 2 or bit_string_bytes[0] != 0:
        return None
    try:
        tag, rsa_seq, _ = _read_der_tlv(bit_string_bytes[1:], 0)
        if tag != 0x30:
            return None
        rsa_fields = _iter_der_children(rsa_seq)
        if not rsa_fields or rsa_fields[0][0] != 0x02:
            return None
        modulus = int.from_bytes(rsa_fields[0][1], "big")
        return modulus.bit_length() or None
    except ValueError:
        return None


# --- SSH & PEM file parsing ---


def _ssh_rsa_bits(b64_blob: str) -> int | None:
    try:
        raw = base64.b64decode(b64_blob, validate=True)
        pos = 0
        for _ in range(3):
            if pos + 4 > len(raw):
                return None
            length = struct.unpack(">I", raw[pos : pos + 4])[0]
            pos += 4
            if pos + length > len(raw):
                return None
            field = raw[pos : pos + length]
            pos += length
        modulus = int.from_bytes(field, "big")
        return modulus.bit_length() or None
    except Exception:
        return None


def pem_blocks(text: str, label: str) -> list[str]:
    """Return the body of every PEM block with this label.

    Searching with `BEGIN(.*?)END` rereads the rest of the file for each BEGIN line that
    has no END, so a file of nothing but BEGIN lines took time squared in its size.
    """
    begin, end = f"-----BEGIN {label}-----", f"-----END {label}-----"
    blocks: list[str] = []
    start = text.find(begin)
    while start != -1:
        stop = text.find(end, start)
        if stop == -1:
            break
        blocks.append(text[start + len(begin) : stop])
        start = text.find(begin, stop)
    return blocks


def _parse_pkcs8_private_key_algorithm(pem_text: str) -> str | None:
    """Extract only the public algorithm OID from an unencrypted PKCS#8 PrivateKeyInfo block."""
    blocks = pem_blocks(pem_text, "PRIVATE KEY")
    if not blocks:
        return None
    try:
        der = base64.b64decode("".join(blocks[0].split()), validate=True)
        tag, seq_body, _ = _read_der_tlv(der, 0)
        if tag != 0x30:
            return None
        fields = _iter_der_children(seq_body)
        if len(fields) < 2 or fields[1][0] != 0x30:
            return None
        alg_children = _iter_der_children(fields[1][1])
        if alg_children and alg_children[0][0] == 0x06:
            oid = _decode_oid(alg_children[0][1])
            return _PUBKEY_OIDS.get(oid, oid)
    except Exception:
        return None
    return None


def _parse_openssh_private_key_type(pem_text: str) -> str | None:
    """Extract only the unencrypted public key algorithm string from OpenSSH key headers."""
    lines = [
        line.strip()
        for line in pem_text.splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    if not lines:
        return None
    try:
        raw = base64.b64decode("".join(lines))
    except Exception:
        return None
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        return None
    # Skip magic + ciphername + kdfname + kdfoptions + num_keys, then read pubkey blob's algorithm
    pos = len(magic)
    try:
        for _ in range(3):
            length = struct.unpack(">I", raw[pos : pos + 4])[0]
            pos += 4 + length
        num_keys = struct.unpack(">I", raw[pos : pos + 4])[0]
        pos += 4
        if num_keys < 1:
            return None
        pubkey_len = struct.unpack(">I", raw[pos : pos + 4])[0]
        pos += 4
        pubkey_blob = raw[pos : pos + pubkey_len]
        algo_len = struct.unpack(">I", pubkey_blob[:4])[0]
        algo = pubkey_blob[4 : 4 + algo_len].decode("ascii", errors="ignore")
        return _SSH_KEY_TYPES.get(algo)
    except Exception:
        return None


def _format_expiry_status(not_after: datetime | None, now: datetime) -> str:
    if not_after is None:
        return ""
    delta_days = (not_after - now).days
    date_str = not_after.strftime("%Y-%m-%d")
    if not_after < now:
        return f"; EXPIRED on {date_str}"
    if delta_days <= 30:
        return f"; EXPIRING SOON ({delta_days}d remaining, {date_str})"
    return f"; valid until {date_str}"


def _scan_pem_certificates(
    path: Path,
    text: str,
    base: Path,
    *,
    now: datetime | None = None,
) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    ref_now = now or datetime.now(timezone.utc)
    blocks = pem_blocks(text, "CERTIFICATE")
    for idx, block in enumerate(blocks):
        try:
            der = base64.b64decode("".join(block.split()), validate=True)
        except Exception:
            continue
        info = parse_x509_metadata(der)
        suffix = f"#{idx + 1}" if len(blocks) > 1 else ""
        loc = f"{rel}{suffix}"
        if info.pubkey_primitive:
            bits_note = f"-{info.key_bits}" if info.key_bits else ""
            expiry_note = _format_expiry_status(info.not_after, ref_now)
            self_signed_note = "; self-signed" if info.is_self_signed else ""
            chain_note = f" (cert {idx + 1}/{len(blocks)} in chain)" if len(blocks) > 1 else ""
            items.append(
                make_discovery(
                    source="certificate",
                    location=loc,
                    primitive=info.pubkey_primitive,
                    detail=(
                        f"X.509 certificate public key "
                        f"({info.pubkey_primitive.upper()}{bits_note}{expiry_note}{self_signed_note}){chain_note}"
                    ),
                    internet_facing=True,
                )
            )
        if info.sig_hash in ("md5", "sha-1"):
            items.append(
                make_discovery(
                    source="certificate",
                    location=loc,
                    primitive=info.sig_hash,
                    detail=f"X.509 certificate signed with weak digest ({info.sig_hash.upper()})",
                    internet_facing=True,
                )
            )
    return items


def _scan_ssh_pub_text(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        # Handle authorized_keys options prefix before the key type
        key_type = None
        blob = None
        for i, part in enumerate(parts):
            if part in _SSH_KEY_TYPES:
                key_type = part
                if i + 1 < len(parts):
                    blob = parts[i + 1]
                break
        if not key_type:
            continue
        primitive = _SSH_KEY_TYPES[key_type]
        bits_note = ""
        if key_type == "ssh-rsa" and blob:
            bits = _ssh_rsa_bits(blob)
            if bits:
                bits_note = f" ({bits}-bit)"
        loc = f"{rel}:{line_no}" if line_no > 1 else rel
        items.append(
            make_discovery(
                source="ssh_key",
                location=loc,
                primitive=primitive,
                detail=f"SSH public key ({key_type}{bits_note})",
            )
        )
    return items


# --- Dependency manifest parsers ---


def _parse_requirements_txt(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)", line)
        if not match:
            continue
        pkg = _normalize_name(match.group(1))
        if pkg in seen or pkg not in CRYPTO_PACKAGE_HINTS:
            continue
        seen.add(pkg)
        primitive, note = CRYPTO_PACKAGE_HINTS[pkg]
        items.append(
            make_discovery(
                source="manifest",
                location=f"{rel} ({pkg})",
                primitive=primitive,
                detail=f"Python dependency `{pkg}`: {note}",
            )
        )
    return items


_TOML_SECTION_RE = re.compile(r"^[^\S\n]*\[\[?([^\[\]\n]+)\]\]?[^\S\n]*(?:#.*)?$", re.M)
_TOML_DEPENDENCIES_RE = re.compile(r"^[^\S\n]*dependencies\s*=\s*\[", re.M)
_TOML_ARRAY_RE = re.compile(r"^[^\S\n]*[A-Za-z0-9_.-]+\s*=\s*\[", re.M)
_TOML_REQUIREMENT_RE = re.compile(r"[\"\']\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_TOML_POETRY_KEY_RE = re.compile(r"^[^\S\n]*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*=", re.M)


def _toml_sections(text: str) -> list[tuple[str, str]]:
    """Split a TOML document into (section name, body) pairs; '' is the preamble."""
    out: list[tuple[str, str]] = []
    marks = [(m.start(), m.end(), m.group(1).strip()) for m in _TOML_SECTION_RE.finditer(text)]
    if not marks or marks[0][0] > 0:
        out.append(("", text[: marks[0][0]] if marks else text))
    for i, (_, end, name) in enumerate(marks):
        stop = marks[i + 1][0] if i + 1 < len(marks) else len(text)
        out.append((name, text[end:stop]))
    return out


def _toml_arrays(body: str, assignment: re.Pattern[str]) -> list[str]:
    """Return the text inside each array that `assignment` opens, nesting aware."""
    arrays: list[str] = []
    match = assignment.search(body)
    while match:
        depth, stop = 1, len(body)
        for bracket in re.compile(r"[\[\]]").finditer(body, match.end()):
            depth += 1 if bracket.group() == "[" else -1
            if depth == 0:
                stop = bracket.start()
                break
        arrays.append(body[match.end() : stop])
        # Carry on after this array: what is inside it is not another assignment.
        match = assignment.search(body, stop)
    return arrays


def _fallback_pyproject_deps(text: str) -> list[str]:
    """Extract declared dependencies from pyproject.toml without tomllib.

    Only `[project] dependencies`, every array under
    `[project.optional-dependencies]`, and the keys of the Poetry dependency
    tables are considered. Keywords, classifiers, URLs, the description and the
    author block are not dependency declarations and are ignored.
    """
    found: list[str] = []
    for name, body in _toml_sections(text):
        if name == "project":
            for inner in _toml_arrays(body, _TOML_DEPENDENCIES_RE):
                found.extend(_TOML_REQUIREMENT_RE.findall(inner))
        elif name == "project.optional-dependencies":
            for inner in _toml_arrays(body, _TOML_ARRAY_RE):
                found.extend(_TOML_REQUIREMENT_RE.findall(inner))
        elif name in ("tool.poetry.dependencies", "tool.poetry.dev-dependencies") or (
            name.startswith("tool.poetry.group.") and name.endswith(".dependencies")
        ):
            for key in _TOML_POETRY_KEY_RE.findall(body):
                if key.lower() != "python":
                    found.append(key)
    return found


def _parse_pyproject_toml(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    deps: list[str] = []
    try:
        import tomllib  # Python 3.11+

        data = tomllib.loads(text)
        project = data.get("project", {})
        deps.extend(project.get("dependencies", []) or [])
        for group in (project.get("optional-dependencies", {}) or {}).values():
            deps.extend(group or [])
        poetry = (data.get("tool", {}) or {}).get("poetry", {}) or {}
        for section in ("dependencies", "dev-dependencies"):
            deps.extend((poetry.get(section, {}) or {}).keys())
    except Exception:
        # Python 3.10 has no tomllib. The previous fallback matched every quoted
        # string in the file, so a project with "cryptography" among its keywords
        # -- pqaudit itself, for one -- was reported as depending on it, and the
        # same tree audited differently on 3.10 than on 3.11+. Read only the
        # regions that actually declare dependencies.
        deps.extend(_fallback_pyproject_deps(text))

    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    seen: set[str] = set()
    for dep in deps:
        match = re.match(r"^([A-Za-z0-9_.-]+)", str(dep).strip())
        if not match:
            continue
        pkg = _normalize_name(match.group(1))
        if pkg in seen or pkg not in CRYPTO_PACKAGE_HINTS:
            continue
        seen.add(pkg)
        primitive, note = CRYPTO_PACKAGE_HINTS[pkg]
        items.append(
            make_discovery(
                source="manifest",
                location=f"{rel} ({pkg})",
                primitive=primitive,
                detail=f"Python dependency `{pkg}`: {note}",
            )
        )
    return items


def _parse_package_json(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    try:
        data = json.loads(text)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    deps: dict[str, object] = {}
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        sec = data.get(section)
        if isinstance(sec, dict):
            deps.update(sec)

    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    for pkg in sorted(deps):
        key = pkg.lower()
        if key in _JS_CRYPTO_DEPS:
            primitive, note = _JS_CRYPTO_DEPS[key]
            items.append(
                make_discovery(
                    source="manifest",
                    location=f"{rel} ({pkg})",
                    primitive=primitive,
                    detail=f"Node dependency `{pkg}`: {note}",
                )
            )
    return items


def _parse_go_mod(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    for mod, (primitive, note) in _GO_CRYPTO_DEPS.items():
        if mod in text:
            items.append(
                make_discovery(
                    source="manifest",
                    location=f"{rel} ({mod})",
                    primitive=primitive,
                    detail=f"Go dependency `{mod}`: {note}",
                )
            )
    return items


def _parse_cargo_toml(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    seen: set[str] = set()
    for crate, (primitive, note) in _RUST_CRYPTO_DEPS.items():
        match = re.search(rf"(?m)^[^\S\n]*{re.escape(crate)}\s*=\s*([^\r\n]+)", text)
        if not match or crate in seen:
            continue
        rhs = match.group(1)
        # Skip workspace-internal path/workspace references so monorepos are not double-counted
        if "path =" in rhs or "path=" in rhs or "workspace = true" in rhs or "workspace=true" in rhs:
            continue
        seen.add(crate)
        items.append(
            make_discovery(
                source="manifest",
                location=f"{rel} ({crate})",
                primitive=primitive,
                detail=f"Rust dependency `{crate}`: {note}",
            )
        )
    return items


def _parse_java_manifest(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    low = text.lower()
    for token, (primitive, note) in _JAVA_CRYPTO_DEPS.items():
        if token in low:
            items.append(
                make_discovery(
                    source="manifest",
                    location=f"{rel} ({token.rstrip('-')})",
                    primitive=primitive,
                    detail=f"Java dependency `{token.rstrip('-')}`: {note}",
                )
            )
    return items


def _parse_csproj(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    for pkg, (note, primitive) in _DOTNET_CRYPTO_DEPS.items():
        if re.search(rf'Include\s*=\s*["\']{re.escape(pkg)}', text, re.I):
            items.append(
                make_discovery(
                    source="manifest",
                    location=f"{rel} ({pkg})",
                    primitive=primitive,
                    detail=f".NET package `{pkg}`: {note}",
                )
            )
    return items


def _parse_gemfile(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    for gem, (primitive, note) in _RUBY_CRYPTO_DEPS.items():
        if re.search(rf"""(?m)^[^\S\n]*gem\s+['"]{re.escape(gem)}['"]""", text):
            items.append(
                make_discovery(
                    source="manifest",
                    location=f"{rel} ({gem})",
                    primitive=primitive,
                    detail=f"Ruby gem `{gem}`: {note}",
                )
            )
    return items


def _parse_composer_json(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    try:
        data = json.loads(text)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    req: dict[str, object] = {}
    for sec in ("require", "require-dev"):
        val = data.get(sec)
        if isinstance(val, dict):
            req.update(val)
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    for pkg, (primitive, note) in _PHP_CRYPTO_DEPS.items():
        if pkg in req:
            items.append(
                make_discovery(
                    source="manifest",
                    location=f"{rel} ({pkg})",
                    primitive=primitive,
                    detail=f"PHP Composer package `{pkg}`: {note}",
                )
            )
    return items


def _relpath(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


def _iter_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    found: list[Path] = []
    try:
        entries = sorted(root.iterdir())
    except OSError as exc:
        warnings.warn(
            f"{root} could not be listed ({exc.strerror}), so it was left out", RuntimeWarning, stacklevel=2
        )
        return found
    for entry in entries:
        if entry.is_symlink():
            continue
        if entry.is_dir():
            if entry.name in _SKIP_DIRS:
                continue
            found.extend(_iter_files(entry))
        elif entry.is_file():
            found.append(entry)
    return found


def _parse_python_lockfile(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    """Parse uv.lock or poetry.lock [[package]] entries for transitive Python crypto deps."""
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    seen: set[str] = set()
    for match in re.finditer(r'(?m)^[^\S\n]*name\s*=\s*"([^"]+)"', text):
        pkg = match.group(1).strip()
        norm = _normalize_name(pkg)
        if norm in seen:
            continue
        if norm in CRYPTO_PACKAGE_HINTS:
            seen.add(norm)
            primitive, note = CRYPTO_PACKAGE_HINTS[norm]
            items.append(
                make_discovery(
                    source="lockfile",
                    location=f"{rel} ({pkg})",
                    primitive=primitive,
                    detail=f"Transitive Python lockfile dependency `{pkg}`: {note}",
                    confidence="medium",
                )
            )
    return items


def _parse_package_lock_json(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    """Parse npm package-lock.json (v1/v2/v3) for transitive Node crypto deps."""
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return items
    if not isinstance(data, dict):
        return items

    candidates: set[str] = set()
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key in packages:
            if "node_modules/" in key:
                pkg_name = key.rsplit("node_modules/", 1)[1].strip()
                if pkg_name:
                    candidates.add(pkg_name)
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        for pkg_name in deps:
            candidates.add(str(pkg_name).strip())

    for pkg_name in sorted(candidates):
        low = pkg_name.lower()
        if low in _JS_CRYPTO_DEPS:
            primitive, note = _JS_CRYPTO_DEPS[low]
            items.append(
                make_discovery(
                    source="lockfile",
                    location=f"{rel} ({pkg_name})",
                    primitive=primitive,
                    detail=f"Transitive npm lockfile dependency `{pkg_name}`: {note}",
                    confidence="medium",
                )
            )
    return items


def _parse_pnpm_or_yarn_lock(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    """Parse pnpm-lock.yaml or yarn.lock for transitive JS/TS crypto deps."""
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    seen: set[str] = set()
    for pkg_name, (primitive, note) in _JS_CRYPTO_DEPS.items():
        pat = re.compile(
            rf"""(?:^|[\s"'/]){re.escape(pkg_name)}(?:@|\s*:)""",
            re.IGNORECASE | re.MULTILINE,
        )
        if pat.search(text) and pkg_name not in seen:
            seen.add(pkg_name)
            items.append(
                make_discovery(
                    source="lockfile",
                    location=f"{rel} ({pkg_name})",
                    primitive=primitive,
                    detail=f"Transitive JS lockfile dependency `{pkg_name}`: {note}",
                    confidence="medium",
                )
            )
    return items


def _parse_cargo_lock(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    """Parse Cargo.lock [[package]] entries for transitive Rust crypto crates."""
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    seen: set[str] = set()
    for match in re.finditer(r'(?m)^[^\S\n]*name\s*=\s*"([^"]+)"', text):
        crate = match.group(1).strip()
        low = crate.lower()
        if low in seen:
            continue
        if low in _RUST_CRYPTO_DEPS:
            seen.add(low)
            primitive, note = _RUST_CRYPTO_DEPS[low]
            items.append(
                make_discovery(
                    source="lockfile",
                    location=f"{rel} ({crate})",
                    primitive=primitive,
                    detail=f"Transitive Rust lockfile crate `{crate}`: {note}",
                    confidence="medium",
                )
            )
    return items


def _parse_go_sum(path: Path, text: str, base: Path) -> list[DiscoveryItem]:
    """Parse go.sum module checksum lines for transitive Go crypto dependencies."""
    items: list[DiscoveryItem] = []
    rel = _relpath(path, base)
    seen: set[str] = set()
    for line in text.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        mod = parts[0]
        for prefix, (primitive, note) in _GO_CRYPTO_DEPS.items():
            if mod == prefix or mod.startswith(prefix + "/"):
                if prefix not in seen:
                    seen.add(prefix)
                    items.append(
                        make_discovery(
                            source="lockfile",
                            location=f"{rel} ({prefix})",
                            primitive=primitive,
                            detail=f"Transitive Go lockfile dependency `{prefix}`: {note}",
                            confidence="medium",
                        )
                    )
    return items


@dataclass(frozen=True)
class _FileKinds:
    """Which scanners apply to one file."""

    infra_config: bool
    cloud_iac: bool
    code: bool
    ai: bool
    key_or_cert: bool
    tests: bool = False
    rules: RuleSet | None = None
    project: Project | None = None


def _collect(items: list[DiscoveryItem], rel_str: str, scan: Callable[[], Iterable[DiscoveryItem]]) -> None:
    """Add one file's findings, so that a file no scanner can cope with costs only itself.

    One such file, sent in a pull request, used to end the whole scan with a traceback.
    What was found before the failure is kept, and the gap is reported.
    """
    try:
        for item in scan():
            items.append(item)
    except Exception as exc:
        warnings.warn(
            f"{rel_str} could not be scanned completely ({type(exc).__name__}); review it by hand",
            RuntimeWarning,
            stacklevel=3,
        )


def _scan_text_file(
    file_path: Path,
    text: str,
    rel_str: str,
    base: Path,
    kinds: _FileKinds,
    suppressed_out: list[SuppressedFinding] | None,
) -> Iterator[DiscoveryItem]:
    lower_name = file_path.name.lower()
    suffix = file_path.suffix.lower()

    if kinds.infra_config:
        yield from scan_config_text(file_path, text, rel_str)

    if kinds.cloud_iac:
        yield from scan_cloud_text(file_path, text, rel_str)

    if kinds.code:
        yield from scan_source_text(
            file_path,
            text,
            rel_str,
            suppressed_out=suppressed_out,
            include_tests=kinds.tests,
            rules=kinds.rules,
            project=kinds.project,
        )

    if kinds.ai:
        yield from scan_ai_text(text, rel_str, suppressed_out=suppressed_out)

    if lower_name in ("uv.lock", "poetry.lock"):
        yield from _parse_python_lockfile(file_path, text, base)
    elif lower_name == "package-lock.json":
        yield from _parse_package_lock_json(file_path, text, base)
    elif lower_name in ("pnpm-lock.yaml", "yarn.lock"):
        yield from _parse_pnpm_or_yarn_lock(file_path, text, base)
    elif lower_name == "cargo.lock":
        yield from _parse_cargo_lock(file_path, text, base)
    elif lower_name == "go.sum":
        yield from _parse_go_sum(file_path, text, base)

    if lower_name == "pyproject.toml":
        yield from _parse_pyproject_toml(file_path, text, base)
    elif lower_name == "package.json":
        yield from _parse_package_json(file_path, text, base)
    elif lower_name == "go.mod":
        yield from _parse_go_mod(file_path, text, base)
    elif lower_name == "cargo.toml":
        yield from _parse_cargo_toml(file_path, text, base)
    elif lower_name in ("pom.xml", "build.gradle", "build.gradle.kts"):
        yield from _parse_java_manifest(file_path, text, base)
    elif suffix == ".csproj":
        yield from _parse_csproj(file_path, text, base)
    elif lower_name == "gemfile":
        yield from _parse_gemfile(file_path, text, base)
    elif lower_name == "composer.json":
        yield from _parse_composer_json(file_path, text, base)
    elif lower_name.startswith("requirements") and lower_name.endswith(".txt"):
        yield from _parse_requirements_txt(file_path, text, base)

    if kinds.key_or_cert:
        if "-----BEGIN CERTIFICATE-----" in text:
            yield from _scan_pem_certificates(file_path, text, base)

        if re.search(r"(?m)^-----BEGIN OPENSSH PRIVATE KEY-----", text):
            algo = _parse_openssh_private_key_type(text) or "unknown-ssh-key"
            yield (
                make_discovery(
                    source="ssh_key",
                    location=rel_str,
                    primitive=algo,
                    detail=f"OpenSSH private key file ({algo})",
                )
            )
        elif re.search(r"(?m)^-----BEGIN PRIVATE KEY-----", text):
            algo = _parse_pkcs8_private_key_algorithm(text) or "unknown-pkcs8-key"
            yield (
                make_discovery(
                    source="ssh_key",
                    location=rel_str,
                    primitive=algo,
                    detail=f"PKCS#8 private key file ({algo})",
                )
            )
        elif re.search(r"(?m)^-----BEGIN ENCRYPTED PRIVATE KEY-----", text):
            yield (
                make_discovery(
                    source="ssh_key",
                    location=rel_str,
                    primitive="encrypted-pkcs8-key",
                    detail="Encrypted PKCS#8 private key file (verify algorithm manually)",
                )
            )
        else:
            for header, (primitive, detail) in _PEM_KEY_HEADERS.items():
                if re.search(rf"(?m)^{re.escape(header)}", text):
                    yield (
                        make_discovery(
                            source="ssh_key",
                            location=rel_str,
                            primitive=primitive,
                            detail=detail,
                        )
                    )

        if suffix == ".pub" or lower_name == "authorized_keys":
            yield from _scan_ssh_pub_text(file_path, text, base)


_MANIFEST_NAMES = frozenset(
    "pyproject.toml package.json go.mod cargo.toml pom.xml build.gradle build.gradle.kts gemfile composer.json".split()
)
_KEY_NAMES = frozenset("authorized_keys id_rsa id_dsa id_ecdsa id_ed25519".split())


def _kinds_of(path: Path) -> set[str]:
    """Name every kind of file this one is read as. An empty set means pqaudit does not read it."""
    name, suffix = path.name.lower(), path.suffix.lower()
    kinds = {
        "lockfile": name in _LOCKFILE_NAMES,
        "manifest": name in _MANIFEST_NAMES
        or suffix == ".csproj"
        or (name.startswith("requirements") and name.endswith(".txt")),
        "key_or_cert": suffix in {".pem", ".crt", ".cer", ".pub", ".key"} or name in _KEY_NAMES,
        "infra_config": is_supported_config_file(path),
        "cloud_iac": is_supported_cloud_file(path),
        "archive": is_supported_archive_file(path),
        "code": is_supported_code_file(path),
        "ai": is_supported_ai_file(path),
    }
    return {kind for kind, reads in kinds.items() if reads}


_BINARY_SUFFIXES = frozenset({"", ".so", ".dylib", ".dll", ".exe", ".node", ".pyd", ".a", ".bin"})
_MAX_BINARY_BYTES = 512 * 1024 * 1024


def _is_program(path: Path) -> bool:
    """True for a compiled program or library. Its first bytes are looked at only when its name allows it."""
    if path.suffix.lower() not in _BINARY_SUFFIXES and ".so." not in path.name:
        return False
    try:
        with path.open("rb") as file:
            return is_binary(file.read(16))
    except OSError:
        return False


def _scan_program(path: Path, location: str) -> list[DiscoveryItem]:
    with path.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        return scan_binary(data, location)


def _size_limit(path: Path, kinds: set[str]) -> int:
    if path.name.lower() in _LOCKFILE_NAMES:
        return _MAX_LOCKFILE_BYTES
    if "archive" in kinds:
        return MAX_IMAGE_BYTES if is_tar(path) else MAX_ARCHIVE_BYTES
    return _MAX_BINARY_BYTES if "binary" in kinds else _MAX_FILE_BYTES


def why_not_read(path: Path) -> str | None:
    """Say why a file would be left out of a scan, or None when it is read.

    A scan of a folder skips such files. For one file that somebody asked about, no findings
    would look like a clean result.
    """
    kinds = _kinds_of(path) or ({"binary"} if _is_program(path) else set())
    if not kinds:
        return "pqaudit does not read this kind of file"
    limit = _size_limit(path, kinds)
    try:
        size = path.stat().st_size
    except OSError as exc:
        return str(exc)
    if size > limit:
        return f"the file is larger than the {limit // 1024} KiB that pqaudit reads"
    return None


# What marks the top of a project, or of one part of it.
_PROJECT_MARKS = (
    ".git", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
    "package.json", "tsconfig.json",
)  # fmt: skip
_MAX_PROJECT_FILES = 20_000


def _project_folders(file: Path, within: Path | None) -> list[Path]:
    """The folders that can be the project a file belongs to, the largest first."""
    found: list[Path] = []
    home = Path.home()
    for folder in file.parents:
        if folder in (home, Path(folder.anchor)) or within is not None and not folder.is_relative_to(within):
            break
        if any((folder / mark).exists() for mark in _PROJECT_MARKS):
            found.append(folder)
        if (folder / ".git").exists():
            break
    return found[::-1]


def scan_file_in_project(
    target: str | Path, *, include_tests: bool = False, within: Path | None = None
) -> tuple[DiscoveryItem, ...]:
    """Scan one file, together with what the rest of its project says about it.

    A helper in another file can be the reason for a finding here, so a file on its own can look
    better than it is. Nothing outside `within` is read.
    """
    file = Path(target).resolve()
    language = LANGUAGES.get(file.suffix.lower())
    if language is None or not language.family:
        return scan_path(file, include_tests=include_tests)
    for folder in _project_folders(file, within):
        files = _iter_files(folder)
        if len(files) <= _MAX_PROJECT_FILES:
            break
    else:  # a file on its own, or a project too large to read: only what lies next to it
        folder, files = file.parent, [
            p for p in sorted(file.parent.iterdir()) if p.is_file() and not p.is_symlink()
        ]
    others = [
        path
        for path in files
        if (other := LANGUAGES.get(path.suffix.lower())) and other.family == language.family
    ]
    project = Project(include_tests=include_tests)
    items: list[DiscoveryItem] = []
    for path in others:
        name = _relpath(path, folder)
        if path != file and not include_tests and is_test_source_path(Path(name)):
            continue
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        _collect(
            items,
            name,
            partial(scan_source_text, path, text, name, include_tests=include_tests, project=project),
        )
    start = f"{_relpath(file, folder)}:"
    code = [
        replace(item, location=f"{file.name}:{item.location.removeprefix(start)}")
        for item in scan_project(project, items)
        if item.location.startswith(start)
    ]
    return (*scan_path(file, include_code=False, include_tests=include_tests), *code)


def scan_path(
    target: str | Path,
    *,
    include_code: bool = True,
    include_tests: bool = False,
    suppressed_out: list[SuppressedFinding] | None = None,
    rules: RuleSet | None = None,
) -> tuple[DiscoveryItem, ...]:
    """Scan a directory or file for SSH keys, X.509 certs, manifests, lockfiles, configs, and source code.

    `rules` adds detection rules read with `pqaudit.rulefiles.load_rules`.
    """
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan path does not exist: {target}")

    base = root if root.is_dir() else root.parent
    items: list[DiscoveryItem] = []
    if root.is_dir() and is_image_folder(root):
        _collect(items, root.name, partial(scan_oci_folder, root, root.name))
        return tuple(items)

    project = Project(include_tests=include_tests)
    for file_path in _iter_files(root):
        rel_str = _relpath(file_path, base)
        rel_path = Path(rel_str)
        in_test_path = not include_tests and is_test_source_path(rel_path)

        read_as = set() if in_test_path else _kinds_of(file_path)
        if not read_as and not in_test_path and _is_program(file_path):
            read_as = {"binary"}
        try:
            if not read_as or file_path.stat().st_size > _size_limit(file_path, read_as):
                continue
        except OSError:
            continue
        if not include_code:
            read_as.discard("code")

        if "archive" in read_as:
            _collect(items, rel_str, partial(scan_archive_file, file_path, rel_str))
            continue
        if "binary" in read_as:
            _collect(items, rel_str, partial(_scan_program, file_path, rel_str))
            continue

        if not read_as:
            continue

        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        kinds = _FileKinds(
            infra_config="infra_config" in read_as,
            cloud_iac="cloud_iac" in read_as,
            code="code" in read_as,
            ai="ai" in read_as,
            key_or_cert="key_or_cert" in read_as,
            tests=include_tests,
            rules=rules,
            project=project,
        )
        _collect(
            items, rel_str, partial(_scan_text_file, file_path, text, rel_str, base, kinds, suppressed_out)
        )

    return tuple(scan_project(project, items, suppressed_out))
