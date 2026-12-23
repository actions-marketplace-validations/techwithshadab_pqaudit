"""CycloneDX Cryptographic Bill of Materials (CBOM) exporter: version 1.6, or 1.7 on request."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any
import uuid

from . import ORGANIZATION, __version__
from .classify import Category, Exposure
from .inventory import split_location
from .report import AuditReport

# Representative OIDs and security levels for CycloneDX 1.6 cryptoProperties
_CBOM_ALGORITHM_META: dict[str, dict[str, Any]] = {
    "RSA": {
        "primitive": "pke",
        "oid": "1.2.840.113549.1.1.1",
        "classicalSecurityLevel": 112,
        "nistQuantumSecurityLevel": 0,
    },
    "ECDSA": {
        "primitive": "signature",
        "oid": "1.2.840.10045.2.1",
        "classicalSecurityLevel": 128,
        "nistQuantumSecurityLevel": 0,
    },
    "ECDH": {
        "primitive": "key-agree",
        "oid": "1.2.840.10045.2.1",
        "classicalSecurityLevel": 128,
        "nistQuantumSecurityLevel": 0,
    },
    "Finite-field Diffie-Hellman": {
        "primitive": "key-agree",
        "oid": "1.2.840.113549.1.3.1",
        "classicalSecurityLevel": 112,
        "nistQuantumSecurityLevel": 0,
    },
    "DSA": {
        "primitive": "signature",
        "oid": "1.2.840.10040.4.1",
        "classicalSecurityLevel": 112,
        "nistQuantumSecurityLevel": 0,
    },
    "Ed25519": {
        "primitive": "signature",
        "oid": "1.3.101.112",
        "classicalSecurityLevel": 128,
        "nistQuantumSecurityLevel": 0,
    },
    "Ed448": {
        "primitive": "signature",
        "oid": "1.3.101.113",
        "classicalSecurityLevel": 224,
        "nistQuantumSecurityLevel": 0,
    },
    "X25519": {
        "primitive": "key-agree",
        "oid": "1.3.101.110",
        "classicalSecurityLevel": 128,
        "nistQuantumSecurityLevel": 0,
    },
    "X448": {
        "primitive": "key-agree",
        "oid": "1.3.101.111",
        "classicalSecurityLevel": 224,
        "nistQuantumSecurityLevel": 0,
    },
    "AES (key size not seen)": {
        "primitive": "block-cipher",
    },
    "HMAC": {
        "primitive": "mac",
    },
    "HMAC-SHA-1": {
        "primitive": "mac",
    },
    "HMAC-MD5": {
        "primitive": "mac",
    },
    "KMAC": {
        "primitive": "mac",
    },
    "XSalsa20-Poly1305": {
        "primitive": "ae",
        "classicalSecurityLevel": 256,
        "nistQuantumSecurityLevel": 5,
    },
    "AES-128": {
        "primitive": "block-cipher",
        "oid": "2.16.840.1.101.3.4.1.6",
        "classicalSecurityLevel": 128,
        "nistQuantumSecurityLevel": 1,
    },
    "AES-192": {
        "primitive": "block-cipher",
        "oid": "2.16.840.1.101.3.4.1.26",
        "classicalSecurityLevel": 192,
        "nistQuantumSecurityLevel": 3,
    },
    "AES-256": {
        "primitive": "block-cipher",
        "oid": "2.16.840.1.101.3.4.1.46",
        "classicalSecurityLevel": 256,
        "nistQuantumSecurityLevel": 5,
    },
    "ChaCha20-Poly1305": {
        "primitive": "ae",
        "classicalSecurityLevel": 256,
        "nistQuantumSecurityLevel": 5,
    },
    "SHA-256": {
        "primitive": "hash",
        "oid": "2.16.840.1.101.3.4.2.1",
        "classicalSecurityLevel": 128,
        "nistQuantumSecurityLevel": 2,
    },
    "SHA-384": {
        "primitive": "hash",
        "oid": "2.16.840.1.101.3.4.2.2",
        "classicalSecurityLevel": 192,
        "nistQuantumSecurityLevel": 4,
    },
    "SHA-512": {
        "primitive": "hash",
        "oid": "2.16.840.1.101.3.4.2.3",
        "classicalSecurityLevel": 256,
        "nistQuantumSecurityLevel": 5,
    },
    "SHA-1": {
        "primitive": "hash",
        "oid": "1.3.14.3.2.26",
        "classicalSecurityLevel": 0,
        "nistQuantumSecurityLevel": 0,
    },
    "MD5": {
        "primitive": "hash",
        "oid": "1.2.840.113549.2.5",
        "classicalSecurityLevel": 0,
        "nistQuantumSecurityLevel": 0,
    },
    "3DES": {
        "primitive": "block-cipher",
        "oid": "1.2.840.113549.3.7",
        "classicalSecurityLevel": 0,
        "nistQuantumSecurityLevel": 0,
    },
    "RC4": {
        "primitive": "stream-cipher",
        "oid": "1.2.840.113549.3.4",
        "classicalSecurityLevel": 0,
        "nistQuantumSecurityLevel": 0,
    },
    "ML-KEM (FIPS 203)": {
        "primitive": "kem",
        "oid": "2.16.840.1.101.3.4.4.2",
        "classicalSecurityLevel": 192,
        "nistQuantumSecurityLevel": 3,
    },
    "ML-DSA (FIPS 204)": {
        "primitive": "signature",
        "oid": "2.16.840.1.101.3.4.3.18",
        "classicalSecurityLevel": 192,
        "nistQuantumSecurityLevel": 3,
    },
    "SLH-DSA (FIPS 205)": {
        "primitive": "signature",
        "oid": "2.16.840.1.101.3.4.3.20",
        "classicalSecurityLevel": 128,
        "nistQuantumSecurityLevel": 1,
    },
    "ML-KEM-512 (FIPS 203)": {
        "primitive": "kem",
        "oid": "2.16.840.1.101.3.4.4.1",
        "classicalSecurityLevel": 128,
        "nistQuantumSecurityLevel": 1,
    },
    "ML-KEM-768 (FIPS 203)": {
        "primitive": "kem",
        "oid": "2.16.840.1.101.3.4.4.2",
        "classicalSecurityLevel": 192,
        "nistQuantumSecurityLevel": 3,
    },
    "ML-KEM-1024 (FIPS 203)": {
        "primitive": "kem",
        "oid": "2.16.840.1.101.3.4.4.3",
        "classicalSecurityLevel": 256,
        "nistQuantumSecurityLevel": 5,
    },
    **{
        f"ML-DSA-{size} (FIPS 204)": {
            "primitive": "signature",
            "oid": f"2.16.840.1.101.3.4.3.{arc}",
            "classicalSecurityLevel": bits,
            "nistQuantumSecurityLevel": level,
        }
        for size, arc, bits, level in ((44, 17, 128, 2), (65, 18, 192, 3), (87, 19, 256, 5))
    },
    # RFC 10073 has several identifiers for each, one per classical partner, so none is given here.
    **{
        f"Composite ML-DSA-{size}": {
            "primitive": "signature",
            "classicalSecurityLevel": bits,
            "nistQuantumSecurityLevel": level,
        }
        for size, bits, level in ((44, 128, 2), (65, 192, 3), (87, 256, 5))
    },
    "Hybrid X25519MLKEM768": {
        "primitive": "kem",
        "classicalSecurityLevel": 192,
        "nistQuantumSecurityLevel": 3,
    },
    "Hybrid SecP256r1MLKEM768": {
        "primitive": "kem",
        "classicalSecurityLevel": 192,
        "nistQuantumSecurityLevel": 3,
    },
    "Hybrid SecP384r1MLKEM1024": {
        "primitive": "kem",
        "classicalSecurityLevel": 256,
        "nistQuantumSecurityLevel": 5,
    },
}

DEFAULT_CBOM_SPEC = "1.6"
CBOM_SPECS = ("1.6", "1.7")

# CycloneDX 1.7 added a fixed list of algorithm families and one of curves. A name is left out
# where one family would be a guess: RSA alone does not say how it is padded, and a hybrid is two.
_FAMILIES: dict[str, str] = {
    "3DES": "3DES", "DES": "DES", "RC2": "RC2", "RC4": "RC4", "IDEA": "IDEA", "SEED": "SEED", "SM4": "SM4",
    "Blowfish": "Blowfish", "Twofish": "Twofish", "Serpent": "Serpent", "CAST5": "CAST5",
    "ChaCha20-Poly1305": "ChaCha20", "XChaCha20-Poly1305": "ChaCha20", "XSalsa20-Poly1305": "Salsa20",
    "Poly1305": "Poly1305", "HMAC": "HMAC", "HMAC-SHA-1": "HMAC", "HMAC-MD5": "HMAC",
    "MD2": "MD2", "MD4": "MD4", "MD5": "MD5", "SHA-1": "SHA-1", "SM3": "SM3", "RIPEMD-160": "RIPEMD",
    "BLAKE2b": "BLAKE2", "BLAKE2s": "BLAKE2", "BLAKE3": "BLAKE3",
    "Argon2": "Argon2", "HKDF": "HKDF", "PBKDF2": "PBKDF2", "bcrypt": "bcrypt", "scrypt": "scrypt",
    "DSA": "DSA", "ECDSA": "ECDSA", "Ed25519": "EdDSA", "Ed448": "EdDSA", "BLS12-381": "BLS", "SM2": "SM2",
    "ECDH": "ECDH", "X25519": "ECDH", "X448": "ECDH", "Finite-field Diffie-Hellman": "FFDH",
    "ECIES": "ECIES", "ElGamal": "ElGamal", "MQV / ECMQV": "MQV", "SRP": "SRP",
    "LMS / HSS (SP 800-208)": "LMS", "XMSS / XMSS^MT (SP 800-208)": "XMSS",
}
_FAMILY_PREFIXES: tuple[tuple[str, str], ...] = (
    ("AES", "AES"), ("ARIA-", "ARIA"), ("Camellia-", "CAMELLIA"), ("SHA3-", "SHA-3"), ("SHAKE", "SHA-3"),
    ("SHA-", "SHA-2"), ("ML-KEM", "ML-KEM"), ("ML-DSA", "ML-DSA"), ("SLH-DSA", "SLH-DSA"),
)
_CURVES: dict[str, str] = {
    "X25519": "other/Curve25519", "X448": "other/Curve448", "Ed25519": "other/Ed25519", "Ed448": "other/Ed448",
    "secp256k1": "secg/secp256k1", "BLS12-381": "bls/BLS12-381",
}
_PARAMETER_SET = re.compile(r"(?:AES|ARIA|Camellia|SHA|SHA3|ML-KEM|ML-DSA)-(\d{2,4}(?:/256)?)(?: \(FIPS \d+\))?")


def spec_17_properties(name: str) -> dict[str, str]:
    """The algorithm fields that CycloneDX 1.7 has for one of pqaudit's algorithm names."""
    found: dict[str, str] = {}
    family = _FAMILIES.get(name) or next((f for start, f in _FAMILY_PREFIXES if name.startswith(start)), None)
    if family:
        found["algorithmFamily"] = family
    if name in _CURVES:
        found["ellipticCurve"] = _CURVES[name]
    size = _PARAMETER_SET.fullmatch(name)
    if size and name != "SHA-1":
        found["parameterSetIdentifier"] = size[1]
    return found


def check_spec(version: str) -> str:
    """Return a supported CycloneDX version unchanged, and refuse any other."""
    if version not in CBOM_SPECS:
        raise ValueError(f"CycloneDX {version} is not supported. Choose from: {', '.join(CBOM_SPECS)}")
    return version


_CATEGORY_TO_CDX_PRIMITIVE: dict[Category, str] = {
    Category.KEY_EXCHANGE: "key-agree",
    Category.SIGNATURE: "signature",
    Category.ASYMMETRIC: "pke",
    Category.SYMMETRIC: "block-cipher",
    Category.HASH: "hash",
    Category.UNKNOWN: "unknown",
}


def _occurrence(location: str, source: str) -> dict[str, Any]:
    """Where a finding is, with the line number in the field CycloneDX has for it."""
    path, line = split_location(location, source)
    place: dict[str, Any] = {"location": path} if line is None else {"location": path, "line": line}
    return {**place, "additionalContext": f"source={source}"}


def build_cbom(
    report: AuditReport,
    *,
    timestamp: str | None = None,
    serial_number: str | None = None,
    spec_version: str = DEFAULT_CBOM_SPEC,
) -> dict[str, Any]:
    """Build a CycloneDX CBOM dictionary from an AuditReport, as version 1.6 or 1.7."""
    check_spec(spec_version)
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    serial = serial_number or f"urn:uuid:{uuid.uuid4()}"

    components: list[dict[str, Any]] = []
    for idx, entry in enumerate(report.plan, start=1):
        d = entry.item
        finding = d.finding
        meta = _CBOM_ALGORITHM_META.get(finding.primitive, {})

        cdx_primitive = meta.get(
            "primitive",
            _CATEGORY_TO_CDX_PRIMITIVE.get(finding.category, "unknown"),
        )
        alg_props: dict[str, Any] = {
            "primitive": cdx_primitive,
            "cryptoFunctions": _crypto_functions(finding.category),
        }
        if "classicalSecurityLevel" in meta:
            alg_props["classicalSecurityLevel"] = meta["classicalSecurityLevel"]
        if "nistQuantumSecurityLevel" in meta:
            alg_props["nistQuantumSecurityLevel"] = meta["nistQuantumSecurityLevel"]
        elif finding.exposure in (Exposure.BROKEN, Exposure.CLASSICALLY_BROKEN):
            alg_props["nistQuantumSecurityLevel"] = 0
        if spec_version != "1.6":
            alg_props.update(spec_17_properties(finding.primitive))

        crypto_props: dict[str, Any] = {
            "assetType": "algorithm",
            "algorithmProperties": alg_props,
        }
        if "oid" in meta:
            crypto_props["oid"] = meta["oid"]

        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-asset-{idx}",
            "name": finding.primitive,
            "description": d.detail,
            "cryptoProperties": crypto_props,
            "evidence": {
                "occurrences": [_occurrence(d.location, d.source)]
            },
            "properties": [
                {"name": "pqaudit:priority", "value": entry.priority.value},
                {"name": "pqaudit:exposure", "value": finding.exposure.value},
                {"name": "pqaudit:hndl_at_risk", "value": str(entry.hndl_at_risk).lower()},
                {"name": "pqaudit:effort", "value": entry.effort.value},
                {"name": "pqaudit:replacement", "value": finding.replacement},
            ],
        }
        components.append(component)

    return {
        "$schema": f"http://cyclonedx.org/schema/bom-{spec_version}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqaudit",
                        "publisher": ORGANIZATION,
                        "version": __version__,
                    }
                ]
            },
            "properties": [
                {"name": "pqaudit:python_version", "value": report.environment.python_version},
                {
                    "name": "pqaudit:openssl_version",
                    "value": report.environment.openssl_version or "unavailable",
                },
                {"name": "pqaudit:data_lifetime_years", "value": f"{report.data_lifetime_years:g}"},
                {"name": "pqaudit:quantum_horizon_years", "value": f"{report.quantum_horizon_years:g}"},
                *(
                    [{"name": "pqaudit:quantum_horizon_reason", "value": report.horizon_reason}]
                    if report.horizon_reason
                    else []
                ),
            ],
        },
        "components": components,
    }


def _crypto_functions(category: Category) -> list[str]:
    return {
        Category.KEY_EXCHANGE: ["keyderive", "encapsulate"],
        Category.SIGNATURE: ["sign", "verify"],
        Category.ASYMMETRIC: ["encrypt", "decrypt", "sign", "verify"],
        Category.SYMMETRIC: ["encrypt", "decrypt"],
        Category.HASH: ["digest"],
        Category.UNKNOWN: ["other"],
    }[category]


def render_cbom(report: AuditReport, spec_version: str = DEFAULT_CBOM_SPEC) -> str:
    """Serialize an AuditReport as a formatted CycloneDX CBOM JSON string."""
    return json.dumps(build_cbom(report, spec_version=spec_version), indent=2)
