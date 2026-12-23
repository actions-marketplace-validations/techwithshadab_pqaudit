"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) exporter."""

from __future__ import annotations

from datetime import datetime, timezone
import json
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
) -> dict[str, Any]:
    """Build a CycloneDX 1.6 CBOM dictionary from an AuditReport."""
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
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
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


def render_cbom(report: AuditReport) -> str:
    """Serialize an AuditReport as a formatted CycloneDX 1.6 CBOM JSON string."""
    return json.dumps(build_cbom(report), indent=2)
