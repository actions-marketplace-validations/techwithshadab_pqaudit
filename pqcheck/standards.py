"""Authoritative NIST, NSA CNSA 2.0, IETF, and international PQC standards registry."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

STANDARDS_LAST_REVIEWED = "2026-12-17"


@dataclass(frozen=True)
class StandardRecord:
    authority: str
    identifier: str
    title: str
    status: str
    algorithms: tuple[str, ...]
    key_deadline: str
    url: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "authority": self.authority,
            "identifier": self.identifier,
            "title": self.title,
            "status": self.status,
            "algorithms": list(self.algorithms),
            "key_deadline": self.key_deadline,
            "url": self.url,
        }


AUTHORITATIVE_STANDARDS: tuple[StandardRecord, ...] = (
    StandardRecord(
        authority="NIST",
        identifier="FIPS 203",
        title="Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)",
        status="Final (Aug 2024)",
        algorithms=("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"),
        key_deadline="Primary PQC replacement for RSA/ECDH/DH key establishment",
        url="https://csrc.nist.gov/pubs/fips/203/final",
    ),
    StandardRecord(
        authority="NIST",
        identifier="FIPS 204",
        title="Module-Lattice-Based Digital Signature Standard (ML-DSA)",
        status="Final (Aug 2024)",
        algorithms=("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"),
        key_deadline="Primary PQC replacement for RSA/ECDSA/Ed25519 signatures",
        url="https://csrc.nist.gov/pubs/fips/204/final",
    ),
    StandardRecord(
        authority="NIST",
        identifier="FIPS 205",
        title="Stateless Hash-Based Digital Signature Standard (SLH-DSA)",
        status="Final (Aug 2024)",
        algorithms=("SLH-DSA-128s/f", "SLH-DSA-192s/f", "SLH-DSA-256s/f"),
        key_deadline="Conservative hash-based backup signature standard",
        url="https://csrc.nist.gov/pubs/fips/205/final",
    ),
    StandardRecord(
        authority="NIST",
        identifier="SP 800-208",
        title="Recommendation for Stateful Hash-Based Signature Schemes",
        status="Final (Oct 2020)",
        algorithms=("LMS / HSS", "XMSS / XMSS^MT"),
        key_deadline="Approved for software/firmware signing with strict state management",
        url="https://csrc.nist.gov/pubs/sp/800/208/final",
    ),
    StandardRecord(
        authority="NIST",
        identifier="NIST IR 8547",
        title="Transition to Post-Quantum Cryptography Standards",
        status="Transition Guidance (2024)",
        algorithms=("RSA", "ECDSA", "ECDH", "EdDSA", "DH"),
        key_deadline="Deprecate classical public-key by 2030; disallow after 2035",
        url="https://csrc.nist.gov/pubs/ir/8547/ipd",
    ),
    StandardRecord(
        authority="NIST",
        identifier="HQC / FIPS 206",
        title="Round 4 Backup KEM (HQC) & Compact Lattice Signature (FN-DSA / FALCON)",
        status="Selected / Draft (2025)",
        algorithms=("HQC", "FN-DSA (FALCON)"),
        key_deadline="Track final FIPS publication; deploy ML-KEM/ML-DSA today",
        url="https://csrc.nist.gov/projects/post-quantum-cryptography",
    ),
    StandardRecord(
        authority="NSA",
        identifier="CNSA 2.0",
        title="Commercial National Security Algorithm Suite 2.0",
        status="Active Mandate (2022–2033)",
        algorithms=("ML-KEM-1024", "ML-DSA-87", "LMS", "XMSS", "AES-256", "SHA-384", "SHA-512"),
        key_deadline="Software/firmware signing 2025–2030; web/cloud/networking 2025–2033",
        url="https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF",
    ),
    StandardRecord(
        authority="IETF",
        identifier="TLS 1.3 & SSH Hybrid PQC",
        title="Hybrid Post-Quantum Key Exchange for TLS 1.3 and OpenSSH",
        status="Widely Deployed (2024–2026)",
        algorithms=("X25519MLKEM768", "SecP256r1MLKEM768", "mlkem768x25519-sha256"),
        key_deadline="Immediate HNDL mitigation on internet-facing TLS and SSH",
        url="https://datatracker.ietf.org/wg/tls/documents/",
    ),
    StandardRecord(
        authority="UK NCSC / BSI / ANSSI",
        identifier="European PQC Roadmaps",
        title="National PQC Migration Timelines & Hybrid Recommendations",
        status="Active Guidance",
        algorithms=("ML-KEM", "ML-DSA", "SLH-DSA", "FrodoKEM", "Classic McEliece"),
        key_deadline="NCSC: discover by 2028, high-priority by 2031, complete by 2035",
        url="https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
    ),
)


def render_standards_json() -> str:
    return json.dumps(
        {
            "last_reviewed": STANDARDS_LAST_REVIEWED,
            "standards": [s.to_dict() for s in AUTHORITATIVE_STANDARDS],
        },
        indent=2,
    )


def render_standards_text() -> str:
    lines = [
        f"Authoritative PQC Standards Registry (last reviewed: {STANDARDS_LAST_REVIEWED})",
        "=" * 74,
        "",
    ]
    for s in AUTHORITATIVE_STANDARDS:
        lines.append(f"[{s.authority}] {s.identifier} — {s.title}")
        lines.append(f"  Status:     {s.status}")
        lines.append(f"  Algorithms: {', '.join(s.algorithms)}")
        lines.append(f"  Guidance:   {s.key_deadline}")
        lines.append(f"  Source:     {s.url}")
        lines.append("")
    return "\n".join(lines).rstrip()
