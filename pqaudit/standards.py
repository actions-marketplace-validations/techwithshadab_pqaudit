"""Authoritative NIST, NSA CNSA 2.0, IETF, and international PQC standards registry."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

STANDARDS_LAST_REVIEWED = "2026-12-22"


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
        status="Final (Oct 2026)",
        algorithms=("RSA", "ECDSA", "ECDH", "EdDSA", "DH"),
        key_deadline="Deprecated after 2030 and disallowed after 2035, at every approved key size",
        url="https://csrc.nist.gov/pubs/ir/8547/final",
    ),
    StandardRecord(
        authority="NIST",
        identifier="HQC / FIPS 206",
        title="Backup KEM (HQC) & Compact Lattice Signature (FN-DSA / FALCON)",
        status="Selected; no public draft of either (Dec 2026)",
        algorithms=("HQC", "FN-DSA (FALCON)"),
        key_deadline="Not usable as standards yet; deploy ML-KEM/ML-DSA today",
        url="https://csrc.nist.gov/projects/post-quantum-cryptography",
    ),
    StandardRecord(
        authority="NSA",
        identifier="CNSA 2.0",
        title="Commercial National Security Algorithm Suite 2.0",
        status="In force for US National Security Systems (FAQ v2.2, Oct 2026)",
        algorithms=("ML-KEM-1024", "ML-DSA-87", "LMS", "XMSS", "AES-256", "SHA-384", "SHA-512"),
        key_deadline=(
            "New acquisitions from 1 Jan 2027; equipment that cannot support it phased out by "
            "31 Dec 2030; mandated for use by 31 Dec 2031"
        ),
        url="https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF",
    ),
    StandardRecord(
        authority="IETF",
        identifier="RFC 10024 (TLS 1.3 hybrids)",
        title="Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3",
        status="Proposed Standard (Aug 2026)",
        algorithms=("X25519MLKEM768 (Recommended)", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"),
        key_deadline="Immediate HNDL mitigation on internet-facing TLS",
        url="https://www.rfc-editor.org/rfc/rfc10024",
    ),
    StandardRecord(
        authority="IETF",
        identifier="RFC 9941 (SSH sntrup761)",
        title="SSH Key Exchange Method Using Hybrid Streamlined NTRU Prime sntrup761 and X25519",
        status="Informational (Apr 2026)",
        algorithms=("sntrup761x25519-sha512",),
        key_deadline="Post-quantum but not a NIST standard; prefer mlkem768x25519-sha256 (OpenSSH 9.9+)",
        url="https://www.rfc-editor.org/rfc/rfc9941",
    ),
    StandardRecord(
        authority="UK NCSC / BSI / ANSSI",
        identifier="European PQC Roadmaps",
        title="National PQC Migration Timelines & Hybrid Recommendations",
        status="Active Guidance",
        algorithms=("ML-KEM", "ML-DSA", "SLH-DSA", "FrodoKEM"),
        key_deadline="NCSC: discover by 2028, high-priority by 2031, complete by 2035",
        url="https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
    ),
    StandardRecord(
        authority="BSI",
        identifier="Classic McEliece notice",
        title="Notes on recent developments concerning Classic McEliece",
        status="Advises against new use (29 Sep 2026)",
        algorithms=("Classic McEliece",),
        key_deadline="Choose ML-KEM or FrodoKEM for new systems; no practical attack is known",
        url="https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf",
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
        lines.append(f"[{s.authority}] {s.identifier}: {s.title}")
        lines.append(f"  Status:     {s.status}")
        lines.append(f"  Algorithms: {', '.join(s.algorithms)}")
        lines.append(f"  Guidance:   {s.key_deadline}")
        lines.append(f"  Source:     {s.url}")
        lines.append("")
    return "\n".join(lines).rstrip()
