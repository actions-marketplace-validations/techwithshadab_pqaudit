"""Crypto-agility scoring and anti-pattern assessment (pure Python stdlib).

Measures how easily an organization's codebase and infrastructure can rotate
from classical cryptography to NIST post-quantum algorithms without outages
or invasive code rewrites.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .classify import Exposure
from .risk import Priority, RemediationItem
from .ssh import SSHProbeResult
from .tls import TLSProbeResult, is_hybrid_pqc_group


@dataclass(frozen=True)
class AgilitySignal:
    """One concrete crypto-agility blocker or signal affecting rotation speed."""

    code: str
    severity: str
    deduction: int
    summary: str
    guidance: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "deduction": self.deduction,
            "summary": self.summary,
            "guidance": self.guidance,
        }


@dataclass(frozen=True)
class AgilityAssessment:
    """0-100 Crypto-Agility Score (or None/N/A if unverified), A-F Grade, and blockers."""

    score: int | None
    grade: str
    signals: tuple[AgilitySignal, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "grade": self.grade,
            "verified": self.score is not None,
            "signals": [s.to_dict() for s in self.signals],
        }


def _grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


_PQC_MARKERS = ("ml-kem", "ml-dsa", "slh-dsa", "x25519mlkem", "lms", "xmss", "hqc", "fn-dsa")


def compute_crypto_agility(
    plan: tuple[RemediationItem, ...],
    tls_probes: tuple[TLSProbeResult, ...] = (),
    ssh_probes: tuple[SSHProbeResult, ...] = (),
) -> AgilityAssessment:
    """Evaluate crypto-agility (0-100 / A-F, or N/A if unverified) from discovered assets and probes."""
    if not plan and not tls_probes and not ssh_probes:
        return AgilityAssessment(score=None, grade="N/A", signals=())

    score = 100
    signals: list[AgilitySignal] = []

    actionable = [e for e in plan if e.priority is not Priority.OK]

    # 1. Hardcoded classical algorithms in application source code
    code_hits = [e for e in actionable if e.item.source == "code"]
    if len(code_hits) >= 5:
        ded = 20
        score -= ded
        signals.append(
            AgilitySignal(
                code="HARDCODED_CODE_CRYPTO",
                severity="high",
                deduction=ded,
                summary=f"{len(code_hits)} hardcoded classical cryptographic call sites found in source code.",
                guidance="Abstract algorithm selection behind configuration or a crypto-agile library (e.g., Tink, JCA/EVP provider) to avoid manual code rewrites during rotation.",
            )
        )
    elif len(code_hits) >= 1:
        ded = 10
        score -= ded
        signals.append(
            AgilitySignal(
                code="HARDCODED_CODE_CRYPTO",
                severity="medium",
                deduction=ded,
                summary=f"{len(code_hits)} hardcoded classical cryptographic call site(s) found in source code.",
                guidance="Centralize cryptographic operations behind a single configurable wrapper so algorithms can be swapped cleanly.",
            )
        )

    # 2. Hardcoded certificate / public-key pinning (HPKP / SPKI pin)
    pinned_hits = [
        e
        for e in plan
        if any(tok in e.item.detail.lower() for tok in ("public-key-pins", "pin-sha256", "pinned certificate", "certificate pinning"))
    ]
    if pinned_hits:
        ded = 20
        score -= ded
        signals.append(
            AgilitySignal(
                code="PINNED_PUBLIC_KEY",
                severity="high",
                deduction=ded,
                summary=f"{len(pinned_hits)} hardcoded public-key or certificate pin(s) detected.",
                guidance="Remove static public-key pins (HPKP/SPKI pins); static pins break automated certificate renewal and block ML-DSA transitions.",
            )
        )

    # 3. Distinct legacy primitive sprawl
    distinct_legacy = {
        e.item.finding.primitive
        for e in actionable
        if e.item.finding.exposure is not Exposure.ACCEPTABLE
    }
    if len(distinct_legacy) >= 7:
        ded = 15
        score -= ded
        signals.append(
            AgilitySignal(
                code="PRIMITIVE_SPRAWL",
                severity="high",
                deduction=ded,
                summary=f"{len(distinct_legacy)} distinct non-PQC primitives across assets ({', '.join(sorted(distinct_legacy)[:5])}...).",
                guidance="Consolidate legacy algorithms onto a small standardized baseline (AES-256-GCM, SHA-384/512, hybrid ML-KEM, ML-DSA).",
            )
        )
    elif len(distinct_legacy) >= 4:
        ded = 10
        score -= ded
        signals.append(
            AgilitySignal(
                code="PRIMITIVE_SPRAWL",
                severity="medium",
                deduction=ded,
                summary=f"{len(distinct_legacy)} distinct non-PQC primitives detected.",
                guidance="Reduce algorithm diversity to streamline PQC testing and policy enforcement.",
            )
        )

    # 4. Long-lived or unmanaged certificates (>365d, expiring soon, or expired)
    cert_agility_hits = [
        e
        for e in plan
        if any(tok in e.item.detail for tok in ("EXPIRED", "EXPIRING SOON", ">365d"))
    ]
    if cert_agility_hits:
        ded = 15
        score -= ded
        signals.append(
            AgilitySignal(
                code="UNMANAGED_OR_LONG_LIVED_CERTS",
                severity="high",
                deduction=ded,
                summary=f"{len(cert_agility_hits)} expired, expiring, or long-lived (>365d) certificate(s) found.",
                guidance="Automate short-lived certificate issuance (ACME / cert-manager, <= 90 days) so PQC certificate rollouts happen without manual intervention.",
            )
        )

    # 5. Missing TLS 1.3 / hybrid PQC on live endpoints or server/cloud configs
    missing_hybrid_live = any(
        (not p.error and p.hybrid_pqc_supported is not True and not is_hybrid_pqc_group(p.negotiated_group))
        for p in tls_probes
    ) or any((not s.error and not s.pq_kex_supported) for s in ssh_probes)
    legacy_tls_config = any(
        e.item.source in ("config", "cloud_iac")
        and any(tok in e.item.detail.lower() for tok in ("lacks tls 1.3", "legacy tls", "deprecated tls"))
        for e in actionable
    )
    if missing_hybrid_live or legacy_tls_config:
        ded = 15
        score -= ded
        signals.append(
            AgilitySignal(
                code="MISSING_HYBRID_PQC_TRANSPORT",
                severity="medium",
                deduction=ded,
                summary="One or more TLS/SSH endpoints or configs lack TLS 1.3 or hybrid ML-KEM key exchange.",
                guidance="Enable TLS 1.3 + hybrid X25519MLKEM768 (and OpenSSH 9.9+ mlkem768x25519-sha256) at the edge/load balancer for immediate HNDL protection.",
            )
        )

    # 6. Firewall / middlebox intolerance to large ML-KEM ClientHello packets
    if any(p.middlebox_intolerance for p in tls_probes):
        ded = 20
        score -= ded
        signals.append(
            AgilitySignal(
                code="MIDDLEBOX_MLKEM_DROP",
                severity="high",
                deduction=ded,
                summary="A probed TLS endpoint dropped or reset a large hybrid ML-KEM ClientHello.",
                guidance="Upgrade or reconfigure middleboxes/firewalls/load balancers to permit fragmented >1.4 KB TLS 1.3 ClientHello messages.",
            )
        )

    # 7. Static or long-lived AI / Non-Human Identity (NHI) keys
    nhi_hits = [e for e in actionable if e.item.source == "ai_nhi"]
    if nhi_hits:
        ded = 15
        score -= ded
        signals.append(
            AgilitySignal(
                code="STATIC_OR_LONG_LIVED_NHI",
                severity="high",
                deduction=ded,
                summary=f"{len(nhi_hits)} static or long-lived non-human / agent identity credential(s) detected.",
                guidance="Replace static service-account keys and multi-day agent tokens with short-lived OIDC/SPIFFE credentials (<= 1h) to neutralize Harvest-Now-Forge-Later risk.",
            )
        )

    # Positive agility credit when PQC/hybrid is already deployed without hard blockers
    has_pqc = any(
        e.priority is Priority.OK
        and any(m in e.item.finding.primitive.lower() for m in _PQC_MARKERS)
        for e in plan
    )
    if has_pqc and not pinned_hits and not any(p.middlebox_intolerance for p in tls_probes):
        score = min(100, score + 5)

    final_score = max(0, min(100, score))
    return AgilityAssessment(
        score=final_score,
        grade=_grade_for_score(final_score),
        signals=tuple(signals),
    )
