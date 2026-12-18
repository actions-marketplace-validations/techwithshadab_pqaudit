"""HNDL (Mosca's Theorem) risk weighting and small-organisation remediation prioritisation."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .classify import Category, Exposure
from .inventory import DiscoveryItem


class Priority(Enum):
    P0 = "P0"  # Immediate: classically broken or active HNDL risk on exposed assets
    P1 = "P1"  # Near-term: Shor-broken asymmetric crypto or internet-facing unknown
    P2 = "P2"  # Planned: Shor-broken signatures/internal keys, Grover-weakened long-lived, unknown
    P3 = "P3"  # Monitor: Grover-weakened with short data lifetime
    OK = "OK"  # No action required

    @property
    def rank(self) -> int:
        return {
            Priority.P0: 0,
            Priority.P1: 1,
            Priority.P2: 2,
            Priority.P3: 3,
            Priority.OK: 4,
        }[self]

    @property
    def label(self) -> str:
        return {
            Priority.P0: "P0 (Immediate)",
            Priority.P1: "P1 (Near-term)",
            Priority.P2: "P2 (Planned)",
            Priority.P3: "P3 (Monitor)",
            Priority.OK: "OK (Acceptable)",
        }[self]


class Effort(Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def estimate(self) -> str:
        return {
            Effort.NONE: "None",
            Effort.LOW: "Low (< 1 day: config or runtime update)",
            Effort.MEDIUM: "Medium (1-5 days: key/cert rotation & verification)",
            Effort.HIGH: "High (1-4 weeks: dependency or code migration)",
        }[self]

    @property
    def migration_years(self) -> float:
        return {
            Effort.NONE: 0.0,
            Effort.LOW: 0.25,
            Effort.MEDIUM: 0.75,
            Effort.HIGH: 1.5,
        }[self]


@dataclass(frozen=True)
class RemediationItem:
    item: DiscoveryItem
    priority: Priority
    effort: Effort
    hndl_at_risk: bool
    next_step: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "priority": self.priority.value,
            "priority_label": self.priority.label,
            "effort": self.effort.value,
            "effort_estimate": self.effort.estimate,
            "hndl_at_risk": self.hndl_at_risk,
            "next_step": self.next_step,
            "reason": self.reason,
            "discovery": self.item.to_dict(),
        }


def _estimate_effort(item: DiscoveryItem) -> Effort:
    if item.finding.exposure is Exposure.ACCEPTABLE and "EXPIRED" not in item.detail:
        return Effort.NONE
    if item.source == "config":
        return Effort.LOW
    if item.source == "code":
        return Effort.MEDIUM
    if item.source == "tls_endpoint":
        if item.finding.category in (Category.KEY_EXCHANGE, Category.SYMMETRIC, Category.HASH):
            return Effort.LOW
        return Effort.MEDIUM
    if item.source in ("certificate", "ssh_key"):
        return Effort.MEDIUM
    if item.location == "python:ssl":
        return Effort.LOW
    if item.source in ("environment", "manifest", "lockfile", "sbom", "archive"):
        return Effort.HIGH
    if item.source in ("cloud_iac", "k8s_pki"):
        return Effort.LOW
    return Effort.MEDIUM


def _suggest_next_step(item: DiscoveryItem) -> str:
    finding = item.finding
    if "EXPIRED" in item.detail:
        return (
            f"Renew the expired certificate at `{item.location}` immediately and "
            "automate renewals (e.g. ACME / Certbot / Caddy)."
        )
    if "EXPIRING SOON" in item.detail:
        return (
            f"Renew the soon-to-expire certificate at `{item.location}` and verify "
            "automated renewal is active."
        )
    if finding.exposure is Exposure.ACCEPTABLE:
        return "No immediate migration needed; keep dependencies patched."
    if item.source == "config":
        if finding.exposure is Exposure.CLASSICALLY_BROKEN:
            return (
                f"Update `{item.location}` immediately to disable legacy protocols/ciphers "
                f"and replace {finding.primitive} with {finding.replacement}."
            )
        return (
            f"Update `{item.location}` to enable hybrid post-quantum key exchange "
            f"(e.g. X25519MLKEM768 / mlkem768x25519-sha256) and prefer {finding.replacement}."
        )
    if finding.exposure is Exposure.CLASSICALLY_BROKEN:
        return (
            f"Replace {finding.primitive} immediately with {finding.replacement}. "
            "This is vulnerable to classical attacks today."
        )
    if finding.exposure is Exposure.UNKNOWN:
        return (
            f"Inspect `{item.location}` manually to identify the exact algorithm and "
            "map it against NIST PQC standards."
        )
    if item.source == "code":
        return (
            f"Update `{item.location}` to replace {finding.primitive} with {finding.replacement}."
        )
    if item.source == "tls_endpoint":
        if finding.category is Category.KEY_EXCHANGE:
            return (
                "Enable TLS 1.3 with hybrid X25519MLKEM768 key exchange on your CDN, "
                "load balancer, or reverse proxy (e.g., Cloudflare, Caddy, Nginx + OpenSSL 3.5+)."
            )
        if finding.category is Category.SYMMETRIC:
            return "Prefer AES-256-GCM or ChaCha20-Poly1305 in your TLS server cipher configuration."
        return (
            f"Plan certificate migration from {finding.primitive} to {finding.replacement} "
            "as your CA adds NIST PQC certificate support."
        )
    if item.source == "ssh_key":
        return (
            "Upgrade OpenSSH to 9.9+ (enables hybrid mlkem768x25519-sha256 key exchange by default) "
            "and inventory SSH keys for future ML-DSA migration."
        )
    if item.source == "certificate":
        return (
            f"Track certificate renewal for `{item.location}`; ensure automated ACME renewal "
            f"and prepare to adopt {finding.replacement} once supported by your CA."
        )
    if item.location == "python:ssl":
        return "Upgrade your Python/OS runtime to OpenSSL 3.5+ so TLS can negotiate hybrid ML-KEM."
    if item.source in ("environment", "manifest"):
        return (
            f"Audit how `{item.location}` uses {finding.primitive}; replace direct RSA/ECC "
            f"encryption with {finding.replacement} or delegate TLS to a PQC-capable proxy."
        )
    return f"Plan migration from {finding.primitive} to {finding.replacement}."


def assess_item(
    item: DiscoveryItem,
    *,
    data_lifetime_years: float = 5.0,
    quantum_horizon_years: float = 10.0,
) -> RemediationItem:
    """Apply Mosca's Theorem (X + Y >= Z) and exposure rules to score one discovery."""
    finding = item.finding
    effort = _estimate_effort(item)
    mosca_exceeded = (data_lifetime_years + effort.migration_years) >= quantum_horizon_years
    confidentiality_exposed = (
        finding.exposure is Exposure.BROKEN
        and finding.category in (Category.KEY_EXCHANGE, Category.ASYMMETRIC)
    )
    hndl_at_risk = confidentiality_exposed and mosca_exceeded

    if "EXPIRED" in item.detail:
        priority = Priority.P0
        reason = f"Certificate at `{item.location}` is expired; renew immediately to prevent outages and security failures."
    elif "classically weak < 2048 bits" in item.detail:
        priority = Priority.P0
        reason = f"{finding.primitive} key size is below 2048 bits (disallowed by NIST SP 800-131A against classical attacks today)."
    elif finding.exposure is Exposure.CLASSICALLY_BROKEN:
        priority = Priority.P0
        reason = f"{finding.primitive} is broken against classical attackers today."
    elif "EXPIRING SOON" in item.detail and finding.exposure is Exposure.ACCEPTABLE:
        priority = Priority.P1
        reason = f"Certificate at `{item.location}` expires within 30 days."
    elif finding.exposure is Exposure.ACCEPTABLE:
        priority = Priority.OK
        reason = f"{finding.primitive} meets current post-quantum readiness guidance."
    elif hndl_at_risk and item.internet_facing:
        priority = Priority.P0
        reason = (
            f"Internet-facing {finding.primitive} exceeds Mosca's threshold "
            f"({data_lifetime_years:g}y data + {effort.migration_years:g}y migration >= "
            f"{quantum_horizon_years:g}y horizon); vulnerable to harvest-now-decrypt-later."
        )
    elif hndl_at_risk:
        priority = Priority.P1
        reason = (
            f"{finding.primitive} protects data with {data_lifetime_years:g}y confidentiality "
            f"lifetime (X+Y >= {quantum_horizon_years:g}y horizon); at HNDL risk."
        )
    elif finding.exposure is Exposure.BROKEN:
        if item.internet_facing or mosca_exceeded:
            priority = Priority.P1
            reason = f"{finding.primitive} is broken by Shor's algorithm and needs scheduled migration."
        else:
            priority = Priority.P2
            reason = f"{finding.primitive} is broken by Shor's algorithm; schedule migration ahead of horizon."
    elif finding.exposure is Exposure.UNKNOWN:
        priority = Priority.P1 if item.internet_facing else Priority.P2
        reason = "Unknown cryptography is treated as a finding until reviewed."
    elif finding.exposure is Exposure.WEAKENED:
        if mosca_exceeded:
            priority = Priority.P2
            reason = (
                f"{finding.primitive} is weakened by Grover's algorithm and protects "
                f"long-lived data ({data_lifetime_years:g}y)."
            )
        else:
            priority = Priority.P3
            reason = f"{finding.primitive} is weakened by Grover's algorithm; upgrade during normal refreshes."
    else:
        priority = Priority.P2
        reason = "Requires review."

    return RemediationItem(
        item=item,
        priority=priority,
        effort=effort,
        hndl_at_risk=hndl_at_risk,
        next_step=_suggest_next_step(item),
        reason=reason,
    )


def build_remediation_plan(
    items: list[DiscoveryItem] | tuple[DiscoveryItem, ...],
    *,
    data_lifetime_years: float = 5.0,
    quantum_horizon_years: float = 10.0,
    lifetime_resolver: Callable[[str], float] | None = None,
) -> tuple[RemediationItem, ...]:
    """Score, deduplicate, and rank discovered items from highest priority to lowest."""
    # Deduplicate by (source, location, canonical primitive)
    unique: dict[tuple[str, str, str], DiscoveryItem] = {}
    for item in items:
        key = (item.source, item.location, item.finding.primitive)
        if key not in unique:
            unique[key] = item

    assessed = [
        assess_item(
            item,
            data_lifetime_years=(
                lifetime_resolver(item.location)
                if lifetime_resolver is not None
                else data_lifetime_years
            ),
            quantum_horizon_years=quantum_horizon_years,
        )
        for item in unique.values()
    ]
    effort_order = {
        Effort.LOW: 0,
        Effort.MEDIUM: 1,
        Effort.HIGH: 2,
        Effort.NONE: 3,
    }
    # Sort: highest priority first, HNDL first, lowest effort (quick wins!) first, then location
    assessed.sort(
        key=lambda r: (
            r.priority.rank,
            0 if r.hndl_at_risk else 1,
            effort_order[r.effort],
            r.item.location.lower(),
        )
    )
    return tuple(assessed)


_PQC_PRIMITIVE_MARKERS: tuple[str, ...] = (
    "ML-KEM",
    "ML-DSA",
    "SLH-DSA",
    "LMS",
    "XMSS",
    "FN-DSA",
    "HQC",
    "X25519MLKEM",
    "Classic McEliece",
    "FrodoKEM",
)


def _is_pqc_primitive(name: str) -> bool:
    return any(marker in name for marker in _PQC_PRIMITIVE_MARKERS)


def compute_readiness_score(plan: tuple[RemediationItem, ...] | list[RemediationItem]) -> tuple[int, str]:
    """Compute a 0-100 post-quantum readiness score and A-F letter grade.

    Scores by distinct (priority, primitive) risk classes with per-priority caps and
    a modest breadth penalty for widespread P0/P1 call sites so large repositories are
    not unfairly collapsed to 0/100 by repeated occurrences of a single algorithm.
    Grants a +8 PQC adoption credit when NIST PQC/hybrid primitives are present and
    no P0 findings remain.
    """
    distinct_by_prio: dict[Priority, set[str]] = {p: set() for p in Priority}
    p0_p1_total = 0
    has_pqc_ok = False

    for entry in plan:
        prim = entry.item.finding.primitive
        distinct_by_prio[entry.priority].add(prim)
        if entry.priority in (Priority.P0, Priority.P1):
            p0_p1_total += 1
        elif entry.priority is Priority.OK and _is_pqc_primitive(prim):
            has_pqc_ok = True

    def _tier_deduction(count: int, first: int, extra: int, cap: int) -> int:
        if count <= 0:
            return 0
        return min(cap, first + max(0, count - 1) * extra)

    p0_ded = _tier_deduction(len(distinct_by_prio[Priority.P0]), first=25, extra=15, cap=55)
    p1_ded = _tier_deduction(len(distinct_by_prio[Priority.P1]), first=12, extra=8, cap=40)
    p2_ded = _tier_deduction(len(distinct_by_prio[Priority.P2]), first=5, extra=5, cap=15)
    p3_ded = _tier_deduction(len(distinct_by_prio[Priority.P3]), first=2, extra=2, cap=6)

    # Modest breadth penalty for widespread P0/P1 exposure across many sites (max -10)
    distinct_high = len(distinct_by_prio[Priority.P0]) + len(distinct_by_prio[Priority.P1])
    extra_sites = max(0, p0_p1_total - distinct_high)
    breadth_ded = min(10, extra_sites // 25)

    pqc_bonus = 8 if (has_pqc_ok and len(distinct_by_prio[Priority.P0]) == 0) else 0

    score = 100 - (p0_ded + p1_ded + p2_ded + p3_ded + breadth_ded) + pqc_bonus
    score = max(0, min(100, score))

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return (score, grade)
