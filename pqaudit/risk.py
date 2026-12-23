"""Scoring v2 engine: Mosca HNDL timing, CARAF impact/confidence weighting,
cryptanalytic qubit tiers, coverage/maturity rating, Score Waterfall, and
What-If Quick Wins simulation (pure Python stdlib).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timezone
from enum import Enum
import os
import re
from typing import Any

from .classify import NOT_ADVISED_MARKER, PRE_STANDARD_MARKER, Category, Exposure
from .inventory import BEHIND_HYBRID_NOTE, PPK_NOTE, PREFERS_CLASSICAL_NOTE, DiscoveryItem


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

    @property
    def days_weight(self) -> float:
        return {
            Effort.NONE: 0.1,
            Effort.LOW: 0.5,
            Effort.MEDIUM: 3.0,
            Effort.HIGH: 12.0,
        }[self]


class UsageRole(Enum):
    """Distinguishes HNDL confidentiality exposure from long-term signing and ephemeral auth."""

    CONFIDENTIALITY_TRANSIT = "confidentiality_transit"
    CONFIDENTIALITY_AT_REST = "confidentiality_at_rest"
    LONG_TERM_SIGNING = "long_term_signing"
    EPHEMERAL_AUTH = "ephemeral_auth"
    NON_SECURITY = "non_security"
    TEST_FIXTURE = "test_fixture"
    IMPLEMENTATION = "implementation"
    GENERAL = "general"


class QubitTier(Enum):
    """Cryptanalytic urgency ordering based on logical/physical qubit requirements."""

    T0_CLASSICAL = "T0_classical"
    T1_SHOR_ECC_RSA2048 = "T1_shor_ecc_rsa2048"
    T2_SHOR_LARGE = "T2_shor_large"
    T3_GROVER = "T3_grover"
    T4_PQC_SAFE = "T4_pqc_safe"

    @property
    def rank(self) -> int:
        return {
            QubitTier.T0_CLASSICAL: 0,
            QubitTier.T1_SHOR_ECC_RSA2048: 1,
            QubitTier.T2_SHOR_LARGE: 2,
            QubitTier.T3_GROVER: 3,
            QubitTier.T4_PQC_SAFE: 4,
        }[self]


class DataTier(Enum):
    """CARAF business impact / data classification multiplier."""

    PUBLIC = "public"
    INTERNAL = "internal"
    STANDARD = "standard"
    CONFIDENTIAL = "confidential"
    REGULATED = "regulated"
    SOVEREIGN = "sovereign"

    @property
    def weight(self) -> float:
        return {
            DataTier.PUBLIC: 0.5,
            DataTier.INTERNAL: 0.8,
            DataTier.STANDARD: 1.0,
            DataTier.CONFIDENTIAL: 1.25,
            DataTier.REGULATED: 1.4,
            DataTier.SOVEREIGN: 1.5,
        }[self]


# The last year in which NIST IR 8547 allows RSA, elliptic curves and Diffie-Hellman.
PLANNING_YEAR = 2035


def years_to_planning_deadline(today: date | None = None) -> float:
    """Whole years left until 2035, the planning horizon when none is given.

    Nobody can say when a quantum computer will break RSA. NIST has said when it stops
    allowing RSA, so that is the date to plan for. `SOURCE_DATE_EPOCH` fixes "today" for a
    report that has to come out the same on another day.
    """
    if today is None:
        epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
        now = datetime.fromtimestamp(int(epoch), timezone.utc) if epoch.isdigit() else datetime.now(timezone.utc)
        today = now.date()
    return float(max(0, PLANNING_YEAR - today.year))


PLANNING_REASON = (
    f"the years left until {PLANNING_YEAR}, after which NIST IR 8547 disallows RSA, elliptic curves and "
    "Diffie-Hellman"
)


def resolve_horizon(years: float | None, reason: str = "set for this run") -> tuple[float, str]:
    """The planning horizon to use, and why it is what it is."""
    if years is None:
        return years_to_planning_deadline(), PLANNING_REASON
    return years, reason


@dataclass(frozen=True)
class OrgProfile:
    """Organization size/sector calibration for Mosca's X, Y, and Z."""

    name: str
    data_lifetime_years: float
    migration_scale: float
    fixed_horizon_years: float | None
    summary: str

    @property
    def quantum_horizon_years(self) -> float:
        fixed = self.fixed_horizon_years
        return years_to_planning_deadline() if fixed is None else fixed

    @property
    def horizon_reason(self) -> str:
        return PLANNING_REASON if self.fixed_horizon_years is None else f"set by the `{self.name}` profile"


ORG_PROFILES: dict[str, OrgProfile] = {
    "startup": OrgProfile(
        name="startup",
        data_lifetime_years=3.0,
        migration_scale=0.35,
        fixed_horizon_years=None,
        summary="Cloud-native small team with fast edge/CDN configuration changes.",
    ),
    "smb": OrgProfile(
        name="smb",
        data_lifetime_years=5.0,
        migration_scale=1.0,
        fixed_horizon_years=None,
        summary="Standard baseline (5y data lifetime, horizon at NIST's 2035 deadline).",
    ),
    "enterprise": OrgProfile(
        name="enterprise",
        data_lifetime_years=10.0,
        migration_scale=2.0,
        fixed_horizon_years=8.0,
        summary="Multi-team enterprise PKI and vendor dependency cycles (2029/2030 target).",
    ),
    "regulated-fin-health": OrgProfile(
        name="regulated-fin-health",
        data_lifetime_years=15.0,
        migration_scale=2.5,
        fixed_horizon_years=7.0,
        summary="Financial/healthcare regulated records (HIPAA/PCI/DORA/FS-ISAC) with HSM/vendor cycles.",
    ),
    "gov-defense": OrgProfile(
        name="gov-defense",
        data_lifetime_years=25.0,
        migration_scale=3.0,
        fixed_horizon_years=5.0,
        summary="National security / critical infrastructure long-term secrets (CNSA 2.0).",
    ),
}

TARGET_TYPES: tuple[str, ...] = (
    "app",
    "library",
    "protocol",
    "infra",
    "ai-agent",
    "crypto-library",
    "consensus-bound",
)

_CONFIDENCE_WEIGHTS: dict[str, float] = {
    "high": 1.0,
    "medium": 0.6,
    "low": 0.25,
    "non_security": 0.0,
}

_CONFIDENCE_RANK: dict[str, int] = {
    "high": 3,
    "medium": 2,
    "low": 1,
    "non_security": 0,
}

_PQC_PRIMITIVE_MARKERS: tuple[str, ...] = (
    "ML-KEM",
    "ML-DSA",
    "SLH-DSA",
    "LMS",
    "XMSS",
    "FN-DSA",
    "HQC",
    "MLKEM",
    "sntrup761",
    "Classic McEliece",
    "FrodoKEM",
)

_UNSAFE_DRAFT_PQC_RE = re.compile(r"(?i)\b(kyber512|kyber-512|draft00|sike|sidh|rainbow)\b")

# Primitives fixed by a public blockchain's consensus rules. A single project
# cannot migrate these without network-wide agreement, so grading them against a
# migration deadline produces a number nobody can act on. They are inventoried
# and reported, never deducted.
_CONSENSUS_PRIMITIVE_RE = re.compile(
    r"(?i)\b(secp256k1|ecdsa|ripemd-?160|keccak|sha3|sha-?256|sha-?2)\b"
)

# Test suites, fixture corpora and documentation deliberately contain weak and
# expired cryptography: that is what they are for. A test certificate signed with
# MD5 is not production debt, and scoring it as such destroys the score of any
# project that tests its own cryptography. pyca/cryptography scored 0/100 because
# 320 of its 331 findings were test vectors.
# Categories a cryptographic library exists to implement on behalf of callers.
# `crypto-library` means the project *provides* primitives (pyca/cryptography,
# CIRCL, rustls); plain `library` means it *consumes* them (curl, requests), and
# those are scored normally.
_LIBRARY_IMPLEMENTATION_CATEGORIES = (
    Category.KEY_EXCHANGE,
    Category.SIGNATURE,
    Category.ASYMMETRIC,
    Category.SYMMETRIC,
    Category.HASH,
)

_TEST_PATH_RE = re.compile(
    r"(?i)(^|[/\\])("
    r"tests?|testing|test[_-]?data|_?vectors?|[a-z0-9_]*_vectors|fixtures?|"
    r"mocks?|examples?|samples?|benchmarks?|docs?|documentation|spec|specs"
    r")([/\\]|$)"
)


def is_test_fixture_path(location: str) -> bool:
    """True when a finding's path looks like test, fixture or documentation material."""
    path = location.split(":", 1)[0].replace("\\", "/")
    if _TEST_PATH_RE.search(path):
        return True
    name = path.rsplit("/", 1)[-1].lower()
    stem = name.rsplit(".", 1)[0]
    return name.startswith(("test_", "test-", "conftest")) or stem.endswith(
        ("_test", "-test", "_spec", ".spec", "_tests")
    )
_PQC_SIG_MARKERS: tuple[str, ...] = ("ML-DSA", "SLH-DSA", "LMS", "XMSS", "FN-DSA")
_PQC_KEM_MARKERS: tuple[str, ...] = ("ML-KEM", "MLKEM", "HQC", "Classic McEliece", "FrodoKEM")
_EPHEMERAL_JWT_RE = re.compile(r"(?i)\b(jsonwebtoken|pyjwt|jose|jwt\.|rs256|es256|ps256)\b")
# The same in what a finding says, where the names of token algorithms and libraries mean nothing else.
_TOKEN_RE = re.compile(
    r"(?i)\b(?:jsonwebtoken|pyjwt|jjwt|identitymodel\.tokens|jose|jw[ast]|(?:rs|es|ps)(?:256|384|512)|es256k)\b"
    r"|`eddsa` \((?:in a list of algorithms|named as the algorithm)\)"
)
# RSA both encrypts and signs. A signature cannot be read later, however long somebody keeps it.
_ENCRYPTS_RE = re.compile(r"(?i)oaep|rsa1_5|encrypt|decrypt|encipher|wrap|key exchange")
_SIGNS_RE = re.compile(
    r"\bsign|_sign|Sign|SIGN|[Vv]erif|VERIF|(?i:withrsa|rsassa|rsa[-_]?pss|\bpss|_pss|pkcs1_(?:\d+_)*sha|rsa-sha\d)"
)
_LARGE_MODULUS_RE = re.compile(r"(?i)\b(rsa[-_ ]?(?:3072|4096)|p-?384|p-?521|secp384r1|secp521r1|x448|ed448)\b")


def resolve_org_profile(name: str | None) -> OrgProfile:
    key = (name or "smb").strip().lower().replace("_", "-")
    if key == "solo":
        key = "startup"
    if key not in ORG_PROFILES:
        valid = ", ".join(sorted(ORG_PROFILES))
        raise ValueError(f"Unknown org profile '{name}'. Choose from: {valid}")
    return ORG_PROFILES[key]


def resolve_target_type(name: str | None) -> str:
    key = (name or "app").strip().lower().replace("_", "-")
    if key not in TARGET_TYPES:
        valid = ", ".join(TARGET_TYPES)
        raise ValueError(f"Unknown target type '{name}'. Choose from: {valid}")
    return key


def resolve_data_tier(name: str | None) -> DataTier:
    key = (name or "standard").strip().lower()
    try:
        return DataTier(key)
    except ValueError as exc:
        valid = ", ".join(t.value for t in DataTier)
        raise ValueError(f"Unknown data tier '{name}'. Choose from: {valid}") from exc


def resolve_usage_role(name: str | None) -> UsageRole | None:
    if not name:
        return None
    key = name.strip().lower()
    try:
        return UsageRole(key)
    except ValueError as exc:
        valid = ", ".join(r.value for r in UsageRole)
        raise ValueError(f"Unknown usage role '{name}'. Choose from: {valid}") from exc


def _is_pqc_primitive(name: str) -> bool:
    return any(marker in name for marker in _PQC_PRIMITIVE_MARKERS)


def _is_pqc_kem(name: str) -> bool:
    return any(marker in name for marker in _PQC_KEM_MARKERS)


def _is_pqc_sig(name: str) -> bool:
    return any(marker in name for marker in _PQC_SIG_MARKERS)


def _grade_for_score(score: int | None) -> str:
    if score is None:
        return "N/A"
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


@dataclass(frozen=True)
class RemediationItem:
    item: DiscoveryItem
    priority: Priority
    effort: Effort
    hndl_at_risk: bool
    next_step: str
    reason: str
    usage_role: UsageRole = UsageRole.GENERAL
    qubit_tier: QubitTier = QubitTier.T1_SHOR_ECC_RSA2048
    data_tier: DataTier = DataTier.STANDARD
    confidence_weight: float = 1.0
    caraf_treatment: str = "Schedule Migration"
    migration_safety_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "priority": self.priority.value,
            "priority_label": self.priority.label,
            "effort": self.effort.value,
            "effort_estimate": self.effort.estimate,
            "hndl_at_risk": self.hndl_at_risk,
            "usage_role": self.usage_role.value,
            "qubit_tier": self.qubit_tier.value,
            "data_tier": self.data_tier.value,
            "confidence_weight": self.confidence_weight,
            "caraf_treatment": self.caraf_treatment,
            "next_step": self.next_step,
            "reason": self.reason,
            "discovery": self.item.to_dict(),
        }
        if self.migration_safety_note:
            payload["migration_safety_note"] = self.migration_safety_note
        return payload


@dataclass(frozen=True)
class ScoreWaterfallStep:
    """One explicit mathematical line item in the Readiness Score ledger."""

    label: str
    delta: int
    category: str  # base | deduction | breadth | info | credit
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "delta": self.delta,
            "category": self.category,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class QuickWinSimulation:
    """Counterfactual score gain from remediating one (priority, primitive) risk class."""

    rank: int
    priority: str
    primitive: str
    effort: str
    affected_assets: int
    score_gain: int
    projected_score: int
    projected_grade: str
    caraf_treatment: str
    action: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rank": self.rank,
            "priority": self.priority,
            "primitive": self.primitive,
            "effort": self.effort,
            "affected_assets": self.affected_assets,
            "score_gain": self.score_gain,
            "projected_score": self.projected_score,
            "projected_grade": self.projected_grade,
            "caraf_treatment": self.caraf_treatment,
            "action": self.action,
        }


@dataclass(frozen=True)
class CoverageAssessment:
    """Audit surface coverage and verification qualifier."""

    status: str  # unverified | partial | comprehensive
    verified: bool
    score_pct: int
    inspected_planes: tuple[str, ...]
    missing_planes: tuple[str, ...]
    total_assets: int
    non_security_count: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "verified": self.verified,
            "score_pct": self.score_pct,
            "inspected_planes": list(self.inspected_planes),
            "missing_planes": list(self.missing_planes),
            "total_assets": self.total_assets,
            "non_security_count": self.non_security_count,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class MaturityAssessment:
    """PQC Maturity Level (L0 to L4) aligned with NIST IR 8547, IBM QSRI, and ENISA."""

    level: str
    label: str
    next_level: str | None
    next_milestone_action: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "label": self.label,
            "next_level": self.next_level,
            "next_milestone_action": self.next_milestone_action,
        }


@dataclass(frozen=True)
class ReadinessAssessment:
    """Full Scoring v2 multi-dimensional readiness result."""

    score: int | None
    grade: str
    verified: bool
    waterfall: tuple[ScoreWaterfallStep, ...]
    quick_wins: tuple[QuickWinSimulation, ...]
    coverage: CoverageAssessment
    maturity: MaturityAssessment

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "grade": self.grade,
            "verified": self.verified,
            "coverage": self.coverage.to_dict(),
            "maturity": self.maturity.to_dict(),
            "score_waterfall": [s.to_dict() for s in self.waterfall],
            "what_if_quick_wins": [q.to_dict() for q in self.quick_wins],
        }


def _estimate_effort(item: DiscoveryItem) -> Effort:
    if item.finding.exposure is Exposure.ACCEPTABLE and "EXPIRED" not in item.detail:
        return Effort.NONE
    if item.source in ("config", "cloud_iac", "k8s_pki", "ai_mcp"):
        return Effort.LOW
    if item.source in ("code", "ai_rag", "ai_model", "ai_nhi"):
        return Effort.MEDIUM
    if item.source in ("tls_endpoint", "pcap"):
        if item.finding.category in (Category.KEY_EXCHANGE, Category.SYMMETRIC, Category.HASH):
            return Effort.LOW
        return Effort.MEDIUM
    if item.source in ("certificate", "ssh_key"):
        return Effort.MEDIUM
    if item.location == "python:ssl":
        return Effort.LOW
    if item.source in ("environment", "manifest", "lockfile", "sbom", "archive", "binary"):
        return Effort.HIGH
    return Effort.MEDIUM


def _infer_usage_role(
    item: DiscoveryItem, target_type: str = "app", *, include_test_paths: bool = False
) -> UsageRole:
    detail_low = item.detail.lower()
    loc_low = item.location.lower()
    cat = item.finding.category

    if item.confidence == "non_security" or "usedforsecurity=false" in detail_low:
        return UsageRole.NON_SECURITY

    if not include_test_paths and is_test_fixture_path(item.location):
        return UsageRole.TEST_FIXTURE

    # Class-specific rubrics. A primitive that a project *provides* is inventory;
    # a primitive a project *relies on* is debt. Scoring both the same way is what
    # produces a 0/100 for a general-purpose crypto library whose entire job is to
    # implement legacy algorithms for downstream callers.
    if item.source in ("code", "archive"):
        if target_type == "crypto-library" and cat in _LIBRARY_IMPLEMENTATION_CATEGORIES:
            return UsageRole.IMPLEMENTATION
        if target_type == "consensus-bound" and _CONSENSUS_PRIMITIVE_RE.search(
            f"{item.primitive} {item.finding.primitive}"
        ):
            return UsageRole.IMPLEMENTATION

    if item.source == "ai_mcp":
        return UsageRole.CONFIDENTIALITY_TRANSIT
    if item.source == "ai_rag":
        return UsageRole.CONFIDENTIALITY_TRANSIT if "http" in detail_low or "tls" in detail_low else UsageRole.CONFIDENTIALITY_AT_REST
    if item.source == "ai_model":
        return UsageRole.CONFIDENTIALITY_AT_REST if "http://" not in detail_low else UsageRole.CONFIDENTIALITY_TRANSIT
    if item.source == "ai_nhi":
        return UsageRole.LONG_TERM_SIGNING

    if cat is Category.KEY_EXCHANGE:
        return UsageRole.CONFIDENTIALITY_TRANSIT

    if item.source in ("config", "code", "cloud_iac") and "rsa key exchange in" in detail_low:
        return UsageRole.CONFIDENTIALITY_TRANSIT
    if item.source in ("config", "code", "cloud_iac") and (
        " authentication in `" in detail_low or "(tls cipher suite)" in detail_low
    ) and cat in (Category.SIGNATURE, Category.ASYMMETRIC):
        # A cipher suite names the kind of certificate a handshake is signed with. A signature
        # that is checked once, live, is no use to somebody who recorded it.
        return UsageRole.EPHEMERAL_AUTH

    if item.source in ("tls_endpoint", "pcap") and cat in (Category.KEY_EXCHANGE, Category.ASYMMETRIC):
        if "certificate" in detail_low:
            return UsageRole.LONG_TERM_SIGNING
        return UsageRole.CONFIDENTIALITY_TRANSIT

    if item.source == "cloud_iac":
        if "encrypt_decrypt" in detail_low or "kms" in detail_low:
            if "sign" in detail_low:
                return UsageRole.LONG_TERM_SIGNING
            return UsageRole.CONFIDENTIALITY_AT_REST
        if "tls" in detail_low or "listener" in detail_low or "cloudfront" in detail_low:
            return UsageRole.CONFIDENTIALITY_TRANSIT

    if target_type == "protocol" and item.source in ("code", "manifest") and cat in (Category.SIGNATURE, Category.ASYMMETRIC):
        return UsageRole.LONG_TERM_SIGNING

    encrypts = _ENCRYPTS_RE.search(item.detail) is not None
    if _TOKEN_RE.search(item.detail) or _EPHEMERAL_JWT_RE.search(loc_low):
        if "long-lived" not in detail_low and "forge-later" not in detail_low and not (encrypts and item.source == "code"):
            return UsageRole.EPHEMERAL_AUTH

    if cat is Category.SIGNATURE or item.source in ("certificate", "k8s_pki", "ssh_key"):
        return UsageRole.LONG_TERM_SIGNING

    if cat is Category.ASYMMETRIC and not encrypts and _SIGNS_RE.search(item.detail):
        return UsageRole.LONG_TERM_SIGNING

    if cat is Category.ASYMMETRIC:
        return UsageRole.CONFIDENTIALITY_AT_REST

    return UsageRole.GENERAL


def _infer_qubit_tier(item: DiscoveryItem) -> QubitTier:
    finding = item.finding
    if (
        finding.exposure is Exposure.CLASSICALLY_BROKEN
        or "EXPIRED" in item.detail
        or "classically weak < 2048 bits" in item.detail
    ):
        return QubitTier.T0_CLASSICAL
    if finding.exposure is Exposure.ACCEPTABLE:
        return QubitTier.T4_PQC_SAFE
    if finding.exposure is Exposure.WEAKENED:
        return QubitTier.T3_GROVER
    if finding.exposure is Exposure.BROKEN:
        if _LARGE_MODULUS_RE.search(finding.primitive) or _LARGE_MODULUS_RE.search(item.detail):
            return QubitTier.T2_SHOR_LARGE
        return QubitTier.T1_SHOR_ECC_RSA2048
    return QubitTier.T1_SHOR_ECC_RSA2048


def _infer_caraf_treatment(
    item: DiscoveryItem,
    priority: Priority,
    role: UsageRole,
    hndl_at_risk: bool,
) -> str:
    if role is UsageRole.NON_SECURITY:
        return "Accept / Non-Security"
    if priority is Priority.OK:
        return "Maintain / Keep Updated"
    if item.finding.exposure is Exposure.CLASSICALLY_BROKEN or "EXPIRED" in item.detail or "classically weak < 2048 bits" in item.detail:
        return "Replace Immediately"
    if item.source == "ai_nhi":
        return "Shorten Credential TTL"
    if hndl_at_risk and role is UsageRole.CONFIDENTIALITY_TRANSIT:
        return "Enable Hybrid Proxy"
    if role is UsageRole.EPHEMERAL_AUTH:
        return "Shorten Credential TTL"
    if item.source == "code":
        return "Refactor for Crypto-Agility"
    if role is UsageRole.LONG_TERM_SIGNING and item.source in ("certificate", "k8s_pki", "tls_endpoint"):
        return "Automate Renewal & Plan ML-DSA"
    return "Schedule Migration"


def _migration_safety_note(item: DiscoveryItem, role: UsageRole) -> str:
    text = f"{item.primitive} {item.finding.primitive} {item.detail}"
    if _UNSAFE_DRAFT_PQC_RE.search(text) or PRE_STANDARD_MARKER in item.finding.primitive:
        return (
            "Migration safety warning: deprecated/draft PQC parameter set detected; "
            "use finalized NIST FIPS 203 (ML-KEM-768/1024) or hybrid X25519MLKEM768 instead."
        )
    if role is UsageRole.LONG_TERM_SIGNING and item.source in ("certificate", "tls_endpoint"):
        return (
            "Migration safety: public WebPKI ML-DSA leaf certificates are still rolling out; "
            "automate short-lived ACME renewal now rather than deploying non-standard custom certs."
        )
    return ""


def _suggest_next_step(item: DiscoveryItem, role: UsageRole = UsageRole.GENERAL) -> str:
    finding = item.finding
    if role is UsageRole.NON_SECURITY:
        return "Verified non-security usage (usedforsecurity=False); no cryptographic risk remediation required."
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
    if PRE_STANDARD_MARKER in finding.primitive:
        return f"Replace the draft algorithm at `{item.location}` with {finding.replacement}."
    if NOT_ADVISED_MARKER in finding.primitive:
        return f"Do not extend its use at `{item.location}`; choose {finding.replacement} for anything new."
    if finding.exposure is Exposure.ACCEPTABLE:
        return "No immediate migration needed; keep dependencies patched."
    if item.source == "ai_mcp":
        return (
            "Require HTTPS TLS 1.3 with hybrid X25519MLKEM768 on remote MCP servers "
            "so aggregated agent context and tool outputs are protected against HNDL."
        )
    if item.source == "ai_rag":
        return (
            "Enforce verified TLS 1.3 + hybrid X25519MLKEM768 and AES-256-GCM at rest "
            "for vector databases and RAG embedding pipelines."
        )
    if item.source == "ai_model":
        return (
            "Protect model weights and training corpora with TLS 1.3 hybrid ML-KEM in transit "
            "and AES-256-GCM / KMS envelope encryption at rest."
        )
    if item.source == "ai_nhi":
        return (
            "Eliminate static service-account keys and shorten non-human / agent JWT lifetimes "
            "to <= 1h via OIDC/SPIFFE workload identity; roadmap FIPS 204 ML-DSA for signed manifests."
        )
    if item.source == "config":
        if finding.exposure is Exposure.CLASSICALLY_BROKEN:
            return (
                f"Update `{item.location}` immediately to disable legacy protocols/ciphers "
                f"and replace {finding.primitive} with {finding.replacement}."
            )
        if item.detail.startswith("IPsec") and finding.exposure is Exposure.BROKEN and finding.category is Category.KEY_EXCHANGE:
            if PPK_NOTE in item.detail:
                return "Keep the preshared key random and at least 256 bits long. ML-KEM is the way forward when both ends have it."
            if BEHIND_HYBRID_NOTE not in item.detail:
                return (
                    "Add ML-KEM as an additional key exchange on both ends: `-ke1_mlkem768` in strongSwan 6.0 or newer, "
                    "`;addke1=ml_kem_768` in Libreswan 5.4 or newer. It needs IKEv2."
                )
        if BEHIND_HYBRID_NOTE in item.detail:
            return (
                f"Nothing to do now: `{item.location}` lists the hybrid key exchange first. Remove "
                f"{finding.primitive} once every client can do without it."
            )
        if role is UsageRole.EPHEMERAL_AUTH:
            return (
                f"No setting in `{item.location}` changes this: it follows the server's certificate. Plan for "
                f"{finding.replacement} when your certificate authority issues it."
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
    if role is UsageRole.EPHEMERAL_AUTH:
        return (
            f"Ensure short token TTL (<= 1h) for `{item.location}`, keep signing abstracted "
            f"for crypto-agility, and schedule migration from {finding.primitive} to {finding.replacement}."
        )
    if item.source == "code":
        return (
            f"Update `{item.location}` to replace {finding.primitive} with {finding.replacement}."
        )
    if item.source in ("tls_endpoint", "pcap"):
        if finding.category is Category.KEY_EXCHANGE:
            if PREFERS_CLASSICAL_NOTE in item.detail:
                return (
                    "The server already supports a hybrid group but picks a classical one. Put the "
                    "hybrid group first in the server's TLS group list, for example "
                    "`X25519MLKEM768:X25519`, and scan again."
                )
            return (
                "Enable TLS 1.3 with hybrid X25519MLKEM768 (or OpenSSH 9.9+ mlkem768x25519-sha256) "
                "on your CDN, load balancer, reverse proxy, or SSH daemon."
            )
        if finding.category is Category.SYMMETRIC:
            return "Prefer AES-256-GCM or ChaCha20-Poly1305 in your server cipher configuration."
        return (
            f"Plan migration from {finding.primitive} to {finding.replacement} "
            "on the observed network endpoint."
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
    if item.source == "binary":
        return (
            "Move to a version with hybrid key exchange and build again. In a container that usually means a newer base image. "
            "Then check the settings: an old group list keeps a new library classical."
        )
    if item.source in ("environment", "manifest", "lockfile", "sbom"):
        return (
            f"Audit how `{item.location}` uses {finding.primitive}; replace direct RSA/ECC "
            f"encryption with {finding.replacement} or delegate TLS to a PQC-capable proxy."
        )
    return f"Plan migration from {finding.primitive} to {finding.replacement}."


def assess_item(
    item: DiscoveryItem,
    *,
    data_lifetime_years: float = 5.0,
    quantum_horizon_years: float | None = None,
    org_profile: str = "smb",
    target_type: str = "app",
    data_tier: DataTier | str = DataTier.STANDARD,
    usage_role: UsageRole | str | None = None,
    migration_years_override: float | None = None,
    include_test_paths: bool = False,
) -> RemediationItem:
    """Apply Scoring v2 (Mosca timing + CARAF impact + confidence + usage role + qubit tier)."""
    if quantum_horizon_years is None:
        quantum_horizon_years = years_to_planning_deadline()
    finding = item.finding
    profile = resolve_org_profile(org_profile)
    ttype = resolve_target_type(target_type)
    dtier = data_tier if isinstance(data_tier, DataTier) else resolve_data_tier(data_tier)
    role = (
        usage_role
        if isinstance(usage_role, UsageRole)
        else (
            resolve_usage_role(usage_role)
            or _infer_usage_role(item, target_type=ttype, include_test_paths=include_test_paths)
        )
    )
    qtier = _infer_qubit_tier(item)
    effort = _estimate_effort(item)

    # AI-agent target profile automatically elevates model weights & RAG embeddings HNDL lifetimes
    effective_lifetime = data_lifetime_years
    if ttype == "ai-agent" and item.source in ("ai_model", "ai_rag"):
        effective_lifetime = max(effective_lifetime, 10.0)
        if dtier is DataTier.STANDARD:
            dtier = DataTier.CONFIDENTIAL

    if role is UsageRole.TEST_FIXTURE:
        return RemediationItem(
            item=item,
            priority=Priority.OK,
            effort=Effort.NONE,
            hndl_at_risk=False,
            next_step=_suggest_next_step(item, role),
            reason=(
                f"{finding.primitive} found in test, fixture or documentation material "
                f"(`{item.location.split(':', 1)[0]}`); not production cryptography, "
                "0 score deduction. Re-run with --include-test-paths to score it."
            ),
            usage_role=role,
            qubit_tier=qtier,
            data_tier=dtier,
            confidence_weight=0.0,
            caraf_treatment="Accept / Test Material",
        )

    if role is UsageRole.IMPLEMENTATION:
        provided = _is_pqc_primitive(finding.primitive)
        return RemediationItem(
            item=item,
            priority=Priority.OK,
            effort=Effort.NONE,
            hndl_at_risk=False,
            next_step=_suggest_next_step(item, role),
            reason=(
                f"{finding.primitive} is implemented or mandated by this project rather than "
                f"relied upon as a security control"
                + (" (post-quantum capability)" if provided else "")
                + "; inventoried with 0 score deduction."
            ),
            usage_role=role,
            qubit_tier=qtier,
            data_tier=dtier,
            confidence_weight=0.0,
            caraf_treatment="Accept / Implementation Inventory",
        )

    # Confidence weighting: non_security / usedforsecurity=False yields 0 risk weight
    if role is UsageRole.NON_SECURITY:
        conf_weight = 0.0
        return RemediationItem(
            item=item,
            priority=Priority.OK,
            effort=Effort.NONE,
            hndl_at_risk=False,
            next_step=_suggest_next_step(item, role),
            reason=(
                f"{finding.primitive} verified non-security "
                f"({'Git object ID format' if 'git ' in item.detail.lower() else '`usedforsecurity=False`'}); "
                "0 score deduction."
            ),
            usage_role=role,
            qubit_tier=qtier,
            data_tier=dtier,
            confidence_weight=conf_weight,
            caraf_treatment="Accept / Non-Security",
        )

    conf_weight = _CONFIDENCE_WEIGHTS.get(item.confidence.lower(), 1.0)
    migration_years = (
        migration_years_override
        if migration_years_override is not None
        else effort.migration_years * profile.migration_scale
    )
    mosca_exceeded = (effective_lifetime + migration_years) >= quantum_horizon_years

    confidentiality_exposed = (
        finding.exposure is Exposure.BROKEN
        and role in (UsageRole.CONFIDENTIALITY_TRANSIT, UsageRole.CONFIDENTIALITY_AT_REST)
        and BEHIND_HYBRID_NOTE not in item.detail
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
    elif PRE_STANDARD_MARKER in finding.primitive:
        priority = Priority.P2
        reason = (
            f"{finding.primitive} resists quantum attack but was superseded by {finding.replacement}, "
            "which it does not interoperate with."
        )
    elif NOT_ADVISED_MARKER in finding.primitive:
        priority = Priority.P3
        reason = f"{finding.primitive}: {finding.rationale}"
    elif BEHIND_HYBRID_NOTE in item.detail and finding.exposure is Exposure.BROKEN:
        priority = Priority.P3
        reason = f"{finding.primitive} is only used with clients that cannot do hybrid key exchange."
    elif PPK_NOTE in item.detail and finding.exposure is Exposure.BROKEN:
        priority = Priority.P3
        reason = f"The tunnel keys also depend on a preshared key, which {finding.primitive} does not give away."
    elif finding.exposure is Exposure.ACCEPTABLE:
        priority = Priority.OK
        reason = f"{finding.primitive} meets current post-quantum readiness guidance."
    elif hndl_at_risk and item.internet_facing:
        priority = Priority.P0
        reason = (
            f"Internet-facing {finding.primitive} ({role.value}) exceeds Mosca's threshold "
            f"({effective_lifetime:g}y data + {migration_years:g}y migration >= "
            f"{quantum_horizon_years:g}y horizon); vulnerable to harvest-now-decrypt-later."
        )
    elif hndl_at_risk:
        priority = Priority.P1
        reason = (
            f"{finding.primitive} ({role.value}) protects data with {effective_lifetime:g}y "
            f"confidentiality lifetime (X+Y >= {quantum_horizon_years:g}y horizon); at HNDL risk."
        )
    elif finding.exposure is Exposure.BROKEN:
        if role is UsageRole.EPHEMERAL_AUTH:
            priority = Priority.P2
            reason = (
                f"{finding.primitive} is used for short-lived ephemeral authentication "
                "(not HNDL-vulnerable today); schedule crypto-agile migration ahead of CRQC horizon."
            )
        elif item.internet_facing or mosca_exceeded:
            priority = Priority.P1
            reason = f"{finding.primitive} ({qtier.value}) is broken by Shor's algorithm and needs scheduled migration."
        else:
            priority = Priority.P2
            reason = f"{finding.primitive} ({qtier.value}) is broken by Shor's algorithm; schedule migration ahead of horizon."
    elif finding.exposure is Exposure.UNKNOWN:
        priority = Priority.P1 if item.internet_facing else Priority.P2
        reason = "Unknown cryptography is treated as a finding until reviewed."
    elif finding.exposure is Exposure.WEAKENED:
        if mosca_exceeded:
            priority = Priority.P2
            reason = (
                f"{finding.primitive} is weakened by Grover's algorithm and protects "
                f"long-lived data ({effective_lifetime:g}y)."
            )
        else:
            priority = Priority.P3
            reason = f"{finding.primitive} is weakened by Grover's algorithm; upgrade during normal refreshes."
    else:
        priority = Priority.P2
        reason = "Requires review."

    # Low-confidence unverified signals (e.g. dormant heuristics) cap at P2 max
    if item.confidence.lower() == "low" and priority.rank < Priority.P2.rank:
        priority = Priority.P2
        reason += " (Downgraded to P2 due to low discovery confidence.)"

    treatment = _infer_caraf_treatment(item, priority, role, hndl_at_risk)
    safety = _migration_safety_note(item, role)

    return RemediationItem(
        item=item,
        priority=priority,
        effort=effort,
        hndl_at_risk=hndl_at_risk,
        next_step=_suggest_next_step(item, role),
        reason=reason,
        usage_role=role,
        qubit_tier=qtier,
        data_tier=dtier,
        confidence_weight=conf_weight,
        caraf_treatment=treatment,
        migration_safety_note=safety,
    )


def filter_plan_by_confidence(
    plan: tuple[RemediationItem, ...] | list[RemediationItem],
    min_confidence: str | None,
) -> tuple[RemediationItem, ...]:
    """Filter remediation entries to items meeting at least `min_confidence` (high|medium|low)."""
    if not min_confidence:
        return tuple(plan)
    key = min_confidence.strip().lower()
    if key not in ("high", "medium", "low"):
        raise ValueError(f"Unknown min_confidence '{min_confidence}'. Choose from: high, medium, low")
    threshold = _CONFIDENCE_RANK[key]
    return tuple(
        entry
        for entry in plan
        if entry.usage_role is UsageRole.NON_SECURITY
        or _CONFIDENCE_RANK.get(entry.item.confidence.lower(), 3) >= threshold
    )


def build_remediation_plan(
    items: list[DiscoveryItem] | tuple[DiscoveryItem, ...],
    *,
    data_lifetime_years: float = 5.0,
    quantum_horizon_years: float | None = None,
    lifetime_resolver: Callable[[str], float] | None = None,
    asset_policy_resolver: Callable[[str], Any] | None = None,
    org_profile: str = "smb",
    target_type: str = "app",
    include_test_paths: bool = False,
) -> tuple[RemediationItem, ...]:
    """Score, deduplicate, and rank discovered items from highest priority to lowest."""
    if quantum_horizon_years is None:
        quantum_horizon_years = years_to_planning_deadline()
    unique: dict[tuple[str, str, str], DiscoveryItem] = {}
    for item in items:
        key = (item.source, item.location, item.finding.primitive)
        if key not in unique:
            unique[key] = item

    assessed: list[RemediationItem] = []
    for item in unique.values():
        pol = asset_policy_resolver(item.location) if asset_policy_resolver is not None else None
        lifetime = (
            pol.data_lifetime_years
            if pol is not None
            else (
                lifetime_resolver(item.location)
                if lifetime_resolver is not None
                else data_lifetime_years
            )
        )
        dtier = pol.data_tier if pol is not None else "standard"
        urole = pol.usage_role if pol is not None else None
        myears = pol.migration_years if pol is not None else None
        assessed.append(
            assess_item(
                item,
                data_lifetime_years=lifetime,
                quantum_horizon_years=quantum_horizon_years,
                org_profile=org_profile,
                target_type=target_type,
                include_test_paths=include_test_paths,
                data_tier=dtier,
                usage_role=urole,
                migration_years_override=myears,
            )
        )

    effort_order = {
        Effort.LOW: 0,
        Effort.MEDIUM: 1,
        Effort.HIGH: 2,
        Effort.NONE: 3,
    }
    # Sort: highest priority, HNDL first, qubit tier urgency, lowest effort (quick wins!), location
    assessed.sort(
        key=lambda r: (
            r.priority.rank,
            0 if r.hndl_at_risk else 1,
            r.qubit_tier.rank,
            effort_order[r.effort],
            r.item.location.lower(),
        )
    )
    return tuple(assessed)


def _compute_coverage(
    plan: tuple[RemediationItem, ...] | list[RemediationItem],
    *,
    tls_probe_count: int = 0,
    ssh_probe_count: int = 0,
    paths_scanned: int = 0,
) -> CoverageAssessment:
    """Assess how much of the cryptographic estate was examined.

    Coverage reflects what was *inspected*, not what happened to be broken.
    Counting only planes that produced findings made a clean codebase look
    less audited than a careless one: walking a tree inspects its code,
    dependencies, configuration, keys and AI surfaces whether or not any of
    them turn out to be weak.
    """
    planes_found: set[str] = set()
    non_sec = 0
    for entry in plan:
        if entry.usage_role is UsageRole.NON_SECURITY:
            non_sec += 1
        src = entry.item.source
        if src == "code":
            planes_found.add("code")
        elif src in ("environment", "manifest", "lockfile", "sbom", "archive", "binary"):
            planes_found.add("dependencies")
        elif src in ("config", "cloud_iac", "k8s_pki"):
            planes_found.add("configs_iac")
        elif src in ("certificate", "ssh_key"):
            planes_found.add("certs_keys")
        elif src in ("tls_endpoint", "pcap"):
            planes_found.add("live_transport")
        elif src in ("ai_mcp", "ai_rag", "ai_model", "ai_nhi"):
            planes_found.add("ai_agentic")

    if tls_probe_count > 0 or ssh_probe_count > 0:
        planes_found.add("live_transport")

    # Walking a path examines every filesystem-resident plane, so they count as
    # inspected even when they are clean.
    planes_inspected = set(planes_found)
    if paths_scanned > 0:
        planes_inspected.update(
            {"code", "dependencies", "configs_iac", "certs_keys", "ai_agentic"}
        )
    if tls_probe_count > 0 or ssh_probe_count > 0:
        planes_inspected.add("live_transport")

    core_planes = ("code", "dependencies", "configs_iac", "certs_keys", "live_transport")
    inspected = tuple(p for p in (*core_planes, "ai_agentic") if p in planes_inspected)
    missing = tuple(p for p in core_planes if p not in planes_inspected)
    total_assets = len(plan)

    # Unverified means nothing was examined, not that nothing was wrong. A tree
    # that was walked and came back clean is a verified, covered result.
    if (
        total_assets == 0
        and tls_probe_count == 0
        and ssh_probe_count == 0
        and paths_scanned == 0
    ):
        return CoverageAssessment(
            status="unverified",
            verified=False,
            score_pct=0,
            inspected_planes=(),
            missing_planes=core_planes,
            total_assets=0,
            non_security_count=0,
            summary="Nothing was inspected; pass --path, --host, --ssh, or --targets-file to verify posture.",
        )

    # Report the core ratio honestly. AI/agentic is a bonus plane and must not
    # inflate a denominator of five, which previously produced the contradiction
    # "100% ... 5/5 planes; not verified: live_transport".
    core_hit = sum(1 for p in core_planes if p in planes_inspected)
    pct = round((core_hit / len(core_planes)) * 100)
    bonus = " plus AI/agentic surfaces" if "ai_agentic" in planes_inspected else ""
    if core_hit == len(core_planes):
        status = "comprehensive"
        summary = (
            f"Comprehensive coverage (all {len(core_planes)} core planes inspected{bonus})."
        )
    elif core_hit >= 3 and "live_transport" in planes_inspected:
        status = "comprehensive"
        summary = (
            f"Comprehensive coverage ({core_hit}/{len(core_planes)} core planes "
            f"including live transport{bonus})."
        )
    else:
        status = "partial"
        missing_txt = ", ".join(missing[:3])
        summary = (
            f"Partial coverage ({core_hit}/{len(core_planes)} core planes inspected{bonus}; "
            f"not inspected: {missing_txt})."
        )

    return CoverageAssessment(
        status=status,
        verified=True,
        score_pct=pct,
        inspected_planes=inspected,
        missing_planes=missing,
        total_assets=total_assets,
        non_security_count=non_sec,
        summary=summary,
    )


def _compute_maturity(
    plan: tuple[RemediationItem, ...] | list[RemediationItem],
    coverage: CoverageAssessment,
    *,
    agility_score: int | None = None,
) -> MaturityAssessment:
    if not coverage.verified:
        return MaturityAssessment(
            level="L0",
            label="Unassessed",
            next_level="L1",
            next_milestone_action="Run pqaudit across source code, configs, and live TLS/SSH endpoints to build a baseline CBOM.",
        )

    # Inspecting a tree thoroughly and finding no cryptography is not maturity.
    # Without an inventory there is nothing to be mature about, so coverage
    # alone must not advance the level.
    if not plan:
        return MaturityAssessment(
            level="L0",
            label="No cryptography discovered",
            next_level="L1",
            next_milestone_action="No cryptographic assets were found in the inspected scope. Widen it with --path, --host or --ssh, or confirm this component genuinely uses no cryptography.",
        )

    p0_count = sum(1 for e in plan if e.priority is Priority.P0)
    p1_count = sum(1 for e in plan if e.priority is Priority.P1)
    # The version of a library in a program says what it can do, not that anything uses it.
    has_hybrid_kem = any(
        e.priority is Priority.OK
        and e.item.source != "binary"
        and _is_pqc_kem(e.item.finding.primitive)
        and not _UNSAFE_DRAFT_PQC_RE.search(f"{e.item.primitive} {e.item.detail}")
        for e in plan
    )
    has_pqc_sig = any(
        e.priority is Priority.OK
        and _is_pqc_sig(e.item.finding.primitive)
        and not _UNSAFE_DRAFT_PQC_RE.search(f"{e.item.primitive} {e.item.detail}")
        for e in plan
    )

    if p0_count > 0:
        return MaturityAssessment(
            level="L1",
            label="Inventoried",
            next_level="L2",
            next_milestone_action=f"Resolve {p0_count} P0 immediate finding(s) (classically broken or active HNDL) to reach L2.",
        )

    if agility_score is not None and agility_score < 75:
        return MaturityAssessment(
            level="L1",
            label="Inventoried",
            next_level="L2",
            next_milestone_action="Raise Crypto-Agility Score to >= 75 (remove static pins, automate short-lived certs) to reach L2.",
        )

    if not has_hybrid_kem:
        return MaturityAssessment(
            level="L2",
            label="Classically Clean & Agile",
            next_level="L3",
            next_milestone_action="Enable hybrid ML-KEM key exchange (X25519MLKEM768 / mlkem768x25519-sha256) on TLS/SSH to reach L3.",
        )

    if has_pqc_sig and p1_count == 0:
        return MaturityAssessment(
            level="L4",
            label="Full Post-Quantum Ready",
            next_level=None,
            next_milestone_action="Maintain automated PQC compliance monitoring in CI/CD.",
        )

    return MaturityAssessment(
        level="L3",
        label="Hybrid Transit PQC",
        next_level="L4",
        next_milestone_action="Adopt NIST PQC signatures (ML-DSA / SLH-DSA / LMS) and clear remaining P1 Shor-broken assets to reach L4.",
    )


def _score_plan_core(
    plan: tuple[RemediationItem, ...] | list[RemediationItem],
    *,
    target_type: str = "app",
) -> tuple[int | None, str, tuple[ScoreWaterfallStep, ...]]:
    """Core deterministic Scoring v2 calculation with exact waterfall ledger."""
    if not plan:
        return (
            None,
            "N/A",
            (
                ScoreWaterfallStep(
                    label="Unverified",
                    delta=0,
                    category="info",
                    detail="0 cryptographic assets discovered; score is N/A instead of 100/100.",
                ),
            ),
        )

    impl_entries = [e for e in plan if e.usage_role is UsageRole.IMPLEMENTATION]
    actionable = [e for e in plan if e.priority is not Priority.OK]
    if impl_entries and not actionable and target_type in ("crypto-library", "consensus-bound"):
        label = (
            "consensus-bound inventory"
            if target_type == "consensus-bound"
            else "library implementation inventory"
        )
        reason = (
            "Primitives are fixed by network consensus and cannot be migrated unilaterally"
            if target_type == "consensus-bound"
            else "A cryptographic library implements legacy algorithms for downstream callers"
        )
        return (
            None,
            "N/A",
            (
                ScoreWaterfallStep(
                    label=f"Unscored ({label})",
                    delta=0,
                    category="info",
                    detail=(
                        f"{len(impl_entries)} primitive(s) inventoried as implementation rather "
                        f"than debt. {reason}, so a readiness grade would not be actionable. "
                        "Assess PQC provision and crypto-agility instead."
                    ),
                ),
            ),
        )

    has_pqc_ok = any(
        e.priority is Priority.OK
        and e.item.source != "binary"
        and _is_pqc_primitive(e.item.finding.primitive)
        and not _UNSAFE_DRAFT_PQC_RE.search(f"{e.item.primitive} {e.item.detail}")
        for e in plan
    )
    library_pqc_discount = 0.5 if (target_type == "library" and has_pqc_ok) else 1.0

    # Group actionable items by (priority, primitive) to compute confidence & CARAF impact weights
    grouped: dict[tuple[Priority, str], list[RemediationItem]] = {}
    non_sec_entries: list[RemediationItem] = []
    test_entries: list[RemediationItem] = []
    p0_p1_total = 0

    for entry in plan:
        if entry.usage_role is UsageRole.TEST_FIXTURE:
            test_entries.append(entry)
            continue
        if entry.usage_role is UsageRole.NON_SECURITY:
            non_sec_entries.append(entry)
            continue
        if entry.priority is Priority.OK:
            continue
        key = (entry.priority, entry.item.finding.primitive)
        grouped.setdefault(key, []).append(entry)
        if entry.priority in (Priority.P0, Priority.P1) and entry.confidence_weight >= 0.6:
            p0_p1_total += 1

    tier_params: dict[Priority, tuple[int, int, int]] = {
        Priority.P0: (25, 15, 55),
        Priority.P1: (12, 8, 40),
        Priority.P2: (5, 5, 15),
        Priority.P3: (2, 2, 6),
    }

    waterfall: list[ScoreWaterfallStep] = [
        ScoreWaterfallStep("Base score", 100, "base", "Starting baseline for verified cryptographic audit"),
    ]
    total_deduction = 0
    distinct_high = 0
    has_p0_actionable = False
    at_p1: set[str] = set()  # what costs points at P1 is not charged again for its less urgent uses

    for prio in (Priority.P0, Priority.P1, Priority.P2, Priority.P3):
        first_base, extra_base, cap = tier_params[prio]
        classes = sorted(
            ((prim, entries) for (p, prim), entries in grouped.items() if p is prio),
            key=lambda kv: (min(e.qubit_tier.rank for e in kv[1]), -len(kv[1]), kv[0]),
        )
        if not classes:
            continue
        if prio is Priority.P0:
            has_p0_actionable = True
        if prio in (Priority.P0, Priority.P1):
            distinct_high += len(classes)

        prio_running = 0
        first = True
        for prim, entries in classes:
            if prim in at_p1:
                waterfall.append(
                    ScoreWaterfallStep(
                        label=f"{prio.value}: {prim}",
                        delta=0,
                        category="deduction",
                        detail=f"{len(entries)} asset(s), role={entries[0].usage_role.value}, already counted at P1",
                    )
                )
                continue
            if prio is Priority.P1:
                at_p1.add(prim)
            raw_unit = first_base if first else extra_base
            first = False
            # Use strongest verified confidence x impact weight across call sites of this primitive
            best_weight = max(e.confidence_weight * e.data_tier.weight for e in entries)
            # Apply gentle library-mode discount for non-P0 code implementations when library ships PQC
            if (
                library_pqc_discount < 1.0
                and prio is not Priority.P0
                and all(e.item.source == "code" for e in entries)
            ):
                best_weight *= library_pqc_discount
            # Mild qubit-tier factor on non-HNDL T2 large modulus (RSA-4096/P-384)
            if (
                prio is not Priority.P0
                and all(e.qubit_tier is QubitTier.T2_SHOR_LARGE and not e.hndl_at_risk for e in entries)
            ):
                best_weight *= 0.85

            weighted_ded = max(1, round(raw_unit * best_weight)) if best_weight > 0 else 0
            remaining_cap = max(0, cap - prio_running)
            applied_ded = min(remaining_cap, weighted_ded)
            prio_running += applied_ded
            total_deduction += applied_ded

            top_conf = max(entries, key=lambda e: _CONFIDENCE_RANK.get(e.item.confidence.lower(), 3)).item.confidence
            top_role = entries[0].usage_role.value
            waterfall.append(
                ScoreWaterfallStep(
                    label=f"{prio.value}: {prim}",
                    delta=-applied_ded,
                    category="deduction",
                    detail=(
                        f"{len(entries)} asset(s), confidence={top_conf}, role={top_role}"
                        + (" [capped]" if applied_ded < weighted_ded else "")
                    ),
                )
            )

    extra_sites = max(0, p0_p1_total - distinct_high)
    breadth_ded = min(10, extra_sites // 25)
    if breadth_ded > 0:
        total_deduction += breadth_ded
        waterfall.append(
            ScoreWaterfallStep(
                label="Exposure breadth penalty",
                delta=-breadth_ded,
                category="breadth",
                detail=f"{extra_sites} additional high-priority call sites across codebase (-1 per 25, cap -10)",
            )
        )

    if test_entries:
        waterfall.append(
            ScoreWaterfallStep(
                label="Test material excluded",
                delta=0,
                category="info",
                detail=(
                    f"{len(test_entries)} finding(s) in test, fixture or documentation paths "
                    "(0 deduction; --include-test-paths to score them)"
                ),
            )
        )
    if non_sec_entries:
        waterfall.append(
            ScoreWaterfallStep(
                label="Non-security hashes (INFO)",
                delta=0,
                category="info",
                detail=f"{len(non_sec_entries)} finding(s) marked usedforsecurity=False (0 deduction)",
            )
        )

    pqc_bonus = 8 if (has_pqc_ok and not has_p0_actionable) else 0
    if pqc_bonus > 0:
        waterfall.append(
            ScoreWaterfallStep(
                label="NIST PQC / Hybrid adoption credit",
                delta=pqc_bonus,
                category="credit",
                detail="Finalized NIST PQC or hybrid KEM/signature detected with zero P0 findings",
            )
        )
    elif has_pqc_ok and has_p0_actionable:
        waterfall.append(
            ScoreWaterfallStep(
                label="NIST PQC credit (locked)",
                delta=0,
                category="info",
                detail="+8 credit unlocks automatically once all P0 findings are resolved",
            )
        )

    score = max(0, min(100, 100 - total_deduction + pqc_bonus))
    return (score, _grade_for_score(score), tuple(waterfall))


def compute_what_if_quick_wins(
    plan: tuple[RemediationItem, ...] | list[RemediationItem],
    *,
    target_type: str = "app",
    max_items: int = 5,
) -> tuple[QuickWinSimulation, ...]:
    """Simulate counterfactual score gains per remediated (priority, primitive) class."""
    base_score, _, _ = _score_plan_core(plan, target_type=target_type)
    if base_score is None:
        return ()

    classes: dict[tuple[Priority, str], list[RemediationItem]] = {}
    for entry in plan:
        if entry.priority is Priority.OK or entry.usage_role is UsageRole.NON_SECURITY:
            continue
        classes.setdefault((entry.priority, entry.item.finding.primitive), []).append(entry)

    sims: list[tuple[float, QuickWinSimulation]] = []
    for (prio, prim), entries in classes.items():
        remaining = [
            e for e in plan if not (e.priority is prio and e.item.finding.primitive == prim)
        ]
        if not remaining:
            # Simulating replacing the final legacy item with a PQC-safe equivalent
            proj_score = 100
        else:
            proj_opt, _, _ = _score_plan_core(remaining, target_type=target_type)
            proj_score = 100 if proj_opt is None else proj_opt

        gain = max(0, proj_score - base_score)
        if gain <= 0:
            continue
        min_effort = min((e.effort for e in entries), key=lambda ef: ef.days_weight)
        roi = gain / min_effort.days_weight
        sims.append(
            (
                roi,
                QuickWinSimulation(
                    rank=0,
                    priority=prio.value,
                    primitive=prim,
                    effort=min_effort.value,
                    affected_assets=len(entries),
                    score_gain=gain,
                    projected_score=proj_score,
                    projected_grade=_grade_for_score(proj_score),
                    caraf_treatment=entries[0].caraf_treatment,
                    action=entries[0].next_step,
                ),
            )
        )

    sims.sort(key=lambda pair: (-pair[0], -pair[1].score_gain, pair[1].primitive))
    ranked: list[QuickWinSimulation] = []
    for idx, (_, sim) in enumerate(sims[:max_items], start=1):
        ranked.append(
            QuickWinSimulation(
                rank=idx,
                priority=sim.priority,
                primitive=sim.primitive,
                effort=sim.effort,
                affected_assets=sim.affected_assets,
                score_gain=sim.score_gain,
                projected_score=sim.projected_score,
                projected_grade=sim.projected_grade,
                caraf_treatment=sim.caraf_treatment,
                action=sim.action,
            )
        )
    return tuple(ranked)


def compute_readiness_assessment(
    plan: tuple[RemediationItem, ...] | list[RemediationItem],
    *,
    target_type: str = "app",
    agility_score: int | None = None,
    tls_probe_count: int = 0,
    ssh_probe_count: int = 0,
    paths_scanned: int = 0,
) -> ReadinessAssessment:
    """Compute complete Scoring v2 assessment (score, waterfall, quick wins, coverage, maturity)."""
    score, grade, waterfall = _score_plan_core(plan, target_type=target_type)
    coverage = _compute_coverage(
        plan,
        tls_probe_count=tls_probe_count,
        ssh_probe_count=ssh_probe_count,
        paths_scanned=paths_scanned,
    )
    maturity = _compute_maturity(plan, coverage, agility_score=agility_score)
    quick_wins = compute_what_if_quick_wins(plan, target_type=target_type)
    return ReadinessAssessment(
        score=score,
        grade=grade,
        verified=coverage.verified,
        waterfall=waterfall,
        quick_wins=quick_wins,
        coverage=coverage,
        maturity=maturity,
    )


def compute_readiness_score(
    plan: tuple[RemediationItem, ...] | list[RemediationItem],
    *,
    target_type: str = "app",
) -> tuple[int | None, str]:
    """Compute a 0-100 post-quantum readiness score and A-F grade (or (None, 'N/A') if unverified)."""
    score, grade, _ = _score_plan_core(plan, target_type=target_type)
    return (score, grade)
