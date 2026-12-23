"""Built-in post-quantum compliance policy packs and custom rule evaluation.

Maps discovered cryptographic assets and live probes against authoritative
migration policies (NIST IR 8547, NSA CNSA 2.0, US Executive Order 14412,
US OMB M-26-15, US OMB M-23-02, EU Coordinated PQC Roadmap, UK NCSC, and 2029
Hyperscaler Readiness) plus custom allow/warn/deny primitive lists configured in
pqaudit.toml.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from .classify import Category, Exposure, classify
from .policyrules import POLICY_RULES, RuleResult, rule_results
from .risk import Priority

if TYPE_CHECKING:
    from .report import AuditReport


@dataclass(frozen=True)
class CustomPolicyRules:
    """Optional allow/warn/deny primitive overrides from pqaudit.toml [policy]."""

    pack: str | None = None
    allow: tuple[str, ...] = ()
    warn: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        return not (self.pack or self.allow or self.warn or self.deny)


@dataclass(frozen=True)
class PolicyViolation:
    """One compliance policy violation (deny) or advisory warning (warn)."""

    rule: str
    severity: str  # "deny" or "warn"
    primitive: str
    location: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "primitive": self.primitive,
            "location": self.location,
            "message": self.message,
        }


@dataclass(frozen=True)
class PolicyEvaluation:
    """Structured compliance policy evaluation result."""

    policy_id: str
    policy_name: str
    authority: str
    deadline: str
    passed: bool
    violations: tuple[PolicyViolation, ...] = ()
    warnings: tuple[PolicyViolation, ...] = ()
    rules: tuple[RuleResult, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "policy_name": self.policy_name,
            "authority": self.authority,
            "deadline": self.deadline,
            "passed": self.passed,
            "violation_count": len(self.violations),
            "warning_count": len(self.warnings),
            "rules": [r.to_dict() for r in self.rules],
            "violations": [v.to_dict() for v in self.violations],
            "warnings": [w.to_dict() for w in self.warnings],
        }


@dataclass(frozen=True)
class _PolicySpec:
    policy_id: str
    name: str
    authority: str
    deadline: str
    summary: str


COMPLIANCE_POLICIES: dict[str, _PolicySpec] = {
    "nist-ir-8547": _PolicySpec(
        policy_id="nist-ir-8547",
        name="NIST IR 8547 Transition Policy",
        authority="NIST (US)",
        deadline="2030 deprecation / 2035 disallowance",
        summary=(
            "Denies classically broken primitives, <2048-bit RSA, expired certificates, "
            "and internet-facing HNDL exposures; warns on Shor-broken primitives needing "
            "migration before the 2030 deprecation cutoff."
        ),
    ),
    "cnsa-2.0": _PolicySpec(
        policy_id="cnsa-2.0",
        name="NSA CNSA 2.0 Suite Policy",
        authority="NSA (US National Security Systems)",
        deadline="2027 acquisitions / 2030 phase-out / 2031 mandated use",
        summary=(
            "Enforces strict NSA CNSA 2.0 algorithm compliance: denies prohibited and "
            "deprecated-transition primitives (RSA, ECDSA, ECDH, X25519, Ed25519, AES-128, "
            "SHA-256) and requires CNSA 2.0 approved algorithms (AES-256, SHA-384/512, "
            "ML-KEM, ML-DSA, LMS/XMSS)."
        ),
    ),
    "omb-m-23-02": _PolicySpec(
        policy_id="omb-m-23-02",
        name="US OMB M-23-02 Federal PQC Migration",
        authority="US Office of Management and Budget",
        deadline="Annual inventory + priority HNDL remediation",
        summary=(
            "Denies classically broken/expired assets and active internet-facing HNDL "
            "risks; flags unknown cryptography and Shor-broken assets for mandatory federal "
            "inventory remediation."
        ),
    ),
    "eo-14412": _PolicySpec(
        policy_id="eo-14412",
        name="US Executive Order 14412 Accelerated Federal PQC Migration",
        authority="US Executive Office of the President",
        deadline="HVA key establishment 2030-12-31 / signatures 2031-12-31",
        summary=(
            "Enforces the accelerated federal posture set by EO 14412 (2026-06-22) and "
            "scheduled by NIST IR 8547: denies classically broken or expired assets, active "
            "internet-facing HNDL exposures, and any probed live TLS/SSH endpoint that does "
            "not offer FIPS 203 ML-KEM key establishment; warns on remaining Shor-broken "
            "signatures ahead of the 2031 signature deadline."
        ),
    ),
    "omb-m-26-15": _PolicySpec(
        policy_id="omb-m-26-15",
        name="US OMB M-26-15 PQC Migration Execution",
        authority="US Office of Management and Budget",
        deadline="Agency migration plan + prioritised HVA remediation",
        summary=(
            "Implements OMB M-26-15 (2026-06-24), which operationalises EO 14412: denies "
            "classically broken or expired assets and active internet-facing HNDL exposures, "
            "and treats unknown or unclassified cryptography as an inventory gap, because a "
            "complete cryptographic inventory is a required element of the agency migration "
            "plan. Supersedes the 2022 inventory-only posture of OMB M-23-02."
        ),
    ),
    "eu-pqc": _PolicySpec(
        policy_id="eu-pqc",
        name="EU Coordinated PQC Roadmap",
        authority="European Commission / NIS Cooperation Group",
        deadline="2026 inventory / 2030 high-risk / 2035 full",
        summary=(
            "Denies classically broken primitives, expired certs, and active HNDL risks; "
            "requires hybrid PQC transport planning on exposed endpoints and warns on "
            "Shor-broken primitives ahead of the 2030 high-risk transition."
        ),
    ),
    "uk-ncsc": _PolicySpec(
        policy_id="uk-ncsc",
        name="UK NCSC Post-Quantum Transition",
        authority="UK National Cyber Security Centre",
        deadline="2028 discovery / 2031 priority / 2035 complete",
        summary=(
            "Denies classically broken/expired cryptography and active internet-facing HNDL; "
            "warns on Shor-broken primitives and crypto-agility blockers (pinning, long-lived certs)."
        ),
    ),
    "hyperscaler-2029": _PolicySpec(
        policy_id="hyperscaler-2029",
        name="2029 Hyperscaler Readiness (Google / Microsoft Target)",
        authority="Industry Hyperscaler Consensus (2029)",
        deadline="2029 hybrid TLS & core PQC deployment",
        summary=(
            "Denies classically broken primitives, active HNDL exposures, and any probed "
            "live TLS/SSH endpoint lacking hybrid ML-KEM/PQC key exchange; warns on "
            "remaining Shor-broken signatures and Grover-weakened symmetric ciphers."
        ),
    ),
}

_POLICY_ALIASES: dict[str, str] = {
    "nist": "nist-ir-8547",
    "nist-8547": "nist-ir-8547",
    "nist-2030": "nist-ir-8547",
    "cnsa": "cnsa-2.0",
    "cnsa2": "cnsa-2.0",
    "cnsa-2": "cnsa-2.0",
    "omb": "omb-m-26-15",
    "m-23-02": "omb-m-23-02",
    "m-26-15": "omb-m-26-15",
    "omb-2026": "omb-m-26-15",
    "eo": "eo-14412",
    "eo-14412": "eo-14412",
    "14412": "eo-14412",
    "federal": "eo-14412",
    "eu": "eu-pqc",
    "eu-nis2": "eu-pqc",
    "ncsc": "uk-ncsc",
    "uk": "uk-ncsc",
    "2029": "hyperscaler-2029",
    "hyperscaler": "hyperscaler-2029",
}


def resolve_policy_id(name: str) -> str:
    """Normalize a built-in policy name or alias to its canonical policy ID."""
    key = name.strip().lower().replace("_", "-")
    canonical = _POLICY_ALIASES.get(key, key)
    if canonical not in COMPLIANCE_POLICIES:
        valid = ", ".join(sorted(COMPLIANCE_POLICIES))
        raise ValueError(f"Unknown compliance policy '{name}'. Choose from: {valid}")
    return canonical


def list_policies() -> tuple[dict[str, Any], ...]:
    """Return metadata dictionaries for all built-in compliance policy packs."""
    return tuple(
        {
            "policy_id": spec.policy_id,
            "name": spec.name,
            "authority": spec.authority,
            "deadline": spec.deadline,
            "summary": spec.summary,
            "rules": [
                {"rule": r.rule, "asks": r.asks, "basis": r.basis, "source": r.source, "url": r.url}
                for r in POLICY_RULES[spec.policy_id]
            ],
        }
        for spec in COMPLIANCE_POLICIES.values()
    )


def _canonical_primitive_set(names: tuple[str, ...]) -> set[str]:
    result: set[str] = set()
    for raw in names:
        cleaned = raw.strip()
        if not cleaned:
            continue
        result.add(cleaned.lower())
        finding = classify(cleaned)
        result.add(finding.primitive.lower())
    return result


def evaluate_policy(
    report: AuditReport,
    policy_id: str | None = None,
    *,
    custom_rules: CustomPolicyRules | None = None,
) -> PolicyEvaluation:
    """Evaluate an AuditReport against a built-in compliance pack and/or custom rules."""
    effective_id = policy_id or (custom_rules.pack if custom_rules else None)
    spec: _PolicySpec | None = None
    if effective_id:
        canon = resolve_policy_id(effective_id)
        spec = COMPLIANCE_POLICIES[canon]

    allow_set = _canonical_primitive_set(custom_rules.allow) if custom_rules else set()
    warn_set = _canonical_primitive_set(custom_rules.warn) if custom_rules else set()
    deny_set = _canonical_primitive_set(custom_rules.deny) if custom_rules else set()

    violations: list[PolicyViolation] = []
    warnings: list[PolicyViolation] = []

    for entry in report.plan:
        item = entry.item
        finding = item.finding
        prim = finding.primitive
        prim_low = prim.lower()
        raw_low = item.primitive.lower()

        # 1. Explicit custom allowlist suppresses policy failures for this primitive
        if prim_low in allow_set or raw_low in allow_set:
            continue

        # 2. Explicit custom deny / warn rules
        if prim_low in deny_set or raw_low in deny_set:
            violations.append(
                PolicyViolation(
                    rule="CUSTOM_DENY",
                    severity="deny",
                    primitive=prim,
                    location=item.location,
                    message=f"{prim} is explicitly denied by custom [policy].deny rules.",
                )
            )
            continue
        if prim_low in warn_set or raw_low in warn_set:
            warnings.append(
                PolicyViolation(
                    rule="CUSTOM_WARN",
                    severity="warn",
                    primitive=prim,
                    location=item.location,
                    message=f"{prim} is flagged by custom [policy].warn rules.",
                )
            )
            continue

        if spec is None:
            continue

        pid = spec.policy_id

        # Universal immediate blockers across all packs
        if "EXPIRED" in item.detail:
            violations.append(
                PolicyViolation(
                    rule=f"{pid.upper()}_EXPIRED_CERT",
                    severity="deny",
                    primitive=prim,
                    location=item.location,
                    message=f"Expired certificate at `{item.location}` fails {spec.name}.",
                )
            )
            continue
        if "classically weak < 2048 bits" in item.detail or finding.exposure is Exposure.CLASSICALLY_BROKEN:
            violations.append(
                PolicyViolation(
                    rule=f"{pid.upper()}_CLASSICAL_DISALLOWED",
                    severity="deny",
                    primitive=prim,
                    location=item.location,
                    message=f"{prim} is classically broken or disallowed under {spec.name}.",
                )
            )
            continue

        # Policy-specific evaluation rules
        if pid == "cnsa-2.0":
            status = (finding.cnsa2_status or "").lower()
            if status in ("prohibited", "deprecated", "deprecated-transition"):
                violations.append(
                    PolicyViolation(
                        rule="CNSA2_NON_COMPLIANT",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=(
                            f"{prim} has CNSA 2.0 status '{status}'; replace with "
                            f"{finding.replacement}."
                        ),
                    )
                )
            elif status == "transition-hybrid":
                signature = "ML-DSA" in prim
                strong = "1024" in prim or "ML-DSA-87" in prim
                warnings.append(
                    PolicyViolation(
                        rule="CNSA2_NOT_APPROVED",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=(
                            f"{prim} resists quantum attack but is not a CNSA 2.0 algorithm: "
                            + (
                                "NSA's FAQ advises against hybrids outside the profiles it recommends."
                                if strong
                                else "the suite requires ML-DSA-87, and this uses a smaller parameter set."
                                if signature
                                else "the suite requires ML-KEM-1024, and this uses ML-KEM-768."
                            )
                        ),
                    )
                )
            elif status == "conditional":
                warnings.append(
                    PolicyViolation(
                        rule="CNSA2_CHECK_STRENGTH",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=(
                            f"{prim} is approved only with "
                            + ("256-bit keys" if prim.startswith("AES") else "SHA-384 or SHA-512")
                            + ". Check which one this uses."
                        ),
                    )
                )
            elif status == "not-listed":
                warnings.append(
                    PolicyViolation(
                        rule="CNSA2_NOT_APPROVED",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=f"{prim} is not on the NSA CNSA 2.0 approved algorithm list ({status}).",
                    )
                )
            elif finding.exposure is Exposure.UNKNOWN:
                violations.append(
                    PolicyViolation(
                        rule="CNSA2_UNKNOWN_CRYPTO",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=f"Unclassified cryptography '{prim}' is not permitted under CNSA 2.0.",
                    )
                )
        elif pid == "nist-ir-8547":
            if entry.priority is Priority.P0:
                violations.append(
                    PolicyViolation(
                        rule="NIST_8547_IMMEDIATE_HNDL",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=f"Internet-facing HNDL exposure on {prim} requires immediate hybrid PQC mitigation.",
                    )
                )
            elif finding.exposure is Exposure.BROKEN:
                warnings.append(
                    PolicyViolation(
                        rule="NIST_8547_2030_DEPRECATION",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=(
                            f"{prim} is scheduled for NIST IR 8547 deprecation by 2030 and "
                            f"disallowance by 2035; plan migration to {finding.replacement}."
                        ),
                    )
                )
            elif finding.exposure is Exposure.UNKNOWN:
                warnings.append(
                    PolicyViolation(
                        rule="NIST_8547_UNCLASSIFIED",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=f"Classify '{prim}' to verify NIST IR 8547 compliance.",
                    )
                )
        elif pid == "omb-m-23-02":
            if entry.priority is Priority.P0:
                violations.append(
                    PolicyViolation(
                        rule="OMB_M2302_HIGH_PRIORITY_HNDL",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=f"Active internet-facing HNDL exposure on {prim} requires priority remediation under OMB M-23-02.",
                    )
                )
            elif finding.exposure in (Exposure.BROKEN, Exposure.UNKNOWN):
                warnings.append(
                    PolicyViolation(
                        rule="OMB_M2302_INVENTORY_ACTION",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=f"{prim} must be tracked in the federal cryptographic inventory for PQC transition.",
                    )
                )
        elif pid == "eo-14412":
            if entry.priority is Priority.P0:
                violations.append(
                    PolicyViolation(
                        rule="EO_14412_PRIORITY_HNDL",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=(
                            f"Active internet-facing HNDL exposure on {prim} must be remediated "
                            "under the EO 14412 accelerated federal migration schedule."
                        ),
                    )
                )
            elif finding.exposure is Exposure.BROKEN:
                warnings.append(
                    PolicyViolation(
                        rule="EO_14412_SHOR_BROKEN",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=(
                            f"{prim} is quantum-vulnerable; migrate to {finding.replacement} "
                            "before the 2030 key-establishment and 2031 signature deadlines."
                        ),
                    )
                )
        elif pid == "omb-m-26-15":
            if entry.priority is Priority.P0:
                violations.append(
                    PolicyViolation(
                        rule="OMB_M2615_PRIORITY_HNDL",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=(
                            f"Active internet-facing HNDL exposure on {prim} is a prioritised "
                            "remediation item in the agency PQC migration plan (OMB M-26-15)."
                        ),
                    )
                )
            elif finding.exposure is Exposure.UNKNOWN:
                warnings.append(
                    PolicyViolation(
                        rule="OMB_M2615_INVENTORY_GAP",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=(
                            f"Unclassified cryptography '{prim}' is an inventory gap; OMB M-26-15 "
                            "requires a complete cryptographic inventory in the migration plan."
                        ),
                    )
                )
            elif finding.exposure is Exposure.BROKEN:
                warnings.append(
                    PolicyViolation(
                        rule="OMB_M2615_MIGRATION_ITEM",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=(
                            f"{prim} must appear as a scheduled migration item with a named owner "
                            "under OMB M-26-15."
                        ),
                    )
                )
        elif pid == "eu-pqc":
            if entry.priority is Priority.P0:
                violations.append(
                    PolicyViolation(
                        rule="EU_PQC_HIGH_RISK_HNDL",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=f"Exposed HNDL asset ({prim}) fails EU PQC high-risk protection baseline.",
                    )
                )
            elif finding.exposure is Exposure.BROKEN:
                warnings.append(
                    PolicyViolation(
                        rule="EU_PQC_2030_TRANSITION",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=f"{prim} requires transition planning ahead of the 2030 EU high-risk deadline.",
                    )
                )
        elif pid == "uk-ncsc":
            if entry.priority is Priority.P0:
                violations.append(
                    PolicyViolation(
                        rule="UK_NCSC_IMMEDIATE_RISK",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=f"Active HNDL or classical risk on {prim} fails UK NCSC baseline.",
                    )
                )
            elif finding.exposure is Exposure.BROKEN:
                warnings.append(
                    PolicyViolation(
                        rule="UK_NCSC_2028_PLANNING",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=f"{prim} requires a UK NCSC migration plan by 2028 and priority rollout by 2031.",
                    )
                )
        elif pid == "hyperscaler-2029":
            if entry.priority is Priority.P0:
                violations.append(
                    PolicyViolation(
                        rule="HYPERSCALER_2029_HNDL",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=f"Active HNDL exposure on {prim} violates 2029 Hyperscaler Readiness baseline.",
                    )
                )
            elif finding.exposure is Exposure.BROKEN and finding.category is Category.KEY_EXCHANGE and item.internet_facing:
                violations.append(
                    PolicyViolation(
                        rule="HYPERSCALER_2029_CLASSICAL_KEX",
                        severity="deny",
                        primitive=prim,
                        location=item.location,
                        message=f"Internet-facing classical key exchange ({prim}) must migrate to hybrid ML-KEM before 2029.",
                    )
                )
            elif finding.exposure in (Exposure.BROKEN, Exposure.WEAKENED):
                warnings.append(
                    PolicyViolation(
                        rule="HYPERSCALER_2029_UPGRADE",
                        severity="warn",
                        primitive=prim,
                        location=item.location,
                        message=f"Schedule migration from {prim} to {finding.replacement} for 2029 readiness.",
                    )
                )

    # Probe-level and agility-level policy checks
    if spec is not None:
        # CNSA 2.0 and EO 14412 both route through NIST standards, so only FIPS 203
        # ML-KEM counts. hyperscaler-2029 accepts any hybrid PQ key agreement.
        mlkem_only = spec.policy_id in ("cnsa-2.0", "eo-14412")
        if spec.policy_id in ("hyperscaler-2029", "cnsa-2.0", "eo-14412"):
            for probe in report.tls_probes:
                if probe.error:
                    continue
                if not (probe.mlkem_kex_negotiated if mlkem_only else probe.pq_kex_negotiated):
                    violations.append(
                        PolicyViolation(
                            rule=f"{spec.policy_id.upper()}_TLS_HYBRID_REQUIRED",
                            severity="deny",
                            primitive=probe.negotiated_group or "ECDHE",
                            location=f"tls://{probe.host}:{probe.port}",
                            message=(
                                f"Live TLS endpoint {probe.host}:{probe.port} does not negotiate "
                                "hybrid ML-KEM key exchange"
                                + (
                                    f", although it supports {probe.pq_group_supported}; put the "
                                    "hybrid group first in its group list."
                                    if probe.pq_group_supported
                                    else "."
                                )
                            ),
                        )
                    )
            for probe in report.ssh_probes:
                if probe.error:
                    continue
                compliant = probe.mlkem_kex_supported if mlkem_only else probe.pq_kex_supported
                if not compliant:
                    if mlkem_only and probe.pq_kex_supported:
                        # Post-quantum, but via sntrup761 or a Kyber draft, which no
                        # NIST-derived policy accepts. Report it accurately.
                        detail = (
                            f"advertises only non-NIST post-quantum KEX "
                            f"`{', '.join(probe.pq_kex_algorithms)}`; {spec.name} requires "
                            "FIPS 203 ML-KEM (mlkem768x25519-sha256)"
                        )
                    elif mlkem_only:
                        detail = (
                            f"lacks FIPS 203 ML-KEM key exchange required by {spec.name} "
                            "(mlkem768x25519-sha256)"
                        )
                    else:
                        detail = "lacks hybrid post-quantum KEX (mlkem768x25519-sha256)"
                    violations.append(
                        PolicyViolation(
                            rule=f"{spec.policy_id.upper()}_SSH_PQ_KEX_REQUIRED",
                            severity="deny",
                            primitive=(probe.pq_kex_algorithms[0] if probe.pq_kex_supported else "X25519"),
                            location=f"ssh://{probe.host}:{probe.port}",
                            message=f"Live SSH endpoint ssh://{probe.host}:{probe.port} {detail}.",
                        )
                    )
        elif spec.policy_id in ("eu-pqc", "uk-ncsc"):
            agility = report.crypto_agility()
            for sig in agility.signals:
                if sig.code in ("PINNED_PUBLIC_KEY", "MIDDLEBOX_MLKEM_DROP"):
                    warnings.append(
                        PolicyViolation(
                            rule=f"{spec.policy_id.upper()}_AGILITY_BLOCKER",
                            severity="warn",
                            primitive=sig.code,
                            location="crypto_agility",
                            message=f"{sig.summary} {sig.guidance}",
                        )
                    )

    if spec is None:
        return PolicyEvaluation(
            policy_id="custom",
            policy_name="Custom pqaudit.toml Policy",
            authority="Organisation Policy",
            deadline="Continuous enforcement",
            passed=len(violations) == 0,
            violations=tuple(violations),
            warnings=tuple(warnings),
        )

    return PolicyEvaluation(
        policy_id=spec.policy_id,
        policy_name=spec.name,
        authority=spec.authority,
        deadline=spec.deadline,
        passed=len(violations) == 0,
        violations=tuple(violations),
        warnings=tuple(warnings),
        rules=rule_results(
            spec.policy_id,
            [v.rule for v in violations],
            [w.rule for w in warnings],
            tls=any(not probe.error for probe in report.tls_probes),
            ssh=any(not probe.error for probe in report.ssh_probes),
        ),
    )
