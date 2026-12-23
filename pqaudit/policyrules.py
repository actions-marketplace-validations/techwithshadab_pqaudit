"""What each rule of a policy pack asks for, and the page it comes from.

The packs test a report against what a policy says. Some of their rules are not in the policy at
all: an expired certificate fails every pack because it is broken today, and not because a
migration memo says so. `basis` keeps the two apart, so a result is not quoted as something the
policy never asked.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


POLICY = "policy"  # The document asks for this.
BASELINE = "pqaudit"  # pqaudit checks this in every pack, whatever the document says.


@dataclass(frozen=True)
class PolicyRule:
    """One rule of a pack: its name in results, what it asks, and where that is written."""

    rule: str
    asks: str
    source: str
    url: str
    basis: str = POLICY
    needs: str = "findings"  # or "tls", "ssh": a live probe without which there is nothing to test.


_IR_8547 = ("NIST IR 8547", "https://csrc.nist.gov/pubs/ir/8547/final")
_CNSA = ("NSA CNSA 2.0 FAQ", "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF")
_EO = (
    "Executive Order 14412, section 4(b)",
    "https://www.federalregister.gov/documents/2026/06/25/2026-12909/securing-the-nation-against-advanced-cryptographic-attacks",
)
_M2615 = (
    "OMB M-26-15",
    "https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf",
)
_M2302 = (
    "OMB M-23-02, section II",
    "https://bidenwhitehouse.archives.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf",
)
_EU = (
    "EU Coordinated Implementation Roadmap for PQC",
    "https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography",
)
_NCSC = ("UK NCSC migration timelines", "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines")
_GOOGLE = (
    "Google's 2029 migration timeline",
    "https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/",
)
_LENGTHS = ("NIST SP 800-131A Rev. 2", "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final")
_CERTS = ("RFC 5280, section 6.1.3", "https://www.rfc-editor.org/rfc/rfc5280#section-6.1.3")


def _baseline(policy_id: str) -> tuple[PolicyRule, ...]:
    return (
        PolicyRule(f"{policy_id.upper()}_EXPIRED_CERT", "No certificate has expired", *_CERTS, BASELINE),
        PolicyRule(
            f"{policy_id.upper()}_CLASSICAL_DISALLOWED",
            "Nothing uses cryptography that is broken today, or RSA keys under 2048 bits",
            *_LENGTHS, BASELINE,
        ),
    )


_HNDL = "No internet-facing key exchange can be recorded now and decrypted later"

POLICY_RULES: dict[str, tuple[PolicyRule, ...]] = {
    "nist-ir-8547": (
        *_baseline("nist-ir-8547"),
        PolicyRule("NIST_8547_IMMEDIATE_HNDL", _HNDL, *_IR_8547),
        PolicyRule(
            "NIST_8547_2030_DEPRECATION",
            "RSA, elliptic curves and Diffie-Hellman are gone by 2035, and deprecated after 2030",
            *_IR_8547,
        ),
        PolicyRule("NIST_8547_UNCLASSIFIED", "Every algorithm in use is known", *_IR_8547, BASELINE),
    ),
    "cnsa-2.0": (
        *_baseline("cnsa-2.0"),
        PolicyRule("CNSA2_NON_COMPLIANT", "No algorithm that CNSA 2.0 phases out", *_CNSA),
        PolicyRule("CNSA2_NOT_APPROVED", "Every algorithm is on the CNSA 2.0 list, at the level it names", *_CNSA),
        PolicyRule("CNSA2_CHECK_STRENGTH", "AES uses 256-bit keys, and hashes are SHA-384 or SHA-512", *_CNSA),
        PolicyRule("CNSA2_UNKNOWN_CRYPTO", "Every algorithm in use is known", *_CNSA, BASELINE),
        PolicyRule("CNSA-2.0_TLS_HYBRID_REQUIRED", "TLS servers agree on keys with ML-KEM", *_CNSA, needs="tls"),
        PolicyRule("CNSA-2.0_SSH_PQ_KEX_REQUIRED", "SSH servers offer ML-KEM", *_CNSA, needs="ssh"),
    ),
    "omb-m-23-02": (
        *_baseline("omb-m-23-02"),
        PolicyRule("OMB_M2302_HIGH_PRIORITY_HNDL", _HNDL, *_M2302, BASELINE),
        PolicyRule(
            "OMB_M2302_INVENTORY_ACTION", "Every quantum-vulnerable algorithm is in the yearly inventory", *_M2302
        ),
    ),
    "eo-14412": (
        *_baseline("eo-14412"),
        PolicyRule("EO_14412_PRIORITY_HNDL", _HNDL, *_EO, BASELINE),
        PolicyRule(
            "EO_14412_SHOR_BROKEN",
            "Key establishment is post-quantum by 31 December 2030, and signatures by 31 December 2031",
            *_EO,
        ),
        PolicyRule("EO-14412_TLS_HYBRID_REQUIRED", "TLS servers agree on keys with ML-KEM (FIPS 203)", *_EO, needs="tls"),
        PolicyRule("EO-14412_SSH_PQ_KEX_REQUIRED", "SSH servers offer ML-KEM (FIPS 203)", *_EO, needs="ssh"),
    ),
    "omb-m-26-15": (
        *_baseline("omb-m-26-15"),
        PolicyRule("OMB_M2615_PRIORITY_HNDL", _HNDL, *_M2615, BASELINE),
        PolicyRule("OMB_M2615_INVENTORY_GAP", "The cryptographic inventory is complete, with nothing unknown", *_M2615),
        PolicyRule("OMB_M2615_MIGRATION_ITEM", "Every quantum-vulnerable algorithm is in the migration plan", *_M2615),
    ),
    "eu-pqc": (
        *_baseline("eu-pqc"),
        PolicyRule("EU_PQC_HIGH_RISK_HNDL", _HNDL, *_EU),
        PolicyRule("EU_PQC_2030_TRANSITION", "High-risk uses of quantum-vulnerable algorithms end by 2030", *_EU),
        PolicyRule("EU-PQC_AGILITY_BLOCKER", "Nothing pins a key or drops hybrid handshakes", *_EU, BASELINE),
    ),
    "uk-ncsc": (
        *_baseline("uk-ncsc"),
        PolicyRule("UK_NCSC_IMMEDIATE_RISK", _HNDL, *_NCSC, BASELINE),
        PolicyRule(
            "UK_NCSC_2028_PLANNING",
            "Quantum-vulnerable algorithms have a plan by 2028, and the most important move by 2031",
            *_NCSC,
        ),
        PolicyRule("UK-NCSC_AGILITY_BLOCKER", "Nothing pins a key or drops hybrid handshakes", *_NCSC, BASELINE),
    ),
    "hyperscaler-2029": (
        *_baseline("hyperscaler-2029"),
        PolicyRule("HYPERSCALER_2029_HNDL", _HNDL, *_GOOGLE),
        PolicyRule("HYPERSCALER_2029_CLASSICAL_KEX", "Internet-facing key exchange is hybrid before 2029", *_GOOGLE),
        PolicyRule("HYPERSCALER_2029_UPGRADE", "Signatures and small symmetric keys have a date to move", *_GOOGLE),
        PolicyRule("HYPERSCALER-2029_TLS_HYBRID_REQUIRED", "TLS servers agree on keys with a hybrid group", *_GOOGLE, needs="tls"),
        PolicyRule("HYPERSCALER-2029_SSH_PQ_KEX_REQUIRED", "SSH servers offer a hybrid key exchange", *_GOOGLE, needs="ssh"),
    ),
}


@dataclass(frozen=True)
class RuleResult:
    """How one rule came out: pass, fail, warn, or not_checked when there was nothing to test it on."""

    rule: PolicyRule
    result: str
    count: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "rule": self.rule.rule,
            "result": self.result,
            "count": self.count,
            "asks": self.rule.asks,
            "basis": self.rule.basis,
            "source": self.rule.source,
            "url": self.rule.url,
        }


def rule_results(
    policy_id: str, failed: Sequence[str], warned: Sequence[str], *, tls: bool, ssh: bool
) -> tuple[RuleResult, ...]:
    """Turn the rules that were hit into one result for every rule of the pack."""
    results: list[RuleResult] = []
    probed = {"findings": True, "tls": tls, "ssh": ssh}
    for rule in POLICY_RULES[policy_id]:
        fails, warns = failed.count(rule.rule), warned.count(rule.rule)
        result = "fail" if fails else "warn" if warns else "pass" if probed[rule.needs] else "not_checked"
        results.append(RuleResult(rule, result, fails or warns))
    return tuple(results)
