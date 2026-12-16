"""Map discovered cryptographic primitives to quantum exposure and NIST replacements."""

from dataclasses import dataclass
from enum import Enum


class Exposure(Enum):
    BROKEN = "broken_by_shor"
    WEAKENED = "weakened_by_grover"
    ACCEPTABLE = "acceptable"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Finding:
    primitive: str
    exposure: Exposure
    replacement: str
    rationale: str


_RULES: dict[str, Finding] = {
    "rsa": Finding(
        "RSA", Exposure.BROKEN, "ML-KEM (FIPS 203) / ML-DSA (FIPS 204)",
        "Shor's algorithm breaks integer factorisation; key size does not help.",
    ),
    "ecdsa": Finding(
        "ECDSA", Exposure.BROKEN, "ML-DSA (FIPS 204)",
        "Shor's algorithm breaks the discrete log problem over elliptic curves.",
    ),
    "ecdh": Finding(
        "ECDH", Exposure.BROKEN, "ML-KEM (FIPS 203)",
        "Same discrete log weakness as ECDSA.",
    ),
    "dh": Finding(
        "Finite-field Diffie-Hellman", Exposure.BROKEN, "ML-KEM (FIPS 203)",
        "Shor's algorithm breaks finite-field discrete log.",
    ),
    "aes-128": Finding(
        "AES-128", Exposure.WEAKENED, "AES-256",
        "Grover's algorithm gives a quadratic speedup; 128-bit keys fall to ~64-bit work.",
    ),
    "aes-256": Finding(
        "AES-256", Exposure.ACCEPTABLE, "none required",
        "Retains roughly 128-bit security against Grover.",
    ),
}


def classify(primitive: str) -> Finding:
    """Classify a primitive name. Unknown primitives are flagged, never assumed safe."""
    key = primitive.strip().lower()
    if key in _RULES:
        return _RULES[key]
    return Finding(
        primitive, Exposure.UNKNOWN, "manual review",
        "Not in the rule set. Unknown cryptography is treated as a finding, not as safe.",
    )
