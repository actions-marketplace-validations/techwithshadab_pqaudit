"""Map discovered cryptographic primitives to quantum exposure and NIST replacements."""

from dataclasses import dataclass
from enum import Enum
import re


class Exposure(Enum):
    CLASSICALLY_BROKEN = "classically_broken"
    BROKEN = "broken_by_shor"
    WEAKENED = "weakened_by_grover"
    ACCEPTABLE = "acceptable"
    UNKNOWN = "unknown"


class Category(Enum):
    KEY_EXCHANGE = "key_exchange"
    SIGNATURE = "signature"
    ASYMMETRIC = "asymmetric"
    SYMMETRIC = "symmetric"
    HASH = "hash"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Finding:
    primitive: str
    exposure: Exposure
    replacement: str
    rationale: str
    category: Category = Category.UNKNOWN

    def to_dict(self) -> dict[str, str]:
        return {
            "primitive": self.primitive,
            "exposure": self.exposure.value,
            "category": self.category.value,
            "replacement": self.replacement,
            "rationale": self.rationale,
        }


_RULES: dict[str, Finding] = {
    # Classically broken primitives — urgent even without a quantum computer.
    "md5": Finding(
        "MD5",
        Exposure.CLASSICALLY_BROKEN,
        "SHA-384 or SHA-512 (or SHA-256 for short-lived integrity checks)",
        "Practical collision attacks exist today; broken classically long before quantum threats.",
        Category.HASH,
    ),
    "sha-1": Finding(
        "SHA-1",
        Exposure.CLASSICALLY_BROKEN,
        "SHA-384 or SHA-512",
        "Practical chosen-prefix collision attacks exist today; deprecated by NIST and browsers.",
        Category.HASH,
    ),
    "des": Finding(
        "DES",
        Exposure.CLASSICALLY_BROKEN,
        "AES-256",
        "56-bit key is trivially brute-forced on classical hardware.",
        Category.SYMMETRIC,
    ),
    "3des": Finding(
        "3DES",
        Exposure.CLASSICALLY_BROKEN,
        "AES-256",
        "64-bit block size is vulnerable to Sweet32; NIST disallowed 3DES after 2023.",
        Category.SYMMETRIC,
    ),
    "rc4": Finding(
        "RC4",
        Exposure.CLASSICALLY_BROKEN,
        "AES-256-GCM or ChaCha20-Poly1305",
        "Severe keystream biases make RC4 classically broken and prohibited in TLS.",
        Category.SYMMETRIC,
    ),
    "blowfish": Finding(
        "Blowfish",
        Exposure.CLASSICALLY_BROKEN,
        "AES-256-GCM or ChaCha20-Poly1305",
        "64-bit block size is vulnerable to birthday attacks (Sweet32); superseded by AES-256.",
        Category.SYMMETRIC,
    ),
    "idea": Finding(
        "IDEA",
        Exposure.CLASSICALLY_BROKEN,
        "AES-256-GCM",
        "Legacy 64-bit block cipher vulnerable to birthday attacks.",
        Category.SYMMETRIC,
    ),
    "cast5": Finding(
        "CAST5",
        Exposure.CLASSICALLY_BROKEN,
        "AES-256-GCM",
        "Legacy 64-bit block cipher vulnerable to birthday attacks.",
        Category.SYMMETRIC,
    ),
    # Public-key primitives broken by Shor's algorithm.
    "rsa": Finding(
        "RSA",
        Exposure.BROKEN,
        "ML-KEM (FIPS 203) / ML-DSA (FIPS 204)",
        "Shor's algorithm breaks integer factorisation; larger key sizes do not restore quantum safety.",
        Category.ASYMMETRIC,
    ),
    "dsa": Finding(
        "DSA",
        Exposure.BROKEN,
        "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
        "Shor's algorithm breaks finite-field discrete logarithms; DSA is also deprecated by NIST.",
        Category.SIGNATURE,
    ),
    "ecdsa": Finding(
        "ECDSA",
        Exposure.BROKEN,
        "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
        "Shor's algorithm breaks the discrete log problem over elliptic curves.",
        Category.SIGNATURE,
    ),
    "ecdh": Finding(
        "ECDH",
        Exposure.BROKEN,
        "ML-KEM (FIPS 203) or hybrid X25519MLKEM768",
        "Shor's algorithm breaks elliptic-curve discrete log; recorded handshakes face harvest-now-decrypt-later.",
        Category.KEY_EXCHANGE,
    ),
    "dh": Finding(
        "Finite-field Diffie-Hellman",
        Exposure.BROKEN,
        "ML-KEM (FIPS 203)",
        "Shor's algorithm breaks finite-field discrete log; recorded key exchanges face harvest-now-decrypt-later.",
        Category.KEY_EXCHANGE,
    ),
    "ed25519": Finding(
        "Ed25519",
        Exposure.BROKEN,
        "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
        "Modern and safe classically, but relies on elliptic-curve discrete log which Shor's algorithm breaks.",
        Category.SIGNATURE,
    ),
    "ed448": Finding(
        "Ed448",
        Exposure.BROKEN,
        "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
        "Elliptic-curve signature scheme broken by Shor's algorithm.",
        Category.SIGNATURE,
    ),
    "x25519": Finding(
        "X25519",
        Exposure.BROKEN,
        "ML-KEM (FIPS 203) or hybrid X25519MLKEM768",
        "Elliptic-curve key agreement broken by Shor's algorithm; vulnerable to harvest-now-decrypt-later.",
        Category.KEY_EXCHANGE,
    ),
    "x448": Finding(
        "X448",
        Exposure.BROKEN,
        "ML-KEM (FIPS 203) or hybrid X25519MLKEM768",
        "Elliptic-curve key agreement broken by Shor's algorithm; vulnerable to harvest-now-decrypt-later.",
        Category.KEY_EXCHANGE,
    ),
    "elgamal": Finding(
        "ElGamal",
        Exposure.BROKEN,
        "ML-KEM (FIPS 203)",
        "Relies on the discrete logarithm problem, broken by Shor's algorithm.",
        Category.ASYMMETRIC,
    ),
    # Symmetric and hash primitives weakened by Grover's algorithm.
    "aes-128": Finding(
        "AES-128",
        Exposure.WEAKENED,
        "AES-256",
        "Grover's algorithm gives a quadratic speedup; 128-bit keys fall toward ~64-bit effective work.",
        Category.SYMMETRIC,
    ),
    "sha-256": Finding(
        "SHA-256",
        Exposure.WEAKENED,
        "SHA-384 or SHA-512 for long-lived signatures and archival integrity",
        "Grover halves preimage resistance to ~128 bits; SHA-384+ provides stronger long-term margin.",
        Category.HASH,
    ),
    "sha3-256": Finding(
        "SHA3-256",
        Exposure.WEAKENED,
        "SHA3-384 or SHA3-512 for long-lived integrity",
        "Grover halves preimage resistance to ~128 bits; prefer 384-bit or 512-bit digests for archival data.",
        Category.HASH,
    ),
    "camellia-128": Finding(
        "Camellia-128",
        Exposure.WEAKENED,
        "AES-256 or Camellia-256",
        "128-bit symmetric key is weakened by Grover's algorithm; prefer 256-bit keys.",
        Category.SYMMETRIC,
    ),
    # Quantum-acceptable symmetric & hash primitives.
    "aes-192": Finding(
        "AES-192",
        Exposure.ACCEPTABLE,
        "none required (AES-256 preferred for new deployments)",
        "Retains ~96-bit security against Grover; acceptable, though AES-256 is the standard target.",
        Category.SYMMETRIC,
    ),
    "aes-256": Finding(
        "AES-256",
        Exposure.ACCEPTABLE,
        "none required",
        "Retains roughly 128-bit security against Grover.",
        Category.SYMMETRIC,
    ),
    "chacha20-poly1305": Finding(
        "ChaCha20-Poly1305",
        Exposure.ACCEPTABLE,
        "none required",
        "256-bit key retains roughly 128-bit security against Grover.",
        Category.SYMMETRIC,
    ),
    "sha-384": Finding(
        "SHA-384",
        Exposure.ACCEPTABLE,
        "none required",
        "Provides strong collision and preimage margin against quantum search.",
        Category.HASH,
    ),
    "sha-512": Finding(
        "SHA-512",
        Exposure.ACCEPTABLE,
        "none required",
        "Provides strong collision and preimage margin against quantum search.",
        Category.HASH,
    ),
    "sha3-384": Finding(
        "SHA3-384",
        Exposure.ACCEPTABLE,
        "none required",
        "Provides strong quantum margin for long-lived digests.",
        Category.HASH,
    ),
    "sha3-512": Finding(
        "SHA3-512",
        Exposure.ACCEPTABLE,
        "none required",
        "Provides strong quantum margin for long-lived digests.",
        Category.HASH,
    ),
    "blake2b": Finding(
        "BLAKE2b",
        Exposure.ACCEPTABLE,
        "none required",
        "512-bit default digest retains ample margin against Grover.",
        Category.HASH,
    ),
    "blake3": Finding(
        "BLAKE3",
        Exposure.ACCEPTABLE,
        "none required",
        "Modern hash construction supporting arbitrary-length output; use >= 384-bit output for archival needs.",
        Category.HASH,
    ),
    "camellia-256": Finding(
        "Camellia-256",
        Exposure.ACCEPTABLE,
        "none required",
        "256-bit symmetric cipher retains roughly 128-bit security against Grover.",
        Category.SYMMETRIC,
    ),
    # Password hashing & key derivation functions (symmetric / hash-based)
    "argon2": Finding(
        "Argon2",
        Exposure.ACCEPTABLE,
        "none required (prefer Argon2id with recommended memory/time parameters)",
        "Memory-hard symmetric KDF; not broken by Shor's algorithm.",
        Category.HASH,
    ),
    "bcrypt": Finding(
        "bcrypt",
        Exposure.ACCEPTABLE,
        "none required (Argon2id preferred for new password stores)",
        "Symmetric key-stretching function; not broken by Shor's algorithm.",
        Category.HASH,
    ),
    "scrypt": Finding(
        "scrypt",
        Exposure.ACCEPTABLE,
        "none required (Argon2id preferred for new password stores)",
        "Memory-hard KDF; not broken by Shor's algorithm.",
        Category.HASH,
    ),
    "pbkdf2": Finding(
        "PBKDF2",
        Exposure.ACCEPTABLE,
        "none required (use SHA-256/SHA-512 with high iteration count or migrate to Argon2id)",
        "Hash-based KDF; quantum-resilient when backed by SHA-256/512 and strong parameters.",
        Category.HASH,
    ),
    "hkdf": Finding(
        "HKDF",
        Exposure.ACCEPTABLE,
        "none required (prefer HKDF-SHA-384/SHA-512 for long-lived secrets)",
        "HMAC-based key derivation function; not broken by Shor's algorithm.",
        Category.HASH,
    ),
    # Finalised NIST post-quantum & hybrid standards.
    "ml-kem": Finding(
        "ML-KEM (FIPS 203)",
        Exposure.ACCEPTABLE,
        "none required",
        "Finalised NIST post-quantum key encapsulation mechanism (lattice-based).",
        Category.KEY_EXCHANGE,
    ),
    "ml-dsa": Finding(
        "ML-DSA (FIPS 204)",
        Exposure.ACCEPTABLE,
        "none required",
        "Finalised NIST post-quantum digital signature standard (lattice-based).",
        Category.SIGNATURE,
    ),
    "slh-dsa": Finding(
        "SLH-DSA (FIPS 205)",
        Exposure.ACCEPTABLE,
        "none required",
        "Finalised NIST stateless hash-based signature standard with conservative security assumptions.",
        Category.SIGNATURE,
    ),
    "x25519mlkem768": Finding(
        "Hybrid X25519MLKEM768",
        Exposure.ACCEPTABLE,
        "none required",
        "Hybrid classical + NIST ML-KEM key exchange protecting against both classical and quantum adversaries.",
        Category.KEY_EXCHANGE,
    ),
}

_ALIASES: dict[str, str] = {
    # RSA variants
    "rsa-512": "rsa",
    "rsa-1024": "rsa",
    "rsa-2048": "rsa",
    "rsa-3072": "rsa",
    "rsa-4096": "rsa",
    "rsa1024": "rsa",
    "rsa2048": "rsa",
    "rsa3072": "rsa",
    "rsa4096": "rsa",
    "ssh-rsa": "rsa",
    "rsa-sha2-256": "rsa",
    "rsa-sha2-512": "rsa",
    "rsaencryption": "rsa",
    "rs256": "rsa",
    "rs384": "rsa",
    "rs512": "rsa",
    "ps256": "rsa",
    "ps384": "rsa",
    "ps512": "rsa",
    "rsa-oaep": "rsa",
    "rsa-pss": "rsa",
    "rsa-pkcs1": "rsa",
    # ECDSA / curve variants
    "ec": "ecdsa",
    "ecdsa-p256": "ecdsa",
    "ecdsa-p384": "ecdsa",
    "ecdsa-p521": "ecdsa",
    "ecdsa-sha2-nistp256": "ecdsa",
    "ecdsa-sha2-nistp384": "ecdsa",
    "ecdsa-sha2-nistp521": "ecdsa",
    "p-256": "ecdsa",
    "p-384": "ecdsa",
    "p-521": "ecdsa",
    "p256": "ecdsa",
    "p384": "ecdsa",
    "p521": "ecdsa",
    "secp256r1": "ecdsa",
    "secp384r1": "ecdsa",
    "secp521r1": "ecdsa",
    "prime256v1": "ecdsa",
    "es256": "ecdsa",
    "es384": "ecdsa",
    "es512": "ecdsa",
    # Key exchange variants
    "ecdhe": "ecdh",
    "ecdhe-rsa": "ecdh",
    "ecdhe-ecdsa": "ecdh",
    "dhe": "dh",
    "diffie-hellman": "dh",
    "ffdhe": "dh",
    "ffdhe2048": "dh",
    "ffdhe3072": "dh",
    "ffdhe4096": "dh",
    "ssh-dss": "dsa",
    "dss": "dsa",
    "ssh-ed25519": "ed25519",
    "eddsa": "ed25519",
    "ssh-ed448": "ed448",
    # Symmetric variants
    "aes128": "aes-128",
    "aes-128-gcm": "aes-128",
    "aes-128-cbc": "aes-128",
    "aes-128-ctr": "aes-128",
    "aes128-gcm": "aes-128",
    "aes128-cbc": "aes-128",
    "aes192": "aes-192",
    "aes-192-gcm": "aes-192",
    "aes-192-cbc": "aes-192",
    "aes256": "aes-256",
    "aes-256-gcm": "aes-256",
    "aes-256-cbc": "aes-256",
    "aes-256-ctr": "aes-256",
    "aes256-gcm": "aes-256",
    "aes256-cbc": "aes-256",
    "chacha20": "chacha20-poly1305",
    "triple-des": "3des",
    "des-ede3": "3des",
    "des-cbc3": "3des",
    "tdes": "3des",
    # Hash variants
    "sha1": "sha-1",
    "hmac-sha1": "sha-1",
    "sha256": "sha-256",
    "hmac-sha256": "sha-256",
    "sha384": "sha-384",
    "hmac-sha384": "sha-384",
    "sha512": "sha-512",
    "hmac-sha512": "sha-512",
    # NIST PQC & hybrids
    "mlkem": "ml-kem",
    "ml-kem-512": "ml-kem",
    "ml-kem-768": "ml-kem",
    "ml-kem-1024": "ml-kem",
    "kyber": "ml-kem",
    "kyber512": "ml-kem",
    "kyber768": "ml-kem",
    "kyber1024": "ml-kem",
    "fips-203": "ml-kem",
    "mldsa": "ml-dsa",
    "ml-dsa-44": "ml-dsa",
    "ml-dsa-65": "ml-dsa",
    "ml-dsa-87": "ml-dsa",
    "dilithium": "ml-dsa",
    "fips-204": "ml-dsa",
    "slhdsa": "slh-dsa",
    "sphincs+": "slh-dsa",
    "sphincs-plus": "slh-dsa",
    "fips-205": "slh-dsa",
    "x25519-mlkem768": "x25519mlkem768",
    "x25519kyber768": "x25519mlkem768",
    "x25519kyber768draft00": "x25519mlkem768",
    "secp256r1mlkem768": "x25519mlkem768",
    "mlkem768x25519-sha256": "x25519mlkem768",
    "sntrup761x25519-sha512": "x25519mlkem768",
    "mlkem512": "ml-kem",
    "mlkem768": "ml-kem",
    "mlkem1024": "ml-kem",
    "argon2id": "argon2",
    "argon2i": "argon2",
    "argon2d": "argon2",
    "pbkdf2-hmac": "pbkdf2",
    "pbkdf2-sha256": "pbkdf2",
    "pbkdf2-sha512": "pbkdf2",
    "hkdf-sha256": "hkdf",
    "hkdf-sha384": "hkdf",
    "hkdf-sha512": "hkdf",
    "bf-cbc": "blowfish",
    "bf": "blowfish",
}


def _normalize_primitive(primitive: str) -> str:
    cleaned = re.sub(r"[\s_]+", "-", primitive.strip().lower())
    cleaned = re.sub(r"-+", "-", cleaned)
    return _ALIASES.get(cleaned, cleaned)


def list_primitives() -> tuple[str, ...]:
    """Return canonical primitive names supported by the rule set."""
    return tuple(sorted(_RULES))


def classify(primitive: str) -> Finding:
    """Classify a primitive name. Unknown primitives are flagged, never assumed safe."""
    key = _normalize_primitive(primitive)
    if key in _RULES:
        return _RULES[key]
    return Finding(
        primitive,
        Exposure.UNKNOWN,
        "manual review",
        "Not in the rule set. Unknown cryptography is treated as a finding, not as safe.",
        Category.UNKNOWN,
    )
