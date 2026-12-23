"""How the key services of AWS, Google Cloud and Azure name algorithms.

The names were taken from the providers' own API definitions in December 2026: the `KeySpec` and
`SigningAlgorithmSpec` values of AWS KMS, `CryptoKeyVersionAlgorithm` of Google Cloud KMS with the
key versions of its CA Service, the key types of AWS ACM, and the `kty` and `crv` of Azure Key Vault.
"""

from __future__ import annotations

import re

__all__ = ["read_go_name", "read_key_name", "read_key_type"]

_CURVES = {
    "P256": "P-256",
    "P384": "P-384",
    "P521": "P-521",
    "prime256v1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
}
_EXACT: dict[str, tuple[str, str]] = {
    "SYMMETRIC_DEFAULT": ("aes-256", "AES-256-GCM"),
    "GOOGLE_SYMMETRIC_ENCRYPTION": ("aes-256", "AES-256-GCM"),
    "ECC_SECG_P256K1": ("secp256k1", "secp256k1"),
    "EC_SIGN_SECP256K1_SHA256": ("secp256k1", "secp256k1"),
    "ECC_NIST_EDWARDS25519": ("ed25519", "Ed25519"),
    "EC_SIGN_ED25519": ("ed25519", "Ed25519"),
    "KEM_XWING": ("x-wing", "X-Wing"),
    "SM2": ("sm2", "SM2"),
    "SM2DSA": ("sm2", "SM2"),
    "SM2PKE": ("sm2", "SM2"),
    "ML_DSA_SHAKE_256": ("ml-dsa", "ML-DSA"),
}
_RSA_RE = re.compile(
    r"RSA(?:_(?:SIGN|DECRYPT))?(?:_RAW)?(?:_(?:PSS|PKCS1|OAEP))?_(\d{4})(?:_SHA(1|256|384|512))?"
)
_RSA_USE_RE = re.compile(r"RSASSA_(?:PSS|PKCS1_V1_5)_SHA_\d{3}|RSAES_OAEP_SHA_(?:1|256)")
_EC_RE = re.compile(
    r"(?:ECC_NIST_|EC_SIGN_|EC_)(P256|P384|P521|prime256v1|secp384r1|secp521r1)(?:_SHA\d{3})?"
)
_AES_RE = re.compile(r"AES_(128|256)_(?:GCM|CBC|CTR|KWP)")
_HMAC_RE = re.compile(r"HMAC_(?:SHA_?)?(1|224|256|384|512)")
_ML_RE = re.compile(r"(?:PQ_SIGN_)?ML_(KEM|DSA)_(\d{2,4})(?:_EXTERNAL_MU)?")
_SLH_RE = re.compile(r"PQ_SIGN_(?:HASH_)?SLH_DSA_(SHA2|SHAKE)_(\d{3}[SF])(?:_SHA\d+)?")


def read_key_name(name: str) -> tuple[str, str] | None:
    """Return the primitive and a readable name for a key or algorithm of a key service.

    >>> read_key_name("ECC_NIST_P256")
    ('ecdsa', 'P-256')
    >>> read_key_name("RSA_SIGN_PSS_2048_SHA256")
    ('rsa', 'RSA-2048')
    """
    if name in _EXACT:
        return _EXACT[name]
    if match := _RSA_RE.fullmatch(name):
        return "rsa", f"RSA-{match[1]}" + (" with SHA-1" if match[2] == "1" else "")
    if _RSA_USE_RE.fullmatch(name):
        return "rsa", "RSA"
    if match := _EC_RE.fullmatch(name):
        return "ecdsa", _CURVES[match[1]]
    if re.fullmatch(r"ECDSA_SHA_\d{3}", name):
        return "ecdsa", "ECDSA"
    if re.fullmatch(r"ED25519_(?:PH_)?SHA_512", name):
        return "ed25519", "Ed25519"
    if match := _AES_RE.fullmatch(name):
        return f"aes-{match[1]}", f"AES-{match[1]}"
    if match := _HMAC_RE.fullmatch(name):
        return ("hmac-sha-1", "HMAC-SHA-1") if match[1] == "1" else ("hmac", f"HMAC-SHA-{match[1]}")
    if match := _ML_RE.fullmatch(name):
        return f"ml-{match[1].lower()}-{match[2]}", f"ML-{match[1]}-{match[2]}"
    if match := _SLH_RE.fullmatch(name):
        return "slh-dsa", f"SLH-DSA-{match[1]}-{match[2].lower()}"
    return None


def read_key_type(kty: str, curve: str = "", bits: int | None = None) -> tuple[str, str] | None:
    """The same for a JSON web key, which is how Azure describes keys: `EC-HSM` with `P-256`."""
    kind = kty.upper().removesuffix("-HSM")
    if kind == "RSA":
        return "rsa", f"RSA-{bits}" if bits else "RSA"
    if kind == "EC":
        return ("secp256k1", "secp256k1") if curve in ("P-256K", "SECP256K1") else ("ecdsa", curve or "EC")
    if kind == "OCT":
        return (f"aes-{bits}", f"AES-{bits}") if bits in (128, 192, 256) else ("aes", "AES")
    if kind == "OKP":
        return ("ed25519", "Ed25519") if curve == "Ed25519" else ("x25519", curve or "OKP")
    if match := re.fullmatch(r"(?:AKP|ML-?(DSA|KEM))(?:-(\d+))?", kind):
        named = re.fullmatch(r"ML-?(DSA|KEM)-?(\d+)", curve.upper()) or (
            match if match[1] and match[2] else None
        )
        return (
            (f"ml-{named[1].lower()}-{named[2]}", f"ML-{named[1]}-{named[2]}")
            if named
            else ("ml-dsa", "ML-DSA")
        )
    return None


# In Go the values are part of the name, in the words of the type: `types.KeySpecEccNistP256`.
_GO_TYPES = r"(?:CustomerMaster|DataKeyPair|Signing|Encryption|Mac)?(?:KeySpec|Spec|AlgorithmSpec)"
_GO_WORDS = {
    "Rsa2048": "RSA_2048", "Rsa3072": "RSA_3072", "Rsa4096": "RSA_4096", "EccNistP256": "ECC_NIST_P256",
    "EccNistP384": "ECC_NIST_P384", "EccNistP521": "ECC_NIST_P521", "EccSecgP256k1": "ECC_SECG_P256K1",
    "EccNistEdwards25519": "ECC_NIST_EDWARDS25519", "SymmetricDefault": "SYMMETRIC_DEFAULT", "Sm2": "SM2",
    "MlKem512": "ML_KEM_512", "MlKem768": "ML_KEM_768", "MlKem1024": "ML_KEM_1024", "MlDsa44": "ML_DSA_44",
    "MlDsa65": "ML_DSA_65", "MlDsa87": "ML_DSA_87", "MlDsaShake256": "ML_DSA_SHAKE_256", "EcdsaSha256": "ECDSA_SHA_256",
    "EcdsaSha384": "ECDSA_SHA_384", "EcdsaSha512": "ECDSA_SHA_512", "Ed25519Sha512": "ED25519_SHA_512",
    "Sm2pke": "SM2PKE", "Sm2dsa": "SM2DSA", "Ed25519PhSha512": "ED25519_PH_SHA_512", "RsaesOaepSha1": "RSAES_OAEP_SHA_1", "RsaesOaepSha256": "RSAES_OAEP_SHA_256",
}  # fmt: skip
_GO_RE = re.compile(rf"{_GO_TYPES}(?P<value>[A-Z]\w+)")


def read_go_name(name: str) -> tuple[str, str] | None:
    """`KeySpecRsa2048` of the AWS SDK, or `CryptoKeyVersion_EC_SIGN_P256_SHA256` of Google Cloud's."""
    for start in ("CryptoKeyVersion_", "CertificateAuthority_"):
        if name.startswith(start):
            return read_key_name(name.removeprefix(start))
    match = _GO_RE.fullmatch(name)
    if match is None:
        return None
    value = match["value"]
    if value.startswith("RsassaP"):
        return "rsa", "RSA"
    if hmac := re.fullmatch(r"Hmac(?:Sha)?(\d{3})", value):
        return "hmac", f"HMAC-SHA-{hmac[1]}"
    return read_key_name(_GO_WORDS.get(value, ""))
