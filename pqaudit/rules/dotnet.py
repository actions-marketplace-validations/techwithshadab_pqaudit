"""C#: System.Security.Cryptography, BCrypt.Net and Bouncy Castle."""

from __future__ import annotations

from collections.abc import Iterable
import re

from ..algnames import parse_algorithm
from ..apiscan import Call, Hit
from .bouncycastle import add_bouncy_castle
from .core import (
    assigned,
    BLOCK,
    CHARACTER,
    DOUBLE,
    fixed,
    hash_in,
    IDENT,
    JAVA_LIKE,
    Language,
    named,
    renamed,
    Rule,
    sized,
    suite_constants,
    tokens,
    TRIPLE,
)

CSHARP = Language(
    "C#",
    tokens(rf"//[^\n]*|{BLOCK}", rf'{TRIPLE}|\$?@\$?"(?:[^"]|"")*"|{DOUBLE}|{CHARACTER}'),
    (assigned(";"),),
    (JAVA_LIKE,),
    declares=True,
    interpolation=re.compile(r"\{([^{}\n\"]{1,300})\}"),
    match_arms="",
    import_statement=re.compile(r"(?m)^[^\S\n]*(?:global\s+)?using\s+(?:static\s+)?[\w.= ]+;"),
    imports=renamed(rf"(?m)^[^\S\n]*(?:global\s+)?using\s+(?P<alias>{IDENT})\s*=\s*(?P<original>[\w.]+)\s*;"),
)
for _name, _primitive in {
    "Aes": "aes", "AesManaged": "aes", "AesCng": "aes", "AesCryptoServiceProvider": "aes", "AesGcm": "aes", "AesCcm": "aes",
    "Rijndael": "aes", "RijndaelManaged": "aes", "DES": "des", "DESCryptoServiceProvider": "des", "TripleDES": "3des",
    "TripleDESCryptoServiceProvider": "3des", "TripleDESCng": "3des", "RC2": "rc2", "RC2CryptoServiceProvider": "rc2",
    "ChaCha20Poly1305": "chacha20-poly1305", "RSACryptoServiceProvider": "rsa", "RSACng": "rsa", "RSAOpenSsl": "rsa",
    "ECDsa": "ecdsa", "ECDsaCng": "ecdsa", "ECDsaOpenSsl": "ecdsa", "ECDiffieHellman": "ecdh", "ECDiffieHellmanCng": "ecdh",
    "DSA": "dsa", "DSACryptoServiceProvider": "dsa", "DSACng": "dsa", "Rfc2898DeriveBytes": "pbkdf2",
    "HMACSHA256": "hmac", "HMACSHA384": "hmac", "HMACSHA512": "hmac", "HMACSHA3_256": "hmac", "HMACSHA3_384": "hmac",
    "HMACSHA3_512": "hmac", "HMACSHA1": "hmac-sha-1", "HMACMD5": "hmac-md5", "RSAPKCS1SignatureFormatter": "rsa",
    "RSAOAEPKeyExchangeFormatter": "rsa", "Kmac128": "kmac", "Kmac256": "kmac", "PasswordDeriveBytes": "sha-1",
    "Argon2id": "argon2", "Argon2i": "argon2",
}.items():  # fmt: skip
    _resolve = sized("rsa", 0) if _primitive == "rsa" else fixed(_primitive)
    CSHARP.add(_name, _resolve)
    CSHARP.add(
        _name, _resolve, before="Create GenerateKey HashData TryHashData Pbkdf2 HashDataAsync CreateFromPem"
    )
CSHARP.add("RSA", sized("rsa", 0), before="Create")
for _name, _primitive in {
    "MD5": "md5", "SHA1": "sha-1", "SHA256": "sha-256", "SHA384": "sha-384", "SHA512": "sha-512", "SHA3_256": "sha3-256",
    "SHA3_384": "sha3-384", "SHA3_512": "sha3-512", "Shake128": "shake128", "Shake256": "shake256", "RIPEMD160": "ripemd-160",
}.items():  # fmt: skip
    CSHARP.add(
        _name, fixed(_primitive), before="Create HashData TryHashData HashDataAsync", parameter_only=True
    )
    CSHARP.add(
        f"{_name}Managed {_name}CryptoServiceProvider {_name}Cng", fixed(_primitive), parameter_only=True
    )
    CSHARP.add(
        f"{_name}Managed {_name}CryptoServiceProvider {_name}Cng",
        fixed(_primitive),
        before="Create",
        parameter_only=True,
    )
CSHARP.add(
    "MD5 SHA1",
    lambda call: [Hit("md5" if call.name == "MD5" else "sha-1", "signature or key hash")],
    after="HashAlgorithmName",
    called=False,
    parameter_only=True,
)
CSHARP.add("DeriveKey Extract Expand", fixed("hkdf"), after="HKDF")
CSHARP.add(
    "Create",
    named(0),
    after="HashAlgorithm SymmetricAlgorithm AsymmetricAlgorithm CryptoConfig KeyedHashAlgorithm HMAC",
)
CSHARP.add("CreateFromName", named(0), after="CryptoConfig")
CSHARP.match(
    r"MLKem(512|768|1024)",
    lambda m: Rule(fixed(f"ml-kem-{m[1]}"), after=frozenset({"MLKemAlgorithm"}), called=False),
)
CSHARP.match(
    r"MLDsa(44|65|87)",
    lambda m: Rule(fixed(f"ml-dsa-{m[1]}"), after=frozenset({"MLDsaAlgorithm"}), called=False),
)
CSHARP.match(
    r"SlhDsa\w+", lambda m: Rule(fixed("slh-dsa"), after=frozenset({"SlhDsaAlgorithm"}), called=False)
)
CSHARP.add(
    "ImportEncapsulationKey ImportDecapsulationKey ImportFromPem ImportSubjectPublicKeyInfo",
    fixed("ml-kem"),
    after="MLKem",
)
CSHARP.add(
    "ImportFromPem ImportMLDsaPublicKey ImportMLDsaSecretKey ImportSubjectPublicKeyInfo",
    fixed("ml-dsa"),
    after="MLDsa",
)
CSHARP.match(
    r"(?:Rsa(?:Ssa)?(?:Pss|OAEP|Oaep|PKCS1)?|Ecdsa|Hmac|Aes(?:128|192|256)|MlDsa(?:44|65|87))\w*",
    lambda m: (
        Rule(
            fixed(*_dotnet_security(m[0])),
            after=frozenset("SecurityAlgorithms SignatureAlgorithm".split()),
            called=False,
        )
        if _dotnet_security(m[0])
        else None
    ),
)
CSHARP.add("HashPassword EnhancedHashPassword Verify", fixed("bcrypt"), after="BCrypt")
CSHARP.match(
    r"Tls(?:11)?|Ssl[23]",
    lambda m: Rule(
        fixed("sha-1", note="legacy TLS version"), after=frozenset({"SslProtocols"}), called=False
    ),
)
add_bouncy_castle(CSHARP)


def _dotnet_security(name: str) -> tuple[str, ...]:
    if name.startswith("MlDsa"):
        return (f"ml-dsa-{name[5:7]}",)
    size = re.match(r"Aes(128|192|256)", name)
    if size:
        return (f"aes-{size[1]}",)
    return {"Rsa": ("rsa",), "Ecd": ("ecdsa",), "Hma": ("hmac",)}.get(name[:3], ())


CSHARP.match(
    r"Pkcs1|Pss|OaepSHA(?:1|256|384|512)",
    lambda m: Rule(
        fixed("rsa"), after=frozenset({"RSASignaturePadding", "RSAEncryptionPadding"}), called=False
    ),
)
CSHARP.match(  # Duende IdentityServer adds `"secret".Sha256()`
    r"Sha(256|512)",
    lambda m: Rule(lambda call: [Hit(f"sha-{m[1]}")] if "IdentityServer" in call.source.text else []),
)
CSHARP.match(*suite_constants("TlsCipherSuite"))


def _certificate_hash(call: Call) -> Iterable[Hit]:
    """`certificate.GetCertHash(HashAlgorithmName.SHA256)`; without a name it is SHA-1."""
    digest = hash_in(call.text(0)) if call.args() else "sha-1"
    return [Hit(digest, "certificate fingerprint")] if digest else []


CSHARP.add("GetCertHash GetCertHashString", _certificate_hash)
CSHARP.add("Pbkdf2", fixed("pbkdf2"), after="KeyDerivation")
CSHARP.match(  # NSec
    r"Ed25519|X25519|Aes256Gcm|ChaCha20Poly1305|XChaCha20Poly1305|HmacSha(?:256|512)|Sha(?:256|512)|HkdfSha(?:256|512)",
    lambda m: Rule(
        fixed(*(parse_algorithm(m[0]) or ("hkdf",))),
        after=frozenset(
            "SignatureAlgorithm KeyAgreementAlgorithm AeadAlgorithm MacAlgorithm HashAlgorithm"
            " KeyDerivationAlgorithm2".split()
        ),
        called=False,
    ),
)
