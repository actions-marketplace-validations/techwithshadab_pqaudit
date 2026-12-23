"""Go: the standard library, golang.org/x/crypto, circl, liboqs-go and JOSE libraries."""

from __future__ import annotations

from collections.abc import Iterable
import re

from ..algnames import parse_algorithm, parse_jose, parse_tls_group
from ..apiscan import Call, Hit, Source
from ..kmsnames import read_go_name
from .core import (
    assigned,
    BLOCK,
    CHARACTER,
    DOUBLE,
    fixed,
    IDENT,
    Language,
    named,
    Resolver,
    Rule,
    sized,
    suite_constants,
    tokens,
    with_hash,
)


def _go_imports(source: Source) -> None:
    code = source.code
    spec = re.compile(rf"(?:(?P<alias>{IDENT}|\.|_)[ \t]+)?\"(?P<path>[\w./~-]+)\"")
    for block in re.finditer(r"(?m)^import\s*(?:\((?P<many>[^)]{0,8000})\)|(?P<one>[^\n(]+))", code):
        for match in spec.finditer(block["many"] or block["one"]):
            path = match["path"]
            last = re.sub(r"^go-|-go$|\.go$|-simd$", "", re.sub(r"/v\d+$", "", path).rsplit("/", 1)[-1])
            source.packages[match["alias"] or last.replace("-", "")] = path


GO = Language(
    "Go",
    tokens(rf"//[^\n]*|{BLOCK}", rf"{DOUBLE}|`[^`]*`|{CHARACTER}"),
    (assigned(typed=r"(?:[ \t]+[\w.*\[\]]{1,40})?"),),
    (
        re.compile(
            rf"func\s*(?:\([^()]{{0,100}}\)\s*)?(?P<name>{IDENT})\s*(?:\[[^\]]{{0,80}}\])?\((?P<params>[^()]{{0,400}}(?:\([^()]{{0,100}}\)[^()]{{0,200}}){{0,3}})\)[^{{}}\n]{{0,200}}\{{"
        ),
        re.compile(rf"(?P<name>{IDENT})\s*:?=\s*func\s*\((?P<params>[^()]{{0,400}})\)[^{{}}\n]{{0,200}}\{{"),
    ),
    name_first=True,
    match_arms=":",
    family="go",
    imports=_go_imports,
    relevant=re.compile(
        r"(?i)(?:crypto|circl|oqs|jwt|jose|/jwx|blake3|secp256k1|btcec|tink|kyber|/kms|kms/|privateca|azkeys)[\w./~-]{0,100}\""
    ),
    relevant_words=(
        "crypto", "circl", "oqs", "jwt", "jose", "/jwx", "blake3", "secp256k1", "btcec", "tink", "kyber", "kms",
        "privateca", "azkeys",
    ),  # fmt: skip
)


def _go(path: str, names: str, hits: Resolver, **options: object) -> None:
    GO.add(names, hits, package=path, **{"called": False, **options})


_X = r"golang\.org/x/crypto/"
_go("crypto/aes", "NewCipher", fixed("aes"))
_go("crypto/des", "NewCipher", fixed("des"))
_go("crypto/des", "NewTripleDESCipher", fixed("3des"))
_go("crypto/rc4", "NewCipher", fixed("rc4"))
for _path, _names, _primitive in (
    ("crypto/md5", "New Sum", "md5"),
    ("crypto/sha1", "New Sum", "sha-1"),
    (r"crypto/sha256|crypto/internal/fips140/sha256|github\.com/minio/sha256-simd", "New Sum256", "sha-256"),
    ("crypto/sha256", "New224 Sum224", "sha-224"),
    ("crypto/sha512", "New Sum512", "sha-512"),
    ("crypto/sha512", "New384 Sum384", "sha-384"),
    ("crypto/sha512", "New512_256 Sum512_256", "sha-512/256"),
    ("crypto/sha512", "New512_224 Sum512_224", "sha-224"),
    (rf"crypto/sha3|{_X}sha3", "New224 Sum224", "sha3-224"),
    (rf"crypto/sha3|{_X}sha3", "New256 Sum256", "sha3-256"),
    (rf"crypto/sha3|{_X}sha3", "New384 Sum384", "sha3-384"),
    (rf"crypto/sha3|{_X}sha3", "New512 Sum512", "sha3-512"),
    (
        rf"crypto/sha3|{_X}sha3",
        "NewSHAKE128 NewCSHAKE128 NewShake128 NewCShake128 ShakeSum128 SumSHAKE128",
        "shake128",
    ),
    (
        rf"crypto/sha3|{_X}sha3",
        "NewSHAKE256 NewCSHAKE256 NewShake256 NewCShake256 ShakeSum256 SumSHAKE256",
        "shake256",
    ),
    (rf"{_X}md4", "New", "md4"),
    (rf"{_X}ripemd160", "New", "ripemd-160"),
    (rf"{_X}blake2b", "New256 New384 New512 New Sum256 Sum384 Sum512 NewXOF", "blake2b"),
    (rf"{_X}blake2s", "New256 New128 Sum256 NewXOF", "blake2s"),
    (r"lukechampine\.com/blake3|github\.com/zeebo/blake3", "New Sum256 Sum512 NewDeriveKey", "blake3"),
):
    _go(_path, _names, fixed(_primitive), parameter_only=True)
_go("crypto/hmac", "New", with_hash("hmac"), called=True)
_go("crypto/rsa", "GenerateKey GenerateMultiPrimeKey", sized("rsa", 1))
_go(
    "crypto/rsa",
    "EncryptOAEP DecryptOAEP EncryptPKCS1v15 DecryptPKCS1v15 DecryptPKCS1v15SessionKey"
    " EncryptOAEPWithOptions",
    with_hash("rsa", weak=False),
    called=True,
)
_go("crypto/rsa", "SignPKCS1v15 VerifyPKCS1v15 SignPSS VerifyPSS", with_hash("rsa"), called=True)
_go(
    "crypto/ecdsa",
    "GenerateKey Sign SignASN1 Verify VerifyASN1 ParseRawPrivateKey ParseUncompressedPublicKey",
    lambda call: [
        (
            Hit("secp256k1")
            if re.search(r"(?i)k1\b|s256\(", call.text(0))
            else Hit("ecdsa", _go_curve(call.text(0)))
        )
    ],
)
_go("crypto/elliptic", "GenerateKey", fixed("ecdh"))
_go("crypto/ecdh", "P256 P384 P521", fixed("ecdh"))
_go("crypto/ecdh", "X25519", fixed("x25519"))
_go(
    rf"crypto/ed25519|{_X}ed25519",
    "GenerateKey Sign Verify VerifyWithOptions NewKeyFromSeed",
    fixed("ed25519"),
)
_go("crypto/dsa", "GenerateKey GenerateParameters Sign Verify", fixed("dsa"))
_go("crypto/mlkem", "GenerateKey768 NewDecapsulationKey768 NewEncapsulationKey768", fixed("ml-kem-768"))
_go("crypto/mlkem", "GenerateKey1024 NewDecapsulationKey1024 NewEncapsulationKey1024", fixed("ml-kem-1024"))
_go(
    "crypto/mldsa",
    "GenerateKey NewPrivateKey NewPublicKey Verify",
    lambda call: [Hit(next(iter(parse_algorithm(call.text(0).split(".")[-1].rstrip("()"))), "ml-dsa"))],
)
_go(rf"crypto/pbkdf2|{_X}pbkdf2", "Key", with_hash("pbkdf2", weak=False), called=True)
_go(rf"crypto/hkdf|{_X}hkdf", "Key Extract Expand New", with_hash("hkdf", weak=False), called=True)
_go(rf"{_X}scrypt", "Key", fixed("scrypt"))
_go(rf"{_X}bcrypt", "GenerateFromPassword CompareHashAndPassword", fixed("bcrypt"))
_go(rf"{_X}argon2", "Key IDKey", fixed("argon2"))
_go(rf"{_X}chacha20poly1305", "New", fixed("chacha20-poly1305"))
_go(rf"{_X}chacha20poly1305", "NewX", fixed("xchacha20-poly1305"))
_go(rf"{_X}chacha20", "NewUnauthenticatedCipher HChaCha20", fixed("chacha20-poly1305"))
_go(rf"{_X}(?:salsa20|nacl/secretbox)", "XORKeyStream Seal Open", fixed("salsa20"))
_go(
    rf"{_X}nacl/box",
    "GenerateKey Seal Open SealAfterPrecomputation OpenAfterPrecomputation Precompute SealAnonymous"
    " OpenAnonymous",
    fixed("x25519"),
)
_go(rf"{_X}nacl/sign", "GenerateKey Sign Open", fixed("ed25519"))
_go(rf"{_X}curve25519", "X25519 ScalarMult ScalarBaseMult", fixed("x25519"))
_go(rf"{_X}blowfish", "NewCipher NewSaltedCipher", fixed("blowfish"))
_go(rf"{_X}cast5", "NewCipher", fixed("cast5"))
_go(rf"{_X}twofish", "NewCipher", fixed("twofish"))
_go(rf"{_X}poly1305", "Sum New Verify", fixed("poly1305"))
_go(
    r"github\.com/(?:btcsuite/btcd|decred/dcrd)/.*(?:btcec|secp256k1).*|github\.com/ethereum/go-ethereum/crypto",
    "NewPrivateKey GeneratePrivateKey PrivKeyFromBytes GenerateKey SignCompact Sign Ecrecover SigToPub S256",
    fixed("secp256k1"),
)
_go(
    "crypto",
    "MD5 MD4 SHA1 MD5SHA1",
    lambda call: [Hit("sha-1" if call.name == "SHA1" else call.name[:3].lower())],
    parameter_only=True,
)
_go(
    "crypto",
    "SHA256 SHA384 SHA512",
    lambda call: [Hit(f"sha-{call.name[3:]}")] if call.following in ("New", "HashFunc") else [],
    parameter_only=True,
)
_go(
    "crypto/tls",
    "X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024 X25519Kyber768Draft00 X25519",
    lambda call: [Hit(parse_tls_group(call.name) or "", "TLS group")],
)
_go("crypto/tls", "CurveP256 CurveP384 CurveP521", fixed("ecdh", note="TLS group"))
_go("crypto/tls", "VersionTLS10 VersionTLS11 VersionSSL30", fixed("sha-1", note="legacy TLS version"))
# circl, liboqs-go, golang-jwt, tink-go.
_CIRCL = r"github\.com/cloudflare/circl/"
GO.match(
    r"GenerateKeyPair|GenerateKey|NewKeyFromSeed|Scheme|SignTo|Sign|Verify|EncryptTo|KeyGen|Encapsulate\w*|Decapsulate\w*",
    lambda m: Rule(
        lambda call: [
            Hit(p) for p in parse_algorithm(call.source.packages[call.previous].rsplit("/", 1)[-1])
        ],
        package=re.compile(rf"{_CIRCL}(?:kem|sign|dh|pke)/.*"),
        called=False,
    ),
)
_go(rf"{_CIRCL}(?:kem|sign)/schemes", "ByName", named(0), called=True)
_go(
    rf"{_CIRCL}kem/hybrid",
    "X25519MLKEM768 Kyber768X25519 Kyber512X25519 P256Kyber768Draft00",
    lambda call: [Hit("x25519mlkem768" if "MLKEM" in call.name else "x25519kyber768draft00")],
)
GO.add("Init", named(0))


def _go_key_service(match: re.Match[str]) -> Rule | None:
    """`types.KeySpecRsa2048` of AWS, `kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256` of Google Cloud."""
    key = read_go_name(match[0])
    return (
        Rule(fixed(key[0], note=key[1]), package=re.compile(r".*(?:kms|privateca).*"), called=False)
        if key
        else None
    )


GO.match(
    r"(?:CustomerMasterKeySpec|DataKeyPairSpec|KeySpec|(?:Signing|Encryption|Mac)AlgorithmSpec|CryptoKeyVersion_|CertificateAuthority_)[A-Z]\w+",
    _go_key_service,
)
_go(
    r".*/azkeys",
    "KeyTypeRSA KeyTypeRSAHSM JSONWebKeyTypeRSA JSONWebKeyTypeRSAHSM",
    fixed("rsa", note="Azure Key Vault"),
)
_go(
    r".*/azkeys",
    "KeyTypeEC KeyTypeECHSM JSONWebKeyTypeEC JSONWebKeyTypeECHSM",
    fixed("ecdsa", note="Azure Key Vault"),
)
GO.add("GetSigningMethod", named(0, parse_jose))
GO.match(
    r"SigningMethod(HS|RS|PS|ES)(256K?|384|512)|SigningMethodEdDSA",
    lambda m: Rule(fixed(*(parse_jose(m[1] + m[2]) if m[1] else ("ed25519",))), called=False),
)
_go(
    r"github\.com/lestrrat-go/jwx/.*/jwa|github\.com/go-jose/go-jose.*|gopkg\.in/(?:go-jose/go-jose|square/go-jose).*",
    "HS256 HS384 HS512 RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 EdDSA RSA_OAEP RSA_OAEP_256"
    " RSA1_5 ECDH_ES A128GCM A256GCM A128CBC_HS256 A256CBC_HS512",
    lambda call: [Hit(p) for p in parse_jose(call.name)],
)
GO.match(
    r"(AES128|AES256|ChaCha20Poly1305|XChaCha20Poly1305|ED25519|ECDSAP256|HMACSHA256)\w*KeyTemplate",
    lambda m: Rule(fixed(*parse_algorithm({"ECDSAP256": "ecdsa"}.get(m[1], m[1])))),
)


def _go_curve(text: str) -> str:
    match = re.search(r"\bP(224|256|384|521)\b", text)
    return f"P-{match[1]}" if match else ""


def _ssh_constant(call: Call) -> Iterable[Hit]:
    """`ssh.KeyExchangeMLKEM768X25519`: golang.org/x/crypto/ssh names each key exchange."""
    name = call.name.removeprefix("Insecure").removeprefix("KeyExchange")
    for start, primitive in (
        ("MLKEM768X25519", "mlkem768x25519-sha256"),
        ("Curve25519", "x25519"),
        ("ECDH", "ecdh"),
    ):
        if name.startswith(start):
            return [Hit(primitive, "SSH key exchange")]
    return [Hit("sha-1" if name.endswith("SHA1") else "dh", "SSH key exchange")]


GO.match(
    r"(?:Insecure)?KeyExchange(?:MLKEM768X25519|Curve25519|ECDHP\d{3}|DH\w+)",
    lambda m: Rule(_ssh_constant, package=re.compile(rf"{_X}ssh"), called=False),
)


def _go_agreement(call: Call) -> Iterable[Hit]:
    """`privateKey.ECDH(peer)`, in a file that uses crypto/ecdh."""
    if "crypto/ecdh" not in call.source.packages.values():
        return []
    return [Hit("x25519" if re.search(r"\becdh\.X25519\b", call.source.code) else "ecdh", "key agreement")]


GO.add("ECDH", _go_agreement)


def _go_private_key(call: Call) -> Iterable[Hit]:
    """`key.Sign(rand, digest, opts)` and `key.Decrypt(...)`, where the file says what kind of key it is."""
    name, bare = re.escape(call.previous), call.source.bare
    if len(call.parts) != 2 or not call.previous:
        return []
    kinds = {
        kind
        for match in re.finditer(
            rf"(?<![\w.]){name}[ \t]+\*?(rsa|ecdsa|ed25519|mldsa)\.PrivateKey\b"
            rf"|(?<![\w.]){name}\s*(?:,\s*\w+)?\s*:?=\s*[\w.()]{{1,80}}\.\(\*?(rsa|ecdsa|ed25519|mldsa)\.PrivateKey\)"
            rf"|(?<![\w.]){name}\s*(?:,\s*\w+)?\s*:?=\s*(rsa|ecdsa|ed25519|mldsa)\.(?:GenerateKey|GenerateMultiPrimeKey|NewKeyFromSeed|NewPrivateKey)\(",
            bare,
        )
        for kind in match.groups()
        if kind
    }
    return [Hit(kinds.pop().replace("mldsa", "ml-dsa"))] if len(kinds) == 1 else []


GO.add("Sign Decrypt", _go_private_key)
GO.match(*suite_constants("tls"))


def _go_certificate_signature(call: Call) -> Iterable[Hit]:
    """`x509.ECDSAWithSHA256`: the key, and the hash where it is a weak one."""
    name = call.name
    if name.endswith("WithRSA") or name.endswith("WithRSAPSS"):
        yield Hit("rsa", "certificate signature")
    elif name.startswith(("ECDSAWith", "DSAWith")):
        yield Hit("ecdsa" if name.startswith("E") else "dsa", "certificate signature")
    elif name.startswith("PureEd"):
        yield Hit("ed25519", "certificate signature")
    elif name.startswith("MLDSA"):
        yield Hit(f"ml-dsa-{name[5:]}", "certificate signature")
    if "MD5" in name or "SHA1" in name and "SHA1" == name[name.index("SHA1") :][:4]:
        yield Hit("md5" if "MD5" in name else "sha-1", "certificate signature hash")


GO.match(
    r"(?:MD5|SHA1|SHA256|SHA384|SHA512)WithRSA(?:PSS)?|(?:ECDSA|DSA)WithSHA(?:1|256|384|512)|PureEd25519|MLDSA(?:44|65|87)",
    lambda m: Rule(
        _go_certificate_signature,
        package=re.compile(r"crypto/x509|go\.step\.sm/crypto/kms/apiv1"),
        called=False,
    ),
)


def _go_named_curve(call: Call) -> Iterable[Hit]:
    """`curve = elliptic.P384()`, for a key that is made further on. `c == elliptic.P256()` only asks."""
    before = call.source.bare[max(0, call.start - 40) : call.start]
    return [] if re.search(r"(?:[=!]=|\bcase)[^;{}\n]*$", before) else [Hit("ecdsa", f"P-{call.name[1:]}")]


_go("crypto/elliptic", "P224 P256 P384 P521", _go_named_curve, called=True)
