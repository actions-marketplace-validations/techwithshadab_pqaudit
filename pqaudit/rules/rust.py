"""Rust: RustCrypto, dalek, ring, aws-lc-rs, rustls, openssl and oqs."""

from __future__ import annotations

from collections.abc import Iterable
import re

from ..algnames import parse_algorithm, parse_jose, parse_tls_group
from ..apiscan import Call, Hit, Source
from .core import (
    argument,
    assigned,
    BLOCK,
    CHARACTER,
    DOUBLE,
    fixed,
    groups_in,
    hmac_type,
    IDENT,
    Language,
    Resolver,
    Rule,
    sized,
    suite_constants,
    tokens,
)


def _rust_imports(source: Source) -> None:
    for match in re.finditer(
        rf"({IDENT})\s+as\s+({IDENT})",
        " ".join(m.group() for m in re.finditer(r"(?m)^[^\S\n]*(?:pub\s+)?use\s[^;]{1,2000};", source.code)),
    ):
        source.aliases[match[2]] = match[1]
    for match in re.finditer(
        rf"(?m)^[^\S\n]*(?:pub(?:\([^)]*\))?\s+)?type\s+({IDENT})\s*=\s*([^;]{{1,200}});", source.code
    ):
        inner = [p for p in re.findall(IDENT, match[2]) if p in ("Hmac", "SimpleHmac", "Pbkdf2", "Hkdf")]
        if inner:
            source.aliases[match[1]] = inner[0]


RUST = Language(
    "Rust",
    tokens(rf"//[^\n]*|{BLOCK}", rf'r"[^"]*"|r#"(?s:.*?)"#|{DOUBLE}|{CHARACTER}'),
    (assigned(";", typed=r"(?:\s*:\s*[&'\w<>\[\]; ]{1,60})?"),),
    (
        re.compile(
            rf"fn\s+(?P<name>{IDENT})\s*(?:<[^{{}}()]{{0,200}}?>)?\s*\((?P<params>[^(){{}}]{{0,500}})\)[^{{}};]{{0,300}}\{{"
        ),
    ),
    name_first=True,
    imports=_rust_imports,
    inline_tests=re.compile(
        r"#\[cfg\((?:all\([^)\n]{0,200})?test\b[^\]\n]{0,200}\]\s*(?:#\[[^\]\n]{0,200}\]\s*){0,5}(?:pub\s+)?mod\s+\w+\s*\{"
    ),
    match_arms="|",
    import_statement=re.compile(r"(?m)^[^\S\n]*(?:pub(?:\([^)]*\))?\s+)?use\s[^;]{1,2000};"),
)
_RUST_USE = frozenset(
    "new new_from_slice new_from_slices digest generate generate_key from_bytes from_slice from_seed keygen"
    " key_gen default random try_new new_with_prefix random_from_rng try_from encrypt decrypt sign verify"
    " new_unpadded generate_keypair from_pkcs8_pem from_pkcs8_der inner_iv_init finalize_fixed"
    " random_with_rng".split()
)
_RUST_TYPES = {
    "Aes128": "aes-128", "Aes192": "aes-192", "Aes256": "aes-256", "Aes128Gcm": "aes-128", "Aes256Gcm": "aes-256",
    "Aes128GcmSiv": "aes-128", "Aes256GcmSiv": "aes-256", "Aes128Ccm": "aes-128", "Aes256Ccm": "aes-256", "Aes128Siv": "aes-128",
    "Aes256Siv": "aes-256", "ChaCha20Poly1305": "chacha20-poly1305", "XChaCha20Poly1305": "xchacha20-poly1305",
    "ChaCha20": "chacha20-poly1305", "XChaCha20": "xchacha20-poly1305", "XSalsa20Poly1305": "salsa20", "Salsa20": "salsa20",
    "Des": "des", "TdesEde3": "3des", "TdesEde2": "3des", "Rc4": "rc4", "Rc2": "rc2", "Blowfish": "blowfish", "Cast5": "cast5",
    "Idea": "idea", "Camellia128": "camellia-128", "Camellia256": "camellia-256", "Sm4": "sm4", "Twofish": "twofish",
    "Serpent": "serpent", "RsaPrivateKey": "rsa", "Pkcs1v15Encrypt": "rsa", "Pbkdf2": "pbkdf2", "Argon2": "argon2",
    "Scrypt": "scrypt", "Hkdf": "hkdf", "MlKem512": "ml-kem-512", "MlKem768": "ml-kem-768", "MlKem1024": "ml-kem-1024",
    "MlDsa44": "ml-dsa-44", "MlDsa65": "ml-dsa-65", "MlDsa87": "ml-dsa-87", "Ed25519KeyPair": "ed25519", "RsaKeyPair": "rsa",
    "EcdsaKeyPair": "ecdsa", "Ed25519": "ed25519", "X25519": "x25519", "XWing": "x-wing", "CryptoBox": "x25519",
    "SalsaBox": "x25519", "Cmac": "aes",
}  # fmt: skip
for _name, _primitive in _RUST_TYPES.items():
    RUST.add(_name, fixed(_primitive), called=False, parameter=True)
    RUST.add(
        _name, sized("rsa", 1) if _name == "RsaPrivateKey" else fixed(_primitive), before=" ".join(_RUST_USE)
    )
RUST.match(
    r"(Md2|Md4|Md5|Sha1|Sha224|Sha256|Sha384|Sha512|Sha512_256|Sha3_224|Sha3_256|Sha3_384|Sha3_512|Shake128|Shake256|Ripemd160|Blake2b512|Blake2s256|Sm3)",
    lambda m: Rule(
        fixed(*parse_algorithm(m[1])),
        before=frozenset("new digest default new_with_prefix finalize_fixed".split()),
        parameter_only=True,
    ),
)


RUST.add("Hmac SimpleHmac", hmac_type, before="new new_from_slice new_varkey")
RUST.add("pbkdf2_hmac pbkdf2_hmac_array", fixed("pbkdf2"))
RUST.add("pbkdf2", fixed("pbkdf2"), before="derive verify pbkdf2 pbkdf2_hmac pbkdf2_hmac_array")
RUST.add("scrypt", fixed("scrypt"), after="scrypt")
RUST.add("hash hash_with_result verify hash_with_salt", fixed("bcrypt"), after="bcrypt")
RUST.add("compute", fixed("md5"), after="md5")
RUST.add("hash keyed_hash derive_key Hasher", fixed("blake3"), after="blake3")


def _when_called(primitive: str) -> Resolver:
    """`p256::SecretKey::random(...)`, and not `struct Key(p256::SecretKey)`."""
    return lambda call: [Hit(primitive)] if call.open_paren is not None else []


for _owner, _names, _primitive in (
    ("ed25519_dalek", "SigningKey Keypair VerifyingKey SecretKey", "ed25519"),
    ("x25519_dalek", "EphemeralSecret StaticSecret ReusableSecret x25519", "x25519"),
    ("k256 secp256k1", "SigningKey SecretKey Secp256k1 VerifyingKey ecdsa schnorr", "secp256k1"),
    ("p256 p384 p521", "SecretKey SigningKey VerifyingKey ecdsa", "ecdsa"),
    ("p256 p384 p521", "ecdh", "ecdh"),
):
    RUST.add(_names, _when_called(_primitive), after=_owner, called=False)


def _rust_dalek(call: Call) -> Iterable[Hit]:
    """`SigningKey::generate` is Ed25519, P-256 or secp256k1 depending on what was imported."""
    code = call.source.code
    for crate, primitive in (
        ("ed25519_dalek", "ed25519"),
        ("k256", "secp256k1"),
        ("p256", "ecdsa"),
        ("p384", "ecdsa"),
        ("p521", "ecdsa"),
    ):
        if re.search(rf"\buse\s+{crate}\b", code):
            return [Hit(primitive)]
    return []


RUST.add(
    "SigningKey Keypair",
    _rust_dalek,
    before="generate random from_bytes from_slice from_seed new random_from_rng",
)
RUST.add(
    "EphemeralSecret",
    lambda call: [Hit("x25519" if "x25519" in call.source.code else "ecdh")],
    before="random random_from_rng new from generate",
)
RUST.add("StaticSecret ReusableSecret", fixed("x25519"), before="random random_from_rng new from generate")
RUST.match(  # sodiumoxide
    r"sha(256|512)",
    lambda m: Rule(
        lambda call: [Hit(f"sha-{m[1]}")] if "sodiumoxide" in call.source.code else [],
        before=frozenset({"hash"}),
    ),
)
RUST.match(  # openidconnect
    r"(RsaSsaPkcs1V15|RsaSsaPss|Ecdsa|Hmac)(?:P\d{3})?Sha\d{3}|EdDsa(?:Ed25519)?",
    lambda m: Rule(
        fixed({"Ecdsa": "ecdsa", "Hmac": "hmac", None: "ed25519"}.get(m[1], "rsa")),
        after=frozenset({"CoreJwsSigningAlgorithm"}),
        called=False,
    ),
)
RUST.add("bls12_381", fixed("bls12-381"), called=False)
RUST.add("Secp256k1", fixed("secp256k1"), before="new signing_only verification_only")
# ring, aws-lc-rs, the openssl crate, rustls, liboqs.
RUST.match(
    r"(?:AES_(?:128|256)_(?:GCM(?:_SIV)?|CBC\w*|CTR)|CHACHA20_POLY1305)",
    lambda m: Rule(fixed(*parse_algorithm(m[0].replace("_SIV", ""))), called=False),
)
RUST.match(
    r"SHA(?:1|224|256|384|512|512_256|3_256|3_384|3_512)(?:_FOR_LEGACY_USE_ONLY)?",
    lambda m: Rule(
        fixed(*parse_algorithm(m[0].split("_FOR")[0])),
        after=frozenset({"digest"}),
        called=False,
        parameter_only=True,
    ),
)
RUST.match(
    r"HMAC_SHA(?:1|224|256|384|512)(?:_FOR_LEGACY_USE_ONLY)?",
    lambda m: Rule(fixed(*parse_algorithm(m[0].split("_FOR")[0])), called=False),
)
RUST.match(r"PBKDF2_HMAC_SHA\w+", lambda m: Rule(fixed("pbkdf2"), called=False))
RUST.match(r"HKDF_SHA\w+", lambda m: Rule(fixed("hkdf"), called=False))
RUST.match(
    r"(?:RSA_(?:PKCS1|PSS)_\w+)",
    lambda m: Rule(fixed("rsa", *(["sha-1"] if "SHA1" in m[0] else [])), called=False),
)
RUST.match(
    r"ECDSA_(?:NIST)?P(?:256|384|521)K?1?_\w+",
    lambda m: Rule(fixed("secp256k1" if "K1" in m[0] else "ecdsa"), called=False),
)
RUST.match(r"ECDH_P(?:256|384|521)", lambda m: Rule(fixed("ecdh"), called=False))
RUST.match(
    r"X25519|ED25519",
    lambda m: Rule(
        fixed(m[0].lower()),
        after=frozenset("agreement signature kx_group SignatureScheme".split()),
        called=False,
    ),
)
RUST.match(r"ML_KEM_(512|768|1024)", lambda m: Rule(fixed(f"ml-kem-{m[1]}"), called=False))
RUST.match(
    r"(?:PQDSA_)?ML_DSA_(44|65|87)(?:_SIGNING)?", lambda m: Rule(fixed(f"ml-dsa-{m[1]}"), called=False)
)
RUST.match(
    r"X25519MLKEM768|SECP256R1MLKEM768|SECP384R1MLKEM1024|MLKEM768|MLKEM1024",
    lambda m: Rule(fixed(parse_tls_group(m[0]) or "x25519mlkem768"), called=False),
)
RUST.match(
    r"(aes_\w+|des_\w+|rc4|chacha20_poly1305|chacha20|bf_\w+|camellia_\w+|aria_\w+|sm4_\w+)",
    lambda m: Rule(
        fixed(*(parse_algorithm(m[1]) or (("3des",) if m[1].startswith("des_ede") else ()))),
        after=frozenset({"Cipher"}),
    ),
)
RUST.match(
    r"(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d{3}|ripemd160|sm3)",
    lambda m: Rule(fixed(*parse_algorithm(m[1])), after=frozenset({"MessageDigest"}), parameter_only=True),
)
RUST.add("generate", sized("rsa", 0), after="Rsa")
RUST.add("generate", fixed("ecdsa"), after="EcKey")
RUST.add("generate_params generate_key get_2048_256 from_params", fixed("dh"), after="Dh")
RUST.add("generate_ed25519", fixed("ed25519"))
RUST.add("generate_x25519", fixed("x25519"))
RUST.match(
    r"(MlKem\w*|Kyber\w*|MlDsa\w*|Dilithium\w*|Falcon\w*|SlhDsa\w*|Sphincs\w*|Hqc\w*|FrodoKem\w*|ClassicMcEliece\w*)",
    lambda m: (
        Rule(fixed(*parse_algorithm(m[1])), after=frozenset({"Algorithm"}), called=False)
        if parse_algorithm(m[1])
        else None
    ),
)
# `Algorithm::RS256` of jsonwebtoken and the other JOSE crates.
RUST.match(
    r"(?:RS|PS|ES|HS)(?:256|384|512)|EdDSA|ES256K",
    lambda m: Rule(
        fixed(*parse_jose(m[0])),
        after=frozenset({"Algorithm", "JwsAlgorithm", "SigningAlgorithm"}),
        called=False,
    ),
)
# Protocol settings of the openssl and boring crates.
RUST.add("set_groups_list set_curves_list set_groups", argument(0, groups_in))
RUST.add("TLS1 TLS1_1 SSL3", fixed("sha-1", note="legacy TLS version"), after="SslVersion", called=False)
RUST.match(*suite_constants("cipher_suite CipherSuite SupportedCipherSuite"))
