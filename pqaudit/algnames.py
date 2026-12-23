"""Turn the names libraries use for algorithms into pqaudit's own primitive names.

Every crypto library has a dialect: Java says `AES/GCM/NoPadding`, OpenSSL and Node say
`aes-256-gcm`, WebCrypto says `RSASSA-PKCS1-v1_5`, JOSE says `RS256`. This module reads
all of them, so the rules for each language only have to say which argument holds a name.

An unknown name gives an empty result. A guess would be worse than silence here.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import lru_cache
import re

__all__ = [
    "WEAK_HASHES",
    "constant_name",
    "curve_primitive",
    "parse_algorithm",
    "parse_cipher_list",
    "parse_jose",
    "parse_tls_group",
]

# Hashes worth reporting on their own even where they are only a parameter of a signature.
WEAK_HASHES = frozenset({"md2", "md4", "md5", "sha-1"})

_HASHES: dict[str, str] = {
    "md2": "md2", "md4": "md4", "md5": "md5",
    "sha": "sha-1", "sha1": "sha-1", "sha160": "sha-1",
    "sha224": "sha-224", "sha2224": "sha-224", "sha256": "sha-256", "sha2256": "sha-256",
    "sha384": "sha-384", "sha2384": "sha-384", "sha512": "sha-512", "sha2512": "sha-512",
    "sha512224": "sha-224", "sha512256": "sha-512/256",
    "sha3224": "sha3-224", "sha3256": "sha3-256", "sha3384": "sha3-384", "sha3512": "sha3-512",
    "shake128": "shake128", "shake256": "shake256",
    "ripemd160": "ripemd-160", "rmd160": "ripemd-160", "ripemd": "ripemd-160",
    "blake2b": "blake2b", "blake2b256": "blake2b", "blake2b384": "blake2b", "blake2b512": "blake2b",
    "blake2s": "blake2s", "blake2s256": "blake2s", "blake2s128": "blake2s", "blake3": "blake3",
    "sm3": "sm3",
}  # fmt: skip

_EXACT: dict[str, str] = {
    **_HASHES,
    "rsa": "rsa", "rsassapss": "rsa", "rsaoaep": "rsa", "rsapss": "rsa", "rsaes": "rsa",
    "rsassapkcs1v15": "rsa", "rsaesoaep": "rsa", "rsakemkws": "rsa", "rsa2": "rsa",
    "dsa": "dsa", "dss": "dsa",
    "dh": "dh", "diffiehellman": "dh", "dhx": "dh", "x942dh": "dh",
    "ec": "ecdsa", "ecdsa": "ecdsa", "eckcdsa": "ecdsa", "ecgdsa": "ecdsa",
    "ecdh": "ecdh", "ecdhc": "ecdh", "ecdhu": "ecdh", "eccdh": "ecdh", "ecmqv": "mqv",
    "x25519": "x25519", "curve25519": "x25519", "xdh": "x25519", "x448": "x448", "curve448": "x448",
    "ed25519": "ed25519", "eddsa": "ed25519", "ed25519ph": "ed25519", "ed25519ctx": "ed25519",
    "ed448": "ed448", "ed448ph": "ed448",
    "elgamal": "elgamal", "ecies": "ecies", "schnorr": "schnorr",
    "des": "des", "3des": "3des", "tripledes": "3des", "tdes": "3des", "des3": "3des", "tdea": "3des",
    "rc2": "rc2", "rc4": "rc4", "arc4": "rc4", "arcfour": "rc4", "rc440": "rc4",
    "blowfish": "blowfish", "bf": "blowfish", "cast": "cast5", "cast5": "cast5", "cast128": "cast5",
    "idea": "idea", "seed": "seed", "twofish": "twofish", "serpent": "serpent",
    "sm2": "sm2", "sm4": "sm4",
    "chacha20": "chacha20-poly1305", "chacha": "chacha20-poly1305", "chacha20poly1305": "chacha20-poly1305",
    "chachapoly": "chacha20-poly1305", "xchacha20": "xchacha20-poly1305",
    "xchacha20poly1305": "xchacha20-poly1305",
    "salsa20": "salsa20", "xsalsa20": "salsa20", "xsalsa20poly1305": "salsa20",
    "poly1305": "poly1305", "kmac128": "kmac", "kmac256": "kmac", "hmac": "hmac",
    "pbkdf2": "pbkdf2", "hkdf": "hkdf", "scrypt": "scrypt", "bcrypt": "bcrypt",
    "argon2": "argon2", "argon2id": "argon2", "argon2i": "argon2", "argon2d": "argon2",
    "xwing": "x-wing", "x25519mlkem768": "x25519mlkem768", "mlkem768x25519": "x25519mlkem768",
    "secp256r1mlkem768": "secp256r1mlkem768", "mlkem768p256": "secp256r1mlkem768",
    "secp384r1mlkem1024": "secp384r1mlkem1024", "mlkem1024p384": "secp384r1mlkem1024",
    "x25519kyber768draft00": "x25519kyber768draft00", "x25519kyber768": "x25519kyber768draft00",
    "lms": "lms", "hss": "lms", "hsslms": "lms", "xmss": "xmss", "xmssmt": "xmss",
}  # fmt: skip

_CURVES: dict[str, str] = {
    "secp256k1": "secp256k1", "k256": "secp256k1", "p256k1": "secp256k1", "p256k": "secp256k1",
    "x25519": "x25519", "curve25519": "x25519", "x448": "x448",
    "ed25519": "ed25519", "ed448": "ed448",
}  # fmt: skip
_NIST_CURVE = re.compile(r"(?:nist)?p(?:192|224|256|384|521)|(?:sec[pt]|prime|x962prime)\d{3}[rvk]\d")
_BRAINPOOL = re.compile(r"brainpoolp\d{3}[rt]1")


def _squash(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", name.lower())


def curve_primitive(name: str, otherwise: str = "ecdsa") -> str | None:
    """Name the primitive for a curve: `otherwise` for the NIST curves, None if unknown."""
    squashed = _squash(name)
    if squashed in _CURVES:
        return _CURVES[squashed]
    if _BRAINPOOL.fullmatch(squashed):
        return "brainpool"
    return otherwise if _NIST_CURVE.fullmatch(squashed) else None


def parse_tls_group(name: str) -> str | None:
    """Name the primitive for one entry of a TLS group list such as `X25519MLKEM768`."""
    squashed = _squash(name)
    if re.fullmatch(r"ffdhe\d{4}", squashed):
        return "dh"
    if squashed in _EXACT and "mlkem" in squashed or squashed.startswith("x25519kyber"):
        return _EXACT.get(squashed)
    if re.fullmatch(r"mlkem(512|768|1024)", squashed):
        return f"ml-kem-{squashed[5:]}"
    return curve_primitive(name, "ecdh")


def read_group_list(value: str) -> list[tuple[str, str]]:
    """Name every key exchange group that a TLS group list lets a peer choose.

    OpenSSL 3.5 lists hold more than names: `/` starts a less preferred set, `*` marks a
    group to send a key share for, `?` one that may be unknown, and `-` takes a group out.
    """
    found: list[tuple[str, str]] = []
    for name in re.split(r"[:,/\s]+", value.strip().strip("'\";")):
        primitive = None if name.lstrip("*?").startswith("-") else parse_tls_group(name.lstrip("*?"))
        if primitive:
            found.append((primitive, name))
    return found


_CONSTANT_PREFIX_RE = re.compile(
    r"(?:(?:DEFAULT|KEY|HASH|DIGEST|CIPHER|MAC|SIGNATURE|SIGNING|ENCRYPTION|MESSAGE|ALGORITHM|ALGO|ALG|TYPE|BLOCK_MODE)_)+"
)


_ANDROID_PADDING = {
    "ENCRYPTION_PADDING_NONE": "NoPadding", "ENCRYPTION_PADDING_PKCS7": "PKCS7Padding",
    "ENCRYPTION_PADDING_RSA_OAEP": "OAEPPadding", "ENCRYPTION_PADDING_RSA_PKCS1": "PKCS1Padding",
}  # fmt: skip


def constant_name(name: str) -> tuple[str, ...]:
    """What a constant in capitals is named after: `KEY_ALGORITHM_AES` is `AES`."""
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*[A-Z0-9]", name):
        return ()
    if name in _ANDROID_PADDING:
        return (_ANDROID_PADDING[name],)
    return (_CONSTANT_PREFIX_RE.sub("", name, count=1),)


# OpenSSL's names leave out RSA key exchange: `AES128-SHA`, and `ECDHE-RSA-AES128-SHA` when there is another.
_RSA_EXCHANGE_RE = re.compile(
    r"(?:AES(?:128|256)|CAMELLIA(?:128|256)|ARIA(?:128|256)|SEED|IDEA-CBC|DES-CBC3|RC4|NULL)"
    r"-(?:(?:GCM-)?SHA(?:256|384)?|MD5|CCM8?)"
)


def parse_cipher_list(cipher_expr: str) -> list[tuple[str, str]]:
    """Extract primitives from an OpenSSL cipher list string or IANA suite names."""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for token in re.split(r"[:,\s]+", cipher_expr.strip().strip("'\"")):
        tok = token.strip()
        if not tok or tok.startswith("!") or tok.startswith("-"):
            continue
        upper = tok.upper()
        matches: list[tuple[str, str]] = []
        if "RC4" in upper:
            matches.append(("rc4", f"RC4 cipher `{tok}`"))
        if "3DES" in upper or "DES-CBC3" in upper:
            matches.append(("3des", f"3DES cipher `{tok}`"))
        if "MD5" in upper:
            matches.append(("hmac-md5", f"MD5 MAC in `{tok}`"))
        if upper.endswith("-SHA") or upper.endswith("_SHA") or "SHA1" in upper:
            matches.append(("hmac-sha-1", f"SHA-1 MAC in `{tok}`"))
        if "AES128" in upper or "AES_128" in upper:
            matches.append(("aes-128", f"AES-128 cipher `{tok}`"))
        if "AES256" in upper or "AES_256" in upper:
            matches.append(("aes-256", f"AES-256 cipher `{tok}`"))
        if "CHACHA20" in upper:
            matches.append(("chacha20-poly1305", f"ChaCha20-Poly1305 cipher `{tok}`"))
        if "ECDHE" in upper:
            matches.append(("ecdh", f"ECDHE key exchange in `{tok}`"))
        elif "DHE" in upper or "EDH" in upper:
            matches.append(("dh", f"DHE key exchange in `{tok}`"))
        if upper.startswith(("TLS_RSA_WITH_", "SSL_RSA_WITH_")) or _RSA_EXCHANGE_RE.fullmatch(upper):
            matches.append(("rsa", f"RSA key exchange in `{tok}`"))
        elif "-RSA-" in upper or "_RSA_" in upper:
            matches.append(("rsa", f"RSA authentication in `{tok}`"))
        elif "-ECDSA-" in upper or "_ECDSA_" in upper:
            matches.append(("ecdsa", f"ECDSA authentication in `{tok}`"))
        for prim, desc in matches:
            if prim not in seen:
                seen.add(prim)
                results.append((prim, desc))
            elif desc.startswith("RSA key exchange"):
                # Worse than RSA that only signs, which may have come first: recorded traffic can be read later.
                results = [(p, desc if p == "rsa" and "authentication" in d else d) for p, d in results]
    return results


def _sized(prefix: str) -> Callable[[re.Match[str]], tuple[str, ...]]:
    return lambda m: (f"{prefix}-{m.group(1)}",) if m.group(1) else (prefix,)


def _hash_and(main: str) -> Callable[[re.Match[str]], tuple[str, ...]]:
    """A signature: its own primitive, and its hash only where the hash is a problem."""

    def build(match: re.Match[str]) -> tuple[str, ...]:
        digest = _HASHES.get(match.group("hash") or "", "")
        return (main, digest) if digest in WEAK_HASHES else (main,)

    return build


def _hmac(match: re.Match[str]) -> tuple[str, ...]:
    digest = _HASHES.get(match.group("hash"))
    if digest is None:
        return ()
    return ({"md5": "hmac-md5", "sha-1": "hmac-sha-1"}.get(digest, "hmac"),)


def _aes(match: re.Match[str]) -> tuple[str, ...]:
    return (f"aes-{match.group(1)}",) if match.group(1) else ("aes",)


def _pbe(match: re.Match[str]) -> tuple[str, ...]:
    """Password-based encryption in Java: `PBEWithMD5AndDES`, `PBEWithHmacSHA256AndAES_128`."""
    digest, cipher = _HASHES.get(match.group("hash"), ""), parse_algorithm(match.group("cipher"))
    derived = ("pbkdf2",) if match.group("hmac") else (digest,) if digest in WEAK_HASHES else ()
    return (*derived, *cipher)


_H = r"(?P<hash>md2|md4|md5|sha[23]?(?:224|256|384|512)|sha512(?:224|256)|sha1?|ripemd160|rmd160|sm3|shake(?:128|256))"
_MODE = r"(?:ecb|cbc|cfb\d*|ofb\d*|ctr|gcm|gcmsiv|siv|ccm\d*|xts|ocb\d*|eax|cts|wrap|wrappad|kw|kwp|cbchmacsha\d+)"
_PAD = (
    r"(?:nopadding|pkcs[57]padding|pkcs5|pkcs7|iso10126padding|iso78164padding|zerobytepadding|withpadding)?"
)

_PATTERNS: tuple[tuple[re.Pattern[str], Callable[[re.Match[str]], tuple[str, ...]]], ...] = tuple(
    (re.compile(pattern), build)
    for pattern, build in (
        # Post-quantum. Parameter sets are kept where pqaudit has an entry for them.
        (r"mlkem(512|768|1024)?(?:ipd)?", _sized("ml-kem")),
        (r"(?:crystals)?kyber(?:512|768|1024)?(?:90s)?(?:r3)?", lambda m: ("kyber",)),
        (r"(?:hash)?mldsa(44|65|87)?(?:with(?:sha512|shake256)|ipd)?", _sized("ml-dsa")),
        # RFC 10073: `id-MLDSA65-ECDSA-P256-SHA512`, one key made of two.
        (
            r"(?:id)?mldsa(44|65|87)(?:rsa\d{4}(?:pss|pkcs15)|ecdsa(?:brainpool)?p\d{3}(?:r1)?|ed25519|ed448)"
            r"(?:sha(?:256|512)|shake256)?",
            _sized("composite-ml-dsa"),
        ),
        (r"(?:crystals)?dilithium[235]?(?:aes)?", lambda m: ("dilithium",)),
        (
            r"(?:hash)?slhdsa(?:pure)?(?:sha2|shake)?(?:128|192|256)?[sf]?(?:with(?:sha|shake)\d+|ipd)?",
            lambda m: ("slh-dsa",),
        ),
        (
            r"sphincs(?:plus)?(?:(?:sha2|sha256|shake|shake256|haraka)?(?:128|192|256)[sf](?:simple|robust)?)?",
            lambda m: ("sphincs+",),
        ),
        (r"(?:falcon|fndsa)(?:padded)?(?:512|1024)?", lambda m: ("fn-dsa",)),
        (r"hqc(?:128|192|256|[135])?", lambda m: ("hqc",)),
        (r"(?:e?frodokem|frodo)(?:640|976|1344)?(?:aes|shake)?", lambda m: ("frodokem",)),
        (r"(?:classic|cm)?mceliece(?:\d{6,7}f?)?(?:pc)?", lambda m: ("classic-mceliece",)),
        (r"sntrup761(?:x25519.*)?", lambda m: ("sntrup761x25519-sha512",)),
        (
            r"(?:lms|hss)sha256.*|xmss(?:mt)?sha2.*",
            lambda m: (("xmss",) if m.group().startswith("xmss") else ("lms",)),
        ),
        # Signatures: Java's SHA256withRSA, OpenSSL's and Node's RSA-SHA256.
        (
            rf"(?:{_H}|none)with(?:rsa|rsassapss|rsaandmgf1|rsaencryption|rsapss|rsax931|rsa.*)",
            _hash_and("rsa"),
        ),
        (rf"rsa(?:ssapkcs1v15|pkcs1|pss)?{_H}(?:\d)?", _hash_and("rsa")),
        (rf"(?:{_H}|none)with(?:ecdsa|plainecdsa|cvcecdsa|ecdsain.*|ecdsaandmgf1)", _hash_and("ecdsa")),
        (rf"ecdsa(?:with)?{_H}", _hash_and("ecdsa")),
        (rf"(?:{_H}|none)with(?:dsa|dsain.*|ddsa|detdsa)", _hash_and("dsa")),
        (rf"dsa(?:with)?{_H}", _hash_and("dsa")),
        (rf"{_H}with(?:sm2)", lambda m: ("sm2",)),
        # Keyed hashes and key derivation.
        (rf"(?:hmac(?:with)?|hmacpbe){_H}(?:etm.*)?", _hmac),
        (rf"{_H}hmac", _hmac),
        (r"aes(?:128|192|256)?(?:cmac|gmac)|gmac|aescmac.*|aesgmac.*", lambda m: ("aes",)),
        (r"pbkdf2(?:with)?hmac.*|pbkdf2sha\d*", lambda m: ("pbkdf2",)),
        (rf"hkdf(?:with)?(?:hmac)?{_H}?", lambda m: ("hkdf",)),
        (r"scrypt.*|spring(?:security)?scrypt", lambda m: ("scrypt",)),
        (rf"pbewith(?P<hmac>hmac)?{_H}and(?:\d+bit)?(?P<cipher>[a-z0-9]+?)(?:cbc.*|bc)?", _pbe),
        # Ciphers, with or without size, mode and padding.
        (rf"aes(128|192|256)?{_MODE}?(?:128|192|256)?{_PAD}", _aes),
        (rf"(?:a|aes)(128|192|256)(?:{_MODE}|gcmkw|cbchs\d+|kw)", _aes),
        (rf"id?aes(128|192|256){_MODE}", _aes),
        (rf"rijndael(128|192|256)?{_MODE}?{_PAD}", lambda m: ("aes",)),
        (
            rf"(?:desede|desede3|des3|desx|tripledes|3des|tdes|des3ede)3?{_MODE}?{_PAD}(?:3)?",
            lambda m: ("3des",),
        ),
        (rf"des{_MODE}{_PAD}", lambda m: ("des",)),
        (rf"rc2(?:40|64|128)?{_MODE}?{_PAD}", lambda m: ("rc2",)),
        (r"(?:rc4|arc4|arcfour)(?:40|56|64|128|256|hmacmd5|ecbnopadding)?", lambda m: ("rc4",)),
        (rf"(?:blowfish|bf){_MODE}{_PAD}", lambda m: ("blowfish",)),
        (rf"(?:cast5|cast128|cast){_MODE}{_PAD}", lambda m: ("cast5",)),
        (rf"(idea|seed|twofish|serpent|sm4){_MODE}{_PAD}", lambda m: (m.group(1),)),
        (
            rf"camellia(128|192|256)?{_MODE}?{_PAD}",
            lambda m: ("camellia-256" if m.group(1) == "256" else "camellia-128",),
        ),
        (
            rf"aria(128|192|256)?{_MODE}?{_PAD}",
            lambda m: ("aria-256" if m.group(1) == "256" else "aria-128",),
        ),
        (
            r"(x?)chacha20(?:ietf)?(?:poly1305)?(?:ietf)?(?:nonenopadding)?",
            lambda m: (f"{m.group(1)}chacha20-poly1305",),
        ),
        # RSA with a padding or a size: RSA/ECB/OAEPWith..., RSA-OAEP-256, rsa2048.
        (r"rsa(?:ecb|none)?(?:oaep|pkcs1|nopadding|nonenopadding|pss|\d{3,5}).*", lambda m: ("rsa",)),
        (r"rsassa.*|rsaes.*", lambda m: ("rsa",)),
        (r"dh(?:2048|3072|4096)?.*sha\d+kdf", lambda m: ("dh",)),
        (r"ffdhe\d{4}|dh(?:1024|2048|3072|4096)", lambda m: ("dh",)),
        (r"ec(?:c?dh)(?:es|1pu|with.*|e)?(?:a\d{3}kw)?", lambda m: ("ecdh",)),
        (r"ecies.*", lambda m: ("ecies",)),
        (r"elgamal.*", lambda m: ("elgamal",)),
    )
)


@lru_cache(maxsize=4096)
def parse_algorithm(name: str) -> tuple[str, ...]:
    """Return the primitives an algorithm name stands for, the most telling one first.

    >>> parse_algorithm("AES/GCM/NoPadding")
    ('aes',)
    >>> parse_algorithm("SHA1withRSA")
    ('rsa', 'sha-1')
    """
    if not 2 <= len(name) <= 80:
        return ()
    squashed = _squash(name)
    if squashed in _EXACT:
        return (_EXACT[squashed],)
    curve = curve_primitive(name)
    if curve:
        return (curve,)
    for pattern, build in _PATTERNS:
        match = pattern.fullmatch(squashed)
        if match:
            return tuple(p for p in build(match) if p)
    return ()


_JOSE = re.compile(
    r"(?P<rsa>[RP]S(?:256|384|512)|RSA1_5|RSA[_-]OAEP(?:[_-](?:256|384|512))?)|(?P<k1>ES256K)|(?P<ec>ES(?:256|384|512))"
    r"|(?P<ed>EdDSA|EDDSA|Ed25519)|(?P<hs>HS(?:256|384|512))|(?P<dh>ECDH[_-](?:ES|1PU)(?:[_+-]A\d{3}KW)?)"
    r"|A(?P<aes>128|192|256)(?:GCM(?:KW)?|KW|CBC[_-]HS(?:256|384|512))|(?P<ml>ML[_-]DSA[_-](?:44|65|87))|(?P<pb>PBES2.*)"
)


def parse_jose(name: str) -> tuple[str, ...]:
    """Read a JOSE `alg` or `enc` name. Kept apart: `ES256` means nothing outside JOSE."""
    match = _JOSE.fullmatch(name.strip())
    if match is None:
        return ()
    if match["ml"]:
        return (f"ml-dsa-{match['ml'][-2:]}",)
    if match["aes"]:
        return (f"aes-{match['aes']}",)
    for group, primitive in (
        ("rsa", "rsa"), ("k1", "secp256k1"), ("ec", "ecdsa"), ("ed", "ed25519"), ("hs", "hmac"),
        ("dh", "ecdh"), ("pb", "pbkdf2"),
    ):  # fmt: skip
        if match[group]:
            return (primitive,)
    return ()
