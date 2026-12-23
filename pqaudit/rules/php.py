"""PHP: hash, openssl, sodium, password_hash and phpseclib."""

from __future__ import annotations

from collections.abc import Iterable
import re

from ..algnames import curve_primitive, parse_algorithm, parse_jose, WEAK_HASHES
from ..apiscan import Call, Hit
from .c import C
from .core import (
    assigned,
    BLOCK,
    DIGESTS,
    DOUBLE,
    either,
    first_match,
    fixed,
    IDENT,
    key_size,
    Language,
    named,
    named_curve,
    named_hmac,
    Resolver,
    Rule,
    tokens,
)

PHP = Language(
    "PHP",
    tokens(rf"//[^\n]*|#(?!\[)[^\n]*|{BLOCK}", rf"{DOUBLE}|'(?:\\[\s\S]|[^'\\])*'"),
    (assigned(";"),),
    (
        re.compile(
            rf"function\s+&?(?P<name>{IDENT})\s*\((?P<params>[^(){{}};]{{0,500}})\)[^{{}};]{{0,80}}\{{"
        ),
    ),
    dot_joins=True,
    arrow_member=True,
)
PHP.add("md5 md5_file", fixed("md5"))
PHP.add("sha1 sha1_file", fixed("sha-1"))
PHP.add("hash hash_file hash_init", named(0, only=DIGESTS))
PHP.add("hash_hmac hash_hmac_file", named_hmac(0))
PHP.add("hash_pbkdf2 openssl_pbkdf2", fixed("pbkdf2"))
PHP.add("hash_hkdf", fixed("hkdf"))
PHP.add("openssl_encrypt openssl_decrypt openssl_cipher_iv_length", named(1), called=True)
PHP.rules["openssl_cipher_iv_length"] = [Rule(named(0))]
PHP.add("openssl_digest", named(1))
PHP.add("openssl_seal openssl_open", fixed("rsa"))
PHP.add(
    "openssl_public_encrypt openssl_private_decrypt openssl_private_encrypt openssl_public_decrypt",
    fixed("rsa"),
)


def _php_key(call: Call) -> Iterable[Hit]:
    options = call.text(0)
    if options.startswith("$"):
        known = call.source.values().get(options.lstrip("$"), [])
        options = known[-1].text if known else options
    bits = re.search(r"private_key_bits['\"]\s*=>\s*(\d{3,5})", options)
    kind = re.search(r"OPENSSL_KEYTYPE_(RSA|DSA|DH|EC|X25519|ED25519|X448|ED448)", options)
    curve = re.search(r"curve_name['\"]\s*=>\s*['\"]([\w-]+)", options)
    primitive = parse_algorithm(kind[1])[0] if kind else "rsa"
    if primitive == "ecdsa" and curve:
        return [Hit(curve_primitive(curve[1]) or primitive, f"curve `{curve[1]}`")]
    return [key_size(primitive, int(bits[1]) if bits else None)]


def _php_sign(call: Call) -> Iterable[Hit]:
    """`openssl_sign($data, $sig, $key, "sha256WithRSAEncryption")`; the default hash is SHA-1."""
    if len(call.args()) < 4:
        return [Hit("sha-1", "the default signature hash")]
    constant = re.search(r"OPENSSL_ALGO_(\w+)", call.text(3))
    if constant:
        return [Hit(p, "signature hash") for p in parse_algorithm(constant[1]) if p in WEAK_HASHES]
    return named(3)(call)


def _phpseclib(primitive: str) -> Resolver:
    def read(call: Call) -> Iterable[Hit]:
        return (
            [Hit(primitive)]
            if "phpseclib" in call.source.text or call.text(0)[1:-1].lower() in _MODES
            else []
        )

    return read


_MODES = frozenset("ctr cbc gcm ecb ofb cfb cfb8 ofb8 stream".split())
PHP.add("openssl_pkey_new", _php_key)
PHP.add("openssl_sign openssl_verify", _php_sign)
PHP.add("password_hash", lambda call: [Hit("argon2" if "ARGON2" in call.text(1).upper() else "bcrypt")])
PHP.add("crypt", fixed("bcrypt"), after="Hash")
PHP.match(r"sodium_(crypto_\w+)", lambda m: first_match(C, m[1]))
PHP.add(
    "mcrypt_encrypt mcrypt_decrypt mcrypt_module_open",
    lambda call: [Hit(p) for p in parse_algorithm(call.text(0).replace("MCRYPT_", ""))],
)
PHP.add(
    "encode",
    lambda call: [Hit(p, f"`{v}`", at) for v, at in call.strings(2) for p in parse_jose(v)],
    after="JWT",
)
PHP.add("createKey load loadPrivateKey loadPublicKey loadFormat", fixed("rsa"), after="RSA")
PHP.add("createKey", either(named_curve(0, "ecdsa"), fixed("ecdsa")), after="EC")
# phpseclib names a class after each cipher and hands the hash name to `Hash`.
for _name, _primitive in (
    ("AES Rijndael", "aes"),
    ("DES", "des"),
    ("TripleDES", "3des"),
    ("RC4", "rc4"),
    ("RC2", "rc2"),
    ("Blowfish", "blowfish"),
    ("Twofish", "twofish"),
    ("ChaCha20", "chacha20-poly1305"),
    ("Salsa20", "salsa20"),
):
    PHP.add(_name, _phpseclib(_primitive))
PHP.add("Hash", named(0, only=DIGESTS))
# Protocol settings of streams and curl.
PHP.match(
    r"STREAM_CRYPTO_METHOD_(?:TLSv1_[01]|SSLv[23])_(?:CLIENT|SERVER)|CURL_SSLVERSION_(?:TLSv1_[01]|SSLv[23])",
    lambda m: Rule(fixed("sha-1", note="legacy TLS version"), called=False),
)
PHP.match(  # web-auth/webauthn-lib
    r"COSE_ALGORITHM_(\w+)",
    lambda m: (
        Rule(fixed(*parse_jose(m[1])), after=frozenset({"Algorithms"}), called=False)
        if parse_jose(m[1])
        else None
    ),
)
