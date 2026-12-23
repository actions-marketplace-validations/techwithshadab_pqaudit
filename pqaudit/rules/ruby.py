"""Ruby: OpenSSL, Digest, bcrypt, RbNaCl and ruby-jwt."""

from __future__ import annotations

from collections.abc import Iterable
import re

from ..algnames import parse_algorithm, parse_jose
from ..apiscan import Call, Hit
from .core import (
    assigned,
    DIGESTS,
    double_with_code,
    either,
    fixed,
    groups_in,
    Language,
    named,
    named_curve,
    Rule,
    setting,
    SINGLE,
    sized,
    suites_in,
    tokens,
    with_hash,
)

RUBY = Language(
    "Ruby",
    tokens(r"(?<![\w\"'])#[^\n]*|(?m:^=begin)(?s:.*?)(?m:^=end)[^\n]*", rf"{double_with_code('#')}|{SINGLE}"),
    (assigned(r"\n"),),
    (
        re.compile(
            r"def\s+(?:self\.)?(?P<name>[A-Za-z_]\w*[?!]?)[ \t]*\(?(?P<params>[^()\n]{0,300})\)?[ \t]*\n"
        ),
    ),
    block_end="end",
    bare_calls=True,
    interpolation=re.compile(r"#\{([^{}\n]{1,300})\}"),
)
RUBY.add("new", named(0), after="Cipher")
RUBY.add("new", named(0), after="Digest", parameter_only=True)
RUBY.add("instance hexdigest digest base64digest", named(0, only=DIGESTS), after="Digest")
RUBY.match(
    r"(AES(?:128|192|256)?|DES|RC4|BF|CAST5|IDEA|RC2)",
    lambda m: Rule(
        either(
            sized("aes", 0) if m[1] == "AES" else fixed(*parse_algorithm(m[1])), fixed(*parse_algorithm(m[1]))
        ),
        after=frozenset({"Cipher"}),
        called=False,
    ),
)
RUBY.match(
    r"(MD4|MD5|SHA1|SHA2|SHA224|SHA256|SHA384|SHA512|RIPEMD160|RMD160)",
    lambda m: Rule(
        fixed(*(parse_algorithm(m[1]) or ("sha-256",))),
        after=frozenset({"Digest"}),
        called=False,
        parameter_only=True,
    ),
)
RUBY.add("HMAC", with_hash("hmac"), before="digest hexdigest new base64digest")
RUBY.add("RSA", sized("rsa", 0), after="PKey", before="new generate")
RUBY.add("DSA", sized("dsa", 0), after="PKey", before="new generate")
RUBY.add("DH", fixed("dh"), after="PKey", before="new generate")
RUBY.add("EC", either(named_curve(0, "ecdsa"), fixed("ecdsa")), after="PKey", before="new generate")
RUBY.add("generate_key", named(0), after="PKey")
RUBY.add("pbkdf2_hmac pbkdf2_hmac_sha1", with_hash("pbkdf2", weak=False))
RUBY.add("scrypt hkdf", lambda call: [Hit(call.name)], after="KDF")
RUBY.add("Password", fixed("bcrypt"), after="BCrypt", before="create new")
RUBY.add(
    "encode",
    lambda call: [Hit(p, f"`{v}`", at) for v, at in call.strings(2) for p in parse_jose(v)],
    after="JWT",
)
RUBY.add("SecretBox", fixed("salsa20"), before="new", after="RbNaCl")
RUBY.add("SimpleBox Box PrivateKey", fixed("x25519"), after="RbNaCl", called=False)
RUBY.add("SigningKey", fixed("ed25519"), before="generate new", called=False)
# Protocol settings.
RUBY.add("ecdh_curves", setting(groups_in), called=False)
RUBY.add(
    "TLS1_VERSION TLS1_1_VERSION SSL3_VERSION",
    fixed("sha-1", note="legacy TLS version"),
    after="SSL",
    called=False,
)
RUBY.add("Password", fixed("argon2"), after="Argon2", before="create new verify_password")


def _rails_cipher(call: Call) -> Iterable[Hit]:
    """`ActiveSupport::MessageEncryptor.new(secret, cipher: "aes-256-cbc")`."""
    text = " ".join(argument.text for argument in call.args())
    named_cipher = re.search(r"\bcipher:\s*[\"']([\w-]{1,40})[\"']", text)
    value = (
        named_cipher[1] if named_cipher else call.text(0).strip("\"'") if call.following == "key_len" else ""
    )
    return [Hit(primitive, f"`{value}`") for primitive in parse_algorithm(value)]


RUBY.add("MessageEncryptor", _rails_cipher, before="new key_len")
RUBY.add("ciphers", setting(suites_in), called=False)
RUBY.add("SigningKey VerifyKey", fixed("ed25519"), after="Ed25519", before="new generate")
