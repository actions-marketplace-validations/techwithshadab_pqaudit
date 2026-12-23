"""Swift: CryptoKit, Swift Crypto and CommonCrypto."""

from __future__ import annotations

import re

from ..algnames import parse_algorithm
from ..apiscan import Hit
from .c import C
from .core import (
    ANNOTATED,
    assigned,
    BLOCK,
    DOUBLE,
    fixed,
    hmac_type,
    IDENT,
    Language,
    Rule,
    tokens,
    TRIPLE,
    with_hash,
)

SWIFT = Language(
    "Swift",
    tokens(rf"//[^\n]*|{BLOCK}", rf"{TRIPLE}|{DOUBLE}"),
    (assigned(typed=ANNOTATED),),
    (
        re.compile(
            rf"func\s+(?P<name>{IDENT})\s*(?:<[^{{}}()]{{0,200}}?>)?\s*\((?P<params>[^(){{}}]{{0,500}})\)[^{{}};]{{0,200}}\{{"
        ),
    ),
    name_first=True,
    interpolation=re.compile(r"\\\(((?:[^()\n]|\([^()\n]{0,200}\)){1,300})\)"),
)
SWIFT.add("AES", fixed("aes"), before="GCM CBC KeyWrap _CBC _CTR")
SWIFT.add("ChaChaPoly", fixed("chacha20-poly1305"), before="seal open")
SWIFT.match(
    r"(SHA256|SHA384|SHA512|SHA3_256|SHA3_384|SHA3_512)",
    lambda m: Rule(fixed(*parse_algorithm(m[1])), before=frozenset({"hash"}), parameter_only=True),
)
SWIFT.match(r"(SHA256|SHA384|SHA512)", lambda m: Rule(fixed(*parse_algorithm(m[1])), parameter_only=True))
SWIFT.match(
    r"(MD5|SHA1)",
    lambda m: Rule(
        fixed(*parse_algorithm(m[1])), after=frozenset({"Insecure"}), called=False, parameter_only=True
    ),
)
SWIFT.add("HMAC", hmac_type)
SWIFT.add("HMAC", hmac_type, before="authenticationCode isValidAuthenticationCode init")
SWIFT.add(
    "P256 P384 P521",
    lambda call: [Hit("ecdh" if call.following == "KeyAgreement" else "ecdsa")],
    before="Signing KeyAgreement",
)
SWIFT.add(
    "Curve25519",
    lambda call: [Hit("x25519" if call.following == "KeyAgreement" else "ed25519")],
    before="Signing KeyAgreement",
)
SWIFT.add(
    "SecureEnclave", lambda call: [Hit("ecdh" if "KeyAgreement" in call.parts else "ecdsa")], before="P256"
)
SWIFT.match(
    r"MLKEM(768|1024)", lambda m: Rule(fixed(f"ml-kem-{m[1]}"), before=frozenset({"PrivateKey", "PublicKey"}))
)
SWIFT.match(
    r"MLDSA(65|87)", lambda m: Rule(fixed(f"ml-dsa-{m[1]}"), before=frozenset({"PrivateKey", "PublicKey"}))
)
SWIFT.add("XWingMLKEM768X25519", fixed("x-wing"), before="PrivateKey PublicKey")
SWIFT.add("HKDF", fixed("hkdf"), before="deriveKey extract expand")
SWIFT.patterns += [(p, b) for p, b in C.patterns if p.pattern.startswith(("CC_", "kCC", "kSec"))]
SWIFT.add("CCHmac", with_hash("hmac"))
SWIFT.add("CCKeyDerivationPBKDF", fixed("pbkdf2"))
# Protocol settings of Network and URLSession.
SWIFT.add("TLSv10 TLSv11", fixed("sha-1", note="legacy TLS version"), called=False)
