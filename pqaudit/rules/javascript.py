"""JavaScript and TypeScript: Node, WebCrypto, noble, CryptoJS, Forge and JOSE libraries."""

from __future__ import annotations

from collections.abc import Iterable
import re

from ..algnames import curve_primitive, parse_algorithm, parse_jose, WEAK_HASHES
from ..apiscan import Arg, Call, Hit, Source
from .c import C
from .core import (
    ANNOTATED,
    assigned,
    BLOCK,
    DIGESTS,
    DOUBLE,
    first_match,
    fixed,
    groups_in,
    hash_in,
    IDENT,
    key_service_names,
    key_service_value,
    key_size,
    Language,
    legacy_tls,
    named,
    named_curve,
    named_hmac,
    Resolver,
    Rule,
    setting,
    SINGLE,
    suites_in,
    tokens,
    with_hash,
)

# Packages whose one export is a hash function: `const md5 = require("md5")`.
_HASH_PACKAGES = {
    "md5": "md5", "js-md5": "md5", "blueimp-md5": "md5", "spark-md5": "md5", "js-md4": "md4", "sha1": "sha-1",
    "js-sha1": "sha-1", "js-sha256": "sha-256", "sha256": "sha-256", "js-sha512": "sha-512", "crypto-js/md5": "md5",
    "crypto-js/sha1": "sha-1", "crypto-js/sha256": "sha-256", "crypto-js/sha512": "sha-512",
}  # fmt: skip

# What the documentation of a package calls it. A file may call it something else.
_USUAL_NAMES = {
    "bcrypt": "bcrypt", "bcryptjs": "bcrypt", "@node-rs/bcrypt": "bcrypt", "argon2": "argon2", "@node-rs/argon2": "argon2",
    "jsonwebtoken": "jwt", "crypto-js": "CryptoJS", "tweetnacl": "nacl", "crypto": "crypto", "node:crypto": "crypto",
}  # fmt: skip
_PASSWORD_IMPORT_RE = re.compile(
    r"import\s*\{(?P<a>[^{}]{1,400})\}\s*from\s*[\"'](?P<c>bcrypt|bcryptjs|@node-rs/bcrypt|argon2|@node-rs/argon2)[\"']"
    r"|\{(?P<b>[^{}]{1,400})\}\s*=\s*require\s*\(\s*[\"'](?P<d>bcrypt|bcryptjs|@node-rs/bcrypt|argon2|@node-rs/argon2)[\"']"
)


def _js_imports(source: Source) -> None:
    """`const { createHash: h } = require("crypto")` and `import { createHash as h } from "crypto"`."""
    for block in re.finditer(
        r"(?:\{(?P<a>[^{}]{0,2000})\}\s*=\s*(?:await\s+)?(?:require|import)\s*\(|import\s*(?:type\s+)?"
        r"(?:[\w$]+\s*,\s*)?\{(?P<b>[^{}]{0,2000})\}\s*from)",
        source.code,
    ):
        for match in re.finditer(rf"({IDENT})\s*(?::|\bas\b)\s*({IDENT})", block["a"] or block["b"] or ""):
            source.aliases[match[2]] = match[1]
    for match in re.finditer(
        r"(?:import\s*\{(?P<a>[^{}]{0,1000})\}\s*from\s*|\{(?P<b>[^{}]{0,1000})\}\s*=\s*require\s*\(\s*)"
        r"[\"'](?:@noble/hashes|js-sha|js-md|hash-wasm)[\w./-]{0,40}[\"']",
        source.code,
    ):
        for name in re.findall(
            rf"(?<!\bas )(?<![\w$]){IDENT}(?=\s*(?:,|$|\bas\b|:))", match["a"] or match["b"]
        ):
            local = next((new for new, old in source.aliases.items() if old == name), name)
            source.aliases[local] = f"hash_package.{name}"
    for match in re.finditer(
        rf"(?:import\s+(?P<a>{IDENT})\s+from\s*|(?:const|let|var)\s+(?P<b>{IDENT})\s*=\s*require\s*\(\s*)"
        r"[\"'](?P<package>[\w./@-]{1,40})[\"']",
        source.code,
    ):
        primitive = _HASH_PACKAGES.get(match["package"].removesuffix(".js"))
        usual = _USUAL_NAMES.get(match["package"])
        if primitive:
            source.aliases[match["a"] or match["b"]] = f"hash_package.{primitive.replace('-', '')}"
        elif usual and (match["a"] or match["b"]) != usual:
            source.aliases[match["a"] or match["b"]] = usual
    for match in _PASSWORD_IMPORT_RE.finditer(source.code):  # import { hash as hashPassword } from "bcrypt"
        for original, local in re.findall(
            rf"({IDENT})(?:\s*(?::|\bas\b)\s*({IDENT}))?", match["a"] or match["b"]
        ):
            source.aliases[local or original] = f"{_USUAL_NAMES[match['c'] or match['d']]}.{original}"


_ARROW = re.compile(
    rf"(?P<name>{IDENT})\s{{0,40}}(?::[^=\n]{{1,80}})?=\s{{0,40}}(?:async\s{{0,40}})?\(?(?P<params>[^()=;{{}}]{{0,300}}?)\)?\s{{0,40}}(?::[^=\n]{{1,60}})?=>\s{{0,40}}\{{?"
)

JS = Language(
    "JavaScript",
    tokens(rf"//[^\n]*|{BLOCK}", rf"{DOUBLE}|{SINGLE}|`(?:\\[\s\S]|[^`\\])*`"),
    (assigned(typed=ANNOTATED), assigned(r";\n,}", sign=":")),
    (
        re.compile(
            rf"(?P<name>{IDENT})\s{{0,40}}(?:<[^<>]{{0,80}}>)?\s{{0,40}}\((?P<params>[^(){{}};]{{0,500}})\)\s{{0,40}}(?::\s{{0,40}}[\w<>\[\]."
            r" |]{1,80})?\s{0,40}\{"
        ),
        _ARROW,
    ),
    imports=_js_imports,
    interpolation=re.compile(r"\$\{([^{}\n]{1,300})\}"),
    methods=True,
    family="js",
    template=re.compile(r"\$\{([\w.]{1,80})\}"),
    import_statement=re.compile(r"(?m)^[^\S\n]*import\s(?:[^;\n{(]|\{[^{}]{0,2000}\})*from[^;\n]*"),
)


def _object_value(text: str, key: str) -> str:
    """The value of a key in an object literal, as written. `{ alg }` is short for `{ alg: alg }`."""
    match = re.search(rf"[\"']?\b{key}\b[\"']?\s*:\s*([^,}}\n]+)", text)
    if match:
        return match[1].strip()
    return key if re.search(rf"[{{,]\s*{key}\s*[,}}]", text) else ""


def _js_keypair(call: Call) -> Iterable[Hit]:
    """`generateKeyPairSync("rsa", { modulusLength: 2048 })`, `("ec", { namedCurve: "secp256k1" })`."""
    options = call.text(1)
    bits = re.search(r"modulusLength\s*:\s*(\d{3,5})", options)
    curve = _object_value(options, "namedCurve").strip("\"'`")
    for value, at in call.strings(0):
        for primitive in parse_algorithm(value) or parse_jose(value):
            hit = key_size(primitive, int(bits[1]) if bits else None)
            if primitive == "ecdsa" and curve:
                hit = Hit(curve_primitive(curve) or primitive, f"curve `{curve}`")
            yield Hit(hit.primitive, f"`{value}`" + (f", {hit.note}" if hit.note else ""), at)


def _webcrypto(index: int) -> Resolver:
    """`{ name: "AES-GCM", length: 256 }`, or the name on its own."""

    def read(call: Call) -> Iterable[Hit]:
        args = call.args()
        if index >= len(args):
            return
        objects = call.source.objects(args[index])
        if not objects:
            for value, at in call.strings(index):
                for primitive in parse_algorithm(value):
                    yield Hit(primitive, f"`{value}`", at)
        for text, holder, start, place in objects:
            name = _object_value(text, "name")
            length = re.search(r"\blength\s*:\s*(128|192|256)\b", text)
            curve = _object_value(text, "namedCurve").strip("\"'`")
            bits = re.search(r"modulusLength\s*:\s*(\d{3,5})", text)
            for value, at in holder.strings(Arg(name, start)):
                at = place if place is not None else at if holder is call.source else None
                for primitive in parse_algorithm(value):
                    if primitive == "hmac":
                        yield Hit(_hmac_of(_object_value(text, "hash")), f"`{value}`", at)
                        continue
                    hit = key_size(primitive, int(length[1]) if length else int(bits[1]) if bits else None)
                    note = f", {hit.note or curve}" if hit.note or curve else ""
                    yield Hit(hit.primitive, f"`{value}`{note}", at)

    return read


def _hmac_of(digest: str) -> str:
    return {"sha-1": "hmac-sha-1", "md5": "hmac-md5"}.get(hash_in(digest), "hmac")


JS.add("createHash", named(0))
JS.add("hash", named(0, only=DIGESTS), after="crypto")
JS.add("createHmac", named_hmac(0))
JS.add("createCipheriv createDecipheriv createCipher createDecipher", named(0))
JS.add(
    "createSign createVerify",
    lambda call: [
        (
            Hit(
                "rsa" if hash_in(call.text(0)) and "rsa" not in call.text(0).lower() else h.primitive,
                h.note,
                h.at,
            )
            if h.primitive in DIGESTS and h.primitive not in WEAK_HASHES
            else h
        )
        for h in named(0)(call)
    ],
)
JS.add("generateKeyPair generateKeyPairSync", _js_keypair)
JS.add("generateKeySync", named(0), after="crypto")
JS.add("createECDH", named_curve(0, "ecdh"))
JS.add("createDiffieHellman createDiffieHellmanGroup getDiffieHellman", fixed("dh"))
JS.add("pbkdf2 pbkdf2Sync", with_hash("pbkdf2", weak=False))
JS.add("scrypt scryptSync", fixed("scrypt"))
JS.add("hkdf hkdfSync", with_hash("hkdf", weak=False))
JS.add("privateDecrypt publicEncrypt privateEncrypt publicDecrypt", fixed("rsa"))
JS.add("argon2 argon2Sync", fixed("argon2"), after="crypto")
JS.add("generateKey", _webcrypto(0), after="subtle")
JS.add(
    "encrypt decrypt sign verify digest deriveKey deriveBits encapsulateBits encapsulateKey decapsulateBits"
    " decapsulateKey",
    _webcrypto(0),
    after="subtle",
)
JS.add("importKey", _webcrypto(2), after="subtle")
JS.add("wrapKey", _webcrypto(3), after="subtle")
JS.add("unwrapKey", _webcrypto(3), after="subtle")
# CryptoJS.
for _names, _primitive in (
    ("AES", "aes"),
    ("DES", "des"),
    ("TripleDES", "3des"),
    ("RC4 RC4Drop", "rc4"),
    ("Rabbit", ""),
    ("Blowfish", "blowfish"),
):
    if _primitive:
        JS.add(_names, fixed(_primitive), after="CryptoJS", before="encrypt decrypt")
JS.match(
    r"MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|RIPEMD160",
    lambda m: Rule(fixed(*(parse_algorithm(m[0]) or ("sha3-512",))), after=frozenset({"CryptoJS"})),
)
JS.match(
    r"Hmac(MD5|SHA1|SHA224|SHA256|SHA384|SHA512)",
    lambda m: Rule(fixed(*parse_algorithm("hmac" + m[1])), after=frozenset({"CryptoJS"})),
)
JS.add("PBKDF2", fixed("pbkdf2"), after="CryptoJS")
# Forge.
JS.match(
    r"md5|sha1|sha256|sha384|sha512",
    lambda m: Rule(fixed(*parse_algorithm(m[0])), after=frozenset({"md"}), before=frozenset({"create"})),
)
JS.add("createCipher createDecipher", named(0), after="cipher")
JS.add(
    "generateKeyPair",
    lambda call: [
        key_size("rsa", int(b[1]) if (b := re.search(r"(?:bits\s*:\s*|^)(\d{3,5})", call.text(0))) else None)
    ],
    after="rsa",
)
# noble, tweetnacl, elliptic.
JS.match(
    r"(ml_kem\d+|ml_dsa\d+|slh_dsa_\w+|secp256k1|p256|p384|p521|ed25519|x25519|ed448|x448|secp256r1|schnorr|falcon\d+)",
    lambda m: Rule(
        fixed(*(parse_algorithm(m[1]) or ("schnorr",))),
        before=frozenset(
            "keygen encapsulate decapsulate sign verify getPublicKey getSharedSecret utils ProjectivePoint"
            " Point".split()
        ),
        called=False,
    ),
)
JS.add(
    "ECDH XWing ml_kem768_x25519 ml_kem768_p256",
    lambda call: [Hit("x-wing")],
    before="keygen encapsulate decapsulate",
)
JS.match(
    r"(gcm|cbc|ctr|siv|ecb|gcmsiv|aeskw|chacha20poly1305|xchacha20poly1305|xsalsa20poly1305|managedNonce)",
    lambda m: None,
)
JS.add(
    "ec",
    lambda call: [Hit(h.primitive, h.note, h.at) for h in named_curve(0, "ecdsa")(call)],
    after="elliptic",
)
JS.add("EC", named_curve(0, "ecdsa"))
JS.add("eddsa", fixed("ed25519"), after="elliptic")
JS.add("box scalarMult", fixed("x25519"), after="nacl")
JS.add("secretbox", fixed("salsa20"), after="nacl")
JS.add("sign", fixed("ed25519"), after="nacl")
JS.add("keyPair open", fixed("x25519"), after="box")
JS.add("detached keyPair", fixed("ed25519"), after="sign")
JS.match(r"crypto_\w+", lambda m: first_match(C, m[0]))
# Password hashing.


def _password_hash(primitive: str) -> Resolver:
    """`bcrypt.hash(...)`, `{ hash: bcrypt.hash }`, or `hash(...)` where `hash` is imported from bcrypt."""

    def read(call: Call) -> Iterable[Hit]:
        imported = call.start == call.chain_start  # a word on its own, which may also be a variable
        return [] if call.following or imported and call.open_paren is None else [Hit(primitive)]

    return read


JS.add(
    "hash hashSync compare compareSync verify verifySync genSalt genSaltSync",
    _password_hash("bcrypt"),
    after="bcrypt bcryptjs",
    called=False,
)
JS.add("hash verify hashSync verifySync", _password_hash("argon2"), after="argon2", called=False)


def _jwt_sign(call: Call) -> Iterable[Hit]:
    """`jwt.sign(payload, key, { algorithm: "RS256" })`; the library's default is HS256."""
    options = call.text(2)
    if not options.startswith("{"):
        known = call.source.values().get(options, [])
        options = known[-1].text if known else options
    named_algorithm = _object_value(options, "algorithm")
    if not named_algorithm:
        return [Hit("hmac", "HS256 is the default")] if len(call.args()) >= 2 and "=>" not in options else []
    args = call.args()
    return [
        Hit(primitive, f"`{value}`", at)
        for value, at in call.source.strings(type(args[2])(named_algorithm, args[2].start))
        for primitive in parse_jose(value)
    ]


JS.add("sign", _jwt_sign, after="jwt jsonwebtoken JWT")
JS.add(
    "generateKeyPair generateSecret",
    lambda call: [Hit(p, f"`{v}`", at) for v, at in call.strings(0) for p in parse_jose(v)],
    after="jose",
)
# Protocol settings of `tls`, `https` and everything built on them.
JS.add("ecdhCurve", setting(groups_in), called=False, last=True)
JS.add("minVersion secureProtocol", setting(legacy_tls), called=False, last=True)
JS.add("ciphers", setting(suites_in), called=False, last=True)
# Key services: `new CreateKeyCommand({ KeySpec: "ECC_NIST_P256" })`, `KeySpec.ECC_NIST_P256`.
JS.match(*key_service_names())
JS.add("KeySpec KeyPairSpec CustomerMasterKeySpec SigningAlgorithm",
    setting(key_service_value),
    called=False,
    last=True,
)
JS.add("createRsaKey", fixed("rsa", note="Azure Key Vault"))
JS.add("createEcKey", fixed("ecdsa", note="Azure Key Vault"))


def _jose_header(call: Call) -> Iterable[Hit]:
    """`new SignJWT(payload).setProtectedHeader({ alg: "ES256" })`."""
    args = call.args()
    for key in ("alg", "enc") if args else ():
        written = _object_value(args[0].text, key)
        for value, at in call.source.strings(Arg(written, args[0].start)) if written else ():
            yield from (Hit(primitive, f"`{value}`", at) for primitive in parse_jose(value))


def _jwt_verify(call: Call) -> Iterable[Hit]:
    """`jwt.verify(token, key, { algorithms: ["RS256"] })`: what the other side may use."""
    allowed = re.search(
        r"\balgorithms\s*:\s*\[([^\]]{0,300})\]", " ".join(arg.text for arg in call.args()[2:])
    )
    for value in re.findall(r"[\"'`](\w+)[\"'`]", allowed[1]) if allowed else ():
        yield from (Hit(primitive, f"`{value}`") for primitive in parse_jose(value))


JS.add("setProtectedHeader", _jose_header)
JS.add("verify", _jwt_verify, after="jwt jsonwebtoken JWT")
JS.add("jwtVerify", _jwt_verify)
JS.match(
    r"md4|md5|sha1|sha224|sha256|sha384|sha512|sha512_256|sha3_\d{3}|ripemd160|blake2b|blake2s|blake3",
    lambda m: Rule(fixed(*parse_algorithm(m[0])), after=frozenset({"hash_package"}), parameter_only=True),
)
JS.add("hmac", with_hash("hmac"), after="hash_package")
JS.add("pbkdf2 pbkdf2Async", with_hash("pbkdf2", weak=False), after="hash_package")
JS.add("hkdf", with_hash("hkdf", weak=False), after="hash_package")
JS.add("scrypt scryptAsync", fixed("scrypt"), after="hash_package")
JS.add("argon2id argon2i argon2d argon2idAsync", fixed("argon2"), after="hash_package")
