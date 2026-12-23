"""How a rule is written, and the ways to read a call that rules share."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
import re

from ..algnames import (
    WEAK_HASHES,
    curve_primitive,
    parse_algorithm,
    parse_cipher_list,
    parse_jose,
    read_group_list,
)
from ..apiscan import TLS_SUITE, Arg, Call, Hit, Source
from ..kmsnames import read_key_name

Resolver = Callable[[Call], Iterable[Hit]]
Parser = Callable[[str], tuple[str, ...]]
IDENT = r"[A-Za-z_$][\w$]*"


@dataclass(frozen=True)
class Rule:
    """One name to look for.

    `after` and `before` name the parts of a dotted name that must stand on either side:
    `Cipher.getInstance` is `getInstance` after `Cipher`. `package` is the import path a Go
    qualifier must resolve to. `parameter_only` marks hash functions, which are not reported
    separately when they are only an argument of an HMAC, a key derivation or a signature.
    """

    hits: Resolver
    after: frozenset[str] | None = None
    before: frozenset[str] | None = None
    package: re.Pattern[str] | None = None
    called: bool = True
    parameter: bool = False  # only as a type parameter: `Encryptor<Aes128>`
    parameter_only: bool = False
    last: bool = False  # only at the end of a dotted name: `KeySpec: ...`, and not `KeySpec.RSA_2048`


@dataclass
class Language:
    """How one language is written, and its rules."""

    label: str
    tokens: re.Pattern[str]
    assignments: tuple[re.Pattern[str], ...]
    functions: tuple[re.Pattern[str], ...] = ()
    name_first: bool = False  # `alg string` instead of `String alg`
    declares: bool = False  # functions are declared as `type name(...)`
    block_end: str | None = None
    imports: Callable[[Source], None] = lambda source: None
    import_statement: re.Pattern[str] | None = None  # naming a class here is not using it
    relevant: re.Pattern[str] | None = None  # a file without this uses no cryptography
    relevant_words: tuple[str, ...] = ()  # one of these is in every such file, and is found much sooner
    interpolation: re.Pattern[str] | None = None  # code inside a string: `"#{...}"`
    inline_tests: re.Pattern[str] | None = None  # what opens a block of tests inside a source file
    methods: bool = False  # methods are defined without a keyword: `hkdf(key) { ... }`
    dot_joins: bool = False  # `.` joins strings and does not reach into an object
    arrow_member: bool = False  # `->` reaches into an object, and is not a branch or a lambda
    match_arms: str | None = None  # `RS256 => ...` is a branch taken for RS256; this separates several, and
    # ":" is for a map keyed by algorithm: `crypto.MD5: prefix` looks up what belongs to MD5
    bare_calls: bool = False  # `RSA.new 2048` is a call
    family: str = ""  # languages whose files are looked at together: "jvm", "js" or "go"
    template: re.Pattern[str] | None = None  # a name inside a string: `"$MODE"`, `${mode}`
    named_arguments: bool = False  # `Digester(name = "MD5")`
    rules: dict[str, list[Rule]] = field(default_factory=dict)
    patterns: list[tuple[re.Pattern[str], Callable[[re.Match[str]], Rule | None]]] = field(
        default_factory=list
    )
    _seen: dict[str, list[Rule]] = field(default_factory=dict)

    def lookup(self, name: str) -> list[Rule]:
        found = self._seen.get(name)
        if found is None:
            found = list(self.rules.get(name, ()))
            for pattern, build in self.patterns:
                match = pattern.fullmatch(name)
                rule = build(match) if match else None
                if rule is not None:
                    found.append(rule)
            # The first rule that applies is used, so those that name their surroundings go first.
            found.sort(key=lambda rule: rule.after is None and rule.before is None and rule.package is None)
            if len(self._seen) < 50_000:
                self._seen[name] = found
        return found

    def add(self, names: str, hits: Resolver, **options: object) -> None:
        for option in ("after", "before"):
            if isinstance(options.get(option), str):
                options[option] = frozenset(str(options[option]).split())
        if isinstance(options.get("package"), str):
            options["package"] = re.compile(str(options["package"]))
        rule = Rule(hits, **options)  # type: ignore[arg-type]
        for name in names.split():
            self.rules.setdefault(name, []).append(rule)

    def match(self, pattern: str, build: Callable[[re.Match[str]], Rule | None]) -> None:
        self.patterns.append((re.compile(pattern), build))


# -- ways to read a call -----------------------------------------------------------------------


def fixed(*primitives: str, note: str = "") -> Resolver:
    """The name of the function says it all."""
    hits = tuple(Hit(p, note) for p in primitives)
    return lambda call: hits


def named(index: int, parse: Parser = parse_algorithm, only: frozenset[str] | None = None) -> Resolver:
    """An argument holds the algorithm's name."""

    def read(call: Call) -> Iterable[Hit]:
        for value, at in call.strings(index):
            for primitive in parse(value):
                if only is None or primitive in only:
                    yield Hit(primitive, f"`{value}`", at)

    return read


def either(*resolvers: Resolver) -> Resolver:
    """Use the first resolver that finds something."""

    def read(call: Call) -> Iterable[Hit]:
        for resolver in resolvers:
            found = list(resolver(call))
            if found:
                return found
        return ()

    return read


def both(*resolvers: Resolver) -> Resolver:
    return lambda call: [hit for resolver in resolvers for hit in resolver(call)]


def with_hash(primitive: str, weak: bool = True) -> Resolver:
    """A keyed or derived use of a hash. The hash is part of it, unless `weak` finds a bad one."""

    def read(call: Call) -> Iterable[Hit]:
        text = " ".join(a.text for a in call.args())
        digest = hash_in(text) or next(
            (
                p
                for i in range(len(call.args()))
                for v, _ in call.strings(i)
                for p in parse_algorithm(v)
                if p in DIGESTS
            ),
            "",
        )
        if call.open_paren is not None:
            call.source.consume(call.open_paren)
        if primitive == "hmac":
            yield Hit(
                {"sha-1": "hmac-sha-1", "md5": "hmac-md5"}.get(digest, "hmac"),
                f"with {digest}" if digest else "",
            )
            return
        yield Hit(primitive)
        if weak and digest in WEAK_HASHES:
            yield Hit(digest, f"as the hash for {primitive}")

    return read


def sized(primitive: str, index: int) -> Resolver:
    """A key generation call with the key size as an argument."""

    def read(call: Call) -> Iterable[Hit]:
        return (key_size(primitive, call.number(index)),)

    return read


def key_size(primitive: str, bits: int | None) -> Hit:
    if bits is None:
        return Hit(primitive)
    if primitive == "aes" and bits in (128, 192, 256):
        return Hit(f"aes-{bits}")
    if primitive in ("rsa", "dh", "dsa") and 256 <= bits <= 16384:
        return Hit(
            primitive,
            f"{primitive.upper()}-{bits}" + ("; classically weak < 2048 bits" if bits < 2048 else ""),
        )
    return Hit(primitive)


def aes_key(index: int) -> Resolver:
    return sized("aes", index)


DIGESTS = frozenset(
    "md2 md4 md5 sha-1 sha-224 sha-256 sha-384 sha-512 sha-512/256 sha3-224 sha3-256 sha3-384 sha3-512 "
    "ripemd-160 blake2b blake2s blake3 sm3 shake128 shake256".split()
)
_HASH_WORD = re.compile(
    r"(?i)(?<![a-z0-9])(?:EVP_|crypto\.|wc_|k?CC?_?HmacAlg|MBEDTLS_MD_|GCRY_MD_|GNUTLS_(?:MAC|DIG)_|new\s+|HashAlgorithmName\.|WC_)?"
    r"(md5|sha-?_?1|sha-?_?224|sha-?_?256|sha-?_?384|sha-?_?512|sha3[_-]?\d{3}|ripemd-?160)(?![0-9])"
)


def hash_in(text: str) -> str:
    match = _HASH_WORD.search(text)
    primitives = parse_algorithm(match[1]) if match else ()
    return primitives[0] if primitives else ""


def named_curve(index: int, otherwise: str) -> Resolver:
    def read(call: Call) -> Iterable[Hit]:
        for value, at in call.strings(index):
            primitive = curve_primitive(value, otherwise)
            if primitive:
                yield Hit(primitive, f"`{value}`", at)

    return read


def name_is(parse: Parser, group: int = 0) -> Callable[[re.Match[str]], Rule | None]:
    """The name itself is the algorithm: `OQS_KEM_alg_ml_kem_768`."""

    def build(match: re.Match[str]) -> Rule | None:
        primitives = parse(match[group])
        return Rule(fixed(*primitives), called=False) if primitives else None

    return build


# -- how languages are written -----------------------------------------------------------------

BLOCK = r"/\*(?:(?s:.*?)\*/|(?s:.*)\Z)"
DOUBLE = r'"(?:\\[\s\S]|[^"\\\n])*"'
SINGLE = r"'(?:\\[\s\S]|[^'\\\n])*'"
CHARACTER = r"'(?:\\[^\n]{1,8}|[^'\\\n])'"
TRIPLE = r'"""(?s:.*?)"""'


def double_with_code(mark: str) -> str:
    """A string whose embedded code may hold strings: `"v#{Digest::MD5.hexdigest(ids.join(","))}"`.

    The lookahead makes each choice final, so an unclosed string costs no more than its length.
    """
    code = rf"{mark}\{{(?:[^{{}}\"\n]|\"[^\"\n]{{0,200}}\"){{0,400}}\}}"
    return rf'"(?:\\[\s\S]|[^"\\\n{mark[-1]}]|(?=(?P<embedded>{code}|{mark}))(?P=embedded))*"'


def tokens(comment: str, string: str) -> re.Pattern[str]:
    return re.compile(rf"(?P<comment>{comment})|(?P<string>{string})")


def assigned(
    end: str = r";\n", typed: str = "", sign: str = r"(?::=|(?<![=!<>+\-*/%&|^.])=(?![=>~]))"
) -> re.Pattern[str]:
    """`name = value`, up to the end of the statement.

    The value is only looked at, not consumed, so an assignment inside it is found as well.
    """
    return re.compile(
        rf"(?<![\w$])(?!(?:const|var|let|val|static|final|return|pub|type|public|private)\b)(?P<name>\$?{IDENT}){typed}"
        rf"(?:\[\w{{0,20}}\])?\s{{0,20}}{sign}\s{{0,40}}(?=(?P<value>[^{end}\s][^{end}]{{0,240}}))"
    )


ANNOTATED = r"(?:\s{0,5}\??:\s{0,5}[&'\w<>\[\]. |?]{1,60}?)?"
JAVA_LIKE = re.compile(
    rf"(?P<name>{IDENT})\s*\((?P<params>[^(){{}};]{{0,500}})\)\s*"
    r"(?:const|override|noexcept|final|throws\s+[\w.,\s]{1,200}|where[^{;]{1,100})?\s*(?:\{|=>)"
)


def renamed(pattern: str) -> Callable[[Source], None]:
    """Imports that give something another name."""
    compiled = re.compile(pattern)

    def read(source: Source) -> None:
        for match in compiled.finditer(source.code):
            original, alias = match["original"], match["alias"]
            if original != alias:
                source.aliases[alias] = original.rsplit("::", 1)[-1].rsplit(".", 1)[-1]

    return read


# -- names shared by many languages --------------------------------------------------------------

JOSE_NAMES = r"(?:HS|RS|PS|ES)(?:256|384|512)|ES256K|EdDSA|RSA1_5|RSA_OAEP(?:_256|_384|_512)?|ECDH_ES(?:_A\d{3}KW)?|A(?:128|192|256)(?:GCM(?:KW)?|KW|CBC_HS(?:256|384|512))"


def jose_member(owners: str) -> Callable[[re.Match[str]], Rule | None]:
    """`SignatureAlgorithm.RS256`: a JOSE name counts only on a class that holds JOSE names."""

    def build(match: re.Match[str]) -> Rule | None:
        primitives = parse_jose(match[0])
        return Rule(fixed(*primitives), after=frozenset(owners.split()), called=False) if primitives else None

    return build


def named_hmac(index: int) -> Resolver:
    """An HMAC whose hash is named by an argument: `createHmac("sha1", key)`."""

    def read(call: Call) -> Iterable[Hit]:
        found = call.strings(index)
        for value, at in found:
            for primitive in parse_algorithm(value):
                if primitive in DIGESTS:
                    yield Hit(
                        {"sha-1": "hmac-sha-1", "md5": "hmac-md5"}.get(primitive, "hmac"),
                        f"with `{value}`",
                        at,
                    )
        if not found:
            yield Hit("hmac")

    return read


def hmac_type(call: Call) -> Iterable[Hit]:
    """`Hmac::<Sha256>::new_from_slice(key)`, or the alias `type HmacSha256 = Hmac<Sha256>;`."""
    around = call.source.code[call.start : call.start + 80]
    digest = hash_in(re.sub(r"(?i)hmac_?(?=sha|md5)", "", around.split("(", 1)[0]))
    return [
        Hit(
            {"sha-1": "hmac-sha-1", "md5": "hmac-md5"}.get(digest, "hmac"), f"with {digest}" if digest else ""
        )
    ]


# The classes that list what a key service offers: AWS KMS, then Google Cloud KMS and CA Service.
KEY_SERVICE_TYPES = (
    "KeySpec CustomerMasterKeySpec DataKeyPairSpec SigningAlgorithmSpec EncryptionAlgorithmSpec MacAlgorithmSpec"
    " CryptoKeyVersionAlgorithm SigningAlgorithm"
)


def key_service_names() -> tuple[str, Callable[[re.Match[str]], Rule | None]]:
    """`KeySpec.ECC_NIST_P256`, `CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256`, for `Language.match`."""

    def build(match: re.Match[str]) -> Rule | None:
        key = read_key_name(match[0])
        return (
            Rule(fixed(key[0], note=key[1]), after=frozenset(KEY_SERVICE_TYPES.split()), called=False)
            if key
            else None
        )

    return (
        r"(?:RSA|ECC|EC|ECDSA|ED25519|ML|PQ|KEM|HMAC|AES|RSASSA|RSAES|SYMMETRIC|GOOGLE|SM2)[A-Z0-9_a-z]*",
        build,
    )


def key_service_value(value: str) -> Iterable[Hit]:
    key = read_key_name(value)
    return [Hit(key[0], key[1])] if key else []


def first_match(language: Language, name: str) -> Rule | None:
    found = language.lookup(name)
    return found[0] if found else None


# -- protocol settings -------------------------------------------------------------------------

_LEGACY_TLS = re.compile(r"(?i)(?:tlsv?1(?:[._]?[01])?|sslv?[23])(?:_(?:client_|server_)?method)?")
_SETTING_RE = re.compile(r"\s*[:=]\s*([^,;}\n]{1,200})")


def setting(read: Callable[[str], Iterable[Hit]]) -> Resolver:
    """A property that is set, not called: `ecdhCurve: "X25519:P-256"`, `minVersion = "TLSv1"`."""

    def find(call: Call) -> Iterable[Hit]:
        match = _SETTING_RE.match(call.source.code, call.after)
        if match:
            for value, at in call.source.strings(Arg(match[1], match.start(1))):
                yield from (Hit(hit.primitive, hit.note, at) for hit in read(value))

    return find


def argument(index: int, read: Callable[[str], Iterable[Hit]]) -> Resolver:
    """Every string written in an argument, which may be a list: `new String[] {"x25519", "secp256r1"}`."""

    def find(call: Call) -> Iterable[Hit]:
        literals = re.findall(r"[\"'`]([\w.:,/@*?!+ =-]{1,1200})[\"'`]", call.text(index))
        for value in literals or [value for value, _ in call.strings(index)]:
            yield from read(value)

    return find


def groups_in(value: str) -> Iterable[Hit]:
    """Every group in a TLS group list can be negotiated, so every one is reported."""
    for primitive, name in read_group_list(value):
        yield Hit(primitive, f"TLS group `{name}`")


def legacy_tls(value: str) -> Iterable[Hit]:
    """TLS 1.0 and 1.1, whose signatures and handshake hash are MD5 and SHA-1."""
    if _LEGACY_TLS.fullmatch(value):
        yield Hit("sha-1", f"legacy TLS version `{value}`")


def suites_in(value: str) -> Iterable[Hit]:
    """The parts of the TLS cipher suites in a list: key exchange, signature, cipher and MAC."""
    if "-" in value or "_" in value:
        for primitive, _ in parse_cipher_list(value):
            yield Hit(primitive, TLS_SUITE)


def suite_constants(owners: str) -> tuple[str, Callable[[re.Match[str]], Rule]]:
    """`CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, for `Language.match`."""
    return (
        r"TLS1?3?_(?:[A-Z0-9a-z]+_)*(?:SHA\d*|MD5|CCM_8|CCM|CHACHA20_POLY1305)",
        lambda m: Rule(lambda call: suites_in(m[0]), after=frozenset(owners.split()), called=False),
    )
