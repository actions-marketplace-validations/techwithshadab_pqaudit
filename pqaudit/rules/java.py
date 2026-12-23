"""Java, Kotlin and Scala: the JCA, Spring, JOSE libraries, Tink and Bouncy Castle."""

from __future__ import annotations

from collections.abc import Iterable
import re

from ..algnames import curve_primitive, parse_algorithm
from ..apiscan import Call, Hit
from .bouncycastle import add_bouncy_castle
from .core import (
    ANNOTATED,
    argument,
    assigned,
    BLOCK,
    CHARACTER,
    double_with_code,
    DOUBLE,
    fixed,
    groups_in,
    IDENT,
    JAVA_LIKE,
    jose_member,
    JOSE_NAMES,
    key_service_names,
    key_service_value,
    key_size,
    Language,
    legacy_tls,
    named,
    named_curve,
    renamed,
    Rule,
    sized,
    suite_constants,
    suites_in,
    tokens,
    TRIPLE,
)

MARK = r"\$"  # opens the code in a Kotlin string: `"${...}"`

JAVA = Language(
    "Java",
    tokens(rf"//[^\n]*|{BLOCK}", rf"{TRIPLE}|{DOUBLE}|{CHARACTER}"),
    (assigned(";"),),
    (JAVA_LIKE,),
    declares=True,
    family="jvm",
    import_statement=re.compile(r"(?m)^[^\S\n]*(?:import|package)\s[^;\n]*"),
)
KOTLIN = Language(
    "Kotlin",
    tokens(rf"//[^\n]*|{BLOCK}", rf"{TRIPLE}|{double_with_code(MARK)}|{CHARACTER}"),
    (assigned(typed=ANNOTATED),),
    (
        re.compile(
            rf"fun\s+(?:<[^>]{{0,80}}>\s*)?(?:[\w.]{{1,80}}\.)?(?P<name>{IDENT})\s*\((?P<params>[^()]{{0,400}})\)[^{{}}=\n]{{0,100}}(?:\{{|=)"
        ),
    ),
    imports=renamed(rf"(?m)^[^\S\n]*import\s+(?P<original>[\w.]+)\s+as\s+(?P<alias>{IDENT})"),
    import_statement=JAVA.import_statement,
    interpolation=re.compile(r"\$\{([^{}\n]{1,300})\}"),
    family="jvm",
    template=re.compile(r"\$\{([\w.]{1,80})\}|\$(\w{1,80})"),
    named_arguments=True,
    match_arms=",",
    rules=JAVA.rules,
    patterns=JAVA.patterns,
)


def _xml_algorithm(name: str) -> tuple[str, ...]:
    return parse_algorithm(name.replace("_MGF1", "")) or parse_algorithm(name.split("_")[0])


def _java_keygen(call: Call) -> Iterable[Hit]:
    """`KeyPairGenerator.getInstance("RSA")`, with the size or curve set in a later statement."""
    variable = call.assigned_to()
    bits, curve = None, None
    if variable:
        later = re.search(
            rf"\b{re.escape(variable)}\s*\.\s*(?:initialize|init)\s*\(\s*(?:(\d{{3,5}})\b|new\s+\w+\(\s*(?:\"([\w.-]+)\"|(\d{{3,5}})))",
            call.tail(),
        )
        if later:
            bits, curve = int(later[1] or later[3] or 0) or None, later[2]
    for value, at in call.strings(0):
        for primitive in parse_algorithm(value):
            hit = key_size(primitive, bits)
            if primitive in ("ecdsa", "ecdh") and curve:
                hit = Hit(curve_primitive(curve, primitive) or primitive, f"curve `{curve}`")
            yield Hit(hit.primitive, f"`{value}`" + (f", {hit.note}" if hit.note else ""), at)


JAVA.add(
    "getInstance",
    named(0),
    after=(
        "Cipher MessageDigest Mac Signature SecretKeyFactory KeyAgreement KeyFactory KEM AlgorithmParameters "
        "AlgorithmParameterGenerator EncryptedPrivateKeyInfo"
    ),
)
JAVA.add("getInstance", _java_keygen, after="KeyPairGenerator KeyGenerator")
JAVA.add("SecretKeySpec", named(-1))
JAVA.add("ECGenParameterSpec", lambda call: [h for h in named_curve(0, "")(call) if h.primitive])
JAVA.add("NamedParameterSpec", named(0))
JAVA.match(
    r"(?:ML_KEM|ML_DSA|SLH_DSA|ml_kem|ml_dsa|slh_dsa|kyber|dilithium|falcon|sha2_|shake_)\w*|X25519|X448|ED25519|ED448|P256_MLKEM768",
    lambda m: Rule(
        fixed(*parse_algorithm(m[0])) if parse_algorithm(m[0]) else fixed("slh-dsa"),
        after=frozenset(
            "NamedParameterSpec MLKEMParameterSpec MLDSAParameterSpec SLHDSAParameterSpec MLKEMParameters"
            " MLDSAParameters SLHDSAParameters KyberParameterSpec DilithiumParameterSpec FalconParameterSpec"
            " KyberParameters DilithiumParameters".split()
        ),
        called=False,
    ),
)
# Commons Codec, Guava, Apache HttpClient and Spring utilities.
JAVA.match(
    r"(md2|md5|sha1|sha224|sha256|sha384|sha512|sha3_\d{3}|sha512_\d{3}|sha)(?:Hex|AsHex|Digest|DigestAsHex)?|appendMd5DigestAsHex",
    lambda m: Rule(
        fixed(*parse_algorithm(m[1] or "md5")),
        after=frozenset("DigestUtils Hashing Hash Hashes".split()),
        parameter_only=True,
    ),
)
JAVA.match(
    r"hmac(Md5|Sha1|Sha256|Sha384|Sha512)(?:Hex)?", lambda m: Rule(fixed(*parse_algorithm("hmac" + m[1])))
)
JAVA.add("MD_5 MD5", fixed("md5"), after="MessageDigestAlgorithms", called=False)
JAVA.add("SHA_1", fixed("sha-1"), after="MessageDigestAlgorithms", called=False)
JAVA.add("SHA_256", fixed("sha-256"), after="MessageDigestAlgorithms", called=False)
# Spring Security.
JAVA.add("BCryptPasswordEncoder", fixed("bcrypt"))
JAVA.add("Pbkdf2PasswordEncoder", fixed("pbkdf2"))
JAVA.add("SCryptPasswordEncoder", fixed("scrypt"))
JAVA.add("Argon2PasswordEncoder", fixed("argon2"))
JAVA.add(
    "defaultsForSpringSecurity_v5_8 defaultsForSpringSecurity_v5_5 defaultsForSpringSecurity_v5_2"
    " defaultsForSpringSecurity_v4_1",
    fixed("bcrypt"),
    after="BCryptPasswordEncoder",
)
for _encoder, _primitive in (
    ("Pbkdf2PasswordEncoder", "pbkdf2"),
    ("SCryptPasswordEncoder", "scrypt"),
    ("Argon2PasswordEncoder", "argon2"),
):
    JAVA.add(
        "defaultsForSpringSecurity_v5_8 defaultsForSpringSecurity_v5_5 defaultsForSpringSecurity_v5_2"
        " defaultsForSpringSecurity_v4_1",
        fixed(_primitive),
        after=_encoder,
    )
JAVA.add(
    "standard stronger delux text",
    fixed("aes-256", "pbkdf2", note="Spring Security `Encryptors`"),
    after="Encryptors",
)
JAVA.add("AesBytesEncryptor", fixed("aes-256"))
JAVA.add("hashpw", fixed("bcrypt"), after="BCrypt")
JAVA.add("getBcryptInstance", fixed("bcrypt"))
JAVA.add("getArgon2Instance", fixed("argon2"))
JAVA.add("getScryptInstance", fixed("scrypt"))
JAVA.add("getPBKDF2Instance getCompressedPBKDF2Instance", fixed("pbkdf2"))
# OpenSAML and Apache Santuario name XML algorithms in constants.
JAVA.match(
    r"(?:ALGO_ID_(?:SIGNATURE|DIGEST|MAC|BLOCKCIPHER|KEYTRANSPORT|KEYWRAP)|ALGO_ID_SIGNATURE_NOT_RECOMMENDED|ALGO_ID_DIGEST_NOT_RECOMMENDED)_(\w+)",
    lambda m: Rule(fixed(*_xml_algorithm(m[1])), called=False) if _xml_algorithm(m[1]) else None,
)
# JOSE libraries: jjwt, Auth0 java-jwt, Nimbus.
JAVA.match(
    JOSE_NAMES,
    jose_member(
        "SignatureAlgorithm SIG KEY ENC JWSAlgorithm JWEAlgorithm EncryptionMethod Algorithm MacAlgorithm"
        " AlgorithmIdentifiers Alg JwsAlgorithms"
    ),
)
JAVA.match(
    r"(HMAC|RSA|ECDSA)(256|384|512)",
    lambda m: Rule(
        fixed({"HMAC": "hmac", "RSA": "rsa", "ECDSA": "ecdsa"}[m[1]]), after=frozenset({"Algorithm"})
    ),
)
JAVA.add("RSAKeyGenerator", sized("rsa", 0))
JAVA.add("ECKeyGenerator", fixed("ecdsa"))
JAVA.add("OctetKeyPairGenerator", lambda call: [Hit("ed25519" if "Ed25519" in call.text(0) else "x25519")])
JAVA.add("RSASSASigner RSASSAVerifier RSAEncrypter RSADecrypter", fixed("rsa"))
JAVA.add("ECDSASigner ECDSAVerifier", fixed("ecdsa"))
JAVA.add("Ed25519Signer Ed25519Verifier", fixed("ed25519"))
JAVA.add("MACSigner MACVerifier", fixed("hmac"))
JAVA.add("ECDHEncrypter ECDHDecrypter", fixed("ecdh"))
# Tink.
JAVA.match(
    r"AES(128|256)_(?:GCM|CTR|EAX|SIV|CMAC|GCM_SIV)\w*",
    lambda m: Rule(
        fixed(f"aes-{m[1]}"),
        after=frozenset(
            "PredefinedAeadParameters AeadKeyTemplates PredefinedMacParameters MacKeyTemplates"
            " PredefinedDeterministicAeadParameters".split()
        ),
        called=False,
    ),
)
JAVA.add(  # `AES256_GCM_HKDF_4KB` is AES in a streaming mode
    "get",
    named(0, lambda name: parse_algorithm(re.sub(r"_(?:HKDF|RAW|CTR_HMAC).*$", "", name))),
    after="KeyTemplates",
)
JAVA.add("JcaContentSignerBuilder", named(0))
JAVA.add("AesGcmJce AesEaxJce AesSiv AesGcmSiv", fixed("aes"))
JAVA.add(
    "CHACHA20_POLY1305",
    fixed("chacha20-poly1305"),
    after="PredefinedAeadParameters AeadKeyTemplates",
    called=False,
)
JAVA.add(
    "ED25519", fixed("ed25519"), after="PredefinedSignatureParameters SignatureKeyTemplates", called=False
)

add_bouncy_castle(JAVA)
# Protocol settings.
JAVA.add("getInstance", argument(0, legacy_tls), after="SSLContext")
JAVA.add("setEnabledProtocols setProtocols", argument(0, legacy_tls))
JAVA.add("setNamedGroups", argument(0, groups_in))
JAVA.add(
    "setProperty",
    lambda call: argument(1, groups_in)(call) if "jdk.tls.namedGroups" in call.text(0) else (),
)
JAVA.add(
    "TLS_1_0 TLS_1_1 SSL_3_0", fixed("sha-1", note="legacy TLS version"), after="TlsVersion", called=False
)
# XML signatures and encryption: javax.xml.crypto and Apache Santuario.
JAVA.match(
    r"(?:DSA|RSA|HMAC|ECDSA)_SHA\d+|SHA\d+|RIPEMD160|TRIPLEDES|AES_\d{3}(?:_GCM)?|RSA_v1dot5|RSA_OAEP(?:_11)?",
    lambda m: Rule(
        fixed(*(parse_algorithm(m[0]) or (("3des",) if m[0] == "TRIPLEDES" else ("rsa",)))),
        after=frozenset("SignatureMethod DigestMethod XMLCipher".split()),
        called=False,
        parameter_only=m[0].startswith(("SHA", "RIPE")),
    ),
)
# jjwt, and encrypted storage on Android.
JAVA.add("hmacShaKeyFor", fixed("hmac"), after="Keys")
JAVA.match(
    r"AES256_(?:GCM|SIV)\w*",
    lambda m: Rule(
        fixed("aes-256"),
        after=frozenset(
            "KeyScheme PrefValueEncryptionScheme PrefKeyEncryptionScheme FileEncryptionScheme MasterKeys".split()
        ),
        called=False,
    ),
)
JAVA.match(*suite_constants("CipherSuite"))
JAVA.match(*key_service_names())
JAVA.add("keySpec keyPairSpec signingAlgorithm customerMasterKeySpec", argument(0, key_service_value))
JAVA.add("createRsaKey CreateRsaKeyOptions", fixed("rsa", note="Azure Key Vault"))
JAVA.add("createEcKey CreateEcKeyOptions", fixed("ecdsa", note="Azure Key Vault"))
# okio hashes while it copies.
JAVA.match(
    r"md5|sha1|sha256|sha512|hmacSha1|hmacSha256|hmacSha512",
    lambda m: Rule(fixed(*parse_algorithm(m[0])), after=frozenset({"HashingSink", "HashingSource"})),
)
JAVA.add("setEnabledCipherSuites setCipherSuites", argument(0, suites_in))
# okio hashes with a method of its own type, and okhttp-tls names a key in the builder.
JAVA.match(
    r"md5|sha1|sha256|sha512",
    lambda m: Rule(
        lambda call: (
            [Hit(p) for p in parse_algorithm(m[0])]
            if not call.args() and re.search(r"\bimport\s+okio\.", call.source.code)
            else []
        ),
        after=None,
    ),
)
JAVA.match(
    r"(rsa2048|ecdsa256)",
    lambda m: Rule(
        lambda call: (
            [Hit("rsa", "RSA-2048") if m[1] == "rsa2048" else Hit("ecdsa")]
            if "HeldCertificate" in call.source.code
            else []
        ),
    ),
)
JAVA.match(  # libsignal
    r"KYBER_(512|768|1024)",
    lambda m: Rule(fixed("kyber"), after=frozenset({"KEMKeyType"}), called=False),
)
