"""Static source-code and Infrastructure-as-Code (IaC) cryptographic usage scanner."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

from .astscan import scan_python_ast
from .srcmask import comment_style_for, mask_source
from .inventory import (
    DiscoveryItem,
    SuppressedFinding,
    extract_ignore_reason,
    make_discovery,
)


@dataclass(frozen=True)
class _CodeRule:
    extensions: frozenset[str]
    pattern: re.Pattern[str]
    primitive: str
    detail: str
    internet_facing: bool = False


_PY = frozenset({".py"})
_JS = frozenset({".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"})
_GO = frozenset({".go"})
_JAVA = frozenset({".java", ".kt"})
_CPP = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"})
_RUST = frozenset({".rs"})
_CSHARP = frozenset({".cs"})
_SOL = frozenset({".sol"})
_PHP = frozenset({".php"})
_RUBY = frozenset({".rb"})
_SWIFT = frozenset({".swift"})
_TF = frozenset({".tf"})
_YAML = frozenset({".yml", ".yaml"})
_DOCKER = frozenset({".dockerfile"})

_CODE_RULES: tuple[_CodeRule, ...] = (
    # Python
    _CodeRule(_PY, re.compile(r"\bhashlib\.md5\s*\("), "md5", "Python hashlib MD5 call"),
    _CodeRule(_PY, re.compile(r"\bhashlib\.sha1\s*\("), "sha-1", "Python hashlib SHA-1 call"),
    _CodeRule(_PY, re.compile(r"\bhashlib\.new\s*\(\s*['\"]md5['\"]", re.I), "md5", "Python hashlib.new MD5 call"),
    _CodeRule(_PY, re.compile(r"\bhashlib\.new\s*\(\s*['\"]sha1['\"]", re.I), "sha-1", "Python hashlib.new SHA-1 call"),
    _CodeRule(_PY, re.compile(r"\b(?:DES|DES3)\.new\s*\("), "3des", "Python PyCryptodome DES/3DES cipher usage"),
    _CodeRule(_PY, re.compile(r"\bARC4\.new\s*\("), "rc4", "Python PyCryptodome RC4 stream cipher usage"),
    _CodeRule(_PY, re.compile(r"\b(?:rsa\.generate_private_key|RSA\.generate)\s*\("), "rsa", "Python RSA key generation"),
    _CodeRule(_PY, re.compile(r"\bec\.generate_private_key\s*\("), "ecdsa", "Python elliptic-curve key generation"),
    _CodeRule(_PY, re.compile(r"\bEd25519PrivateKey\.generate\s*\("), "ed25519", "Python Ed25519 key generation"),
    _CodeRule(_PY, re.compile(r"\bX25519PrivateKey\.generate\s*\("), "x25519", "Python X25519 key generation"),
    _CodeRule(_PY, re.compile(r"\bMLKEM(?:512|768|1024)PrivateKey\.generate\s*\("), "ml-kem", "Python NIST FIPS 203 ML-KEM key generation"),
    _CodeRule(_PY, re.compile(r"\bMLDSA(?:44|65|87)PrivateKey\.generate\s*\("), "ml-dsa", "Python NIST FIPS 204 ML-DSA key generation"),
    _CodeRule(_PY, re.compile(r"\bjwt\.encode\s*\([^)]{0,600}algorithm\s*=\s*['\"]RS(?:256|384|512)['\"]"), "rsa", "Python JWT signed with RSA"),
    _CodeRule(_PY, re.compile(r"\bjwt\.encode\s*\([^)]{0,600}algorithm\s*=\s*['\"]ES(?:256|384|512)['\"]"), "ecdsa", "Python JWT signed with ECDSA"),
    _CodeRule(_PY, re.compile(r"\bssl\.PROTOCOL_(?:TLSv1|TLSv1_1|SSLv23|SSLv3)\b"), "sha-1", "Python legacy SSL/TLS protocol constant", internet_facing=True),
    # JavaScript / TypeScript
    _CodeRule(_JS, re.compile(r"\bcreateHash\s*\(\s*['\"]md5['\"]\s*\)", re.I), "md5", "Node crypto createHash MD5 call"),
    _CodeRule(_JS, re.compile(r"\bcreateHash\s*\(\s*['\"]sha1['\"]\s*\)", re.I), "sha-1", "Node crypto createHash SHA-1 call"),
    _CodeRule(_JS, re.compile(r"\bcreateCipheriv\s*\(\s*['\"]des", re.I), "3des", "Node DES/3DES cipher usage"),
    _CodeRule(_JS, re.compile(r"\bcreateCipheriv\s*\(\s*['\"]rc4", re.I), "rc4", "Node RC4 cipher usage"),
    _CodeRule(_JS, re.compile(r"\bcreateCipheriv\s*\(\s*['\"]aes-128-", re.I), "aes-128", "Node AES-128 cipher usage"),
    _CodeRule(_JS, re.compile(r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]rsa['\"]", re.I), "rsa", "Node RSA key pair generation"),
    _CodeRule(_JS, re.compile(r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]ec['\"]", re.I), "ecdsa", "Node EC key pair generation"),
    # Go
    _CodeRule(_GO, re.compile(r'"crypto/md5"'), "md5", "Go crypto/md5 import"),
    _CodeRule(_GO, re.compile(r'"crypto/sha1"'), "sha-1", "Go crypto/sha1 import"),
    _CodeRule(_GO, re.compile(r'"crypto/des"'), "3des", "Go crypto/des import"),
    _CodeRule(_GO, re.compile(r'"crypto/rc4"'), "rc4", "Go crypto/rc4 import"),
    _CodeRule(_GO, re.compile(r"\brsa\.GenerateKey\s*\("), "rsa", "Go RSA GenerateKey call"),
    _CodeRule(_GO, re.compile(r"\becdsa\.GenerateKey\s*\("), "ecdsa", "Go ECDSA GenerateKey call"),
    _CodeRule(_GO, re.compile(r"\bed25519\.GenerateKey\s*\("), "ed25519", "Go Ed25519 GenerateKey call"),
    _CodeRule(_GO, re.compile(r'"[^"\n]{0,200}secp256k1[^"\n]{0,200}"'), "secp256k1", "Go secp256k1 elliptic-curve import"),
    _CodeRule(_GO, re.compile(r'"[^"\n]{0,200}bls12381[^"\n]{0,200}"'), "bls12-381", "Go BLS12-381 pairing-based cryptography import"),
    _CodeRule(_GO, re.compile(r"\b(?:MinVersion|MaxVersion)\s*:\s*tls\.VersionTLS1[01]\b"), "sha-1", "Go legacy TLS 1.0/1.1 version configured", internet_facing=True),
    # C / C++
    _CodeRule(_CPP, re.compile(r"\b(?:EVP_md5|MD5_Init)\s*\("), "md5", "C/C++ OpenSSL MD5 usage"),
    _CodeRule(_CPP, re.compile(r"\b(?:EVP_sha1|SHA1_Init|CSHA1)\b"), "sha-1", "C/C++ SHA-1 digest implementation/usage"),
    _CodeRule(_CPP, re.compile(r"\b(?:EVP_ripemd160|RIPEMD160_Init|CRIPEMD160)\b"), "ripemd-160", "C/C++ RIPEMD-160 digest usage"),
    _CodeRule(_CPP, re.compile(r"\b(?:DES_ecb_encrypt|DES_cbc_encrypt|EVP_des_)\b"), "3des", "C/C++ DES/3DES cipher usage"),
    _CodeRule(_CPP, re.compile(r"\b(?:RC4_set_key|EVP_rc4)\b"), "rc4", "C/C++ RC4 stream cipher usage"),
    _CodeRule(_CPP, re.compile(r"\b(?:RSA_generate_key|RSA_generate_key_ex)\s*\("), "rsa", "C/C++ OpenSSL RSA key generation"),
    _CodeRule(_CPP, re.compile(r"\bEC_KEY_new_by_curve_name\s*\("), "ecdsa", "C/C++ OpenSSL elliptic-curve key usage"),
    _CodeRule(_CPP, re.compile(r"\bsecp256k1_(?:context_create|ecdsa_sign|ec_pubkey_create)\s*\("), "secp256k1", "C/C++ libsecp256k1 ECDSA operation"),
    _CodeRule(_CPP, re.compile(r"\bsecp256k1_schnorrsig_(?:sign|verify)\w*\s*\("), "schnorr", "C/C++ libsecp256k1 Schnorr signature operation"),
    _CodeRule(_CPP, re.compile(r"\bSSL_CTX_set_min_proto_version\s*\([^,]{1,200},\s*TLS1(?:_1)?_VERSION\b"), "sha-1", "C/C++ OpenSSL legacy TLS 1.0/1.1 minimum version", internet_facing=True),
    # Rust
    _CodeRule(_RUST, re.compile(r"\b(?:md5::compute|Md5::new)\s*\("), "md5", "Rust MD5 digest call"),
    _CodeRule(_RUST, re.compile(r"\bSha1::new\s*\("), "sha-1", "Rust SHA-1 digest call"),
    _CodeRule(_RUST, re.compile(r"\bRsaPrivateKey::new\s*\("), "rsa", "Rust RSA key generation"),
    _CodeRule(_RUST, re.compile(r"\b(?:Secp256k1::new|k256::ecdsa)\b"), "secp256k1", "Rust secp256k1 ECDSA usage"),
    _CodeRule(_RUST, re.compile(r"\bed25519_dalek::SigningKey\b"), "ed25519", "Rust Ed25519 signing key usage"),
    _CodeRule(_RUST, re.compile(r"\bx25519_dalek::EphemeralSecret\b"), "x25519", "Rust X25519 key agreement usage"),
    _CodeRule(_RUST, re.compile(r"\bbls12_381::"), "bls12-381", "Rust BLS12-381 pairing cryptography usage"),
    # C# / .NET
    _CodeRule(_CSHARP, re.compile(r"\b(?:MD5\.Create|MD5CryptoServiceProvider)\b"), "md5", "C#/.NET MD5 hash usage"),
    _CodeRule(_CSHARP, re.compile(r"\b(?:SHA1\.Create|SHA1CryptoServiceProvider)\b"), "sha-1", "C#/.NET SHA-1 hash usage"),
    _CodeRule(_CSHARP, re.compile(r"\b(?:DES\.Create|TripleDES\.Create|TripleDESCryptoServiceProvider)\b"), "3des", "C#/.NET DES/3DES cipher usage"),
    _CodeRule(_CSHARP, re.compile(r"\b(?:RSA\.Create|RSACryptoServiceProvider)\b"), "rsa", "C#/.NET RSA asymmetric cryptography usage"),
    _CodeRule(_CSHARP, re.compile(r"\bECDsa\.Create\s*\("), "ecdsa", "C#/.NET ECDSA signature usage"),
    _CodeRule(_CSHARP, re.compile(r"\bECDiffieHellman\.Create\s*\("), "ecdh", "C#/.NET ECDH key agreement usage"),
    _CodeRule(_CSHARP, re.compile(r"\bSslProtocols\.(?:Tls|Tls11|Ssl3)\b(?!2|3)"), "sha-1", "C#/.NET legacy SSL/TLS 1.0/1.1 protocol", internet_facing=True),
    # Solidity (Ethereum smart contracts)
    _CodeRule(_SOL, re.compile(r"\becrecover\s*\("), "secp256k1", "Solidity ecrecover (secp256k1 ECDSA verification)"),
    _CodeRule(_SOL, re.compile(r"\bECDSA\.recover\s*\("), "secp256k1", "Solidity OpenZeppelin ECDSA.recover (secp256k1)"),
    # Java / Kotlin
    _CodeRule(_JAVA, re.compile(r'MessageDigest\.getInstance\s*\(\s*"MD5"\s*\)', re.I), "md5", "Java MD5 MessageDigest"),
    _CodeRule(_JAVA, re.compile(r'MessageDigest\.getInstance\s*\(\s*"SHA-?1"\s*\)', re.I), "sha-1", "Java SHA-1 MessageDigest"),
    _CodeRule(_JAVA, re.compile(r'KeyPairGenerator\.getInstance\s*\(\s*"RSA"\s*\)', re.I), "rsa", "Java RSA KeyPairGenerator"),
    _CodeRule(_JAVA, re.compile(r'KeyPairGenerator\.getInstance\s*\(\s*"EC"\s*\)', re.I), "ecdsa", "Java EC KeyPairGenerator"),
    _CodeRule(_JAVA, re.compile(r'Cipher\.getInstance\s*\(\s*"DES', re.I), "3des", "Java DES/3DES Cipher"),
    # PHP / Ruby / Swift
    _CodeRule(_PHP, re.compile(r"\b(?:md5|sha1)\s*\("), "sha-1", "PHP legacy MD5/SHA-1 hash call"),
    _CodeRule(_PHP, re.compile(r"\bopenssl_pkey_new\s*\("), "rsa", "PHP OpenSSL asymmetric key generation"),
    _CodeRule(_RUBY, re.compile(r"\bDigest::MD5\b"), "md5", "Ruby Digest::MD5 usage"),
    _CodeRule(_RUBY, re.compile(r"\bDigest::SHA1\b"), "sha-1", "Ruby Digest::SHA1 usage"),
    _CodeRule(_RUBY, re.compile(r"\bOpenSSL::PKey::RSA\b"), "rsa", "Ruby OpenSSL RSA key usage"),
    _CodeRule(_SWIFT, re.compile(r"\bInsecure\.MD5\b"), "md5", "Swift CryptoKit Insecure.MD5 usage"),
    _CodeRule(_SWIFT, re.compile(r"\bInsecure\.SHA1\b"), "sha-1", "Swift CryptoKit Insecure.SHA1 usage"),
    # Terraform / Cloud IaC
    _CodeRule(
        _TF,
        re.compile(r'ssl_policy\s*=\s*"ELBSecurityPolicy-(?:2016-08|TLS-1-0|TLS-1-1)'),
        "sha-1",
        "Terraform ELB legacy TLS 1.0/1.1 security policy",
        internet_facing=True,
    ),
    _CodeRule(
        _TF,
        re.compile(r'minimum_protocol_version\s*=\s*"TLSv1(?:\.0|\.1|_2016)?"'),
        "sha-1",
        "Terraform CloudFront/TLS legacy minimum protocol version",
        internet_facing=True,
    ),
    _CodeRule(
        _TF,
        re.compile(r'algorithm\s*=\s*"RSA"'),
        "rsa",
        "Terraform tls_private_key RSA algorithm",
    ),
    # Kubernetes / Envoy / YAML TLS configs
    _CodeRule(
        _YAML,
        re.compile(r'^\s*(?:minVersion|tls_min_version|ssl-protocols|tls_minimum_protocol_version)\s*:\s*["\']?(?:VersionTLS1[01]|TLSv1(?:[._][01])?)["\']?\s*$'),
        "sha-1",
        "YAML/Envoy/K8s TLS configuration allows deprecated TLS 1.0/1.1",
        internet_facing=True,
    ),
    # Hardcoded public-key / certificate pinning (HPKP / SPKI pins)
    _CodeRule(
        frozenset({".js", ".ts", ".go", ".java", ".kt", ".swift", ".yml", ".yaml", ".tf"}),
        re.compile(r"\b(?:Public-Key-Pins|pin-sha256\s*=|CertificatePinner\.Builder)\b", re.I),
        "ecdsa",
        "Hardcoded public-key or certificate pinning (Public-Key-Pins / pin-sha256) blocks crypto-agile rotation",
        internet_facing=True,
    ),
    # Dockerfile / Containerfile
    _CodeRule(
        _DOCKER,
        re.compile(r"\bopenssl\s+(?:genrsa|req\b[^\n]{0,1000}-newkey\s+rsa:)", re.I),
        "rsa",
        "Dockerfile generates RSA key material via OpenSSL",
    ),
    _CodeRule(
        _DOCKER,
        re.compile(r"\bopenssl\s+dhparam\b", re.I),
        "dh",
        "Dockerfile generates classical Diffie-Hellman parameters via OpenSSL",
    ),
    _CodeRule(
        _DOCKER,
        re.compile(r"\bopenssl\s+(?:req|x509|dgst)\b[^\n]{0,1000}-sha1\b", re.I),
        "sha-1",
        "Dockerfile invokes OpenSSL with broken SHA-1 digest",
    ),
    _CodeRule(
        _DOCKER,
        re.compile(r"\bopenssl\s+enc\b[^\n]{0,1000}-(?:des|des3|rc4)\b", re.I),
        "3des",
        "Dockerfile invokes OpenSSL with classically broken DES/3DES/RC4 cipher",
    ),
    _CodeRule(
        _DOCKER,
        re.compile(r"\bopenssl\s+enc\b[^\n]{0,1000}-aes-128-", re.I),
        "aes-128",
        "Dockerfile invokes OpenSSL with Grover-weakened AES-128 cipher",
    ),
)

SUPPORTED_CODE_EXTENSIONS: frozenset[str] = frozenset().union(*(r.extensions for r in _CODE_RULES))

_TEST_DIR_NAMES: frozenset[str] = frozenset({
    "tests",
    "test",
    "__tests__",
    "spec",
    "fixtures",
    "testdata",
    "test-ca",
    "caddytest",
    "bogo",
    "bench",
    "benchmarks",
    "fuzz",
    "examples",
})

_TEST_FILE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"_test\.(?:go|py|rs|js|ts|c|cpp|cc)$", re.I),
    re.compile(r"^test_.*\.(?:py|js|ts|c|cpp)$", re.I),
    re.compile(r"\.(?:test|spec)\.(?:js|ts|mjs|cjs|jsx|tsx)$", re.I),
    re.compile(r"Tests?\.(?:java|kt|cs|swift)$"),
)


def is_test_source_path(rel_path: Path) -> bool:
    """Return True if a relative path is a test file or lives inside a test/fixture directory."""
    for part in rel_path.parts[:-1]:
        low = part.lower()
        if (
            low in _TEST_DIR_NAMES
            or low.endswith(("-test", "-tests", "_test", "_tests", ".tests", ".unittests"))
            or low.startswith(("test-", "test_"))
        ):
            return True
    name = rel_path.name
    return any(pat.search(name) for pat in _TEST_FILE_PATTERNS)


def _effective_code_extension(path: Path) -> str:
    low_name = path.name.lower()
    if (
        low_name in ("dockerfile", "containerfile")
        or low_name.startswith(("dockerfile.", "containerfile."))
        or low_name.endswith(".dockerfile")
    ):
        return ".dockerfile"
    return path.suffix.lower()


def is_supported_code_file(path: Path) -> bool:
    return _effective_code_extension(path) in SUPPORTED_CODE_EXTENSIONS


_PAREN_RE = re.compile(r"[()]")


def _balanced_args(text: str, open_paren: int) -> str:
    """Return the argument text of a call, across newlines, or '' if unbalanced."""
    depth = 0
    for paren in _PAREN_RE.finditer(text, open_paren, open_paren + 4000):
        depth += 1 if paren.group() == "(" else -1
        if depth == 0:
            return text[open_paren + 1 : paren.start()]
    return ""


_GO_RSA_CALL = re.compile(r"\brsa\.GenerateKey\s*\(")
_JS_RSA_CALL = re.compile(r"\bgenerateKeyPair(?:Sync)?\s*\(")
_MODULUS_LENGTH = re.compile(r"\bmodulusLength\s*:\s*(\d{3,5})\b")
_TRAILING_INT = re.compile(r",\s*(\d{3,5})\s*,?\s*$")


def _rsa_key_bits(ext: str, masked: str, match_start: int) -> int | None:
    """Extract an RSA modulus size from a call that may span several lines.

    A line-based scan could not see a key size written on its own line, so
    `rsa.GenerateKey(rand.Reader, 1024)` and a 4096-bit call were reported
    identically despite one being classically weak.
    """
    if ext == ".go":
        call = _GO_RSA_CALL.search(masked, max(0, match_start - 2))
    else:
        call = _JS_RSA_CALL.search(masked, max(0, match_start - 2))
    if call is None or call.start() > match_start + 2:
        return None
    args = _balanced_args(masked, call.end() - 1)
    if not args:
        return None
    found = _MODULUS_LENGTH.search(args)
    if found:
        return int(found.group(1))
    tail = _TRAILING_INT.search(args.strip())
    if tail:
        return int(tail.group(1))
    return None


def _with_key_bits(detail: str, bits: int | None) -> str:
    """Annotate a detail string the way the Python AST scanner does."""
    if bits is None:
        return detail
    if bits < 2048:
        return f"{detail} (RSA-{bits}; classically weak < 2048 bits)"
    return f"{detail} (RSA-{bits})"


def scan_source_text(
    path: Path,
    text: str,
    location: str,
    suppressed_out: list[SuppressedFinding] | None = None,
) -> list[DiscoveryItem]:
    """Scan source code or IaC text for concrete cryptographic API usages."""
    ext = _effective_code_extension(path)
    if ext == ".py":
        ast_items = scan_python_ast(text, location, suppressed_out=suppressed_out)
        if ast_items is not None:
            return ast_items

    active_rules = [r for r in _CODE_RULES if ext in r.extensions]
    if not active_rules:
        return []

    # Match against text with comments and data strings blanked, so a primitive
    # named in a changelog comment or a documentation string is not a finding.
    # Offsets and line numbers are preserved, and suppression directives are
    # read from the original line because they live inside comments.
    masked = mask_source(text, comment_style_for(path))
    masked_lines = masked.splitlines()
    line_offsets: list[int] = []
    pos = 0
    for ml in masked_lines:
        line_offsets.append(pos)
        pos += len(ml) + 1

    items: list[DiscoveryItem] = []
    seen_per_line: set[tuple[int, str]] = set()
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        masked_line = masked_lines[line_no - 1] if line_no <= len(masked_lines) else ""
        stripped = masked_line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        if "re.compile(" in raw_line:
            continue
        ignore_reason = extract_ignore_reason(raw_line)
        for rule in active_rules:
            hit = rule.pattern.search(masked_line)
            if hit:
                key = (line_no, rule.primitive)
                if key in seen_per_line:
                    continue
                seen_per_line.add(key)
                loc = f"{location}:{line_no}"
                if ignore_reason is not None:
                    if suppressed_out is not None:
                        suppressed_out.append(
                            SuppressedFinding(
                                location=loc,
                                primitive=rule.primitive,
                                reason=ignore_reason,
                                detail=rule.detail,
                            )
                        )
                    continue
                detail = rule.detail
                if rule.primitive == "rsa" and ext in (".go", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
                    detail = _with_key_bits(
                        detail,
                        _rsa_key_bits(ext, masked, line_offsets[line_no - 1] + hit.start()),
                    )
                items.append(
                    make_discovery(
                        source="code",
                        location=loc,
                        primitive=rule.primitive,
                        detail=detail,
                        internet_facing=rule.internet_facing,
                        confidence="medium",
                    )
                )
    return items
