"""Static source-code and Infrastructure-as-Code (IaC) cryptographic usage scanner."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

from .inventory import DiscoveryItem, make_discovery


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
_TF = frozenset({".tf"})
_YAML = frozenset({".yml", ".yaml"})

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
    _CodeRule(_PY, re.compile(r"\bjwt\.encode\s*\([^)]*algorithm\s*=\s*['\"]RS(?:256|384|512)['\"]"), "rsa", "Python JWT signed with RSA"),
    _CodeRule(_PY, re.compile(r"\bjwt\.encode\s*\([^)]*algorithm\s*=\s*['\"]ES(?:256|384|512)['\"]"), "ecdsa", "Python JWT signed with ECDSA"),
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
    _CodeRule(_GO, re.compile(r"\b(?:MinVersion|MaxVersion)\s*:\s*tls\.VersionTLS1[01]\b"), "sha-1", "Go legacy TLS 1.0/1.1 version configured", internet_facing=True),
    # Java / Kotlin
    _CodeRule(_JAVA, re.compile(r'MessageDigest\.getInstance\s*\(\s*"MD5"\s*\)', re.I), "md5", "Java MD5 MessageDigest"),
    _CodeRule(_JAVA, re.compile(r'MessageDigest\.getInstance\s*\(\s*"SHA-?1"\s*\)', re.I), "sha-1", "Java SHA-1 MessageDigest"),
    _CodeRule(_JAVA, re.compile(r'KeyPairGenerator\.getInstance\s*\(\s*"RSA"\s*\)', re.I), "rsa", "Java RSA KeyPairGenerator"),
    _CodeRule(_JAVA, re.compile(r'Cipher\.getInstance\s*\(\s*"DES', re.I), "3des", "Java DES/3DES Cipher"),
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
    # Kubernetes / YAML TLS configs
    _CodeRule(
        _YAML,
        re.compile(r'^\s*(?:minVersion|tls_min_version|ssl-protocols)\s*:\s*["\']?(?:VersionTLS1[01]|TLSv1(?:\.0|\.1)?)["\']?\s*$'),
        "sha-1",
        "YAML TLS configuration allows deprecated TLS 1.0/1.1",
        internet_facing=True,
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
})

_TEST_FILE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"_test\.(?:go|py|rs|js|ts)$", re.I),
    re.compile(r"^test_.*\.(?:py|js|ts)$", re.I),
    re.compile(r"\.(?:test|spec)\.(?:js|ts|mjs|cjs|jsx|tsx)$", re.I),
    re.compile(r"Test\.(?:java|kt)$"),
)


def is_test_source_path(rel_path: Path) -> bool:
    """Return True if a relative path is a test file or lives inside a test/fixture directory."""
    for part in rel_path.parts[:-1]:
        low = part.lower()
        if (
            low in _TEST_DIR_NAMES
            or low.endswith(("-test", "-tests", "_test", "_tests"))
            or low.startswith(("test-", "test_"))
        ):
            return True
    name = rel_path.name
    return any(pat.search(name) for pat in _TEST_FILE_PATTERNS)


def is_supported_code_file(path: Path) -> bool:
    return path.suffix.lower() in SUPPORTED_CODE_EXTENSIONS


def scan_source_text(path: Path, text: str, location: str) -> list[DiscoveryItem]:
    """Scan source code or IaC text for concrete cryptographic API usages."""
    ext = path.suffix.lower()
    active_rules = [r for r in _CODE_RULES if ext in r.extensions]
    if not active_rules:
        return []

    items: list[DiscoveryItem] = []
    seen_per_line: set[tuple[int, str]] = set()
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        low_line = raw_line.lower()
        if "pqcheck: ignore" in low_line or "qrc: ignore" in low_line or "re.compile(" in raw_line:
            continue
        for rule in active_rules:
            if rule.pattern.search(raw_line):
                key = (line_no, rule.primitive)
                if key in seen_per_line:
                    continue
                seen_per_line.add(key)
                items.append(
                    make_discovery(
                        source="code",
                        location=f"{location}:{line_no}",
                        primitive=rule.primitive,
                        detail=rule.detail,
                        internet_facing=rule.internet_facing,
                    )
                )
    return items
