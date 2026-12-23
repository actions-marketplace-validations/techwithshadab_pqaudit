"""Static source-code and Infrastructure-as-Code (IaC) cryptographic usage scanner."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
import re

from .rulefiles import RuleSet, community_rules
from .project import Project, follow_names
from .rules import Language, LANGUAGES
from .apiscan import Hit, Place, scan_api_calls
from .astscan import scan_python_ast
from .srcmask import comment_style_for, mask_source
from .inventory import (
    DiscoveryItem,
    SuppressedFinding,
    extract_ignore_reason,
    make_discovery,
    split_location,
)


@dataclass
class _CodeRule:
    extensions: frozenset[str]
    pattern: re.Pattern[str]
    primitive: str
    detail: str
    internet_facing: bool = False

    @cached_property
    def anywhere(self) -> re.Pattern[str]:
        return re.compile(self.pattern.pattern, self.pattern.flags | re.MULTILINE)


_PY = frozenset({".py"})
_GO = frozenset({".go"})
_TF = frozenset({".tf"})
_YAML = frozenset({".yml", ".yaml"})
_DOCKER = frozenset({".dockerfile"})

_CODE_RULES: tuple[_CodeRule, ...] = (
    # Python
    _CodeRule(_PY, re.compile(r"\bhashlib\.md5\s*\("), "md5", "Python hashlib MD5 call"),
    _CodeRule(_PY, re.compile(r"\bhashlib\.sha1\s*\("), "sha-1", "Python hashlib SHA-1 call"),
    _CodeRule(
        _PY, re.compile(r"\bhashlib\.new\s*\(\s*['\"]md5['\"]", re.I), "md5", "Python hashlib.new MD5 call"
    ),
    _CodeRule(
        _PY,
        re.compile(r"\bhashlib\.new\s*\(\s*['\"]sha1['\"]", re.I),
        "sha-1",
        "Python hashlib.new SHA-1 call",
    ),
    _CodeRule(
        _PY, re.compile(r"\b(?:DES|DES3)\.new\s*\("), "3des", "Python PyCryptodome DES/3DES cipher usage"
    ),
    _CodeRule(_PY, re.compile(r"\bARC4\.new\s*\("), "rc4", "Python PyCryptodome RC4 stream cipher usage"),
    _CodeRule(
        _PY,
        re.compile(r"\b(?:rsa\.generate_private_key|RSA\.generate)\s*\("),
        "rsa",
        "Python RSA key generation",
    ),
    _CodeRule(
        _PY, re.compile(r"\bec\.generate_private_key\s*\("), "ecdsa", "Python elliptic-curve key generation"
    ),
    _CodeRule(
        _PY, re.compile(r"\bEd25519PrivateKey\.generate\s*\("), "ed25519", "Python Ed25519 key generation"
    ),
    _CodeRule(
        _PY, re.compile(r"\bX25519PrivateKey\.generate\s*\("), "x25519", "Python X25519 key generation"
    ),
    _CodeRule(
        _PY,
        re.compile(r"\bMLKEM(?:512|768|1024)PrivateKey\.generate\s*\("),
        "ml-kem",
        "Python NIST FIPS 203 ML-KEM key generation",
    ),
    _CodeRule(
        _PY,
        re.compile(r"\bMLDSA(?:44|65|87)PrivateKey\.generate\s*\("),
        "ml-dsa",
        "Python NIST FIPS 204 ML-DSA key generation",
    ),
    _CodeRule(
        _PY,
        re.compile(r"\bjwt\.encode\s*\([^)]{0,600}algorithm\s*=\s*['\"]RS(?:256|384|512)['\"]"),
        "rsa",
        "Python JWT signed with RSA",
    ),
    _CodeRule(
        _PY,
        re.compile(r"\bjwt\.encode\s*\([^)]{0,600}algorithm\s*=\s*['\"]ES(?:256|384|512)['\"]"),
        "ecdsa",
        "Python JWT signed with ECDSA",
    ),
    _CodeRule(
        _PY,
        re.compile(r"\bssl\.PROTOCOL_(?:TLSv1|TLSv1_1|SSLv23|SSLv3)\b"),
        "sha-1",
        "Python legacy SSL/TLS protocol constant",
        internet_facing=True,
    ),
    # Go
    _CodeRule(
        _GO,
        re.compile(r'"[^"\n]{0,200}secp256k1[^"\n]{0,200}"'),
        "secp256k1",
        "Go secp256k1 elliptic-curve import",
    ),
    # `_ "crypto/md5"` links the hash in so that `crypto.MD5` works; the code never names it again.
    _CodeRule(_GO, re.compile(r'\b_[ \t]+"crypto/md5"'), "md5", "Go MD5 registered by a blank import"),
    _CodeRule(_GO, re.compile(r'\b_[ \t]+"crypto/sha1"'), "sha-1", "Go SHA-1 registered by a blank import"),
    _CodeRule(
        _GO,
        re.compile(r'"[^"\n]{0,200}bls12381[^"\n]{0,200}"'),
        "bls12-381",
        "Go BLS12-381 pairing-based cryptography import",
    ),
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
    # Kubernetes / YAML TLS configs. Envoy has a reader of its own in cloudscan.
    _CodeRule(
        _YAML,
        re.compile(
            r'^[^\S\n]*(?:minVersion|tls_min_version|ssl-protocols)\s*:\s*["\']?(?:VersionTLS1[01]|TLSv1(?:[._][01])?)["\']?[^\S\n]*$'
        ),
        "sha-1",
        "YAML/K8s TLS configuration allows deprecated TLS 1.0/1.1",
        internet_facing=True,
    ),
    # Hardcoded public-key / certificate pinning (HPKP / SPKI pins)
    _CodeRule(
        frozenset({".js", ".ts", ".go", ".java", ".kt", ".swift", ".yml", ".yaml", ".tf"}),
        re.compile(r"\b(?:Public-Key-Pins[\"']?\s*[:,]|pin-sha256\s*=|CertificatePinner\.Builder\b)", re.I),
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

SUPPORTED_CODE_EXTENSIONS: frozenset[str] = frozenset().union(LANGUAGES, *(r.extensions for r in _CODE_RULES))

_TEST_DIR_NAMES: frozenset[str] = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "spec",
        "regress",
        "unittest",
        "unittests",
        "fixtures",
        "testdata",
        "test-ca",
        "caddytest",
        "bogo",
        "bench",
        "benchmarks",
        "fuzz",
        "examples",
    }
)

_TEST_FILE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|_)tests?\.(?:go|py|rs|js|ts|c|cpp|cc)$", re.I),
    re.compile(r"^test_.*\.(?:py|js|ts|c|cpp)$", re.I),
    re.compile(r"\.(?:test|spec)\.(?:js|ts|mjs|cjs|jsx|tsx)$", re.I),
    re.compile(r"(?:Tests?|[a-z]IT)\.(?:java|kt|cs|swift)$"),
)


def is_test_source_path(rel_path: Path) -> bool:
    """Return True if a relative path is a test file or lives inside a test/fixture directory."""
    for part in rel_path.parts[:-1]:
        low = part.lower()
        if (
            low in _TEST_DIR_NAMES
            or re.search(r"[a-z]Tests?$", part)  # androidTest, jvmTest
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


def _told(language: Language, hit: Hit, called: str) -> str:
    return f"{language.label} `{called}`" + (f" ({hit.note})" if hit.note else "")


def scan_project(
    project: Project, items: list[DiscoveryItem], suppressed_out: list[SuppressedFinding] | None = None
) -> list[DiscoveryItem]:
    """Add what shows only when the source files of a scan are looked at together.

    A call that was understood in part, such as an HMAC whose hash is named in another file, is
    replaced by what it turned out to be.
    """
    found = follow_names(project)
    now = {(f"{place.file}:{place.line}", hit.primitive) for hits in found.values() for place, hit, _ in hits}
    before = {(f"{name}:{line}", primitive) for name in found for line, primitive in project.asked[name]}
    items = [i for i in items if i.source != "code" or (i.location, i.primitive) not in before - now]
    seen = {(i.location, i.primitive) for i in items}
    lines: dict[str, list[str]] = {}
    for name, hits in found.items():
        language = project.files[name].language
        for place, hit, called in hits:
            location = f"{place.file}:{place.line}"
            if (location, hit.primitive) in seen or (location, hit.primitive) in before:
                continue
            seen.add((location, hit.primitive))
            if place.file not in lines:
                lines[place.file] = project.files[place.file].path.read_text("utf-8", "ignore").splitlines()
            reason = extract_ignore_reason(lines[place.file][place.line - 1])
            detail = _told(language, hit, called) + (f", used in {name}" if place.file != name else "")
            if reason is None:
                items.append(
                    make_discovery(
                        source="code",
                        location=location,
                        primitive=hit.primitive,
                        detail=detail,
                        confidence="medium",
                    )
                )
            elif suppressed_out is not None:
                suppressed_out.append(SuppressedFinding(location, hit.primitive, reason, detail))
    return items


def scan_source_text(
    path: Path,
    text: str,
    location: str,
    suppressed_out: list[SuppressedFinding] | None = None,
    include_tests: bool = False,
    rules: RuleSet | None = None,
    project: Project | None = None,
) -> list[DiscoveryItem]:
    """Scan source code or IaC text for concrete cryptographic API usages.

    `rules` holds the rule files a person named. The ones that come with pqaudit always apply.
    `project` holds the other source files of the scan. What they add is found by `scan_project`.
    """
    ext = _effective_code_extension(path)
    lines = text.splitlines()
    ast_items = scan_python_ast(text, location, suppressed_out=suppressed_out) if ext == ".py" else None
    items: list[DiscoveryItem] = list(ast_items or ())
    seen = {(split_location(item.location, item.source)[1] or 0, item.primitive) for item in items}

    def emit(line_no: int, primitive: str, detail: str, internet_facing: bool = False) -> None:
        if (line_no, primitive) in seen:
            return
        seen.add((line_no, primitive))
        place = f"{location}:{line_no}"
        # Read from the original line, because the directive lives inside a comment.
        reason = extract_ignore_reason(lines[line_no - 1]) if line_no <= len(lines) else None
        if reason is None:
            items.append(
                make_discovery(
                    source="code",
                    location=place,
                    primitive=primitive,
                    detail=detail,
                    internet_facing=internet_facing,
                    confidence="medium",
                )
            )
        elif suppressed_out is not None:
            suppressed_out.append(
                SuppressedFinding(location=place, primitive=primitive, reason=reason, detail=detail)
            )

    language = LANGUAGES.get(ext)
    if language is not None:
        if project is not None:
            project.add(location, path, language)
        for place, hit, called in scan_api_calls(text, language, include_tests, project, location):
            if isinstance(place, Place):
                continue
            emit(place, hit.primitive, _told(language, hit, called), "legacy TLS" in hit.note)
            if project is not None and location in project.asked:
                project.asked[location].add((place, hit.primitive))
    for rule_set in (community_rules(), rules):
        for line_no, hit, called, label in rule_set.scan(ext, text, include_tests) if rule_set else ():
            emit(line_no, hit.primitive, f"{label} `{called}`" + (f" ({hit.note})" if hit.note else ""))
    if ast_items is not None:
        items.sort(key=lambda item: split_location(item.location, item.source)[1] or 0)
        return items

    # Most files match none of the line rules. Find that out before masking, which is slow.
    active_rules = [r for r in _CODE_RULES if ext in r.extensions and r.anywhere.search(text)]
    if active_rules:
        # Match against text with comments and data strings blanked, so a primitive named in
        # a changelog comment or a documentation string is not a finding. Line numbers hold.
        masked_lines = mask_source(text, comment_style_for(path)).splitlines()
        for line_no, masked_line in enumerate(masked_lines, start=1):
            stripped = masked_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            if line_no <= len(lines) and "re.compile(" in lines[line_no - 1]:
                continue
            for rule in active_rules:
                if rule.pattern.search(masked_line):
                    emit(line_no, rule.primitive, rule.detail, rule.internet_facing)

    items.sort(key=lambda item: int(item.location.rsplit(":", 1)[1]))
    return items
