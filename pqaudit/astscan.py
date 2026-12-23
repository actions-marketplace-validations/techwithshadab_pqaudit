"""Pure-stdlib Python AST semantic cryptographic analyzer.

Handles import aliasing, multi-line calls, exact key-size extraction,
`usedforsecurity=False` confidence downgrading, and audited inline suppressions.
"""

from __future__ import annotations

import ast

from .inventory import (
    DiscoveryItem,
    SuppressedFinding,
    extract_ignore_reason,
    make_discovery,
)


def _resolve_dotted_name(
    node: ast.AST,
    module_aliases: dict[str, str],
    symbol_aliases: dict[str, str],
) -> str | None:
    """Resolve an AST Name/Attribute chain through recorded import aliases."""
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return None
    root = cur.id
    parts.reverse()
    if root in symbol_aliases:
        base = symbol_aliases[root]
        return ".".join([base, *parts]) if parts else base
    if root in module_aliases:
        base = module_aliases[root]
        return ".".join([base, *parts]) if parts else base
    return ".".join([root, *parts]) if parts else root


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_int(node: ast.AST | None) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


# Git addresses every object by the SHA-1 of a header of the form
# b"<type> <size>\0" followed by the content. The hash is a property of the
# Git object format itself, not a security control, so a SHA-1 call whose input
# demonstrably contains that header is a format requirement rather than a
# finding. The evidence must be explicit: a literal prefix in the hashed
# expression. Nothing is inferred from variable names alone, because a false
# negative in a security scanner is worse than a false positive.
_GIT_OBJECT_PREFIXES: tuple[str, ...] = ("blob ", "commit ", "tree ", "tag ")


def _literal_strings(node: ast.AST) -> list[str]:
    """Collect str/bytes literals anywhere inside an expression, f-strings included."""
    found: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant):
            if isinstance(sub.value, str):
                found.append(sub.value)
            elif isinstance(sub.value, bytes):
                try:
                    found.append(sub.value.decode("utf-8", "ignore"))
                except Exception:  # pragma: no cover - defensive
                    continue
    return found


def _match_git_prefix(texts: list[str]) -> str | None:
    for text in texts:
        low = text.lstrip().lower()
        for prefix in _GIT_OBJECT_PREFIXES:
            if low.startswith(prefix):
                return prefix.strip()
    return None


def _git_object_scopes(tree: ast.AST) -> list[tuple[int, int, str]]:
    """Line ranges of functions that build a Git object header, innermost last.

    Real Git code usually assembles the header in a statement before the hash
    call, so the evidence is scoped to the enclosing function rather than to the
    call arguments alone. The literal must still be present: a function is never
    matched on its name.
    """
    scopes: list[tuple[int, int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        obj = _match_git_prefix(_literal_strings(node))
        if obj:
            start = getattr(node, "lineno", 0)
            end = getattr(node, "end_lineno", start)
            scopes.append((start, end, obj))
    return scopes


def _git_object_type(call: ast.Call, scopes: list[tuple[int, int, str]]) -> str | None:
    """Return the Git object type when a hash call demonstrably computes an object ID."""
    args = list(call.args) + [kw.value for kw in call.keywords if kw.arg != "usedforsecurity"]
    direct = _match_git_prefix([t for a in args for t in _literal_strings(a)])
    if direct:
        return direct
    line = getattr(call, "lineno", None)
    if line is None:
        return None
    match: str | None = None
    for start, end, obj in scopes:
        if start <= line <= end:
            match = obj
    return match


def _const_bool(node: ast.AST | None) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _get_kw(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _suppression_for_node(node: ast.AST, lines: list[str]) -> str | None:
    start = getattr(node, "lineno", None)
    end = getattr(node, "end_lineno", start)
    if start is None:
        return None
    end_line = end or start
    for ln in range(max(1, start), min(len(lines), end_line) + 1):
        reason = extract_ignore_reason(lines[ln - 1])
        if reason is not None:
            return reason
    return None


def scan_python_ast(
    text: str,
    location: str,
    suppressed_out: list[SuppressedFinding] | None = None,
) -> list[DiscoveryItem] | None:
    """Semantically analyze Python source text via stdlib `ast`.

    Returns a list of DiscoveryItem on success, or None if Python cannot parse the file,
    so the caller can fall back to line-based scanning. Besides a SyntaxError that covers
    null bytes (ValueError) and code nested too deeply for the parser, which Python
    reports as RecursionError or MemoryError.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    lines = text.splitlines()
    module_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                module_aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                symbol_aliases[local] = f"{mod}.{alias.name}" if mod else alias.name

    items: list[DiscoveryItem] = []
    seen: set[tuple[int, str]] = set()
    git_scopes = _git_object_scopes(tree)

    def _emit(
        node: ast.AST,
        primitive: str,
        detail: str,
        *,
        internet_facing: bool = False,
        confidence: str = "high",
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        key = (lineno, primitive)
        if key in seen:
            return
        seen.add(key)
        loc = f"{location}:{lineno}"
        reason = _suppression_for_node(node, lines)
        if reason is not None:
            if suppressed_out is not None:
                suppressed_out.append(
                    SuppressedFinding(
                        location=loc,
                        primitive=primitive,
                        reason=reason,
                        detail=detail,
                    )
                )
            return
        items.append(
            make_discovery(
                source="code",
                location=loc,
                primitive=primitive,
                detail=detail,
                internet_facing=internet_facing,
                confidence=confidence,
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            resolved = _resolve_dotted_name(node, module_aliases, symbol_aliases)
            if resolved and resolved.startswith("ssl.PROTOCOL_"):
                proto = resolved.split(".")[-1]
                if proto in ("PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1", "PROTOCOL_SSLv23", "PROTOCOL_SSLv3"):
                    _emit(
                        node,
                        "sha-1",
                        f"Python legacy SSL/TLS protocol constant `{proto}`",
                        internet_facing=True,
                        confidence="high",
                    )
            continue

        if not isinstance(node, ast.Call):
            continue

        target = _resolve_dotted_name(node.func, module_aliases, symbol_aliases)
        if not target:
            continue

        # 1. hashlib.md5 / hashlib.sha1 / hashlib.new
        if target in ("hashlib.md5", "hashlib.sha1"):
            alg = "md5" if target.endswith(".md5") else "sha-1"
            ufs = _const_bool(_get_kw(node, "usedforsecurity"))
            git_obj = _git_object_type(node, git_scopes) if alg == "sha-1" else None
            if ufs is False:
                _emit(
                    node,
                    alg,
                    f"Python hashlib {alg.upper()} call (usedforsecurity=False; non-security checksum)",
                    confidence="non_security",
                )
            elif git_obj:
                _emit(
                    node,
                    alg,
                    f"Python hashlib SHA-1 call over a Git `{git_obj}` object header "
                    "(Git object ID format, not a security control; 0 score deduction)",
                    confidence="non_security",
                )
            else:
                _emit(node, alg, f"Python hashlib {alg.upper()} call", confidence="high")
            continue

        if target == "hashlib.new":
            name_node = node.args[0] if node.args else _get_kw(node, "name")
            alg_raw = (_const_str(name_node) or "").lower().replace("_", "-")
            if alg_raw in ("md5", "sha1", "sha-1", "md4", "ripemd160", "ripemd-160"):
                norm = {"sha1": "sha-1", "ripemd160": "ripemd-160"}.get(alg_raw, alg_raw)
                ufs = _const_bool(_get_kw(node, "usedforsecurity"))
                git_obj = _git_object_type(node, git_scopes) if norm == "sha-1" else None
                if ufs is False:
                    _emit(
                        node,
                        norm,
                        f"Python hashlib.new('{alg_raw}') call (usedforsecurity=False; non-security checksum)",
                        confidence="non_security",
                    )
                elif git_obj:
                    _emit(
                        node,
                        norm,
                        f"Python hashlib.new('{alg_raw}') call over a Git `{git_obj}` object header "
                        "(Git object ID format, not a security control; 0 score deduction)",
                        confidence="non_security",
                    )
                else:
                    _emit(node, norm, f"Python hashlib.new('{alg_raw}') call", confidence="high")
            continue

        # 2. cryptography hashes.MD5() / hashes.SHA1()
        if target.endswith(".hashes.MD5") or target == "hashes.MD5":
            _emit(node, "md5", "Python cryptography hashes.MD5() usage", confidence="high")
            continue
        if target.endswith(".hashes.SHA1") or target == "hashes.SHA1":
            _emit(node, "sha-1", "Python cryptography hashes.SHA1() usage", confidence="high")
            continue

        # 3. DES / 3DES / RC4 (PyCryptodome & cryptography)
        if target.endswith((".DES.new", ".DES3.new", ".TripleDES")) or target in ("DES.new", "DES3.new", "algorithms.TripleDES"):
            _emit(node, "3des", f"Python DES/3DES cipher usage (`{target}`)", confidence="high")
            continue
        if target.endswith((".ARC4.new", ".ARC4")) or target in ("ARC4.new", "algorithms.ARC4"):
            _emit(node, "rc4", f"Python RC4 stream cipher usage (`{target}`)", confidence="high")
            continue

        # 4. AES key-size extraction when literal 16-byte key passed to algorithms.AES / AES.new
        if target.endswith((".algorithms.AES", ".AES.new")) or target in ("algorithms.AES", "AES.new"):
            key_arg = node.args[0] if node.args else _get_kw(node, "key")
            if isinstance(key_arg, ast.Constant) and isinstance(key_arg.value, (bytes, bytearray)):
                if len(key_arg.value) == 16:
                    _emit(
                        node,
                        "aes-128",
                        "Python AES-128 cipher usage (16-byte key literal detected via AST)",
                        confidence="high",
                    )
            continue

        # 5. RSA key generation with exact key_size extraction
        if target.endswith((".rsa.generate_private_key", ".RSA.generate")) or target in ("rsa.generate_private_key", "RSA.generate"):
            key_size = _const_int(_get_kw(node, "key_size"))
            if key_size is None:
                if target.endswith("RSA.generate") and node.args:
                    key_size = _const_int(node.args[0])
                elif len(node.args) >= 2:
                    key_size = _const_int(node.args[1])
            if key_size is not None and key_size < 2048:
                _emit(
                    node,
                    "rsa",
                    f"Python RSA key generation (RSA-{key_size}; classically weak < 2048 bits)",
                    confidence="high",
                )
            elif key_size is not None:
                _emit(
                    node,
                    "rsa",
                    f"Python RSA key generation (RSA-{key_size})",
                    confidence="high",
                )
            else:
                _emit(node, "rsa", "Python RSA key generation", confidence="high")
            continue

        # 6. Elliptic-curve key generation with curve extraction
        if target.endswith(".ec.generate_private_key") or target == "ec.generate_private_key":
            curve_arg = node.args[0] if node.args else _get_kw(node, "curve")
            curve_name = ""
            if isinstance(curve_arg, ast.Call):
                resolved_curve = _resolve_dotted_name(curve_arg.func, module_aliases, symbol_aliases)
                if resolved_curve:
                    curve_name = resolved_curve.split(".")[-1]
            if curve_name.upper() == "SECP256K1":
                _emit(
                    node,
                    "secp256k1",
                    "Python elliptic-curve key generation (SECP256K1)",
                    confidence="high",
                )
            elif curve_name:
                _emit(
                    node,
                    "ecdsa",
                    f"Python elliptic-curve key generation ({curve_name})",
                    confidence="high",
                )
            else:
                _emit(node, "ecdsa", "Python elliptic-curve key generation", confidence="high")
            continue

        # 7. Ed25519 / X25519 / NIST FIPS 203 ML-KEM / FIPS 204 ML-DSA
        leaf = target.split(".")
        if len(leaf) >= 2 and leaf[-1] == "generate":
            cls_name = leaf[-2]
            if cls_name == "Ed25519PrivateKey":
                _emit(node, "ed25519", "Python Ed25519 key generation", confidence="high")
                continue
            if cls_name == "X25519PrivateKey":
                _emit(node, "x25519", "Python X25519 key generation", confidence="high")
                continue
            if cls_name in ("MLKEM512PrivateKey", "MLKEM768PrivateKey", "MLKEM1024PrivateKey"):
                level = cls_name[5: cls_name.index("PrivateKey")]
                _emit(
                    node,
                    f"ml-kem-{level}",
                    f"Python NIST FIPS 203 ML-KEM-{level} key generation",
                    confidence="high",
                )
                continue
            if cls_name in ("MLDSA44PrivateKey", "MLDSA65PrivateKey", "MLDSA87PrivateKey"):
                level = cls_name[5: cls_name.index("PrivateKey")]
                _emit(
                    node,
                    f"ml-dsa-{level}",
                    f"Python NIST FIPS 204 ML-DSA-{level} key generation",
                    confidence="high",
                )
                continue

        # 8. PyJWT jwt.encode(..., algorithm="RS256"|"ES256"|...)
        if target == "jwt.encode" or target.endswith(".jwt.encode"):
            alg_node = _get_kw(node, "algorithm")
            if alg_node is None and len(node.args) >= 3:
                alg_node = node.args[2]
            alg_val = (_const_str(alg_node) or "").upper()
            if alg_val in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"):
                _emit(node, "rsa", f"Python JWT signed with RSA ({alg_val})", confidence="high")
            elif alg_val in ("ES256", "ES384", "ES512", "ES256K"):
                prim = "secp256k1" if alg_val == "ES256K" else "ecdsa"
                _emit(node, prim, f"Python JWT signed with ECDSA ({alg_val})", confidence="high")
            elif alg_val == "EDDSA":
                _emit(node, "ed25519", "Python JWT signed with EdDSA", confidence="high")

    items.sort(key=lambda item: item.location)
    return items
