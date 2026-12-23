"""Find cryptography in Python source with Python's own parser.

Handles renamed imports, constants, defaults, one level of wrapper function, key sizes,
`usedforsecurity=False` and inline suppressions. The library tables are in `rules.python`.
"""

from __future__ import annotations

import ast
import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import islice

from .algnames import (
    WEAK_HASHES,
    constant_name,
    curve_primitive,
    parse_algorithm,
    parse_cipher_list,
    parse_jose,
    parse_tls_group,
)
from .inventory import (
    DiscoveryItem,
    SuppressedFinding,
    extract_ignore_reason,
    make_discovery,
)
from .rules.python import (
    CONSUMES_HASH,
    HASH_CALLS,
    MODULE_CALLS,
    NAMED_CALLS,
    PLAIN_CALLS,
)
from .ssh import ssh_kex_in_string

# No library call is this deep. Without a limit, `a.a.a...` makes every step read the rest of the chain.
_MAX_NAME_PARTS = 32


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
        if len(parts) > _MAX_NAME_PARTS:
            return None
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


def _git_object_scopes(module: _Module) -> dict[int, str]:
    """Which Git object each function builds the header of: id(function) -> object type.

    Real Git code usually assembles the header in a statement before the hash
    call, so the evidence is scoped to the enclosing function rather than to the
    call arguments alone. The literal must still be present: a function is never
    matched on its name.
    """
    scopes: dict[int, str] = {}
    for node in ast.walk(module.tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str | bytes):
            continue
        function = module.owner.get(id(node))
        obj = _match_git_prefix(_literal_strings(node)) if function is not None else None
        # A function around this one holds the literal too. The first literal decides.
        while obj and function is not None and id(function) not in scopes:
            scopes[id(function)] = obj
            function = module.owner.get(id(function))
    return scopes


def _git_object_type(module: _Module, call: ast.Call, scopes: dict[int, str]) -> str | None:
    """Return the Git object type when a hash call demonstrably computes an object ID."""
    args = list(call.args) + [kw.value for kw in call.keywords if kw.arg != "usedforsecurity"]
    direct = _match_git_prefix([t for a in args for t in _literal_strings(a)])
    if direct:
        return direct
    function = module.owner.get(id(call)) if scopes else None
    while function is not None and id(function) not in scopes:
        function = module.owner.get(id(function))
    return None if function is None else scopes[id(function)]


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


_FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
_LEGACY_TLS = frozenset({"PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1", "PROTOCOL_SSLv23", "PROTOCOL_SSLv3"})
_MAX_CALLERS = 200
_MAX_CHOICES = 8  # of `a or b or "sha256"`, counted from the end, where the default is
_MAX_STRINGS = 200  # one argument can stand for
_MAX_NEARBY = 100  # parts of a call that are looked through for a hash
# A file that names none of these uses no library in the tables, and needs no further work.
_RELEVANT_RE = re.compile(
    r"(?i)hashlib|hmac|crypt|nacl|\boqs\b|\bjw[ts]\b|\bjose\b|\bssl\b|\brsa\b|ecdsa|fernet|argon2|passlib|blake3|paramiko|-sha\d"
    r"|set_ecdh_curve|ml_?kem|ml_?dsa|slh_?dsa|kyber|dilithium|sphincs|falcon"
)
_SIGNERS = frozenset({"padding.PKCS1v15", "padding.PSS", "ec.ECDSA", "pkcs1_15.new", "pss.new", "DSS.new"})


@dataclass
class _Module:
    """What a file defines, for working out which algorithm an argument names."""

    tree: ast.Module
    module_aliases: dict[str, str] = field(default_factory=dict)
    symbol_aliases: dict[str, str] = field(default_factory=dict)
    # name -> [(line, value, enclosing function)]
    values: dict[str, list[tuple[int, ast.expr, _FunctionNode | None]]] = field(default_factory=dict)
    calls: dict[str, list[ast.Call]] = field(default_factory=dict)
    owner: dict[int, _FunctionNode] = field(default_factory=dict)  # id(node) -> function around it
    variables: set[str] = field(default_factory=set)
    packages: set[str] = field(default_factory=set)
    # What was worked out before. Without it, a file that uses one long constant a thousand
    # times has it read a thousand times.
    _strings: dict[tuple[int, int], list[tuple[str, ast.AST | None]]] = field(default_factory=dict)
    _passed: dict[tuple[int, str, int], list[tuple[str, ast.AST | None]]] = field(default_factory=dict)
    _parameters: dict[int, dict[str, tuple[int, ast.expr | None]]] = field(default_factory=dict)
    _in_function: dict[tuple[str, int], list[tuple[int, ast.expr]]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        stack: list[tuple[ast.AST, _FunctionNode | None]] = [(self.tree, None)]
        while stack:
            node, function = stack.pop()
            if function is not None:
                self.owner[id(node)] = function
            self._record(node, function)
            inside = node if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) else function
            stack.extend((child, inside) for child in ast.iter_child_nodes(node))
        for name, found in self.values.items():
            found.sort(key=lambda v: v[0])
            for line, value, owner in found:
                self._in_function.setdefault((name, id(owner)), []).append((line, value))

    def _record(self, node: ast.AST, function: _FunctionNode | None) -> None:
        if isinstance(node, ast.Import):
            self.packages.update(alias.name.split(".")[0] for alias in node.names)
            for alias in node.names:
                self.module_aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom):
            self.packages.add((node.module or "").split(".")[0])
            for alias in node.names:
                if alias.name != "*":
                    name = f"{node.module}.{alias.name}" if node.module else alias.name
                    self.symbol_aliases[alias.asname or alias.name] = name
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            self.variables.add(node.id)
        elif isinstance(node, ast.arg):
            self.variables.add(node.arg)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                self._assign(target, node.value, node.lineno, function)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            self._assign(node.target, node.value, node.lineno, function)
        elif isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
            if name:
                self.calls.setdefault(name, []).append(node)

    def _assign(self, target: ast.expr, value: ast.expr, line: int, function: _FunctionNode | None) -> None:
        name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", None)
        if name:
            self.values.setdefault(name, []).append((line, value, function))

    def name_of(self, node: ast.AST | None) -> str | None:
        return None if node is None else _resolve_dotted_name(node, self.module_aliases, self.symbol_aliases)

    def is_library(self, node: ast.AST) -> bool:
        """False when a name such as `jwt` is a variable in this file and not the library."""
        while isinstance(node, ast.Attribute):
            node = node.value
        name = getattr(node, "id", None)
        return name in self.module_aliases or name in self.symbol_aliases or name not in self.variables

    def strings(self, node: ast.AST | None, depth: int = 0) -> list[tuple[str, ast.AST | None]]:
        """Which strings an expression can be: [(string, node to report instead or None)]."""
        if node is None or depth > 4:
            return []
        key = (id(node), depth)
        if key not in self._strings:
            self._strings[key] = self._read_strings(node, depth)[:_MAX_STRINGS]
        return self._strings[key]

    def _read_strings(self, node: ast.AST, depth: int) -> list[tuple[str, ast.AST | None]]:
        if isinstance(node, ast.Constant):
            return [(node.value, None)] if isinstance(node.value, str) else []
        if isinstance(node, ast.JoinedStr | ast.BinOp):  # f"aes-{bits}-cbc", "aes-" + bits
            joined = "".join(_literal_strings(node))
            # What is left of f"sha{bits}" says nothing about which SHA it is.
            return [] if joined.lower().strip("-_") in ("", "sha", "sha3") else [(joined, None)]
        if isinstance(node, ast.IfExp):
            return self.strings(node.body, depth + 1) + self.strings(node.orelse, depth + 1)
        if isinstance(node, ast.BoolOp):
            return [
                found for value in node.values[-_MAX_CHOICES:] for found in self.strings(value, depth + 1)
            ]
        if isinstance(node, ast.Call):
            return self._default_of(node, depth)
        if isinstance(node, ast.Name | ast.Attribute):
            return self._named(node, depth)
        return []

    def _default_of(self, call: ast.Call, depth: int) -> list[tuple[str, ast.AST | None]]:
        """`os.environ.get("ALG", "sha256")`, `getattr(settings, "ALG", "md5")`, `ALG.lower()`."""
        name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")
        if name in ("lower", "upper", "strip", "casefold") and isinstance(call.func, ast.Attribute):
            return self.strings(call.func.value, depth + 1)
        if name in ("get", "getenv", "getattr", "pop", "setdefault", "getfixturevalue", "str"):
            default = (
                call.args[-1]
                if len(call.args) > 1 or name == "str" and call.args
                else _get_kw(call, "default")
            )
            return self.strings(default, depth + 1)
        return []

    def _named(self, node: ast.Name | ast.Attribute, depth: int) -> list[tuple[str, ast.AST | None]]:
        name = node.attr if isinstance(node, ast.Attribute) else node.id
        line = getattr(node, "lineno", 0)
        function = self.owner.get(id(node))
        while function is not None and isinstance(node, ast.Name):
            local = self._in_function.get((name, id(function)), [])
            before = bisect_left(local, line, key=lambda v: v[0])
            if before:
                last = local[max(0, before - 4) : before]
                return [found for _, value in last for found in self.strings(value, depth + 1)]
            if id(function) not in self._parameters:
                self._parameters[id(function)] = _parameters(function)
            if name in self._parameters[id(function)]:
                position, default = self._parameters[id(function)][name]
                passed = self._from_callers(function, position, name, depth)
                return passed + self.strings(default, depth + 1)
            function = self.owner.get(id(function))
        if isinstance(node, ast.Attribute):
            outside = [value for _, value, _ in self.values.get(name, [])[-4:]]
        else:
            outside = [value for _, value in self._in_function.get((name, id(None)), [])[-4:]]
        found = [found for value in outside for found in self.strings(value, depth + 1)]
        # A constant from another file still says what it is: `settings.HASH_SHA256`.
        return found or [(value, None) for value in constant_name(name)]

    def _from_callers(
        self, function: _FunctionNode, position: int, keyword: str, depth: int
    ) -> list[tuple[str, ast.AST | None]]:
        """What callers in this file pass for a parameter, reported where they pass it."""
        key = (id(function), keyword, depth)
        if key in self._passed:
            return self._passed[key]
        found: list[tuple[str, ast.AST | None]] = []
        for call in self.calls.get(function.name, [])[:_MAX_CALLERS]:
            if self.owner.get(id(call)) is function:
                continue
            argument = _get_kw(call, keyword)
            if argument is None and position < len(call.args):
                argument = call.args[position]
            found += [(value, at or argument) for value, at in self.strings(argument, depth + 1)]
        self._passed[key] = found
        return found


def _parameters(function: _FunctionNode) -> dict[str, tuple[int, ast.expr | None]]:
    """Where each parameter stands in a call (ignoring `self`), and its default."""
    positional = [*function.args.posonlyargs, *function.args.args]
    defaults = [None] * (len(positional) - len(function.args.defaults)) + list(function.args.defaults)
    skip = 1 if positional and positional[0].arg in ("self", "cls") else 0
    found = {a.arg: (index - skip, d) for index, (a, d) in enumerate(zip(positional, defaults))}
    for argument, default in zip(function.args.kwonlyargs, function.args.kw_defaults):
        found[argument.arg] = (len(positional) + 100, default)  # by keyword only
    return found


def _nearby(node: ast.AST) -> Iterator[ast.AST]:
    """The parts of a call, nearest first. `a.sign().sign()...` holds every call before it."""
    return islice(ast.walk(node), _MAX_NEARBY)


@dataclass(frozen=True)
class _Use:
    """One use of a primitive found in a call."""

    primitive: str
    detail: str
    at: ast.AST | None = None
    internet_facing: bool = False
    confidence: str = "high"


def _short(target: str) -> str:
    return ".".join(target.split(".")[-2:])


def _argument(call: ast.Call, position: int, keyword: str) -> ast.expr | None:
    named = _get_kw(call, keyword)
    if named is not None:
        return named
    return call.args[position] if position < len(call.args) else None


def _hash_of(module: _Module, node: ast.AST | None) -> str:
    """The hash an argument stands for: `hashlib.sha256`, `hashes.SHA256()`, `"sha256"`."""
    if node is None:
        return ""
    target = module.name_of(node.func if isinstance(node, ast.Call) else node) or ""
    leaf = target.split(".")[-2] if target.endswith(".new") else target.split(".")[-1]
    names = [leaf] if leaf else []
    names += [value for value, _ in module.strings(node)]
    for name in names:
        for primitive in parse_algorithm(name):
            if primitive.startswith(("md", "sha", "ripemd", "blake", "sm3")):
                return primitive
    return ""


def _hmac_use(module: _Module, call: ast.Call, target: str) -> Iterator[_Use]:
    digest = _hash_of(
        module, _argument(call, 2, "digestmod") or _get_kw(call, "digest") or _get_kw(call, "algorithm")
    )
    if not digest and target.endswith("hmac.HMAC"):  # cryptography: HMAC(key, hashes.SHA256())
        digest = _hash_of(module, _argument(call, 1, "algorithm"))
    primitive = {"sha-1": "hmac-sha-1", "md5": "hmac-md5"}.get(digest, "hmac")
    yield _Use(primitive, f"Python `{_short(target)}`" + (f" with {digest.upper()}" if digest else ""))


def _hash_use(
    module: _Module,
    call: ast.Call,
    name: str,
    primitive: str,
    scopes: dict[int, str],
    at: ast.AST | None = None,
) -> _Use:
    """A hash, scored as harmless where the code shows it is not a security control."""
    if _const_bool(_get_kw(call, "usedforsecurity")) is False:
        return _Use(
            primitive,
            f"Python {name} call (usedforsecurity=False; non-security checksum)",
            at,
            confidence="non_security",
        )
    git_object = _git_object_type(module, call, scopes) if primitive == "sha-1" else None
    if git_object:
        return _Use(
            primitive,
            f"Python {name} call over a Git `{git_object}` object header "
            "(Git object ID format, not a security control; 0 score deduction)",
            at,
            confidence="non_security",
        )
    return _Use(primitive, f"Python {name} call", at)


def _aes_use(module: _Module, call: ast.Call, target: str) -> Iterator[_Use]:
    key = _argument(call, 0, "key")
    if isinstance(key, ast.Name):
        known = module.values.get(key.id, [])
        key = known[-1][1] if len(known) == 1 else key
    size = 0
    if isinstance(key, ast.Constant) and isinstance(key.value, bytes):
        size = len(key.value) * 8
    elif isinstance(key, ast.Call):  # os.urandom(32), AESGCM.generate_key(bit_length=256)
        name = module.name_of(key.func) or ""
        if name.endswith(("urandom", "token_bytes", "get_random_bytes")) and key.args:
            size = (_const_int(key.args[0]) or 0) * 8
        elif name.endswith("generate_key"):
            size = _const_int(_argument(key, 0, "bit_length")) or 0
    if target.endswith("generate_key"):
        size = _const_int(_argument(call, 0, "bit_length")) or 0
    if size in (128, 192, 256):
        yield _Use(
            f"aes-{size}", f"Python AES-{size} cipher usage (`{_short(target)}`, {size // 8}-byte key)"
        )
    else:
        yield _Use("aes", f"Python AES cipher usage (`{_short(target)}`)")


def _rsa_use(size: int | None, target: str) -> _Use:
    if size is None:
        return _Use("rsa", f"Python RSA key generation (`{_short(target)}`)")
    weak = "; classically weak < 2048 bits" if size < 2048 else ""
    return _Use("rsa", f"Python RSA key generation (RSA-{size}{weak})")


def _curve_use(module: _Module, node: ast.AST | None, target: str) -> _Use:
    named = module.name_of(node.func if isinstance(node, ast.Call) else node)
    curve = (named or "").split(".")[-1]
    values = [value for value, _ in module.strings(node)]
    if values:
        curve = values[0]
    known = curve_primitive(curve) or ("ed25519" if "ed25519" in curve.lower() else None)
    return _Use(
        known or "ecdsa",
        "Python elliptic-curve key generation" + (f" ({curve})" if known else f" (`{_short(target)}`)"),
    )


def _jwt_use(module: _Module, call: ast.Call, target: str) -> Iterator[_Use]:
    if target.endswith("decode"):
        names = _get_kw(call, "algorithms")
        nodes: list[ast.AST | None] = list(names.elts) if isinstance(names, ast.List | ast.Tuple) else [names]
    else:
        nodes = [_argument(call, 2, "algorithm")]
        header = call.args[0] if call.args else None
        if isinstance(header, ast.Dict):  # Authlib: jwt.encode({"alg": "RS256"}, payload, key)
            nodes += [v for k, v in zip(header.keys, header.values) if _const_str(k) == "alg"]
    found = False
    for node in nodes:
        for value, at in module.strings(node):
            for primitive in parse_jose(value):
                found = True
                yield _Use(primitive, f"Python JWT with {value}", at)
    if not found and target.endswith("jwt.encode") and nodes == [None]:
        yield _Use("hmac", "Python JWT with HS256, the default")


def _pyopenssl_uses(module: _Module, call: ast.Call) -> Iterator[_Use]:
    """`key.generate_key(crypto.TYPE_RSA, 2048)` and `cert.sign(key, "sha256")`."""
    if call_name(call) == "generate_key":
        kind = (module.name_of(_argument(call, 0, "type")) or "").rsplit(".", 1)[-1]
        if kind == "TYPE_RSA":
            yield _rsa_use(_const_int(_argument(call, 1, "bits")), "OpenSSL.crypto")
        elif kind == "TYPE_DSA":
            yield _Use("dsa", "Python DSA key generation (`OpenSSL.crypto`)")
        return
    for value, at in module.strings(_argument(call, 1, "digest")):
        for primitive in parse_algorithm(value):
            yield _Use(primitive, f"certificate signature hash `{value}`", at)


def _looked_at(node: ast.AST) -> list[ast.AST]:
    """The parts of a comparison or a test, which ask about an algorithm and do not use it."""
    if isinstance(node, ast.Compare):
        return [node.left, *node.comparators]
    if isinstance(node, ast.If | ast.IfExp | ast.While | ast.Assert):
        test = node.test
        while isinstance(test, ast.UnaryOp):
            test = test.operand
        return [*test.values] if isinstance(test, ast.BoolOp) else [test]
    if isinstance(node, ast.MatchValue):
        return [node.value]
    if isinstance(node, ast.Dict):  # a key looks something up, unless it switches the algorithm on
        on = [isinstance(value, ast.Constant) and value.value is True for value in node.values]
        return [key for key, chosen in zip(node.keys, on) if key is not None and not chosen]
    return []


def _uses(module: _Module, call: ast.Call, scopes: dict[int, str]) -> Iterator[_Use]:
    """Everything one call says about cryptography."""
    target = module.name_of(call.func)
    if (
        isinstance(call.func, ast.Call) and getattr(call.func.func, "id", "") == "getattr"
    ):  # getattr(hashlib, "md5")()
        chosen = call.func.args[1:2]
        if module.name_of(call.func.args[0] if call.func.args else None) == "hashlib" and chosen:
            for value, at in module.strings(chosen[0]):
                for primitive in parse_algorithm(value):
                    yield _hash_use(module, call, f"hashlib.{value}", primitive, scopes, at)
        return
    if call_name(call) in ("generate_key", "sign") and "OpenSSL" in module.packages:
        yield from _pyopenssl_uses(module, call)
    if not target or not (
        module.is_library(call.func) or call_name(call) in ("set_ecdh_curve", "set_ciphers")
    ):
        return
    short = _short(target)

    if target in ("hashlib.md5", "hashlib.sha1"):
        yield _hash_use(
            module,
            call,
            "hashlib " + ("MD5" if short.endswith("md5") else "SHA-1"),
            "md5" if short.endswith("md5") else "sha-1",
            scopes,
        )
    elif target == "hashlib.new":
        for value, at in module.strings(_argument(call, 0, "name")):
            for primitive in parse_algorithm(value):
                yield _hash_use(module, call, f"hashlib.new('{value}')", primitive, scopes, at)
    elif short in ("hashes.MD5", "hashes.SHA1"):
        yield _Use("md5" if short.endswith("MD5") else "sha-1", f"Python cryptography {short}() usage")
    elif short in HASH_CALLS and (short[:7] != "hashlib" or target.startswith("hashlib")):
        yield _hash_use(module, call, f"`{short}`", HASH_CALLS[short], scopes)
    elif short in ("hmac.new", "hmac.digest", "hmac.HMAC", "HMAC.new"):
        yield from _hmac_use(module, call, target)
    elif short in (
        "algorithms.AES",
        "AES.new",
        "aead.AESGCM",
        "aead.AESCCM",
        "aead.AESGCMSIV",
        "aead.AESOCB3",
        "aead.AESSIV",
        "AESGCM.generate_key",
        "AESCCM.generate_key",
        "AESGCMSIV.generate_key",
    ):
        yield from _aes_use(module, call, target)
    elif short in ("DES3.new", "algorithms.TripleDES"):
        yield _Use("3des", f"Python DES/3DES cipher usage (`{target}`)")
    elif short in ("ARC4.new", "algorithms.ARC4"):
        yield _Use("rc4", f"Python RC4 stream cipher usage (`{target}`)")
    elif short == "rsa.generate_private_key":
        yield _rsa_use(_const_int(_argument(call, 1, "key_size")), target)
    elif short in ("RSA.generate", "rsa.newkeys", "RSA.gen_key"):
        yield _rsa_use(_const_int(_argument(call, 0, "bits")), target)
    elif short == "ec.generate_private_key":
        yield _curve_use(module, _argument(call, 0, "curve"), target)
    elif short == "ECC.generate":
        yield _curve_use(module, _get_kw(call, "curve"), target)
    elif short == "SigningKey.generate" and target.startswith("ecdsa"):
        yield _curve_use(module, _argument(call, 0, "curve"), target)
    elif short == "rsa.sign":
        yield _Use("rsa", "Python RSA signature (`rsa.sign`)")
        for value, at in module.strings(_argument(call, 2, "hash_method")):
            yield from (
                _Use(p, f"signature hash `{value}`", at) for p in parse_algorithm(value) if p in WEAK_HASHES
            )
    elif short in ("jwt.encode", "jwt.decode", "jws.sign"):
        yield from _jwt_use(module, call, target)
    elif (
        short == "security.generate_password_hash"
    ):  # Werkzeug: `pbkdf2:sha256:600000`, or scrypt when not named
        named = module.strings(_argument(call, 1, "method")) or [("scrypt", None)]
        for value, at in named:
            yield from (_Use(p, f"password hash `{value}`", at) for p in parse_algorithm(value.split(":")[0]))
    elif short in NAMED_CALLS:
        position, keyword = NAMED_CALLS[short]
        for value, at in module.strings(_argument(call, position, keyword)):
            yield from (_Use(p, f"Python `{short}` (`{value}`)", at) for p in parse_algorithm(value))
    elif call_name(call) == "set_ciphers":
        for value, at in module.strings(_argument(call, 0, "cipherlist")):
            yield from (
                _Use(p, f"TLS cipher suite: {why}", at, internet_facing=True)
                for p, why in parse_cipher_list(value)
            )
    elif target.endswith(".set_ecdh_curve") or call_name(call) == "set_ecdh_curve":
        for value, at in module.strings(_argument(call, 0, "name")):
            group = parse_tls_group(value)
            if group:
                yield _Use(group, f"TLS group `{value}`", at, internet_facing=True)
    elif short == "context.CryptContext":
        schemes = _get_kw(call, "schemes")
        for element in schemes.elts if isinstance(schemes, ast.List | ast.Tuple) else []:
            value = (_const_str(element) or "").split("_")[0]
            yield from (_Use(p, f"passlib scheme `{_const_str(element)}`") for p in parse_algorithm(value))
    else:
        for prefix, names, primitive in MODULE_CALLS:
            if target.startswith(prefix) and short in names:
                yield _Use(primitive, f"Python `{short}`")
                return
        if short in PLAIN_CALLS:
            yield from (_Use(p, f"Python `{short}`") for p in PLAIN_CALLS[short])
            return
        yield from _post_quantum_use(target)


def call_name(call: ast.Call) -> str:
    return call.func.attr if isinstance(call.func, ast.Attribute) else ""


def _post_quantum_use(target: str) -> Iterator[_Use]:
    """`MLKEM768PrivateKey.generate()`, `ML_KEM_768.keygen()`, `mlkem768.generate_keypair()`."""
    parts = target.split(".")
    if len(parts) < 2 or parts[-1] not in (
        "generate", "keygen", "generate_keypair", "encaps", "decaps", "sign", "verify", "encrypt", "decrypt", "from_seed_bytes",
        "from_public_bytes",
    ):  # fmt: skip
        return
    owner = parts[-2].removesuffix("PrivateKey").removesuffix("PublicKey")
    if parts[-1] == "generate" and owner in ("Ed25519", "X25519"):
        yield _Use(owner.lower(), f"Python {owner} key generation")
        return
    for primitive in parse_algorithm(owner):
        if primitive.startswith(
            ("ml-", "slh-", "kyber", "dilithium", "sphincs", "fn-dsa", "hqc", "classic-", "frodo", "x-wing")
        ):
            yield _Use(primitive, f"Python `{'.'.join(parts[-2:])}`")


_REFERENCES: dict[str, str] = {
    **{name: primitive for name, primitive in HASH_CALLS.items() if name.startswith("hashes.")},
    "hashes.MD5": "md5", "hashes.SHA1": "sha-1", "algorithms.AES": "aes", "algorithms.TripleDES": "3des",
    "algorithms.ARC4": "rc4", "algorithms.Blowfish": "blowfish", "algorithms.ChaCha20": "chacha20-poly1305",
    "algorithms.CAST5": "cast5",
}  # fmt: skip


_MAX_REPAIRS = 20
_MAX_REPAIR_CHARS = 4_000_000


def _parse(text: str) -> ast.Module | None:
    """Parse a file, leaving out single lines that this version of Python cannot read.

    pqaudit often runs on an older Python than the code it reads. One `except A, B:` from
    Python 3.14 should not hide everything else in the file.
    """
    lines: list[str] = []
    repaired: set[int] = set()
    while True:
        try:
            return ast.parse("\n".join(lines) if lines else text)
        except SyntaxError as error:
            lines = lines or text.split("\n")
            number = (error.lineno or 0) - 1
            full = len(repaired) >= _MAX_REPAIRS or len(repaired) * len(text) > _MAX_REPAIR_CHARS
            if full or number in repaired or not 0 <= number < len(lines):
                return None
            repaired.add(number)
            line = lines[number]
            code = line.strip()
            stands_in = (
                "except Exception:"
                if code.startswith("except")
                else "if True:" if code.endswith(":") else "pass"
            )
            lines[number] = line[: len(line) - len(line.lstrip())] + stands_in
        except (ValueError, RecursionError, MemoryError):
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
    tree = _parse(text)
    if tree is None:
        return None
    if not _RELEVANT_RE.search(text):
        return []

    lines = text.splitlines()
    module = _Module(tree)
    items: list[DiscoveryItem] = []
    seen: set[tuple[int, str]] = set()
    scopes = _git_object_scopes(module)
    consumed: set[int] = set()  # hashes that are a parameter of something already reported
    called: set[int] = set()  # names that are the function of a call, not a value
    compared: set[int] = set()  # names that are only looked at: `if name == "curve25519-sha256"`

    def emit(node: ast.AST, use: _Use) -> None:
        node = use.at or node
        lineno = getattr(node, "lineno", 1)
        if (lineno, use.primitive) in seen:
            return
        seen.add((lineno, use.primitive))
        place = f"{location}:{lineno}"
        reason = _suppression_for_node(node, lines)
        if reason is None:
            items.append(
                make_discovery(
                    source="code",
                    location=place,
                    primitive=use.primitive,
                    detail=use.detail,
                    internet_facing=use.internet_facing,
                    confidence=use.confidence,
                )
            )
        elif suppressed_out is not None:
            suppressed_out.append(
                SuppressedFinding(location=place, primitive=use.primitive, reason=reason, detail=use.detail)
            )

    for node in ast.walk(tree):
        compared.update(id(child) for child in _looked_at(node))
        if id(node) in compared and not isinstance(node, ast.Call):
            continue
        if isinstance(node, ast.Call):
            called.add(id(node.func))
            short = _short(module.name_of(node.func) or "")
            if short in CONSUMES_HASH:
                consumed.update(id(child) for child in _nearby(node) if child is not node)
            elif (
                short == "ec.ECDSA"
                or call_name(node) in ("sign", "verify")
                and any(
                    _short(module.name_of(child.func) or "") in _SIGNERS
                    for child in _nearby(node)
                    if isinstance(child, ast.Call)
                )
            ):
                # The hash is part of the signature, and worth its own line only if it is weak.
                consumed.update(
                    id(child)
                    for child in _nearby(node)
                    if isinstance(child, ast.Call)
                    and HASH_CALLS.get(_short(module.name_of(child.func) or ""), "md5") not in WEAK_HASHES
                )
            if id(node) in consumed and (short in HASH_CALLS or short in ("hashes.MD5", "hashes.SHA1")):
                continue
            for use in _uses(module, node, scopes):
                emit(node, use)
        elif (
            isinstance(node, ast.Attribute | ast.Name) and id(node) not in called and id(node) not in consumed
        ):
            target = module.name_of(node) or ""
            if target.startswith("ssl.") and target.split(".")[-1] in _LEGACY_TLS:
                name = target.split(".")[-1]
                emit(
                    node,
                    _Use("sha-1", f"Python legacy SSL/TLS protocol constant `{name}`", internet_facing=True),
                )
            elif target in ("ssl.TLSVersion.TLSv1", "ssl.TLSVersion.TLSv1_1", "ssl.TLSVersion.SSLv3"):
                name = target.split(".")[-1]
                emit(node, _Use("sha-1", f"Python legacy TLS version `{name}`", internet_facing=True))
            elif target.startswith("hashlib.") and isinstance(getattr(node, "ctx", None), ast.Load):
                # The function itself is handed on: `digests = {"fast": hashlib.md5}`.
                primitive = HASH_CALLS.get(target) or {"hashlib.md5": "md5", "hashlib.sha1": "sha-1"}.get(
                    target
                )
                if primitive:
                    emit(node, _Use(primitive, f"Python `{target}`"))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for name, primitive in ssh_kex_in_string(node.value):
                emit(node, _Use(primitive, f"Python `{name}` (SSH key exchange)"))
        elif isinstance(node, ast.Dict | ast.Assign):
            # A table of algorithms to choose from: `{"class": algorithms.AES}`, `HASH = hashes.SHA256`.
            for value in node.values if isinstance(node, ast.Dict) else [node.value]:
                short = _short(module.name_of(value) or "") if isinstance(value, ast.Attribute) else ""
                primitive = _REFERENCES.get(short)
                if primitive and module.is_library(value):
                    emit(value, _Use(primitive, f"Python `{short}`"))

    items.sort(key=lambda item: int(item.location.rsplit(":", 1)[1]))
    return items
