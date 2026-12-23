"""Guided post-quantum remediation patch generator for TLS and SSH configs.

Produces ready-to-apply, dry-run unified diffs (by default) hardening Nginx,
Caddy, Apache (mod_ssl), HAProxy, OpenSSH (sshd_config), PostgreSQL
(postgresql.conf), Envoy and AWS or Google load balancer policies in Terraform
and CloudFormation toward TLS 1.3, hybrid ML-KEM key exchange, AES-256-GCM /
ChaCha20-Poly1305, and classical deprecation removal.

A patch adds and removes as little as it can: the key exchanges a file already
allows stay, behind the hybrid one, so clients that connect today still connect.
`pqaudit.safeapply` writes these patches and asks the server whether it accepts them.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
import difflib
from pathlib import Path
import re
import stat
from typing import Any

from .algnames import parse_cipher_list, read_group_list
from .classify import Exposure, classify
from .iacfix import ManualStep, manual_steps, patch_cloud_tls, patch_envoy, sniff_iac


_MODERN_TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)
HYBRID_GROUP = "X25519MLKEM768"
_HYBRID_TLS_GROUPS = f"{HYBRID_GROUP}:X25519:prime256v1:secp384r1"
_SSH_MLKEM_KEX = "mlkem768x25519-sha256"
# The name with the vendor suffix works from OpenSSH 8.5 on. The one without it only
# exists from 9.9, and an older sshd refuses to start when it meets a name it does not know.
_SSH_SNTRUP_KEX = "sntrup761x25519-sha512@openssh.com"
_SSH_PLAIN_KEX = "curve25519-sha256"  # pqaudit: ignore reason="written to a config when nothing else is left"
_SSH_MODERN_CIPHERS = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr"
_SSH_MODERN_MACS = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
_SSH_MODERN_HOSTKEYS = "ssh-ed25519,rsa-sha2-512,rsa-sha2-256"


@dataclass(frozen=True)
class Recipe:
    """The key exchange names a patch may write.

    A server refuses its whole configuration when it holds one name it does not know, so
    the hybrid names are the part of a patch that depends on how new the software is.
    """

    label: str
    tls_hybrid: bool = True
    ssh_kex: tuple[str, ...] = (_SSH_MLKEM_KEX, _SSH_SNTRUP_KEX)


FULL_RECIPE = Recipe("hybrid ML-KEM")
_CLASSICAL_RECIPE = Recipe("no hybrid key exchange", tls_hybrid=False, ssh_kex=())
_SSH_LADDER = (
    FULL_RECIPE,
    Recipe("hybrid sntrup761, for OpenSSH 8.5 to 9.8", ssh_kex=(_SSH_SNTRUP_KEX,)),
    _CLASSICAL_RECIPE,
)


def recipes_for(config_type: str) -> tuple[Recipe, ...]:
    """The recipes to try on one kind of server, best first."""
    return _SSH_LADDER if config_type == "openssh" else (FULL_RECIPE, _CLASSICAL_RECIPE)


# What the software must be before it accepts the hybrid names.
_HYBRID_NEEDS = {
    "nginx": "nginx built with OpenSSL 3.5 or newer",
    "apache": "Apache 2.4 with OpenSSL 3.5 or newer",
    "haproxy": "HAProxy built with OpenSSL 3.5 or newer",
    "caddy": "Caddy 2.10 or newer, which offers X25519MLKEM768 by default",
    "openssh": "OpenSSH 9.9 or newer",
    "postgresql": "PostgreSQL 18 or newer with OpenSSL 3.5 or newer",
    "envoy": "an Envoy build that knows X25519MLKEM768 (on by default from Envoy 1.40)",
}


@dataclass(frozen=True)
class RemediationPatch:
    """One proposed configuration hardening patch."""

    path: str
    config_type: str
    changes: tuple[str, ...]
    original_text: str
    patched_text: str
    unified_diff: str
    needs: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "config_type": self.config_type,
            "changes": list(self.changes),
            "needs": self.needs,
            "unified_diff": self.unified_diff,
        }


# Suffixes a server config plausibly has. Content sniffing is confined to these
# (and to extensionless files such as `sshd_config`), because source code,
# documentation and test fixtures routinely contain the very directives the
# sniffers look for. Without this gate, `remediate --apply` appended an OpenSSH
# KexAlgorithms line to the end of a Python module and broke it.
_CONFIG_SUFFIXES = frozenset(
    {"", ".conf", ".cnf", ".cfg", ".config", ".ini", ".caddy", ".template", ".tmpl"}
)


# Backups and patch leftovers are never remediation targets. `sshd_config.bak`
# matches the name check for `sshd_config`, so without this it was patched like
# any other config and backed up again as `.bak.bak`, leaving the file a user
# would restore from holding patched content rather than their original.
_GENERATED_SUFFIXES = frozenset({".bak", ".orig", ".rej", ".swp"})


# A server's name in a file name says nothing when the file is code, a document or data.
_NEVER_A_CONFIG = frozenset(
    ".py .pyi .md .rst .html .js .ts .jsx .tsx .go .rb .java .kt .php .cs .c .h .cpp .rs .swift "
    ".sh .ps1 .json .xml .csv .lock .diff .patch .log .svg .png .adoc .1 .5 .8 .golden .caddyfiletest".split()
)


def _may_sniff_content(name: str) -> bool:
    """True when a file's name allows guessing its config format from its text."""
    return Path(name).suffix.lower() in _CONFIG_SUFFIXES


def detect_config_type(path: str | Path, text: str) -> str | None:
    """Identify which supported infrastructure config format a file uses.

    An unambiguous filename (``sshd_config``, ``nginx.conf``) is trusted on its
    own. Anything else must both look like a config file by name and contain the
    directives, so a `.py`, `.md` or `.json` file that merely mentions
    ``Ciphers`` is never rewritten.
    """
    name = Path(path).name.lower()
    if Path(name).suffix in _GENERATED_SUFFIXES:
        return None
    iac = sniff_iac(name, text)
    if iac or Path(name).suffix in _NEVER_A_CONFIG:
        return iac
    if "sshd_config" in name or "ssh_config" in name:
        return "openssh"
    if "nginx" in name:
        return "nginx"
    if "caddyfile" in name or name.endswith(".caddy"):
        return "caddy"
    if "haproxy" in name:
        return "haproxy"
    if "postgresql.conf" in name:
        return "postgresql"
    if any(tok in name for tok in ("apache", "httpd", "ssl.conf")):
        return "apache"

    if not _may_sniff_content(name):
        return None
    if re.search(r"(?im)(?:^|[;{}])[^\S\n]*ssl_protocols\s", text):
        return "nginx"
    if re.search(r"(?im)^[^\S\n]*ssl-default-bind-", text):
        return "haproxy"
    if re.search(r"(?im)^[^\S\n]*ssl_min_protocol_version\s*=", text):
        return "postgresql"
    if re.search(r"(?im)^[^\S\n]*(?:SSLProtocol|SSLCipherSuite)\s+", text):
        return "apache"
    if re.search(r"(?im)^[^\S\n]*(?:KexAlgorithms|Ciphers|MACs)\s+", text):
        return "openssh"
    return None


Patcher = Callable[[str, Recipe], tuple[str, list[str]]]


def _has_weak_cipher(expr: str) -> bool:
    """True for what the scanner reports: a broken cipher, a SHA-1 or MD5 MAC, or only AES-128."""
    found = {primitive for primitive, _ in parse_cipher_list(expr)}
    if "aes-128" in found and "aes-256" not in found:
        return True
    return any(
        name in ("hmac-sha-1", "hmac-md5") or classify(name).exposure is Exposure.CLASSICALLY_BROKEN
        for name in found
    )


def _hybrid_names(text: str) -> int:
    """Count the post-quantum key exchanges a config names."""
    return len(re.findall(r"(?i)mlkem|sntrup761", text))


def _with_hybrid(value: str) -> str:
    """Put the hybrid group in front of the groups an OpenSSL group list already allows."""
    cleaned = value.strip().strip("'\"")
    kept = [name for name in cleaned.split(":") if name]
    if not kept or any(name.lstrip("*?").upper() in ("AUTO", "DEFAULT") for name in kept):
        return _HYBRID_TLS_GROUPS
    return ":".join([HYBRID_GROUP, *kept])


def _lacks_hybrid(value: str) -> bool:
    return not any(classify(p).exposure is Exposure.ACCEPTABLE for p, _ in read_group_list(value))


_OLD_TLS = frozenset({"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"})

# nginx text, one piece at a time: a quoted string, a comment, a bracket or semicolon, a word, or space.
_NGINX_PIECE = re.compile(
    r'"(?:\\.|[^"\\])*"' r"|'(?:\\.|[^'\\])*'" r"|\#[^\n]*|[;{}]"
    r"|(?:\$\{[^{};\s]*\}|[^\s;{}])(?:\$\{[^{};\s]*\}|[^\s;{}])*|\s+",
    re.DOTALL,
)


@dataclass
class _Statement:
    """One `directive value;` of an nginx file: where it starts and ends, and the block it is in."""

    name: str
    start: int
    value_start: int
    end: int
    block: int


def _nginx_statements(text: str) -> tuple[list[_Statement], list[int]]:
    """List every directive with a value, and for every block the one around it.

    nginx ignores line breaks, so this does too. Block 0 is the file itself.
    """
    found: list[_Statement] = []
    around: list[int] = [0]
    block = 0
    name, start, value_start = "", -1, -1
    for piece in _NGINX_PIECE.finditer(text):
        token = piece.group()
        if token[0].isspace() or token[0] == "#":
            continue
        if token == ";":
            if name and value_start >= 0:
                found.append(_Statement(name.lower(), start, value_start, piece.start(), block))
            name, start, value_start = "", -1, -1
        elif token == "{":
            around.append(block)
            block = len(around) - 1
            name, start, value_start = "", -1, -1
        elif token == "}":
            block = around[block]
            name, start, value_start = "", -1, -1
        elif not name:
            name, start = token, piece.start()
        elif value_start < 0:
            value_start = piece.start()
    return found, around


def _blocks_without_groups(statements: list[_Statement], around: list[int]) -> set[int]:
    """The outermost blocks that set ssl_protocols and take no ssl_ecdh_curve from around them."""
    has_groups = {s.block for s in statements if s.name == "ssl_ecdh_curve"}
    has_protocols = {s.block for s in statements if s.name == "ssl_protocols"}
    covered: list[bool] = []
    missing: set[int] = set()
    for block, outer in enumerate(around):  # A block is always listed after the one around it.
        known = block in has_groups or (block > 0 and covered[outer])
        if not known and block in has_protocols:
            missing.add(block)
            known = True
        covered.append(known)
    return missing


def _after_statement(text: str, statement: _Statement, line: str) -> tuple[int, str]:
    """Where a new directive goes: its own line when the one before has one, else beside it."""
    line_start = text.rfind("\n", 0, statement.start) + 1
    line_end = text.find("\n", statement.end)
    line_end = len(text) if line_end < 0 else line_end
    indent = text[line_start : statement.start]
    tail = text[statement.end + 1 : line_end].strip()
    if not indent.strip() and (not tail or tail.startswith("#")):
        return line_end, f"\n{indent}{line}"
    return statement.end + 1, f" {line}"


def _patch_nginx(text: str, recipe: Recipe) -> tuple[str, list[str]]:
    changes: list[str] = []
    edits: list[tuple[int, int, str]] = []
    statements, around = _nginx_statements(text)
    missing = _blocks_without_groups(statements, around) if recipe.tls_hybrid else set()

    for item in statements:
        value = text[item.value_start : item.end]
        if item.name == "ssl_protocols":
            enabled = {word.lower() for word in value.split()}
            if enabled & _OLD_TLS or "tlsv1.3" not in enabled:
                edits.append((item.value_start, item.end, "TLSv1.3 TLSv1.2"))
                changes.append("Enforce TLSv1.3 / TLSv1.2 in ssl_protocols (disable legacy SSL/TLS 1.0/1.1)")
            if item.block in missing:
                missing.discard(item.block)
                place, line = _after_statement(text, item, f"ssl_ecdh_curve {_HYBRID_TLS_GROUPS};")
                edits.append((place, place, line))
                changes.append(f"Add hybrid post-quantum ssl_ecdh_curve ({_HYBRID_TLS_GROUPS})")
        elif item.name == "ssl_ecdh_curve" and recipe.tls_hybrid and _lacks_hybrid(value):
            groups = _with_hybrid(value)
            edits.append((item.value_start, item.end, groups))
            changes.append(f"Enable hybrid ML-KEM in ssl_ecdh_curve ({groups})")
        elif item.name == "ssl_ciphers" and _has_weak_cipher(value):
            edits.append((item.value_start, item.end, f"'{_MODERN_TLS12_CIPHERS}'"))
            changes.append("Replace weak/legacy ssl_ciphers with AES-256-GCM / ChaCha20-Poly1305")

    out: list[str] = []
    done = 0
    for begin, finish, new in sorted(edits, key=lambda edit: edit[:2]):
        out += [text[done:begin], new]
        done = finish
    return "".join(out) + text[done:], changes


def _split_line(line: str) -> tuple[str, str]:
    """Split a line into its text and its line break."""
    body = line.rstrip("\r\n")
    return body, line[len(body) :] or "\n"


def _apache_enabled(value: str) -> set[str]:
    """The protocols an SSLProtocol line leaves on. `all` means every one from TLS 1.0 up."""
    enabled: set[str] = set()
    for word in value.lower().split():
        names = {"tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"} if word.lstrip("+-") == "all" else {word.lstrip("+-")}
        if word.startswith("-"):
            enabled -= names
        else:
            enabled |= names
    return enabled


def _patch_apache(text: str, recipe: Recipe) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []

    # Groups set outside every <VirtualHost> hold for all of them.
    section, sections = 0, 0
    grouped: set[int] = set()
    where: list[int] = []
    for line in lines:
        if re.match(r"(?i)\s*<VirtualHost\b", line):
            sections += 1
            section = sections
        where.append(section)
        if re.match(r"(?i)\s*</VirtualHost\b", line):
            section = 0
        if re.match(r"(?i)\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s", line):
            grouped.add(where[-1])

    for line, section in zip(lines, where):
        body, end = _split_line(line)
        m_proto = re.match(r"^(\s*)SSLProtocol\s+([^#]+?)(\s*#.*|\s*)$", body, re.IGNORECASE)
        if m_proto:
            indent, val, rest = m_proto.groups()
            enabled = _apache_enabled(val)
            if enabled & _OLD_TLS or "tlsv1.3" not in enabled:
                out.append(f"{indent}SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1{rest}{end}")
                changes.append("Restrict Apache SSLProtocol to TLSv1.2+ (disable SSLv3, TLSv1, TLSv1.1)")
            else:
                out.append(line if line.endswith("\n") else line + "\n")
            if recipe.tls_hybrid and not grouped & {0, section}:
                grouped.add(section)
                out.append(f"{indent}SSLOpenSSLConfCmd Groups {_HYBRID_TLS_GROUPS}{end}")
                changes.append(f"Add hybrid post-quantum SSLOpenSSLConfCmd Groups ({_HYBRID_TLS_GROUPS})")
            continue

        m_grp = re.match(r"^(\s*)SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+([^\s#]+)(.*)$", body, re.IGNORECASE)
        if m_grp and recipe.tls_hybrid and _lacks_hybrid(m_grp.group(2)):
            indent, val, rest = m_grp.groups()
            groups = _with_hybrid(val)
            out.append(f"{indent}SSLOpenSSLConfCmd Groups {groups}{rest}{end}")
            changes.append(f"Enable hybrid ML-KEM in SSLOpenSSLConfCmd Groups ({groups})")
            continue

        m_ciph = re.match(r"^(\s*)SSLCipherSuite\s+([^#]+?)(\s*#.*|\s*)$", body, re.IGNORECASE)
        # `SSLCipherSuite TLSv1.3 ...` sets the TLS 1.3 suites, which have names of their own.
        if m_ciph and not m_ciph.group(2).lower().startswith("tlsv1.3") and _has_weak_cipher(m_ciph.group(2)):
            indent, _, rest = m_ciph.groups()
            out.append(f"{indent}SSLCipherSuite {_MODERN_TLS12_CIPHERS}{rest}{end}")
            changes.append("Replace weak Apache SSLCipherSuite with AES-256-GCM / ChaCha20-Poly1305")
            continue

        out.append(line)

    return ("".join(out), changes)


def _patch_caddy(text: str, recipe: Recipe) -> tuple[str, list[str]]:
    """Caddy 2.10 and later offer the hybrid group unless a `curves` line leaves it out.

    So an existing line is corrected and none is added: an added one would change nothing on
    a new Caddy and stop an old one from starting.
    """
    changes: list[str] = []
    out: list[str] = []

    for line in text.splitlines(keepends=True):
        body, end = _split_line(line)
        m = re.match(r"^(\s*)(protocols|curves|ciphers)\s+([^#]+?)(\s*#.*|\s*)$", body, re.IGNORECASE)
        directive = m.group(2).lower() if m else ""
        if m and directive == "protocols":
            low = m.group(3).lower().split()
            # One name is the oldest version allowed, two are the range.
            if any(p in ("tls1.0", "tls1.1", "ssl3.0") for p in low) or (len(low) > 1 and "tls1.3" not in low):
                out.append(f"{m.group(1)}protocols tls1.2 tls1.3{m.group(4)}{end}")
                changes.append("Upgrade Caddy tls protocols to tls1.2 tls1.3")
                continue
        elif m and directive == "curves" and recipe.tls_hybrid and "mlkem" not in m.group(3).lower():
            out.append(f"{m.group(1)}curves x25519mlkem768 {m.group(3)}{m.group(4)}{end}")
            changes.append("Add hybrid x25519mlkem768 to Caddyfile curves")
            continue
        elif m and directive == "ciphers" and _has_weak_cipher(m.group(3)):
            out.append(
                f"{m.group(1)}ciphers TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 "
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 "
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 "
                f"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256{m.group(4)}{end}"
            )
            changes.append("Replace weak Caddyfile ciphers with AES-256-GCM / ChaCha20-Poly1305")
            continue
        out.append(line)

    return ("".join(out), changes)


def _patch_haproxy(text: str, recipe: Recipe) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []

    # The list goes under the first default of its kind, or under `global` when TLS is used without one.
    anchor = None
    if recipe.tls_hybrid and not re.search(r"(?im)^[^\S\n]*ssl-default-bind-curves\s", text):
        defaults = [i for i, line in enumerate(lines) if re.match(r"(?i)\s*ssl-default-bind-", line)]
        uses_tls = any(re.match(r"(?i)\s*bind\s[^#]*\sssl(?:\s|$)", line) for line in lines)
        section = [i for i, line in enumerate(lines) if re.match(r"(?i)\s*global\s*(?:#|$)", line)]
        anchor = defaults[0] if defaults else section[0] if section and uses_tls else None

    for number, line in enumerate(lines):
        body, end = _split_line(line)
        updated = re.sub(r"(?i)\bforce-tlsv1[01]\b", "ssl-min-ver TLSv1.2", body)
        updated = re.sub(r"(?i)\bssl-min-ver\s+(?:SSLv3|TLSv1(?:\.[01])?)(?![.\d])", "ssl-min-ver TLSv1.2", updated)
        if updated != body and not body.lstrip().startswith("#"):
            changes.append("Enforce ssl-min-ver TLSv1.2 in HAProxy bind options")
            body = updated

        m_ciph = re.match(r"^(\s*)ssl-default-bind-ciphers\s+([^#]+?)(\s*#.*|\s*)$", body, re.IGNORECASE)
        m_curv = re.match(r"^(\s*)ssl-default-bind-curves\s+([^\s#]+)(.*)$", body, re.IGNORECASE)
        if m_ciph and _has_weak_cipher(m_ciph.group(2)):
            body = f"{m_ciph.group(1)}ssl-default-bind-ciphers {_MODERN_TLS12_CIPHERS}{m_ciph.group(3)}"
            changes.append("Replace weak HAProxy ssl-default-bind-ciphers with AES-256-GCM / ChaCha20")
        elif m_curv and recipe.tls_hybrid and _lacks_hybrid(m_curv.group(2)):
            groups = _with_hybrid(m_curv.group(2))
            body = f"{m_curv.group(1)}ssl-default-bind-curves {groups}{m_curv.group(3)}"
            changes.append(f"Enable hybrid ML-KEM in HAProxy ssl-default-bind-curves ({groups})")

        out.append(body + (end if line.endswith(("\n", "\r")) or number == anchor else ""))
        if number == anchor:
            indent = body[: len(body) - len(body.lstrip())]
            if re.match(r"(?i)\s*global\b", body):
                indent += "  "
            out.append(f"{indent}ssl-default-bind-curves {_HYBRID_TLS_GROUPS}{end}")
            changes.append(f"Add hybrid post-quantum ssl-default-bind-curves ({_HYBRID_TLS_GROUPS})")

    return ("".join(out), changes)


def _weak_ssh_name(kind: str, name: str) -> bool:
    if kind == "kexalgorithms":
        return "sha1" in name or "group1-" in name
    if kind == "ciphers":
        return any(token in name for token in ("3des", "arcfour", "cbc", "blowfish", "cast128"))
    if kind == "macs":
        return any(token in name for token in ("sha1", "md5", "ripemd"))
    return name in ("ssh-dss", "ssh-rsa") or name.startswith(("ssh-dss-cert", "ssh-rsa-cert"))


def _patch_ssh_line(kind: str, value: str, recipe: Recipe) -> tuple[str, str] | None:
    """Return the new value and what changed, or None when the line can stay as it is.

    Strong names a file already lists are kept, so nobody who connects with one is locked out.
    """
    prefix = value[0] if value[:1] in "+-^" else ""
    if prefix == "-":
        return None  # The line only takes names away.
    names = [name.strip() for name in value[len(prefix) :].split(",") if name.strip()]
    lows = [name.lower() for name in names]
    kept = [name for name, low in zip(names, lows) if not _weak_ssh_name(kind, low)]

    if kind == "kexalgorithms":
        hybrid = any("mlkem" in low for low in lows) or not recipe.ssh_kex
        if hybrid and kept == names:
            return None
        missing = () if hybrid else tuple(n for n in recipe.ssh_kex if n not in lows)
        # `+` puts names last and `^` puts them first, which is where the hybrid ones belong.
        if prefix == "+" and missing:
            prefix = "^"
        new = [*missing, *kept] or [_SSH_PLAIN_KEX]
        joined = ",".join(new)
        if missing:
            return prefix + joined, f"Upgrade OpenSSH KexAlgorithms to hybrid post-quantum ({joined})"
        return prefix + joined, f"Remove SHA-1 key exchange from OpenSSH KexAlgorithms ({joined})"

    if kind == "ciphers":
        only_128 = any("aes128" in low for low in lows) and not any("aes256" in low or "chacha20" in low for low in lows)
        if kept == names and not only_128:
            return None
        modern, what = _SSH_MODERN_CIPHERS, "Replace weak OpenSSH Ciphers with ChaCha20-Poly1305 / AES-256-GCM"
        kept = [name for name in kept if "aes128" not in name.lower()]
    elif kind == "macs":
        if kept == names:
            return None
        modern, what = _SSH_MODERN_MACS, "Remove SHA-1/MD5 from OpenSSH MACs (use HMAC-SHA2-512/256 ETM)"
    else:
        if kept == names:
            return None
        modern, what = _SSH_MODERN_HOSTKEYS, ""
    return ",".join(dict.fromkeys([*modern.split(","), *kept])), what


_SSH_LISTS = frozenset(
    "kexalgorithms ciphers macs hostkeyalgorithms pubkeyacceptedalgorithms pubkeyacceptedkeytypes".split()
)


def _patch_openssh(text: str, recipe: Recipe) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    seen_kex = False
    first_block = None

    for line in lines:
        body, end = _split_line(line)
        m = re.match(r"^(\s*)([A-Za-z0-9_]+)(\s*=\s*|\s+)([^#]+?)(\s*#.*|\s*)$", body)
        kind = m.group(2).lower() if m else ""
        if first_block is None and kind in ("match", "host"):
            first_block = len(out)
        if m and kind in _SSH_LISTS:
            seen_kex = seen_kex or kind == "kexalgorithms"
            fixed = _patch_ssh_line(kind, m.group(4).strip('"'), recipe)
            if fixed:
                out.append(f"{m.group(1)}{m.group(2)}{m.group(3)}{fixed[0]}{m.group(5)}{end}")
                changes.append(fixed[1] or f"Remove legacy ssh-dss/ssh-rsa from OpenSSH {m.group(2)}")
                continue
        out.append(line)

    if not seen_kex and lines and recipe.ssh_kex:
        # `^` puts these first and keeps every key exchange that is on by default. sshd takes the
        # line only outside a Match block, and everything after the first Match is inside one.
        added = f"KexAlgorithms ^{','.join(recipe.ssh_kex)}\n"
        place = len(out) if first_block is None else first_block
        if place == len(out) and not out[-1].endswith("\n"):
            out[-1] += "\n"
        out.insert(place, added)
        changes.append(f"Add hybrid post-quantum OpenSSH KexAlgorithms ({','.join(recipe.ssh_kex)})")

    return ("".join(out), changes)


def _patch_postgresql(text: str, recipe: Recipe) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    # PostgreSQL 18 brought ssl_groups, and its sample file names it in a comment. An older
    # server refuses to start on the name, so it is only added where that comment shows it is known.
    uses_tls = re.search(r"(?im)^[^\S\n]*ssl\s*=\s*['\"]?(?:on|true|yes|1)\b", text)
    has_groups = re.search(r"(?im)^[^\S\n]*(?:ssl_groups\s*=|ssl_ecdh_curve\s*=[^#\n]*:)", text)

    for line in lines:
        body, end = _split_line(line)
        m = re.match(
            r"^(\s*)(ssl_min_protocol_version|ssl_max_protocol_version|ssl_ciphers|ssl_groups|ssl_ecdh_curve)\s*=?\s*"
            r"(?:'([^']*)'|\"([^\"]*)\"|([^\s#'\"]+))(.*)$",
            body,
            re.IGNORECASE,
        )
        if m:
            indent, name, rest = m.group(1), m.group(2).lower(), m.group(6)
            val = next(v for v in m.group(3, 4, 5) if v is not None).strip()
            if name == "ssl_min_protocol_version" and val.lower() in _OLD_TLS:
                out.append(f"{indent}ssl_min_protocol_version = 'TLSv1.2'{rest}{end}")
                changes.append("Upgrade PostgreSQL ssl_min_protocol_version to 'TLSv1.2'")
                continue
            if name == "ssl_max_protocol_version" and recipe.tls_hybrid and val.lower() in (*_OLD_TLS, "tlsv1.2"):
                out.append(f"{indent}ssl_max_protocol_version = 'TLSv1.3'{rest}{end}")
                changes.append("Raise PostgreSQL ssl_max_protocol_version to 'TLSv1.3', which hybrid needs")
                continue
            if name == "ssl_ciphers" and _has_weak_cipher(val):
                out.append(f"{indent}ssl_ciphers = '{_MODERN_TLS12_CIPHERS}'{rest}{end}")
                changes.append("Replace weak PostgreSQL ssl_ciphers with AES-256-GCM / ChaCha20-Poly1305")
                continue
            # PostgreSQL 18 still takes the old name. A list there shows it is 18, since older ones take one curve.
            lists = name == "ssl_groups" or name == "ssl_ecdh_curve" and ":" in val
            if lists and recipe.tls_hybrid and _lacks_hybrid(val):
                groups = _with_hybrid(val)
                out.append(f"{indent}{name} = '{groups}'{rest}{end}")
                changes.append(f"Enable hybrid ML-KEM in PostgreSQL {name} ({groups})")
                continue
        out.append(line)
        if uses_tls and not has_groups and recipe.tls_hybrid and re.match(r"(?i)\s*#\s*ssl_groups\s*=", body):
            has_groups = True
            if not line.endswith("\n"):
                out[-1] += "\n"
            out.append(f"ssl_groups = '{_HYBRID_TLS_GROUPS}'{end}")
            changes.append(f"Add hybrid post-quantum PostgreSQL ssl_groups ({_HYBRID_TLS_GROUPS})")

    return ("".join(out), changes)


_PATCHERS: dict[str, Patcher] = {
    "nginx": _patch_nginx,
    "apache": _patch_apache,
    "caddy": _patch_caddy,
    "haproxy": _patch_haproxy,
    "openssh": _patch_openssh,
    "postgresql": _patch_postgresql,
    "envoy": lambda text, recipe: patch_envoy(text, hybrid=recipe.tls_hybrid),
    "terraform": lambda text, recipe: patch_cloud_tls(text, terraform=True),
    "cloudformation": lambda text, recipe: patch_cloud_tls(text, terraform=False),
}


def generate_config_patch(
    text: str,
    location: str,
    *,
    config_type: str | None = None,
    recipe: Recipe = FULL_RECIPE,
) -> RemediationPatch | None:
    """Generate a dry-run unified diff patch for one supported server/DB config."""
    ctype = config_type or detect_config_type(location, text)
    if ctype not in _PATCHERS:
        return None
    patched, changes = _PATCHERS[ctype](text, recipe)
    if not changes or patched == text:
        return None

    diff = "".join(
        difflib.unified_diff(
            text.splitlines(keepends=True),
            patched.splitlines(keepends=True),
            fromfile=f"a/{location.lstrip('/')}",
            tofile=f"b/{location.lstrip('/')}",
        )
    )
    return RemediationPatch(
        path=location,
        config_type=ctype,
        changes=tuple(dict.fromkeys(changes)),
        original_text=text,
        patched_text=patched,
        unified_diff=diff,
        needs=_HYBRID_NEEDS.get(ctype) if _hybrid_names(patched) > _hybrid_names(text) else None,
    )


def _within(candidate: Path, root: Path) -> bool:
    """True when candidate resolves to a location inside root."""
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    if resolved == root:
        return True
    return root in resolved.parents


def _config_files(path: str | Path) -> Iterator[tuple[Path, str]]:
    """Read every file a patch or a manual step could be about."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {path}")

    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    root = target.parent.resolve() if target.is_file() else target.resolve()
    for fp in files:
        if any(part.startswith(".") or part in ("node_modules", "__pycache__", ".git") for part in fp.parts):
            continue
        # A symlink in a scanned tree points wherever its author chose. Following
        # one would let `--apply` write outside the tree entirely.
        if fp.is_symlink() or not _within(fp, root):
            continue
        if fp.suffix.lower() in _GENERATED_SUFFIXES:
            continue
        try:
            if fp.stat().st_size > 2 * 1024 * 1024:
                continue
            yield fp, fp.read_text(encoding=file_encoding(fp))
        except OSError:
            continue


def generate_remediation_patches(path: str | Path) -> tuple[RemediationPatch, ...]:
    """Scan a file or directory and generate dry-run hardening patches for supported configs."""
    found = (generate_config_patch(text, str(fp)) for fp, text in _config_files(path))
    return tuple(patch for patch in found if patch is not None)


def generate_manual_steps(path: str | Path) -> tuple[ManualStep, ...]:
    """List the fixes that would replace a key or need a decision, so no patch makes them."""
    return tuple(step for fp, text in _config_files(path) for step in manual_steps(fp.name, text, str(fp)))


def file_encoding(path: Path) -> str:
    """Pick an encoding that round-trips this file's bytes exactly.

    The scanner reads with errors="ignore", which is fine when only reading but
    would silently drop bytes on write. latin-1 maps every byte 1:1, so a config
    that is not valid UTF-8 (an accented name in a comment, say) can still be
    patched and written back byte-for-byte. Reading strict UTF-8 and skipping on
    failure meant `audit` reported such a file as P0 while `remediate --apply`
    silently left it alone.
    """
    try:
        path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return "latin-1"
    except OSError:
        pass
    return "utf-8"


def encode_like(text: str, original: bytes, encoding: str) -> bytes:
    """Turn text into bytes with the newline convention the original file uses.

    Configs edited on Windows use CRLF. Writing LF back would rewrite every
    line of the file, not just the ones being hardened.
    """
    if b"\r\n" in original:
        text = text.replace("\r\n", "\n").replace("\n", "\r\n")
    return text.encode(encoding)


def copy_mode(source: Path, target: Path) -> None:
    """Give `target` the permissions of `source`.

    A backup of a 0600 config must not be created world-readable.
    """
    try:
        target.chmod(stat.S_IMODE(source.stat().st_mode))
    except OSError:
        pass


def check_targets(patches: Iterable[RemediationPatch], root: str | Path) -> Path:
    """Refuse the whole run when any patch would write outside root, and return root resolved.

    Every target must be a regular file inside it. A symlink or an escaping path stops
    everything before anything is written, so a hostile tree cannot turn ``--apply`` into
    an arbitrary write.
    """
    folder = Path(root).resolve()
    if folder.is_file():
        folder = folder.parent
    for patch in patches:
        path = Path(patch.path)
        if path.is_symlink():
            raise ValueError(f"refusing to write through a symlink: {path}")
        if not _within(path, folder):
            raise ValueError(f"refusing to write outside {folder}: {path}")
    return folder


def apply_remediation_patches(
    patches: tuple[RemediationPatch, ...] | list[RemediationPatch],
    *,
    backup: bool = True,
    root: str | Path | None = None,
) -> tuple[str, ...]:
    """Write generated patches to disk, optionally saving `.bak` backups first.

    This writes and nothing more. `pqaudit.safeapply.apply_safely`, which the command line
    uses, also tests each file with its server and puts it back when the server refuses it.
    """
    if root is not None:
        check_targets(patches, root)

    written: list[str] = []
    for patch in patches:
        path = Path(patch.path)
        encoding = file_encoding(path)
        original = path.read_bytes() if path.exists() else b""
        if backup and path.exists():
            copy = path.with_name(path.name + ".bak")
            copy.write_bytes(encode_like(patch.original_text, original, encoding))
            copy_mode(path, copy)
        path.write_bytes(encode_like(patch.patched_text, original, encoding))
        written.append(str(path))
    return tuple(written)
