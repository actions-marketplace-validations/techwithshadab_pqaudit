"""Guided post-quantum remediation patch generator for TLS and SSH configs.

Produces ready-to-apply, dry-run unified diffs (by default) hardening Nginx,
Caddy, Apache (mod_ssl), HAProxy, OpenSSH (sshd_config), and PostgreSQL
(postgresql.conf) configurations toward TLS 1.3, hybrid ML-KEM key exchange,
AES-256-GCM / ChaCha20-Poly1305, and classical deprecation removal.
"""

from __future__ import annotations

from dataclasses import dataclass
import difflib
from pathlib import Path
import re
import stat
from typing import Any


_WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-CBC", "MD5", "SHA1", "-SHA", "_SHA")
_MODERN_TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)
_HYBRID_TLS_GROUPS = "X25519MLKEM768:X25519:secp384r1"
_SSH_PQ_KEX = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"
_SSH_MODERN_CIPHERS = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr"
_SSH_MODERN_MACS = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
_SSH_MODERN_HOSTKEYS = "ssh-ed25519,rsa-sha2-512,rsa-sha2-256"


@dataclass(frozen=True)
class RemediationPatch:
    """One proposed configuration hardening patch."""

    path: str
    config_type: str
    changes: tuple[str, ...]
    original_text: str
    patched_text: str
    unified_diff: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "config_type": self.config_type,
            "changes": list(self.changes),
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
    if re.search(r"(?im)^[^\S\n]*ssl_protocols\s+", text):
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


def _has_weak_cipher(expr: str) -> bool:
    upper = expr.upper()
    if any(tok in upper for tok in _WEAK_CIPHER_TOKENS):
        return True
    if ("AES128" in upper or "AES_128" in upper) and "AES256" not in upper and "AES_256" not in upper:
        return True
    return False


def _patch_nginx(text: str) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    has_ecdh_curve = bool(re.search(r"(?im)^[^\S\n]*ssl_ecdh_curve\s+", text))
    inserted_curve = False

    for line in lines:
        m_proto = re.match(r"^(\s*)ssl_protocols\s+([^;#]+);(.*)$", line, re.IGNORECASE)
        if m_proto:
            indent, val, rest = m_proto.group(1), m_proto.group(2), m_proto.group(3)
            low = val.lower()
            if any(p in low for p in ("sslv2", "sslv3", "tlsv1 ", "tlsv1;", "tlsv1.1")) or "tlsv1.3" not in low:
                out.append(f"{indent}ssl_protocols TLSv1.3 TLSv1.2;{rest}\n")
                changes.append("Enforce TLSv1.3 / TLSv1.2 in ssl_protocols (disable legacy SSL/TLS 1.0/1.1)")
            else:
                out.append(line)
            if not has_ecdh_curve and not inserted_curve:
                out.append(f"{indent}ssl_ecdh_curve {_HYBRID_TLS_GROUPS};\n")
                changes.append(f"Add hybrid post-quantum ssl_ecdh_curve ({_HYBRID_TLS_GROUPS})")
                inserted_curve = True
            continue

        m_curve = re.match(r"^(\s*)ssl_ecdh_curve\s+([^;#]+);(.*)$", line, re.IGNORECASE)
        if m_curve:
            indent, val, rest = m_curve.group(1), m_curve.group(2), m_curve.group(3)
            if "mlkem" not in val.lower():
                out.append(f"{indent}ssl_ecdh_curve {_HYBRID_TLS_GROUPS};{rest}\n")
                changes.append(f"Enable hybrid ML-KEM in ssl_ecdh_curve ({_HYBRID_TLS_GROUPS})")
            else:
                out.append(line)
            continue

        m_cipher = re.match(r"^(\s*)ssl_ciphers\s+([^;#]+);(.*)$", line, re.IGNORECASE)
        if m_cipher:
            indent, val, rest = m_cipher.group(1), m_cipher.group(2), m_cipher.group(3)
            if _has_weak_cipher(val):
                out.append(f"{indent}ssl_ciphers '{_MODERN_TLS12_CIPHERS}';{rest}\n")
                changes.append("Replace weak/legacy ssl_ciphers with AES-256-GCM / ChaCha20-Poly1305")
            else:
                out.append(line)
            continue

        out.append(line)

    return ("".join(out), changes)


def _patch_apache(text: str) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    has_groups = bool(re.search(r"(?im)^[^\S\n]*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+", text))
    inserted_groups = False

    for line in lines:
        m_proto = re.match(r"^(\s*)SSLProtocol\s+([^\r\n#]+)(.*)$", line, re.IGNORECASE)
        if m_proto:
            indent, val, rest = m_proto.group(1), m_proto.group(2).strip(), m_proto.group(3)
            low = val.lower()
            if any(bad in low for bad in ("tlsv1 ", "tlsv1.1", "sslv3", "sslv2")) or (
                "-tlsv1.1" not in low and "tlsv1.3" not in low
            ):
                out.append(f"{indent}SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1{rest}\n")
                changes.append("Restrict Apache SSLProtocol to TLSv1.2+ (disable SSLv3, TLSv1, TLSv1.1)")
            else:
                out.append(line)
            if not has_groups and not inserted_groups:
                out.append(f"{indent}SSLOpenSSLConfCmd Groups {_HYBRID_TLS_GROUPS}\n")
                changes.append(f"Add hybrid post-quantum SSLOpenSSLConfCmd Groups ({_HYBRID_TLS_GROUPS})")
                inserted_groups = True
            continue

        m_grp = re.match(r"^(\s*)SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+([^\r\n#]+)(.*)$", line, re.IGNORECASE)
        if m_grp:
            indent, val, rest = m_grp.group(1), m_grp.group(2), m_grp.group(3)
            if "mlkem" not in val.lower():
                out.append(f"{indent}SSLOpenSSLConfCmd Groups {_HYBRID_TLS_GROUPS}{rest}\n")
                changes.append(f"Enable hybrid ML-KEM in SSLOpenSSLConfCmd Groups ({_HYBRID_TLS_GROUPS})")
            else:
                out.append(line)
            continue

        m_ciph = re.match(r"^(\s*)SSLCipherSuite\s+([^\r\n#]+)(.*)$", line, re.IGNORECASE)
        if m_ciph:
            indent, val, rest = m_ciph.group(1), m_ciph.group(2), m_ciph.group(3)
            if _has_weak_cipher(val):
                out.append(f"{indent}SSLCipherSuite {_MODERN_TLS12_CIPHERS}{rest}\n")
                changes.append("Replace weak Apache SSLCipherSuite with AES-256-GCM / ChaCha20-Poly1305")
            else:
                out.append(line)
            continue

        out.append(line)

    return ("".join(out), changes)


def _patch_caddy(text: str) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    has_curves = bool(re.search(r"(?im)^[^\S\n]*curves\s+", text))
    inserted_curves = False

    for line in lines:
        m_proto = re.match(r"^(\s*)protocols\s+([^\r\n#]+)(.*)$", line, re.IGNORECASE)
        if m_proto:
            indent, val, rest = m_proto.group(1), m_proto.group(2), m_proto.group(3)
            low = val.lower()
            if any(p in low for p in ("tls1.0", "tls1.1", "ssl3.0")) or "tls1.3" not in low:
                out.append(f"{indent}protocols tls1.2 tls1.3{rest}\n")
                changes.append("Upgrade Caddy tls protocols to tls1.2 tls1.3")
            else:
                out.append(line)
            if not has_curves and not inserted_curves:
                out.append(f"{indent}curves x25519mlkem768 x25519 secp384r1\n")
                changes.append("Enable hybrid x25519mlkem768 curve preference in Caddyfile")
                inserted_curves = True
            continue

        m_curv = re.match(r"^(\s*)curves\s+([^\r\n#]+)(.*)$", line, re.IGNORECASE)
        if m_curv:
            indent, val, rest = m_curv.group(1), m_curv.group(2), m_curv.group(3)
            if "mlkem" not in val.lower():
                out.append(f"{indent}curves x25519mlkem768 x25519 secp384r1{rest}\n")
                changes.append("Add hybrid x25519mlkem768 to Caddyfile curves")
            else:
                out.append(line)
            continue

        m_ciph = re.match(r"^(\s*)ciphers\s+([^\r\n#]+)(.*)$", line, re.IGNORECASE)
        if m_ciph:
            indent, val, rest = m_ciph.group(1), m_ciph.group(2), m_ciph.group(3)
            if _has_weak_cipher(val):
                out.append(
                    f"{indent}ciphers TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 "
                    f"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 "
                    f"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256{rest}\n"
                )
                changes.append("Replace weak Caddyfile ciphers with AES-256-GCM / ChaCha20-Poly1305")
            else:
                out.append(line)
            continue

        out.append(line)

    return ("".join(out), changes)


def _patch_haproxy(text: str) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    has_curves = bool(re.search(r"(?im)^[^\S\n]*ssl-default-bind-curves\s+", text))
    inserted_curves = False

    for line in lines:
        updated = line
        if re.search(r"(?i)\b(force-tlsv1[01]|ssl-min-ver\s+TLSv1(?:\.[01])?(?!\.\d))\b", updated):
            updated = re.sub(r"(?i)\bforce-tlsv1[01]\b", "ssl-min-ver TLSv1.2", updated)
            updated = re.sub(r"(?i)\bssl-min-ver\s+TLSv1(?:\.[01])?(?!\.\d)\b", "ssl-min-ver TLSv1.2", updated)
            changes.append("Enforce ssl-min-ver TLSv1.2 in HAProxy bind options")
            out.append(updated)
            continue

        m_ciph = re.match(r"^(\s*)ssl-default-bind-ciphers\s+([^\r\n#]+)(.*)$", line, re.IGNORECASE)
        if m_ciph:
            indent, val, rest = m_ciph.group(1), m_ciph.group(2), m_ciph.group(3)
            if _has_weak_cipher(val):
                out.append(f"{indent}ssl-default-bind-ciphers {_MODERN_TLS12_CIPHERS}{rest}\n")
                changes.append("Replace weak HAProxy ssl-default-bind-ciphers with AES-256-GCM / ChaCha20")
            else:
                out.append(line)
            if not has_curves and not inserted_curves:
                out.append(f"{indent}ssl-default-bind-curves {_HYBRID_TLS_GROUPS}\n")
                changes.append(f"Add hybrid post-quantum ssl-default-bind-curves ({_HYBRID_TLS_GROUPS})")
                inserted_curves = True
            continue

        m_curv = re.match(r"^(\s*)ssl-default-bind-curves\s+([^\r\n#]+)(.*)$", line, re.IGNORECASE)
        if m_curv:
            indent, val, rest = m_curv.group(1), m_curv.group(2), m_curv.group(3)
            if "mlkem" not in val.lower():
                out.append(f"{indent}ssl-default-bind-curves {_HYBRID_TLS_GROUPS}{rest}\n")
                changes.append(f"Enable hybrid ML-KEM in HAProxy ssl-default-bind-curves ({_HYBRID_TLS_GROUPS})")
            else:
                out.append(line)
            continue

        out.append(line)

    return ("".join(out), changes)


def _patch_openssh(text: str) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    seen_kex = False

    for line in lines:
        m = re.match(r"^(\s*)([A-Za-z0-9_]+)(\s*(?:=\s*|\s+))([^\r\n#]+)(.*)$", line)
        if not m:
            out.append(line)
            continue
        indent, directive, sep, val, rest = m.groups()
        dlow = directive.lower()
        vlow = val.lower()

        if dlow == "kexalgorithms":
            seen_kex = True
            if "mlkem" not in vlow or "sha1" in vlow or "group1-" in vlow:
                out.append(f"{indent}KexAlgorithms {_SSH_PQ_KEX}{rest}\n")
                changes.append(f"Upgrade OpenSSH KexAlgorithms to hybrid post-quantum ({_SSH_PQ_KEX})")
                continue
        elif dlow == "ciphers":
            if any(tok in vlow for tok in ("3des", "arcfour", "cbc")) or (
                "aes128" in vlow and "aes256" not in vlow and "chacha20" not in vlow
            ):
                out.append(f"{indent}Ciphers {_SSH_MODERN_CIPHERS}{rest}\n")
                changes.append("Replace weak OpenSSH Ciphers with ChaCha20-Poly1305 / AES-256-GCM")
                continue
        elif dlow == "macs":
            if any(tok in vlow for tok in ("sha1", "md5")):
                out.append(f"{indent}MACs {_SSH_MODERN_MACS}{rest}\n")
                changes.append("Remove SHA-1/MD5 from OpenSSH MACs (use HMAC-SHA2-512/256 ETM)")
                continue
        elif dlow in ("hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"):
            if "ssh-dss" in vlow or re.search(r"\bssh-rsa\b", vlow):
                out.append(f"{indent}{directive} {_SSH_MODERN_HOSTKEYS}{rest}\n")
                changes.append(f"Remove legacy ssh-dss/ssh-rsa from OpenSSH {directive}")
                continue

        out.append(line)

    if not seen_kex and lines:
        if out and not out[-1].endswith("\n"):
            out[-1] += "\n"
        out.append(f"KexAlgorithms {_SSH_PQ_KEX}\n")
        changes.append(f"Add hybrid post-quantum OpenSSH KexAlgorithms ({_SSH_PQ_KEX})")

    return ("".join(out), changes)


def _patch_postgresql(text: str) -> tuple[str, list[str]]:
    changes: list[str] = []
    lines = text.splitlines(keepends=True)
    out: list[str] = []

    for line in lines:
        m_min = re.match(
            r"^(\s*)ssl_min_protocol_version\s*=\s*['\"]?([^'\"#\r\n]+)['\"]?(.*)$",
            line,
            re.IGNORECASE,
        )
        if m_min:
            indent, val, rest = m_min.group(1), m_min.group(2).strip(), m_min.group(3)
            if val.lower() in ("tlsv1", "tlsv1.0", "tlsv1.1"):
                out.append(f"{indent}ssl_min_protocol_version = 'TLSv1.3'{rest}\n")
                changes.append("Upgrade PostgreSQL ssl_min_protocol_version to 'TLSv1.3'")
                continue

        m_ciph = re.match(r"^(\s*)ssl_ciphers\s*=\s*['\"]([^'\"]+)['\"](.*)$", line, re.IGNORECASE)
        if m_ciph:
            indent, val, rest = m_ciph.group(1), m_ciph.group(2), m_ciph.group(3)
            if _has_weak_cipher(val):
                out.append(f"{indent}ssl_ciphers = '{_MODERN_TLS12_CIPHERS}'{rest}\n")
                changes.append("Replace weak PostgreSQL ssl_ciphers with AES-256-GCM / ChaCha20-Poly1305")
                continue

        out.append(line)

    return ("".join(out), changes)


_PATCHERS = {
    "nginx": _patch_nginx,
    "apache": _patch_apache,
    "caddy": _patch_caddy,
    "haproxy": _patch_haproxy,
    "openssh": _patch_openssh,
    "postgresql": _patch_postgresql,
}


def generate_config_patch(
    text: str,
    location: str,
    *,
    config_type: str | None = None,
) -> RemediationPatch | None:
    """Generate a dry-run unified diff patch for one supported server/DB config."""
    ctype = config_type or detect_config_type(location, text)
    if ctype not in _PATCHERS:
        return None
    patched, changes = _PATCHERS[ctype](text)
    if not changes or patched == text:
        return None

    diff = "".join(
        difflib.unified_diff(
            text.splitlines(keepends=True),
            patched.splitlines(keepends=True),
            fromfile=f"a/{location}",
            tofile=f"b/{location}",
        )
    )
    return RemediationPatch(
        path=location,
        config_type=ctype,
        changes=tuple(dict.fromkeys(changes)),
        original_text=text,
        patched_text=patched,
        unified_diff=diff,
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


def generate_remediation_patches(path: str | Path) -> tuple[RemediationPatch, ...]:
    """Scan a file or directory and generate dry-run hardening patches for supported configs."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {path}")

    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    root = target.parent.resolve() if target.is_file() else target.resolve()
    patches: list[RemediationPatch] = []
    for fp in files:
        if any(part.startswith(".") or part in ("node_modules", "__pycache__", ".git") for part in fp.parts):
            continue
        # A symlink in a scanned tree points wherever its author chose. Following
        # one would let `--apply` write outside the tree entirely.
        if fp.is_symlink() or not _within(fp, root):
            continue
        if fp.suffix.lower() in _GENERATED_SUFFIXES:
            continue
        if fp.stat().st_size > 2 * 1024 * 1024:
            continue
        try:
            text = fp.read_text(encoding=_file_encoding(fp))
        except OSError:
            continue
        patch = generate_config_patch(text, str(fp))
        if patch is not None:
            patches.append(patch)
    return tuple(patches)


def _file_encoding(path: Path) -> str:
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


def _match_newlines(text: str, existing: Path) -> str:
    """Rewrite `text` with the newline convention the file on disk already uses.

    Configs edited on Windows use CRLF. Writing LF back would rewrite every
    line of the file, not just the ones being hardened.
    """
    try:
        raw = existing.read_bytes()
    except OSError:
        return text
    if b"\r\n" not in raw:
        return text
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def _copy_mode(source: Path, target: Path) -> None:
    """Give `target` the permissions of `source`.

    A backup of a 0600 config must not be created world-readable.
    """
    try:
        target.chmod(stat.S_IMODE(source.stat().st_mode))
    except OSError:
        pass


def apply_remediation_patches(
    patches: tuple[RemediationPatch, ...] | list[RemediationPatch],
    *,
    backup: bool = True,
    root: str | Path | None = None,
) -> tuple[str, ...]:
    """Write generated patches to disk, optionally saving `.bak` backups first.

    When ``root`` is given, every target must be a regular file inside it. A
    symlink or an escaping path aborts the whole run before anything is
    written, so a hostile tree cannot turn ``--apply`` into an arbitrary write.
    """
    resolved_root = Path(root).resolve() if root is not None else None
    if resolved_root is not None and resolved_root.is_file():
        resolved_root = resolved_root.parent
    if resolved_root is not None:
        for patch in patches:
            fp = Path(patch.path)
            if fp.is_symlink():
                raise ValueError(f"refusing to write through a symlink: {fp}")
            if not _within(fp, resolved_root):
                raise ValueError(f"refusing to write outside {resolved_root}: {fp}")

    written: list[str] = []
    for patch in patches:
        fp = Path(patch.path)
        encoding = _file_encoding(fp)
        if backup and fp.exists():
            backup_path = fp.with_name(fp.name + ".bak")
            backup_path.write_text(
                _match_newlines(patch.original_text, fp), encoding=encoding
            )
            _copy_mode(fp, backup_path)
        fp.write_text(_match_newlines(patch.patched_text, fp), encoding=encoding)
        written.append(str(fp))
    return tuple(written)
