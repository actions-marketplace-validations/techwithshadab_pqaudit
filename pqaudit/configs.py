"""Infrastructure configuration scanners (sshd_config, nginx, Apache, Caddyfile)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import re

from .algnames import parse_cipher_list, read_group_list
from .classify import Category, Exposure
from .inventory import BEHIND_HYBRID_NOTE, DiscoveryItem, make_discovery
from .ipsec import is_ipsec, parse_ipsec_config


_SSH_KEX_MAP: dict[str, str] = {
    "mlkem768x25519-sha256": "x25519mlkem768",
    "mlkem768nistp256-sha256": "secp256r1mlkem768",
    "mlkem1024nistp384-sha384": "secp384r1mlkem1024",
    "sntrup761x25519-sha512": "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com": "sntrup761x25519-sha512",
    "curve25519-sha256": "x25519",
    "curve25519-sha256@libssh.org": "x25519",
    "ecdh-sha2-nistp256": "ecdh",
    "ecdh-sha2-nistp384": "ecdh",
    "ecdh-sha2-nistp521": "ecdh",
    "diffie-hellman-group-exchange-sha256": "dh",
    "diffie-hellman-group14-sha256": "dh",
    "diffie-hellman-group16-sha512": "dh",
    "diffie-hellman-group18-sha512": "dh",
    "diffie-hellman-group14-sha1": "sha-1",
    "diffie-hellman-group1-sha1": "sha-1",
    "diffie-hellman-group-exchange-sha1": "sha-1",
}

_SSH_CIPHER_MAP: dict[str, str] = {
    "chacha20-poly1305@openssh.com": "chacha20-poly1305",
    "aes256-gcm@openssh.com": "aes-256",
    "aes256-ctr": "aes-256",
    "aes256-cbc": "aes-256",
    "aes192-ctr": "aes-192",
    "aes192-cbc": "aes-192",
    "aes128-gcm@openssh.com": "aes-128",
    "aes128-ctr": "aes-128",
    "aes128-cbc": "aes-128",
    "3des-cbc": "3des",
    "arcfour": "rc4",
    "arcfour128": "rc4",
    "arcfour256": "rc4",
}

_SSH_KEY_MAP: dict[str, str] = {
    "ssh-ed25519": "ed25519",
    "sk-ssh-ed25519@openssh.com": "ed25519",
    "ecdsa-sha2-nistp256": "ecdsa",
    "ecdsa-sha2-nistp384": "ecdsa",
    "ecdsa-sha2-nistp521": "ecdsa",
    "rsa-sha2-256": "rsa",
    "rsa-sha2-512": "rsa",
    "ssh-rsa": "rsa",
    "ssh-dss": "dsa",
}

_SSH_MAC_MAP: dict[str, str] = {
    "hmac-sha2-512": "hmac",
    "hmac-sha2-512-etm@openssh.com": "hmac",
    "hmac-sha2-256": "hmac",
    "hmac-sha2-256-etm@openssh.com": "hmac",
    "hmac-sha1": "hmac-sha-1",
    "hmac-sha1-etm@openssh.com": "hmac-sha-1",
    "hmac-md5": "hmac-md5",
    "hmac-md5-96": "hmac-md5",
}


def _strip_comment(line: str) -> str:
    return line.split("#", 1)[0].strip()


def _split_algo_list(raw: str) -> list[str]:
    # Handle OpenSSH +, -, ^ prefixes
    cleaned = raw.lstrip("+-^").strip()
    return [tok.strip().lower() for tok in cleaned.split(",") if tok.strip()]


def parse_sshd_config(text: str, location: str) -> list[DiscoveryItem]:
    """Parse OpenSSH sshd_config / ssh_config crypto directives."""
    items: list[DiscoveryItem] = []
    seen: set[tuple[str, str]] = set()

    def _add(primitive: str, directive: str, token: str) -> None:
        key = (directive, primitive)
        if key in seen:
            return
        seen.add(key)
        items.append(
            make_discovery(
                source="config",
                location=location,
                primitive=primitive,
                detail=f"OpenSSH {directive} includes `{token}`",
                internet_facing=True,
            )
        )

    for raw_line in text.splitlines():
        line = _strip_comment(raw_line)
        if not line:
            continue
        # OpenSSH accepts both whitespace (`KexAlgorithms ...`) and `=` (`KexAlgorithms=...`)
        match = re.match(r"^([A-Za-z0-9_]+)\s*(?:=\s*|\s+)(.+)$", line)
        if not match:
            continue
        raw_directive, value = match.group(1), match.group(2).strip()
        directive = raw_directive.lower()
        if value.startswith("-"):
            # Removing algorithms from defaults; do not flag as enabled
            continue
        tokens = _split_algo_list(value)

        if directive == "kexalgorithms":
            for tok in tokens:
                prim = _SSH_KEX_MAP.get(tok)
                if prim:
                    _add(prim, "KexAlgorithms", tok)
        elif directive == "ciphers":
            for tok in tokens:
                prim = _SSH_CIPHER_MAP.get(tok)
                if prim:
                    _add(prim, "Ciphers", tok)
        elif directive in ("hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"):
            for tok in tokens:
                prim = _SSH_KEY_MAP.get(tok)
                if prim:
                    _add(prim, raw_directive, tok)
        elif directive == "macs":
            for tok in tokens:
                prim = _SSH_MAC_MAP.get(tok)
                if prim:
                    _add(prim, "MACs", tok)

    return items


_DEFAULT_GROUPS_NOTE = (
    "changes OpenSSL's `DEFAULT` list. OpenSSL 3.5.0 to 3.5.5 and 3.6.0 to 3.6.1 may then settle for a "
    "classical group with a client that supports ML-KEM (CVE-2026-2673). Upgrade to 3.5.6 or 3.6.2, or "
    "list the groups by name"
)


def read_groups(
    directive: str, value: str, location: str, *, openssl: bool = True, internet_facing: bool = True
) -> list[DiscoveryItem]:
    """Read one TLS group list: each kind of key exchange once, and the OpenSSL `DEFAULT` bug."""
    first: dict[str, str] = {}
    for primitive, name in read_group_list(value):
        first.setdefault(primitive, name)
    items = [
        make_discovery(
            source="config",
            location=location,
            primitive=primitive,
            detail=f"{directive} configures `{name}`",
            internet_facing=internet_facing,
        )
        for primitive, name in first.items()
    ]
    names = [name for name in re.split(r"[:/\s'\";]+", value) if name]
    if openssl and len(names) > 1 and any(name.lstrip("*?") == "DEFAULT" for name in names):
        # The file does not say which OpenSSL reads it, so this is a possibility and not a fact.
        items.append(
            make_discovery(
                source="config",
                location=location,
                primitive="ecdh",
                detail=f"{directive} {_DEFAULT_GROUPS_NOTE}",
                internet_facing=internet_facing,
                confidence="low",
            )
        )
    return items


def _nginx_values(directive: str, text: str) -> list[str]:
    """Return the value of every `directive value;`, wherever on a line it starts.

    Each statement is looked at once, so the time taken grows with the size of the file
    and not with its square, whatever the file holds.
    """
    head = re.compile(rf"(?im)^[^\S\n]*{directive}\s")
    values: list[str] = []
    for statement in re.finditer(r"([^;{}]+)(;?)", text):
        found = head.search(statement.group(1)) if statement.group(2) else None
        if found:
            value = statement.group(1)[found.end() :].strip()
            if value:
                values.append(value)
    return values


def parse_nginx_config(text: str, location: str) -> list[DiscoveryItem]:
    """Parse nginx TLS directives (ssl_protocols, ssl_ciphers, ssl_ecdh_curve).

    nginx does not care about line breaks, so a directive may follow `{`, `}` or `;`
    on the same line, as in `server { ssl_protocols TLSv1.3; }`.
    """
    items: list[DiscoveryItem] = []
    text = re.sub(r"(?m)(^|\s)#.*$", r"\1", text)

    for value in _nginx_values("ssl_protocols", text):
        for proto in value.split():
            low = proto.lower()
            if low in ("sslv2", "sslv3", "tlsv1", "tlsv1.1"):
                items.append(
                    make_discovery(
                        source="config",
                        location=location,
                        primitive="sha-1",
                        detail=f"Nginx ssl_protocols enables deprecated `{proto}` (vulnerable to legacy attacks)",
                        internet_facing=True,
                    )
                )

    for value in _nginx_values("ssl_ciphers", text):
        for prim, desc in parse_cipher_list(value):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"Nginx ssl_ciphers: {desc}",
                    internet_facing=True,
                )
            )

    for value in _nginx_values("ssl_ecdh_curve", text):
        items.extend(read_groups("Nginx ssl_ecdh_curve", value, location))

    return items


def parse_apache_config(text: str, location: str) -> list[DiscoveryItem]:
    """Parse Apache mod_ssl directives (SSLProtocol, SSLCipherSuite, SSLOpenSSLConfCmd)."""
    items: list[DiscoveryItem] = []

    for match in re.finditer(r"(?im)^[^\S\n]*SSLProtocol\s+([^\r\n#]+)", text):
        for token in match.group(1).split():
            if token.startswith("-"):
                continue
            cleaned = token.lstrip("+").lower()
            if cleaned in ("sslv2", "sslv3", "tlsv1", "tlsv1.1"):
                items.append(
                    make_discovery(
                        source="config",
                        location=location,
                        primitive="sha-1",
                        detail=f"Apache SSLProtocol enables deprecated `{token}`",
                        internet_facing=True,
                    )
                )

    for match in re.finditer(r"(?im)^[^\S\n]*SSLCipherSuite\s+([^\r\n#]+)", text):
        # Optional protocol prefix like "TLSv1.3 ..."
        tokens = match.group(1).split()
        expr = tokens[-1] if tokens else ""
        for prim, desc in parse_cipher_list(expr):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"Apache SSLCipherSuite: {desc}",
                    internet_facing=True,
                )
            )

    for match in re.finditer(r"(?im)^[^\S\n]*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+([^\r\n#]+)", text):
        items.extend(read_groups("Apache SSLOpenSSLConfCmd", match.group(1), location))

    return items


def parse_caddyfile(text: str, location: str) -> list[DiscoveryItem]:
    """Parse Caddyfile TLS subdirectives (protocols, ciphers, curves)."""
    items: list[DiscoveryItem] = []

    for match in re.finditer(r"(?im)^[^\S\n]*protocols\s+([^\r\n#]+)", text):
        for proto in match.group(1).split():
            low = proto.lower()
            if low in ("tls1.0", "tls1.1", "ssl3.0"):
                items.append(
                    make_discovery(
                        source="config",
                        location=location,
                        primitive="sha-1",
                        detail=f"Caddyfile tls protocols enables deprecated `{proto}`",
                        internet_facing=True,
                    )
                )

    for match in re.finditer(r"(?im)^[^\S\n]*ciphers\s+([^\r\n#]+)", text):
        for prim, desc in parse_cipher_list(match.group(1)):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"Caddyfile tls ciphers: {desc}",
                    internet_facing=True,
                )
            )

    for match in re.finditer(r"(?im)^[^\S\n]*curves\s+([^\r\n#]+)", text):
        items.extend(read_groups("Caddyfile tls curves", match.group(1), location, openssl=False))

    return items


def parse_haproxy_config(text: str, location: str) -> list[DiscoveryItem]:
    """Parse HAProxy TLS directives (ssl-default-bind-ciphers, ssl-min-ver, force-tlsv10/11)."""
    items: list[DiscoveryItem] = []
    for match in re.finditer(
        r"(?im)^[^\S\n]*(?:ssl-default-bind-options|bind)\b[^\r\n#]*\b(force-tlsv1[01]|ssl-min-ver\s+TLSv1(?:\.[01])?(?!\.\d))\b",
        text,
    ):
        items.append(
            make_discovery(
                source="config",
                location=location,
                primitive="sha-1",
                detail=f"HAProxy enables deprecated TLS 1.0/1.1 (`{match.group(1)}`)",
                internet_facing=True,
            )
        )
    for match in re.finditer(r"(?im)^[^\S\n]*ssl-default-bind-ciphers\s+([^\r\n#]+)", text):
        for prim, desc in parse_cipher_list(match.group(1)):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"HAProxy ssl-default-bind-ciphers: {desc}",
                    internet_facing=True,
                )
            )
    for match in re.finditer(r"(?im)^[^\S\n]*ssl-default-bind-curves\s+([^\r\n#]+)", text):
        items.extend(read_groups("HAProxy ssl-default-bind-curves", match.group(1), location))
    return items


def parse_postgresql_config(text: str, location: str) -> list[DiscoveryItem]:
    """Parse PostgreSQL postgresql.conf TLS directives."""
    items: list[DiscoveryItem] = []
    for match in re.finditer(
        r"(?im)^[^\S\n]*ssl_min_protocol_version\s*=\s*['\"]?(TLSv1(?:\.[01])?)(?!\.\d)['\"]?",
        text,
    ):
        items.append(
            make_discovery(
                source="config",
                location=location,
                primitive="sha-1",
                detail=f"PostgreSQL ssl_min_protocol_version enables deprecated `{match.group(1)}`",
                internet_facing=False,
            )
        )
    for match in re.finditer(r"(?im)^[^\S\n]*ssl_ciphers\s*=\s*['\"]([^'\"]+)['\"]", text):
        for prim, desc in parse_cipher_list(match.group(1)):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"PostgreSQL ssl_ciphers: {desc}",
                    internet_facing=False,
                )
            )
    for match in re.finditer(r"(?im)^[^\S\n]*(ssl_groups|ssl_ecdh_curve)[^\S\n]*=([^\r\n#]+)", text):
        items.extend(
            read_groups(f"PostgreSQL {match.group(1)}", match.group(2), location, internet_facing=False)
        )
    return items


def parse_openssl_config(text: str, location: str) -> list[DiscoveryItem]:
    """Parse the TLS settings of an openssl.cnf: Groups, CipherString and MinProtocol."""
    items: list[DiscoveryItem] = []
    for match in re.finditer(r"(?im)^[^\S\n]*(?:Groups|Curves)[^\S\n]*=([^\r\n#]+)", text):
        items.extend(read_groups("OpenSSL Groups", match.group(1), location))
    for match in re.finditer(r"(?im)^[^\S\n]*CipherString[^\S\n]*=([^\r\n#]+)", text):
        for prim, desc in parse_cipher_list(match.group(1).strip()):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"OpenSSL CipherString: {desc}",
                    internet_facing=True,
                )
            )
    for match in re.finditer(
        r"(?im)^[^\S\n]*MinProtocol[^\S\n]*=[^\S\n]*(SSLv3|TLSv1(?:\.[01])?)(?![.\d])", text
    ):
        items.append(
            make_discovery(
                source="config",
                location=location,
                primitive="sha-1",
                detail=f"OpenSSL MinProtocol enables deprecated `{match.group(1)}`",
                internet_facing=True,
            )
        )
    return items


def is_supported_config_file(path: Path) -> bool:
    """Return True if a filename matches supported server/SSH/DB config conventions."""
    low = path.name.lower()
    if low in (
        "sshd_config",
        "ssh_config",
        "nginx.conf",
        "caddyfile",
        "httpd.conf",
        "ssl.conf",
        "haproxy.cfg",
        "postgresql.conf",
    ):
        return True
    if low.endswith(".caddy") or low.endswith("sshd_config"):
        return True
    if path.suffix.lower() in (".conf", ".cfg", ".cnf"):
        return True
    return False


def note_fallbacks(items: list[DiscoveryItem]) -> list[DiscoveryItem]:
    """Mark the classical key exchange that a config only keeps for older clients.

    That is so when a group list names the hybrid group before any classical one. The ECDHE and
    DHE cipher suites then serve TLS 1.2 clients only, since TLS 1.3 takes the group list.
    """
    groups = [
        item for item in items
        if item.finding.category is Category.KEY_EXCHANGE and "cipher" not in item.detail.lower()
    ]
    if not groups or groups[0].finding.exposure is not Exposure.ACCEPTABLE:
        return items
    return [
        replace(item, detail=f"{item.detail} ({BEHIND_HYBRID_NOTE})")
        if item.finding.category is Category.KEY_EXCHANGE
        and item.finding.exposure is Exposure.BROKEN
        and item.confidence != "low"
        else item
        for item in items
    ]


def scan_config_text(path: Path, text: str, location: str) -> list[DiscoveryItem]:
    """Detect config format from filename and directives, returning discovered items."""
    if is_ipsec(text):
        return parse_ipsec_config(text, location)  # each connection is judged by itself
    return note_fallbacks(_read_config(path, text, location))


def _read_config(path: Path, text: str, location: str) -> list[DiscoveryItem]:
    low = path.name.lower()
    if low in ("sshd_config", "ssh_config") or "kexalgorithms" in text.lower() or "hostkeyalgorithms" in text.lower():
        return parse_sshd_config(text, location)
    if low == "caddyfile" or low.endswith(".caddy"):
        return parse_caddyfile(text, location)
    if low == "haproxy.cfg" or "ssl-default-bind-" in text.lower():
        return parse_haproxy_config(text, location)
    if low == "postgresql.conf" or "ssl_min_protocol_version" in text.lower():
        return parse_postgresql_config(text, location)
    if path.suffix.lower() == ".cnf":
        return parse_openssl_config(text, location)

    items: list[DiscoveryItem] = []
    if re.search(r"(?im)(?:^|[;{}])[^\S\n]*ssl_(?:protocols|ciphers|ecdh_curve)\b", text):
        items.extend(parse_nginx_config(text, location))
    if re.search(r"(?im)^[^\S\n]*SSL(?:Protocol|CipherSuite|OpenSSLConfCmd)\b", text):
        items.extend(parse_apache_config(text, location))
    return items
