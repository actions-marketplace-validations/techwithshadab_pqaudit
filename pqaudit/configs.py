"""Infrastructure configuration scanners (sshd_config, nginx, Apache, Caddyfile)."""

from __future__ import annotations

from pathlib import Path
import re

from .classify import pq_group_primitive
from .inventory import DiscoveryItem, make_discovery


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
    "hmac-sha2-512": "sha-512",
    "hmac-sha2-512-etm@openssh.com": "sha-512",
    "hmac-sha2-256": "sha-256",
    "hmac-sha2-256-etm@openssh.com": "sha-256",
    "hmac-sha1": "sha-1",
    "hmac-sha1-etm@openssh.com": "sha-1",
    "hmac-md5": "md5",
    "hmac-md5-96": "md5",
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


def _parse_openssl_cipher_list(cipher_expr: str) -> list[tuple[str, str]]:
    """Extract primitives from an OpenSSL cipher list string (nginx/Apache)."""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for token in re.split(r"[:,\s]+", cipher_expr.strip().strip("'\"")):
        tok = token.strip()
        if not tok or tok.startswith("!") or tok.startswith("-"):
            continue
        upper = tok.upper()
        matches: list[tuple[str, str]] = []
        if "RC4" in upper:
            matches.append(("rc4", f"RC4 cipher `{tok}`"))
        if "3DES" in upper or "DES-CBC3" in upper:
            matches.append(("3des", f"3DES cipher `{tok}`"))
        if "MD5" in upper:
            matches.append(("md5", f"MD5 cipher `{tok}`"))
        if upper.endswith("-SHA") or upper.endswith("_SHA") or "SHA1" in upper:
            matches.append(("sha-1", f"SHA-1 MAC in `{tok}`"))
        if "AES128" in upper or "AES_128" in upper:
            matches.append(("aes-128", f"AES-128 cipher `{tok}`"))
        if "AES256" in upper or "AES_256" in upper:
            matches.append(("aes-256", f"AES-256 cipher `{tok}`"))
        if "CHACHA20" in upper:
            matches.append(("chacha20-poly1305", f"ChaCha20-Poly1305 cipher `{tok}`"))
        if "ECDHE" in upper:
            matches.append(("ecdh", f"ECDHE key exchange in `{tok}`"))
        elif "DHE" in upper or "EDH" in upper:
            matches.append(("dh", f"DHE key exchange in `{tok}`"))
        if "-RSA-" in upper or "_RSA_" in upper:
            matches.append(("rsa", f"RSA authentication in `{tok}`"))
        elif "-ECDSA-" in upper or "_ECDSA_" in upper:
            matches.append(("ecdsa", f"ECDSA authentication in `{tok}`"))
        for prim, desc in matches:
            if prim not in seen:
                seen.add(prim)
                results.append((prim, desc))
    return results


def _parse_curves(curve_expr: str) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    for token in re.split(r"[:,\s]+", curve_expr.strip().strip("'\";")):
        low = token.strip().lower()
        if not low:
            continue
        if "mlkem" in low or "kyber" in low:
            prim = pq_group_primitive(low)
        elif low in ("x25519", "x448"):
            prim = low
        elif low in ("prime256v1", "secp256r1", "p-256", "secp384r1", "p-384", "secp521r1", "p-521"):
            prim = "ecdh"
        else:
            continue
        if prim not in seen:
            seen.add(prim)
            results.append((prim, token.strip()))
    return results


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
        for prim, desc in _parse_openssl_cipher_list(value):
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
        for prim, curve in _parse_curves(value):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"Nginx ssl_ecdh_curve configures `{curve}`",
                    internet_facing=True,
                )
            )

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
        for prim, desc in _parse_openssl_cipher_list(expr):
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
        for prim, curve in _parse_curves(match.group(1)):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"Apache SSLOpenSSLConfCmd configures `{curve}`",
                    internet_facing=True,
                )
            )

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
        for prim, desc in _parse_openssl_cipher_list(match.group(1)):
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
        for prim, curve in _parse_curves(match.group(1)):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"Caddyfile tls curves configures `{curve}`",
                    internet_facing=True,
                )
            )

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
        for prim, desc in _parse_openssl_cipher_list(match.group(1)):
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
        for prim, curve in _parse_curves(match.group(1)):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"HAProxy ssl-default-bind-curves configures `{curve}`",
                    internet_facing=True,
                )
            )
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
        for prim, desc in _parse_openssl_cipher_list(match.group(1)):
            items.append(
                make_discovery(
                    source="config",
                    location=location,
                    primitive=prim,
                    detail=f"PostgreSQL ssl_ciphers: {desc}",
                    internet_facing=False,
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
    if path.suffix.lower() in (".conf", ".cfg"):
        return True
    return False


def scan_config_text(path: Path, text: str, location: str) -> list[DiscoveryItem]:
    """Detect config format from filename and directives, returning discovered items."""
    low = path.name.lower()
    if low in ("sshd_config", "ssh_config") or "kexalgorithms" in text.lower() or "hostkeyalgorithms" in text.lower():
        return parse_sshd_config(text, location)
    if low == "caddyfile" or low.endswith(".caddy"):
        return parse_caddyfile(text, location)
    if low == "haproxy.cfg" or "ssl-default-bind-" in text.lower():
        return parse_haproxy_config(text, location)
    if low == "postgresql.conf" or "ssl_min_protocol_version" in text.lower():
        return parse_postgresql_config(text, location)

    items: list[DiscoveryItem] = []
    if re.search(r"(?im)(?:^|[;{}])[^\S\n]*ssl_(?:protocols|ciphers|ecdh_curve)\b", text):
        items.extend(parse_nginx_config(text, location))
    if re.search(r"(?im)^[^\S\n]*SSL(?:Protocol|CipherSuite|OpenSSLConfCmd)\b", text):
        items.extend(parse_apache_config(text, location))
    return items
