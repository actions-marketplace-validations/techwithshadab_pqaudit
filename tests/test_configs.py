from pathlib import Path
import tempfile

import pytest

from pqaudit.classify import Exposure
from pqaudit.configs import (
    parse_apache_config,
    parse_caddyfile,
    parse_nginx_config,
    parse_sshd_config,
    scan_config_text,
)
from pqaudit.filescan import scan_path


def test_parse_sshd_config_pqc_and_legacy():
    cfg = """
    # Hardened + legacy test
    KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1
    Ciphers chacha20-poly1305@openssh.com,aes128-ctr,3des-cbc
    HostKeyAlgorithms ssh-ed25519,ssh-rsa
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha1
    """
    items = parse_sshd_config(cfg, "sshd_config")
    by_prim = {item.finding.primitive: item for item in items}

    assert by_prim["Hybrid X25519MLKEM768"].finding.exposure is Exposure.ACCEPTABLE
    assert by_prim["X25519"].finding.exposure is Exposure.BROKEN
    assert by_prim["SHA-1"].finding.exposure is Exposure.CLASSICALLY_BROKEN
    assert by_prim["3DES"].finding.exposure is Exposure.CLASSICALLY_BROKEN
    assert by_prim["ChaCha20-Poly1305"].finding.exposure is Exposure.ACCEPTABLE
    assert by_prim["AES-128"].finding.exposure is Exposure.WEAKENED
    assert by_prim["Ed25519"].finding.exposure is Exposure.BROKEN
    assert by_prim["RSA"].finding.exposure is Exposure.BROKEN


def test_parse_nginx_config_directives():
    cfg = """
    server {
        ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
        ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:!RC4:!MD5:DES-CBC3-SHA;
        ssl_ecdh_curve X25519MLKEM768:X25519;
    }
    """
    items = parse_nginx_config(cfg, "nginx.conf")
    prims = {item.finding.primitive for item in items}
    assert "SHA-1" in prims  # deprecated TLSv1.1 + SHA-1
    assert "3DES" in prims
    assert "RC4" not in prims  # negated with !
    assert "MD5" not in prims  # negated with !
    assert "Hybrid X25519MLKEM768" in prims
    assert "X25519" in prims


def test_parse_apache_and_caddy_configs():
    apache = """
    SSLProtocol all -SSLv3 -TLSv1 +TLSv1.1 +TLSv1.2
    SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256
    SSLOpenSSLConfCmd Groups X25519MLKEM768:prime256v1
    """
    a_items = parse_apache_config(apache, "ssl.conf")
    a_prims = {i.finding.primitive for i in a_items}
    assert "SHA-1" in a_prims  # +TLSv1.1 enabled
    assert "AES-128" in a_prims
    assert "Hybrid X25519MLKEM768" in a_prims

    caddy = """
    clinic.example {
        tls {
            protocols tls1.0 tls1.3
            curves x25519mlkem768 x25519
        }
    }
    """
    c_items = parse_caddyfile(caddy, "Caddyfile")
    c_prims = {i.finding.primitive for i in c_items}
    assert "SHA-1" in c_prims
    assert "Hybrid X25519MLKEM768" in c_prims


def test_scan_path_discovers_infra_configs():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "sshd_config").write_text("KexAlgorithms mlkem768x25519-sha256\n", encoding="utf-8")
        (root / "nginx.conf").write_text("ssl_ecdh_curve X25519MLKEM768;\n", encoding="utf-8")
        (root / "Caddyfile").write_text("tls {\n  curves x25519\n}\n", encoding="utf-8")

        items = scan_path(root)
        locs = {i.location for i in items}
        assert "sshd_config" in locs
        assert "nginx.conf" in locs
        assert "Caddyfile" in locs


def test_nginx_directives_are_found_wherever_they_sit_on_a_line():
    one_line = "server { ssl_protocols TLSv1.1 TLSv1.3; location / { return 404; } ssl_ecdh_curve X25519MLKEM768:X25519; }"
    split = "server {\n  ssl_protocols\n    TLSv1.1\n    TLSv1.3;\n  ssl_ecdh_curve\n    X25519MLKEM768:X25519;\n}\n"
    for text in (one_line, split):
        prims = {item.finding.primitive for item in scan_config_text(Path("nginx.conf"), text, "nginx.conf")}
        assert prims == {"SHA-1", "Hybrid X25519MLKEM768", "X25519"}, text
        # The format is recognised from the text too, when the name does not give it away.
        assert scan_config_text(Path("site.conf"), text, "site.conf")


def test_nginx_comments_are_not_configuration():
    text = "ssl_protocols TLSv1.3; # before; ssl_protocols TLSv1.1;\n# old; ssl_ecdh_curve secp384r1;\n"
    assert parse_nginx_config(text, "nginx.conf") == []


def _found(name: str, text: str) -> set[tuple[str, str]]:
    return {(i.finding.primitive, i.confidence) for i in scan_config_text(Path(name), text, name)}


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("nginx.conf", "server {{\n  ssl_ecdh_curve {};\n}}\n"),
        ("ssl.conf", "SSLOpenSSLConfCmd Groups {}\n"),
        ("haproxy.cfg", "global\n  ssl-default-bind-curves {}\n"),
        ("openssl.cnf", "[system_default_sect]\nGroups = {}\n"),
        ("postgresql.conf", "ssl_groups = '{}'\n"),
    ],
)
def test_openssl_group_lists_are_read_the_way_openssl_reads_them(name: str, text: str):
    hybrid, x25519 = ("Hybrid X25519MLKEM768", "high"), ("X25519", "high")
    listed = text.format("?*X25519MLKEM768/*X25519:-secp256r1")
    assert _found(name, listed) == {hybrid, x25519}
    # CVE-2026-2673: only a changed DEFAULT is affected, and the file cannot say which OpenSSL reads it.
    assert ("ECDH", "low") in _found(name, text.format("X25519MLKEM768:DEFAULT"))
    assert ("ECDH", "low") not in _found(name, text.format("DEFAULT"))


def test_default_groups_note_names_the_fixed_versions():
    items = scan_config_text(Path("nginx.conf"), "ssl_ecdh_curve DEFAULT:-X25519;\n", "nginx.conf")
    assert ["CVE-2026-2673" in i.detail and "3.5.6 or 3.6.2" in i.detail for i in items] == [True]


def test_openssl_cnf():
    text = "[system_default_sect]\nMinProtocol = TLSv1\nCipherString = ECDHE-RSA-RC4-SHA\n"
    primitives = {p for p, _ in _found("openssl.cnf", text)}
    assert {"SHA-1", "RC4"} <= primitives
    assert _found("openssl.cnf", "MinProtocol = TLSv1.2\n") == set()
    assert _found("my.cnf", "[mysqld]\nport = 3306\n") == set()
