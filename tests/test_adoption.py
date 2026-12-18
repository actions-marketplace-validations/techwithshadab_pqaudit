import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile

from pqaudit.classify import Exposure, classify
from pqaudit.cli import main
from pqaudit.config import _parse_toml_fallback, load_config
from pqaudit.configs import parse_caddyfile, parse_sshd_config
from pqaudit.filescan import scan_path
from pqaudit.htmlreport import render_badge_svg, render_html
from pqaudit.inventory import make_discovery
from pqaudit.report import AuditReport
from pqaudit.risk import build_remediation_plan, compute_readiness_score
from pqaudit.sarif import build_sarif
from pqaudit.scan import ScanResult


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _make_pkcs8_pem(oid_hex: str) -> str:
    alg_id = _der_tlv(0x30, _der_tlv(0x06, bytes.fromhex(oid_hex)))
    pk_info = _der_tlv(0x30, _der_tlv(0x02, b"\x00") + alg_id + _der_tlv(0x04, b"\x00"))
    b64 = base64.b64encode(pk_info).decode("ascii")
    return f"-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n"


def test_expanded_classifier_kdfs_legacy_and_hybrid_aliases():
    for safe in ("argon2id", "bcrypt", "scrypt", "pbkdf2-sha256", "hkdf-sha384", "blake3", "x25519kyber768draft00", "secp256r1mlkem768"):
        assert classify(safe).exposure is Exposure.ACCEPTABLE

    for broken_classic in ("blowfish", "idea", "cast5"):
        assert classify(broken_classic).exposure is Exposure.CLASSICALLY_BROKEN

    assert classify("rsa-oaep").primitive == "RSA"
    assert classify("ecdsa-p256").primitive == "ECDSA"


def test_bugfixes_sshd_equals_caddy_rsa_and_multiline_toml():
    sshd_items = parse_sshd_config(
        "KexAlgorithms=diffie-hellman-group14-sha1,mlkem768x25519-sha256\nCiphers=aes128-ctr\n",
        "sshd_config",
    )
    prims = {i.finding.primitive for i in sshd_items}
    assert "SHA-1" in prims
    assert "Hybrid X25519MLKEM768" in prims
    assert "AES-128" in prims

    caddy_items = parse_caddyfile(
        "tls {\n  ciphers TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n}\n",
        "Caddyfile",
    )
    caddy_prims = {i.finding.primitive for i in caddy_items}
    assert {"ECDH", "RSA", "AES-128"} <= caddy_prims

    multiline_toml = """
[audit]
paths = [
    ".",
    "infra",
]
hosts = ['a.example:443', 'b.example:443']
"""
    parsed = _parse_toml_fallback(multiline_toml)
    assert parsed["audit"]["paths"] == [".", "infra"]
    assert parsed["audit"]["hosts"] == ["a.example:443", "b.example:443"]


def test_source_code_iac_and_pkcs8_scanning():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "app.py").write_text(
            "# hashlib.md5('comment should be ignored')\n"
            "import hashlib\n"
            "digest = hashlib.md5(b'secret')\n"
            "token = jwt.encode({}, key, algorithm='RS256')\n"
            "cache_key = hashlib.md5(b'non-crypto-cache')  # pqaudit: ignore\n"
            "legacy_key = hashlib.md5(b'legacy-compat')  # qrc: ignore\n",
            encoding="utf-8",
        )
        (root / "auth.js").write_text(
            "const h = crypto.createHash('sha1');\n"
            "const c = crypto.createCipheriv('aes-128-cbc', k, iv);\n",
            encoding="utf-8",
        )
        (root / "main.go").write_text(
            'package main\nimport "crypto/md5"\nfunc f() { _ = &tls.Config{MinVersion: tls.VersionTLS10} }\n',
            encoding="utf-8",
        )
        (root / "infra.tf").write_text(
            'ssl_policy = "ELBSecurityPolicy-2016-08"\n',
            encoding="utf-8",
        )
        # Test directory should be skipped for source code scanning
        tests_dir = root / "tests"
        tests_dir.mkdir()
        (tests_dir / "test_app.py").write_text("hashlib.md5(b'fixture')\n", encoding="utf-8")

        # PKCS#8 private key (RSA OID + RSA-PSS OID + Ed25519 OID + encrypted)
        (root / "rsa_pkcs8.key").write_text(_make_pkcs8_pem("2a864886f70d010101"), encoding="utf-8")
        (root / "rsapss_pkcs8.key").write_text(_make_pkcs8_pem("2a864886f70d01010a"), encoding="utf-8")
        (root / "ed25519_pkcs8.key").write_text(_make_pkcs8_pem("2b6570"), encoding="utf-8")
        (root / "enc.key").write_text(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF\n-----END ENCRYPTED PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        # Test directory key fixture should be excluded unless include_tests=True
        (tests_dir / "fixture.key").write_text(_make_pkcs8_pem("2a864886f70d010101"), encoding="utf-8")

        items = scan_path(root)
        locs = {i.location for i in items}
        assert "app.py:3" in locs
        assert "app.py:4" in locs
        assert "app.py:5" not in locs  # suppressed with `# pqaudit: ignore`
        assert "app.py:6" not in locs  # suppressed with legacy `# qrc: ignore`
        assert "auth.js:1" in locs
        assert "auth.js:2" in locs
        assert "main.go:2" in locs
        assert "main.go:3" in locs
        assert "infra.tf:1" in locs
        assert not any("tests/" in loc for loc in locs)

        items_with_tests = scan_path(root, include_tests=True)
        assert any("tests/fixture.key" in i.location for i in items_with_tests)

        by_loc = {i.location: i for i in items}
        assert by_loc["rsa_pkcs8.key"].finding.primitive == "RSA"
        assert by_loc["rsapss_pkcs8.key"].finding.primitive == "RSA"
        assert by_loc["ed25519_pkcs8.key"].finding.primitive == "Ed25519"
        assert by_loc["enc.key"].finding.exposure is Exposure.UNKNOWN


def test_readiness_score_sarif_html_badge_and_init():
    items = [
        make_discovery(source="code", location="app.py:12", primitive="md5", detail="Python hashlib.md5() call"),
        make_discovery(source="config", location="nginx.conf", primitive="x25519mlkem768", detail="Hybrid PQC"),
    ]
    plan = build_remediation_plan(items, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    score, grade = compute_readiness_score(plan)
    assert score == 75
    assert grade == "B"

    report = AuditReport(
        environment=ScanResult("3.12.8", "OpenSSL 3.0.15", ()),
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        plan=plan,
        scanned_paths=(".",),
    )

    sarif = build_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1  # OK item excluded
    res = sarif["runs"][0]["results"][0]
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app.py"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 12

    html_doc = render_html(report)
    assert "<!DOCTYPE html>" in html_doc
    assert "Grade B" in html_doc
    assert "app.py:12" in html_doc

    svg = render_badge_svg(score, grade)
    assert "<svg" in svg
    assert "75/100 (B)" in svg

    # Test pqaudit init + audit html + badge + CLI input validation
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cfg_file = root / "pqaudit.toml"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["init", "--profile", "clinic", "--output", str(cfg_file)])
        assert code == 0
        cfg = load_config(cfg_file)
        assert cfg.data_lifetime_years == 10.0
        assert cfg.resolve_data_lifetime("patient-portal.clinic.org:443") == 25.0

        # Refuses overwrite without --force
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            code_exists = main(["init", "--profile", "ngo", "--output", str(cfg_file)])
        assert code_exists == 2

        # HTML + SVG badge CLI output
        html_out = root / "audit.html"
        badge_out = root / "badge.svg"
        with contextlib.redirect_stdout(io.StringIO()):
            code_html = main([
                "audit", "--no-env", "--path", str(root),
                "--format", "html", "--output", str(html_out),
                "--badge", str(badge_out),
            ])
        assert code_html == 0
        assert html_out.is_file()
        assert badge_out.is_file()
        assert "100/100 (A)" in badge_out.read_text(encoding="utf-8")

        # Graceful validation errors for bad port & negative lifetime
        with contextlib.redirect_stderr(io.StringIO()):
            assert main(["scan", "--host", "example.com:notaport"]) == 2
            assert main(["audit", "--no-env", "--data-lifetime", "-5"]) == 2
