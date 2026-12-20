import contextlib
import io
import json
from pathlib import Path
import tempfile

from pqaudit.astscan import scan_python_ast
from pqaudit.cli import main
from pqaudit.filescan import scan_path
from pqaudit.inventory import SuppressedFinding, extract_ignore_reason
from pqaudit.mcp import handle_mcp_request
from pqaudit.report import AuditReport, render_markdown, render_text
from pqaudit.risk import Priority, build_remediation_plan
from pqaudit.sbom import discover_from_sbom_dict, enrich_sbom_file
from pqaudit.scan import scan_environment


def test_python_ast_aliases_multiline_keysizes_and_confidence():
    code = """
import hashlib as h
from hashlib import sha1 as s1
from cryptography.hazmat.primitives.asymmetric import rsa as r, ec, mlkem, mldsa
from cryptography.hazmat.primitives.ciphers import algorithms
import jwt

# Aliased + multi-line RSA-1024 (classically weak -> P0)
k1 = r.generate_private_key(
    public_exponent=65537,
    key_size=1024,
)

# Standard RSA-2048
k2 = r.generate_private_key(public_exponent=65537, key_size=2048)

# SECP256K1 detection
k3 = ec.generate_private_key(ec.SECP256K1())

# usedforsecurity=False confidence downgrade
c = h.md5(b"cache", usedforsecurity=False)

# Aliased SHA-1 with audited suppression reason
git_blob = s1(b"blob")  # pqaudit: ignore reason="Git object ID checksum"

# Multi-line JWT RS256
tok = jwt.encode(
    {"sub": "1"},
    "key",
    algorithm="RS256",
)

# 16-byte AES-128 key literal
aes = algorithms.AES(b"0123456789abcdef")

# FIPS 203 ML-KEM-1024 & FIPS 204 ML-DSA-87
pq_kem = mlkem.MLKEM1024PrivateKey.generate()
pq_sig = mldsa.MLDSA87PrivateKey.generate()
"""
    suppressed: list[SuppressedFinding] = []
    items = scan_python_ast(code, "app.py", suppressed_out=suppressed)
    assert items is not None

    by_prim_detail = [(i.finding.primitive, i.detail, i.confidence) for i in items]
    # RSA-1024 flagged classically weak & escalated to P0 in risk engine
    assert any(p == "RSA" and "RSA-1024" in d and "classically weak < 2048 bits" in d for p, d, _ in by_prim_detail)
    assert any(p == "RSA" and "RSA-2048" in d for p, d, _ in by_prim_detail)
    assert any(p == "secp256k1" for p, _, _ in by_prim_detail)
    # usedforsecurity=False yields the non_security confidence tier, which is the
    # field the risk engine keys on for a 0 deduction (not a substring of the detail).
    assert any(p == "MD5" and conf == "non_security" and "usedforsecurity=False" in d for p, d, conf in by_prim_detail)
    assert any(p == "RSA" and "RS256" in d for p, d, _ in by_prim_detail)
    assert any(p == "AES-128" and conf == "high" for p, _, conf in by_prim_detail)
    assert any(p == "ML-KEM-1024 (FIPS 203)" for p, _, _ in by_prim_detail)
    assert any(p == "ML-DSA-87 (FIPS 204)" for p, _, _ in by_prim_detail)

    # Audited suppression recorded with reason
    assert len(suppressed) == 1
    assert suppressed[0].primitive == "sha-1"
    assert suppressed[0].reason == "Git object ID checksum"

    # Risk engine escalates RSA-1024 to P0
    plan = build_remediation_plan(items, data_lifetime_years=1.0, quantum_horizon_years=10.0)
    rsa1024 = [e for e in plan if "RSA-1024" in e.item.detail]
    assert len(rsa1024) == 1
    assert rsa1024[0].priority is Priority.P0


def test_lockfile_scanners_all_seven_formats():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "uv.lock").write_text(
            'version = 1\n\n[[package]]\nname = "cryptography"\nversion = "46.0.3"\n',
            encoding="utf-8",
        )
        (root / "poetry.lock").write_text(
            '[[package]]\nname = "pyjwt"\nversion = "2.9.0"\n',
            encoding="utf-8",
        )
        (root / "package-lock.json").write_text(
            json.dumps({
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo"},
                    "node_modules/jsonwebtoken": {"version": "9.0.2"},
                    "node_modules/@noble/secp256k1": {"version": "2.1.0"},
                },
            }),
            encoding="utf-8",
        )
        (root / "pnpm-lock.yaml").write_text(
            "lockfileVersion: '9.0'\npackages:\n  ethers@6.13.0:\n    resolution: {}\n",
            encoding="utf-8",
        )
        (root / "yarn.lock").write_text(
            '"jose@^5.2.0":\n  version "5.2.0"\n',
            encoding="utf-8",
        )
        (root / "Cargo.lock").write_text(
            '[[package]]\nname = "aws-lc-rs"\nversion = "1.12.0"\n\n[[package]]\nname = "ring"\nversion = "0.17.8"\n',
            encoding="utf-8",
        )
        (root / "go.sum").write_text(
            "github.com/cloudflare/circl v1.5.0 h1:abc=\n"
            "golang.org/x/crypto v0.31.0 h1:def=\n",
            encoding="utf-8",
        )

        items = scan_path(root)
        locs = {i.location for i in items}
        assert "uv.lock (cryptography)" in locs
        assert "poetry.lock (pyjwt)" in locs
        assert "package-lock.json (jsonwebtoken)" in locs
        assert "package-lock.json (@noble/secp256k1)" in locs
        assert "pnpm-lock.yaml (ethers)" in locs
        assert "yarn.lock (jose)" in locs
        assert "Cargo.lock (aws-lc-rs)" in locs
        assert "Cargo.lock (ring)" in locs
        assert "go.sum (github.com/cloudflare/circl)" in locs
        assert "go.sum (golang.org/x/crypto)" in locs
        assert all(i.source == "lockfile" and i.confidence == "medium" for i in items)


def test_sbom_to_cbom_enrichment_cyclonedx_spdx_cli_and_mcp():
    cdx_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {"name": "cryptography", "version": "44.0.0", "purl": "pkg:pypi/cryptography@44.0.0"},
            {"name": "aws-lc-rs", "version": "1.12.0", "purl": "pkg:cargo/aws-lc-rs@1.12.0"},
            {"name": "openssl", "version": "3.0.15", "purl": "pkg:deb/debian/openssl@3.0.15"},
            {"name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"},
        ],
    }
    cdx_items = discover_from_sbom_dict(cdx_sbom, "app-sbom.json")
    assert len(cdx_items) == 3
    assert any(i.finding.primitive == "Hybrid X25519MLKEM768" for i in cdx_items)

    spdx_sbom = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "name": "jsonwebtoken",
                "versionInfo": "9.0.2",
                "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/jsonwebtoken@9.0.2"}],
            },
            {
                "name": "liboqs",
                "versionInfo": "0.12.0",
                "externalRefs": [],
            },
        ],
    }
    spdx_items = discover_from_sbom_dict(spdx_sbom, "spdx.json")
    assert len(spdx_items) == 2

    with tempfile.TemporaryDirectory() as tmp:
        sbom_path = Path(tmp) / "bom.json"
        sbom_path.write_text(json.dumps(cdx_sbom), encoding="utf-8")

        report = enrich_sbom_file(sbom_path, data_lifetime_years=10.0, quantum_horizon_years=10.0)
        assert len(report.plan) == 3

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["enrich-sbom", str(sbom_path), "--format", "cbom"])
        assert rc == 0
        cbom = json.loads(buf.getvalue())
        assert cbom["bomFormat"] == "CycloneDX"
        assert cbom["specVersion"] == "1.6"
        assert len(cbom["components"]) == 3

        # MCP enrich_sbom tool
        mcp_resp = handle_mcp_request({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "enrich_sbom", "arguments": {"sbom_path": str(sbom_path)}},
        })
        assert mcp_resp is not None
        assert mcp_resp["result"]["isError"] is False
        mcp_payload = json.loads(mcp_resp["result"]["content"][0]["text"])
        assert mcp_payload["summary"]["OK"] >= 1


def test_audited_suppression_reasons_in_reports():
    assert extract_ignore_reason("x = 1  # pqaudit: ignore reason=\"legacy digest\"") == "legacy digest"
    assert extract_ignore_reason("x = 1  # pqaudit: ignore - cache key") == "cache key"
    assert extract_ignore_reason("x = 1  # pqaudit: ignore") == "unspecified"
    assert extract_ignore_reason("x = 1") is None

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "cache.py").write_text(
            'import hashlib\nh = hashlib.md5(b"k")  # pqaudit: ignore reason="non-crypto cache key"\n',
            encoding="utf-8",
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["audit", "--no-env", "--path", str(root), "--format", "json"])
        assert rc == 0
        data = json.loads(buf.getvalue())
        assert data["summary"]["P0"] == 0
        assert len(data["suppressed_findings"]) == 1
        assert data["suppressed_findings"][0]["reason"] == "non-crypto cache key"

        rep = AuditReport(
            environment=scan_environment(),
            data_lifetime_years=5.0,
            quantum_horizon_years=10.0,
            plan=(),
            suppressed_findings=(
                SuppressedFinding("cache.py:2", "md5", "non-crypto cache key", "Python hashlib MD5 call"),
            ),
        )
        assert "Suppressed Findings Audit Trail (1)" in render_text(rep)
        assert "non-crypto cache key" in render_markdown(rep)
