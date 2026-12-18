import contextlib
import io
import json
from pathlib import Path
import tempfile

from pqaudit.cbom import build_cbom, render_cbom
from pqaudit.cli import main
from pqaudit.inventory import make_discovery
from pqaudit.report import AuditReport
from pqaudit.risk import build_remediation_plan
from pqaudit.scan import ScanResult


def test_build_cbom_cyclonedx_16_structure():
    items = [
        make_discovery(
            source="tls_endpoint",
            location="clinic.example:443",
            primitive="rsa",
            detail="RSA-2048 leaf cert",
            internet_facing=True,
        ),
        make_discovery(
            source="config",
            location="nginx.conf",
            primitive="x25519mlkem768",
            detail="Hybrid PQC group",
            internet_facing=True,
        ),
    ]
    plan = build_remediation_plan(items, data_lifetime_years=15.0, quantum_horizon_years=10.0)
    report = AuditReport(
        environment=ScanResult("3.12.8", "OpenSSL 3.0.15", ()),
        data_lifetime_years=15.0,
        quantum_horizon_years=10.0,
        plan=plan,
    )

    cbom = build_cbom(report, timestamp="2026-12-17T00:00:00Z", serial_number="urn:uuid:test-1")
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert cbom["serialNumber"] == "urn:uuid:test-1"
    assert len(cbom["components"]) == 2

    rsa_comp = next(c for c in cbom["components"] if c["name"] == "RSA")
    assert rsa_comp["type"] == "cryptographic-asset"
    assert rsa_comp["cryptoProperties"]["assetType"] == "algorithm"
    assert rsa_comp["cryptoProperties"]["oid"] == "1.2.840.113549.1.1.1"
    assert rsa_comp["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    props = {p["name"]: p["value"] for p in rsa_comp["properties"]}
    assert props["pqaudit:priority"] == "P0"
    assert props["pqaudit:hndl_at_risk"] == "true"

    # Valid JSON serialization
    parsed = json.loads(render_cbom(report))
    assert parsed["specVersion"] == "1.6"


def test_cli_audit_cbom_output():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "sshd_config").write_text("KexAlgorithms mlkem768x25519-sha256\n", encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["audit", "--no-env", "--path", str(root), "--format", "cbom"])
        assert code == 0
        cbom = json.loads(buf.getvalue())
        assert cbom["bomFormat"] == "CycloneDX"
        assert cbom["specVersion"] == "1.6"
        assert cbom["components"][0]["name"] == "Hybrid X25519MLKEM768"
