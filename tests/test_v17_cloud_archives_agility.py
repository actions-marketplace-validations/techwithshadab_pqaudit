import io
import json
from pathlib import Path
import tarfile
import tempfile
import zipfile

from pqaudit.agility import compute_crypto_agility
from pqaudit.archivescan import scan_archive_file
from pqaudit.classify import Exposure
from pqaudit.cloudscan import scan_cloud_text
from pqaudit.filescan import scan_path
from pqaudit.htmlreport import render_html
from pqaudit.inventory import make_discovery
from pqaudit.report import AuditReport, render_markdown, render_text
from pqaudit.risk import Priority, build_remediation_plan
from pqaudit.scan import scan_environment
from pqaudit.tls import TLSProbeResult


def test_terraform_aws_gcp_azure_kms_and_tls_scanning():
    tf_code = """
resource "aws_kms_key" "signing" {
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "symmetric_data" {
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}

resource "aws_acm_certificate" "edge" {
  key_algorithm = "EC_prime256v1"
}

resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}

resource "google_kms_crypto_key" "pqc_sign" {
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"
  }
}

resource "google_kms_crypto_key" "eth_key" {
  version_template {
    algorithm = "EC_SIGN_SECP256K1_SHA256"
  }
}

resource "azurerm_key_vault_key" "weak_rsa" {
  key_type = "RSA"
  key_size = 1024
}
"""
    items = scan_cloud_text(Path("main.tf"), tf_code, "main.tf")
    by_loc = {i.location: (i.finding.primitive, i.finding.exposure, i.detail) for i in items}

    assert any("aws_kms_key.signing" in k and v[0] == "RSA" for k, v in by_loc.items())
    assert any("aws_kms_key.symmetric_data" in k and v[0] == "AES-256" and v[1] is Exposure.ACCEPTABLE for k, v in by_loc.items())
    assert any("aws_acm_certificate.edge" in k and v[0] == "ECDSA" for k, v in by_loc.items())
    assert any("aws_lb_listener.https" in k and v[0] == "SHA-1" for k, v in by_loc.items())
    assert any("google_kms_crypto_key.pqc_sign" in k and v[0] == "ML-DSA-65 (FIPS 204)" and v[1] is Exposure.ACCEPTABLE for k, v in by_loc.items())
    assert any("google_kms_crypto_key.eth_key" in k and v[0] == "secp256k1" for k, v in by_loc.items())
    assert any("azurerm_key_vault_key.weak_rsa" in k and "classically weak < 2048 bits" in v[2] for k, v in by_loc.items())

    # Weak Azure RSA-1024 escalates to P0
    plan = build_remediation_plan(items, data_lifetime_years=1.0, quantum_horizon_years=10.0)
    azure_entry = [e for e in plan if "weak_rsa" in e.item.location][0]
    assert azure_entry.priority is Priority.P0


def test_cloudformation_and_k8s_cert_manager_scanning():
    cfn_json = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "AppKey": {"Type": "AWS::KMS::Key", "Properties": {"KeySpec": "ECC_SECG_P256K1"}},
            "WebCert": {"Type": "AWS::CertificateManager::Certificate", "Properties": {"KeyAlgorithm": "RSA_2048"}},
            "AlbHttps": {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {"SslPolicy": "ELBSecurityPolicy-TLS-1-0-2015-04"}},
        },
    })
    cfn_items = scan_cloud_text(Path("stack.json"), cfn_json, "stack.json")
    cfn_prims = {i.finding.primitive for i in cfn_items}
    assert {"secp256k1", "RSA", "SHA-1"} <= cfn_prims

    k8s_yaml = """
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: legacy-portal-cert
spec:
  duration: 17520h
  privateKey:
    algorithm: RSA
    size: 2048
"""
    k8s_items = scan_cloud_text(Path("cert.yaml"), k8s_yaml, "cert.yaml")
    assert len(k8s_items) == 1
    assert k8s_items[0].source == "k8s_pki"
    assert k8s_items[0].finding.primitive == "RSA"
    assert ">365d" in k8s_items[0].detail


def test_archive_jar_wheel_and_nested_oci_tarball_scanning():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # 1. Java JAR with BouncyCastle manifest & embedded RSA key
        jar_path = root / "service.jar"
        with zipfile.ZipFile(jar_path, "w") as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Implementation-Vendor: org.bouncycastle\n")
            zf.writestr("keys/server.key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n")

        # 2. Python wheel with METADATA dependency
        whl_path = root / "pkg-1.0.0-py3-none-any.whl"
        with zipfile.ZipFile(whl_path, "w") as zf:
            zf.writestr("pkg-1.0.0.dist-info/METADATA", "Name: pkg\nRequires-Dist: cryptography>=44.0\n")

        # 3. Nested OCI container tarball (docker save layout with layer.tar)
        layer_buf = io.BytesIO()
        with tarfile.open(fileobj=layer_buf, mode="w") as ltf:
            cfg_bytes = b"ssl_protocols TLSv1.1 TLSv1.2;\nssl_ecdh_curve X25519;\n"
            ti = tarfile.TarInfo(name="etc/nginx/nginx.conf")
            ti.size = len(cfg_bytes)
            ltf.addfile(ti, io.BytesIO(cfg_bytes))
            lib_bytes = b"\x7fELF"
            ti2 = tarfile.TarInfo(name="usr/lib/liboqs.so.0")
            ti2.size = len(lib_bytes)
            ltf.addfile(ti2, io.BytesIO(lib_bytes))

        oci_path = root / "image.tar"
        with tarfile.open(oci_path, "w") as otf:
            lb = layer_buf.getvalue()
            lti = tarfile.TarInfo(name="abc123/layer.tar")
            lti.size = len(lb)
            otf.addfile(lti, io.BytesIO(lb))

        jar_items = scan_archive_file(jar_path, "service.jar")
        assert any("MANIFEST.MF" in i.location for i in jar_items)
        assert any("server.key" in i.location and i.finding.primitive == "RSA" for i in jar_items)

        whl_items = scan_archive_file(whl_path, "pkg.whl")
        assert any("METADATA" in i.location and i.finding.primitive == "ECDH" for i in whl_items)

        oci_items = scan_archive_file(oci_path, "image.tar")
        assert any("nginx.conf" in i.location and i.finding.primitive == "SHA-1" for i in oci_items)
        assert any("liboqs.so.0" in i.location and i.finding.exposure is Exposure.ACCEPTABLE for i in oci_items)

        # End-to-end scan_path picks up all archives automatically
        all_items = scan_path(root)
        assert any(i.source == "archive" for i in all_items)


def test_crypto_agility_scoring_and_report_rendering():
    discoveries = [
        make_discovery(source="code", location="app.py:1", primitive="md5", detail="Hardcoded MD5"),
        make_discovery(
            source="code",
            location="web.js:5",
            primitive="ecdsa",
            detail="Hardcoded public-key or certificate pinning (Public-Key-Pins / pin-sha256) blocks crypto-agile rotation",
            internet_facing=True,
        ),
        make_discovery(
            source="k8s_pki",
            location="cert.yaml:1",
            primitive="rsa",
            detail="Certificate privateKey RSA (2048-bit; long-lived duration 17520h (>365d; reduces crypto-agility))",
            internet_facing=True,
        ),
    ]
    plan = build_remediation_plan(discoveries, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    bad_probe = TLSProbeResult(
        host="edge.example.com",
        port=443,
        protocol="TLSv1.3",
        cipher_name="TLS_AES_128_GCM_SHA256",
        cipher_bits=128,
        negotiated_group="X25519",
        hybrid_pqc_supported=False,
        middlebox_intolerance=True,
        cert_subject="CN=edge.example.com",
        cert_not_after=None,
        cert_key_algorithm="rsa",
        cert_key_bits=2048,
        cert_sig_hash="sha-256",
    )
    agility = compute_crypto_agility(plan, tls_probes=(bad_probe,))
    codes = {s.code for s in agility.signals}
    assert "HARDCODED_CODE_CRYPTO" in codes
    assert "PINNED_PUBLIC_KEY" in codes
    assert "UNMANAGED_OR_LONG_LIVED_CERTS" in codes
    assert "MISSING_HYBRID_PQC_TRANSPORT" in codes
    assert "MIDDLEBOX_MLKEM_DROP" in codes
    assert agility.score <= 40

    rep = AuditReport(
        environment=scan_environment(),
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        plan=plan,
        tls_probes=(bad_probe,),
    )
    assert "crypto_agility" in rep.to_dict()
    assert "Crypto-Agility Score:" in render_text(rep)
    assert "**Crypto-Agility Score:**" in render_markdown(rep)
    assert "Agility:" in render_html(rep)
