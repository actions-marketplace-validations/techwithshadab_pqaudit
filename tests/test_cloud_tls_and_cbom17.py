"""Load balancer, CloudFront and Envoy settings, CycloneDX 1.7, and the answers for the TLS lab."""

import json
from pathlib import Path

import pytest

from pqaudit import scan_path
from pqaudit.aggregate import aggregate_report_files, render_portfolio_cbom
from pqaudit.cbom import build_cbom, spec_17_properties
from pqaudit.classify import classify, list_primitives
from pqaudit.cli import main
from pqaudit.cloudscan import scan_cloud_text
from scripts.tls_lab import answers_for, check_report
from test_verify_fix_and_policy_rules import HYBRID, report_with, tls_probe


def found(name, text):
    return [(i.primitive, i.confidence) for i in scan_cloud_text(Path(name), text, name)]


@pytest.mark.parametrize(
    ("body", "primitive"),
    [
        ('protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"', "x25519mlkem768"),
        ('protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"', "ecdh"),
        ('protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09"', "sha-1"),
        ('protocol = "TLS"\n  ssl_policy = "ELBSecurityPolicy-FS-1-1-2019-08"', "sha-1"),
        ('protocol = "TLS"', "sha-1"),  # AWS then uses the policy of August 2016
        ('protocol = "HTTPS"\n  ssl_policy = var.p', None),
        ('protocol = "HTTP"', None),
    ],
)
def test_aws_listeners(body, primitive):
    items = found("m.tf", f'resource "aws_lb_listener" "a" {{\n  {body}\n}}\n')
    assert items == ([(primitive, "high")] if primitive else [])


def test_cloudfront_offers_hybrid_on_every_policy():
    head = 'resource "aws_cloudfront_distribution" "c" {\n  viewer_certificate {\n    minimum_protocol_version = '
    assert found("m.tf", f'{head}"TLSv1.2_2021"\n  }}\n}}\n') == [("x25519mlkem768", "high")]
    assert found("m.tf", f'{head}"TLSv1_2016"\n  }}\n}}\n') == [("sha-1", "high")]


def test_google_ssl_policy():
    def of(value):
        return found("m.tf", f'resource "google_compute_ssl_policy" "g" {{\n  post_quantum_key_exchange = "{value}"\n}}\n')

    assert of("DEFERRED") == [("ecdh", "high")] and of("ENABLED") == of("DEFAULT") == [("x25519mlkem768", "high")]


def test_aws_and_cert_manager_know_mldsa():
    assert found("m.tf", 'resource "aws_kms_key" "k" {\n  customer_master_key_spec = "ML_DSA_65"\n}\n') == [("ml-dsa-65", "high")]
    text = "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: a\nspec:\n  privateKey:\n    algorithm: MLDSA\n"
    assert found("c.yaml", text) == [("ml-dsa-44", "high")] and found("c.yaml", text + "    size: 87\n") == [("ml-dsa-87", "high")]


ENVOY = "# envoy.extensions.transport_sockets.tls.v3\ncommon_tls_context:\n"


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        ("  tls_certificates: []\n", [("ecdh", "low")]),
        ("  tls_params:\n    ecdh_curves: [X25519]\n", [("x25519", "high")]),
        ("  tls_params:\n    ecdh_curves:\n    - X25519MLKEM768  # new\n    - \"P-256\"\n", [("x25519mlkem768", "high"), ("ecdh", "high")]),
    ],
)
def test_envoy(settings, expected):
    assert found("envoy.yaml", ENVOY + settings) == expected


def test_a_fixed_envoy_file_is_not_urgent(tmp_path):
    from pqaudit.verify import FIXED, NOT_FIXED, verify_path

    path = tmp_path / "envoy.yaml"
    path.write_text(ENVOY + "  tls_params:\n    ecdh_curves: [X25519]\n", encoding="utf-8")
    assert verify_path(path).status == NOT_FIXED
    assert main(["remediate", str(path), "--apply"]) == 0
    assert verify_path(path).status == FIXED


# -- CycloneDX 1.7 -------------------------------------------------------------------------------------

# From cryptography-defs.schema.json, which CycloneDX 1.7 checks these fields against.
FAMILIES = set(
    "3DES AES ARIA Argon2 BLAKE2 BLAKE3 BLS Blowfish CAMELLIA CAST5 ChaCha20 DES DSA ECDH ECDSA ECIES EdDSA ElGamal "
    "FFDH HKDF HMAC IDEA LMS MD2 MD4 MD5 ML-DSA ML-KEM MQV PBKDF2 Poly1305 RC2 RC4 RIPEMD SEED SHA-1 SHA-2 SHA-3 "
    "SLH-DSA SM2 SM3 SM4 SRP Salsa20 Serpent Twofish XMSS bcrypt scrypt".split()
)
CURVES = {"other/Curve25519", "other/Curve448", "other/Ed25519", "other/Ed448", "secg/secp256k1", "bls/BLS12-381"}


def test_every_name_pqaudit_has_gives_names_cyclonedx_has():
    for name in {classify(p).primitive for p in list_primitives()}:
        fields = spec_17_properties(name)
        assert set(fields) <= {"algorithmFamily", "ellipticCurve", "parameterSetIdentifier"}
        assert fields.get("algorithmFamily", "AES") in FAMILIES, name
        assert fields.get("ellipticCurve", "secg/secp256k1") in CURVES, name


@pytest.mark.parametrize(
    ("name", "fields"),
    [
        ("AES-256", {"algorithmFamily": "AES", "parameterSetIdentifier": "256"}),
        ("AES (key size not seen)", {"algorithmFamily": "AES"}),
        ("SHA-1", {"algorithmFamily": "SHA-1"}),
        ("SHA-512/256", {"algorithmFamily": "SHA-2", "parameterSetIdentifier": "512/256"}),
        ("ML-KEM-768 (FIPS 203)", {"algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768"}),
        ("X25519", {"algorithmFamily": "ECDH", "ellipticCurve": "other/Curve25519"}),
        ("RSA", {}),  # Its families name the padding, which is not known here.
        ("Hybrid X25519MLKEM768", {}),
    ],
)
def test_names_in_17(name, fields):
    assert spec_17_properties(name) == fields


def test_16_stays_the_default_and_unchanged(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.sha256(b'x')\n", encoding="utf-8")
    report = report_with(items=scan_path(tmp_path))
    old, new = build_cbom(report), build_cbom(report, spec_version="1.7")
    assert old["specVersion"] == "1.6" and "algorithmFamily" not in json.dumps(old)
    assert new["specVersion"] == "1.7" and new["$schema"].endswith("bom-1.7.schema.json")
    assert new["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "SHA-2"
    with pytest.raises(ValueError, match="1.5"):
        build_cbom(report, spec_version="1.5")


def test_17_from_the_command_line_and_back_into_a_portfolio(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    target = tmp_path / "cbom.json"
    assert main(["audit", "--no-env", "--path", str(tmp_path / "a.py"), "--format", "cbom", "--cbom-spec", "1.7", "--output", str(target)]) == 0
    assert json.loads(target.read_text(encoding="utf-8"))["specVersion"] == "1.7"
    portfolio = aggregate_report_files([target])
    assert portfolio.repos[0].p0 == 1
    whole = json.loads(render_portfolio_cbom(portfolio, spec_version="1.7"))
    assert whole["specVersion"] == "1.7" and json.loads(render_portfolio_cbom(portfolio))["specVersion"] == "1.6"
    assert whole["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "MD5"


# -- the TLS scanner lab ---------------------------------------------------------------------------------


def test_lab_answers_say_only_what_a_probe_shows():
    assert answers_for(tls_probe(error="x")) == {}
    nothing = answers_for(tls_probe())
    assert set(nothing.values()) == {"no", "yes"} and nothing["any_hybrid_supported"] == "no"
    hybrid = answers_for(tls_probe(**HYBRID))
    assert hybrid == {"x25519mlkem768_supported": "yes", "any_hybrid_supported": "yes", "tls13_handshake_succeeds": "yes"}
    pure = answers_for(tls_probe(pq_status="supported_not_preferred", pq_group_supported="MLKEM768"))
    assert pure["any_pq_pure_supported"] == "yes" and "any_hybrid_supported" not in pure


def test_lab_check_fails_on_a_wrong_answer_and_on_fewer_right_ones(tmp_path):
    def outcome(right, wrong):
        path = tmp_path / "report.json"
        path.write_text(json.dumps({"counts": {"strict": {"correct": right, "wrong": wrong, "abstained": 0}}, "cells": []}), encoding="utf-8")
        return check_report(path)

    assert (outcome(59, 0), outcome(70, 0), outcome(59, 1), outcome(58, 0)) == (0, 0, 1, 1)
