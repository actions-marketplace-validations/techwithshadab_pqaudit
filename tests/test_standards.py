import contextlib
import io
import json
from pathlib import Path

import pytest

import pqaudit
from pqaudit.algnames import parse_algorithm
from pqaudit.classify import Exposure, classify, list_primitives, pq_group_primitive
from pqaudit.cli import main
from pqaudit.configs import parse_nginx_config, parse_sshd_config
from pqaudit.inventory import DiscoveryItem, make_discovery
from pqaudit.policy import evaluate_policy
from pqaudit.report import AuditReport
from pqaudit.risk import Priority, assess_item, build_remediation_plan, compute_readiness_assessment
from pqaudit.standards import AUTHORITATIVE_STANDARDS, STANDARDS_LAST_REVIEWED


def test_comprehensive_classical_and_pqc_coverage():
    # Classical broken additions
    for broken in ("md2", "md4", "rc2", "blowfish", "idea", "cast5"):
        f = classify(broken)
        assert f.exposure is Exposure.CLASSICALLY_BROKEN
        assert f.cnsa2_status == "prohibited"

    # Classical Shor-broken additions
    for shor in ("secp256k1", "es256k", "brainpoolp256r1", "sm2", "ecies", "ecmqv", "srp", "paillier", "bls12-381", "schnorr"):
        f = classify(shor)
        assert f.exposure is Exposure.BROKEN

    # Grover-weakened / legacy short-digest additions
    for grover in ("ripemd160", "aria-128", "sm4", "seed", "sha-224", "sha3-224"):
        assert classify(grover).exposure is Exposure.WEAKENED

    # NIST IR 8547 Table 8 plans no transition for these, or they are as strong as one that it lists.
    for kept in ("sha-256", "sha3-256", "shake128", "sha-512/256", "blake2s", "sm3"):
        assert classify(kept).exposure is Exposure.ACCEPTABLE

    # NSA CNSA 2.0 approved algorithms
    for cnsa in ("ml-kem-1024", "ml-dsa-87", "lms", "hss", "xmss", "xmss-mt", "aes-256", "sha-384", "sha-512"):
        f = classify(cnsa)
        assert f.exposure is Exposure.ACCEPTABLE
        assert f.cnsa2_status == "approved"

    # Emerging & BSI/ISO PQC standards
    for pqc in ("ml-kem-512", "ml-kem-768", "ml-dsa-44", "ml-dsa-65", "slh-dsa-256f", "fn-dsa", "falcon-512", "hqc", "classic-mceliece", "frodokem", "secp384r1mlkem1024"):
        assert classify(pqc).exposure is Exposure.ACCEPTABLE

    assert len(list_primitives()) >= 60


def test_cli_standards_command_text_and_json():
    assert len(AUTHORITATIVE_STANDARDS) >= 8
    assert STANDARDS_LAST_REVIEWED

    buf_txt = io.StringIO()
    with contextlib.redirect_stdout(buf_txt):
        code1 = main(["standards"])
    assert code1 == 0
    txt = buf_txt.getvalue()
    assert "FIPS 203" in txt
    assert "CNSA 2.0" in txt
    assert "HQC" in txt

    buf_json = io.StringIO()
    with contextlib.redirect_stdout(buf_json):
        code2 = main(["standards", "--format", "json"])
    assert code2 == 0
    payload = json.loads(buf_json.getvalue())
    assert payload["last_reviewed"] == STANDARDS_LAST_REVIEWED
    authorities = {entry["authority"] for entry in payload["standards"]}
    assert {"NIST", "NSA", "IETF"} <= authorities


def test_ir_8547_dates_are_complete_on_every_classical_public_key_algorithm():
    # The final report deprecates these after 2030 at every approved strength. Four
    # of them used to show only the 2035 date.
    for name in ("rsa", "ecdsa", "ecdh", "dh", "ed25519", "ed448", "x25519", "x448"):
        standards = classify(name).standards
        assert "deprecated after 2030" in standards and "disallowed after 2035" in standards, name

    ir8547 = next(s for s in AUTHORITATIVE_STANDARDS if s.identifier == "NIST IR 8547")
    assert ir8547.url.endswith("/ir/8547/final")
    assert "Final" in ir8547.status


def test_unpublished_standards_are_not_described_as_drafts():
    fn_dsa, hqc = classify("falcon-512"), classify("hqc-256")
    assert "no public draft" in fn_dsa.standards and "FIPS 206 draft" not in fn_dsa.primitive
    assert "not standardised" in hqc.primitive


@pytest.mark.parametrize(
    ("draft", "successor"),
    [("kyber768", "FIPS 203"), ("dilithium3", "FIPS 204"), ("sphincs+", "FIPS 205"),
     ("x25519kyber768draft00", "X25519MLKEM768")],
)  # fmt: skip
def test_round_3_drafts_are_not_reported_as_the_final_standard(draft, successor):
    finding = classify(draft)
    assert "pre-standard draft" in finding.primitive
    assert successor in finding.replacement
    for final in ("ML-KEM", "ML-DSA", "SLH-DSA"):
        assert final not in finding.primitive

    item = make_discovery(source="code", location="kem.c:4", primitive=draft, detail="draft algorithm")
    entry = assess_item(item)
    assert entry.priority is Priority.P2
    assert successor in entry.next_step
    assessment = compute_readiness_assessment(build_remediation_plan([item], data_lifetime_years=5.0))
    assert all(step.category != "credit" for step in assessment.waterfall)


def test_sntrup761_has_its_own_entry_everywhere():
    for name in ("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"):
        finding = classify(name)
        assert "ML-KEM" not in finding.primitive and "MLKEM" not in finding.primitive
        assert finding.cnsa2_status == "not-listed"
        assert "RFC 9941" in finding.standards
    items = parse_sshd_config("KexAlgorithms sntrup761x25519-sha512@openssh.com\n", "sshd_config")
    assert [i.finding.primitive for i in items] == ["Hybrid sntrup761x25519"]


@pytest.mark.parametrize(
    ("group", "primitive"),
    [("X25519MLKEM768", "Hybrid X25519MLKEM768"), ("SecP256r1MLKEM768", "Hybrid SecP256r1MLKEM768"),
     ("SecP384r1MLKEM1024", "Hybrid SecP384r1MLKEM1024"), ("MLKEM1024", "ML-KEM-1024 (FIPS 203)"),
     ("X25519Kyber768Draft00", "Hybrid X25519Kyber768 (pre-standard draft)")],
)  # fmt: skip
def test_tls_groups_are_named_as_what_they_are(group, primitive):
    assert classify(pq_group_primitive(group)).primitive == primitive
    items = parse_nginx_config(f"ssl_ecdh_curve {group}:X25519;\n", "nginx.conf")
    assert primitive in {i.finding.primitive for i in items}


def test_cnsa_dates_match_the_current_nsa_faq():
    cnsa = next(s for s in AUTHORITATIVE_STANDARDS if s.identifier == "CNSA 2.0")
    for date in ("1 Jan 2027", "31 Dec 2030", "31 Dec 2031"):
        assert date in cnsa.key_deadline
    assert "2033" not in cnsa.key_deadline + cnsa.status


def test_standards_log_and_module_agree_on_the_review_date():
    log = (Path(__file__).resolve().parent.parent / "docs" / "PQC_STANDARDS_LOG.md").read_text(encoding="utf-8")
    assert f"**Last reviewed:** `{STANDARDS_LAST_REVIEWED}`" in log
    assert f"| `{STANDARDS_LAST_REVIEWED}` |" in log


def test_classic_mceliece_follows_the_bsi_notice():
    finding = classify("classic-mceliece")
    assert finding.exposure is Exposure.ACCEPTABLE  # no practical attack, and not broken by Shor
    assert "not advised for new systems" in finding.primitive
    assert "none required" not in finding.replacement
    item = make_discovery(source="code", location="kem.c:4", primitive="mceliece", detail="KEM")
    entry = assess_item(item)
    assert entry.priority is Priority.P3
    assert "Do not extend its use" in entry.next_step


def _audit(item: DiscoveryItem) -> AuditReport:
    return AuditReport(
        environment=pqaudit.ScanResult("3.12", "OpenSSL", ()),
        data_lifetime_years=5.0,
        quantum_horizon_years=10.0,
        plan=build_remediation_plan([item], data_lifetime_years=5.0),
    )


@pytest.mark.parametrize(
    ("primitive", "reason"),
    [
        ("x25519mlkem768", "requires ML-KEM-1024"),
        ("secp256r1mlkem768", "requires ML-KEM-1024"),
        ("secp384r1mlkem1024", "advises against hybrids"),
        ("composite-ml-dsa-65", "requires ML-DSA-87"),
        ("composite-ml-dsa-87", "advises against hybrids"),
    ],
)
def test_cnsa_policy_says_why_a_hybrid_is_not_enough(primitive, reason):
    item = make_discovery(source="tls", location="tls://a.example:443", primitive=primitive, detail="live probe")
    result = evaluate_policy(_audit(item), policy_id="cnsa-2.0")
    assert [v.rule for v in result.warnings] == ["CNSA2_NOT_APPROVED"]
    assert reason in result.warnings[0].message
    assert not result.violations


def test_cnsa_policy_accepts_ml_kem_1024():
    item = make_discovery(source="tls", location="tls://a.example:443", primitive="ml-kem-1024", detail="live probe")
    result = evaluate_policy(_audit(item), policy_id="cnsa-2.0")
    assert result.passed and not result.warnings


@pytest.mark.parametrize(
    ("name", "primitive"),
    [
        ("id-MLDSA44-RSA2048-PSS-SHA256", "composite-ml-dsa-44"),
        ("MLDSA65-ECDSA-P256-SHA512", "composite-ml-dsa-65"),
        ("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "composite-ml-dsa-65"),
        ("id-MLDSA65-Ed25519-SHA512", "composite-ml-dsa-65"),
        ("id-MLDSA87-Ed448-SHAKE256", "composite-ml-dsa-87"),
        ("id-MLDSA87-ECDSA-P521-SHA512", "composite-ml-dsa-87"),
        ("ML-DSA-87", "ml-dsa-87"),
    ],
)
def test_composite_names(name, primitive):
    assert parse_algorithm(name) == (primitive,)
