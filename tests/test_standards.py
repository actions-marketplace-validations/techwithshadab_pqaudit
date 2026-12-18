import contextlib
import io
import json

from pqcheck.classify import Exposure, classify, list_primitives
from pqcheck.cli import main
from pqcheck.standards import AUTHORITATIVE_STANDARDS, STANDARDS_LAST_REVIEWED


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
    for grover in ("ripemd160", "aria-128", "sm4", "seed", "sha-224", "sha3-224", "shake128", "blake2s", "sm3"):
        assert classify(grover).exposure is Exposure.WEAKENED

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
