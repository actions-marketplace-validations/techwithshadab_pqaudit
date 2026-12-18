import contextlib
import io
import json

from pqaudit.classify import Category, Exposure, classify, list_primitives
from pqaudit.cli import main


def test_rsa_is_broken():
    assert classify("rsa").exposure is Exposure.BROKEN


def test_aes256_is_acceptable():
    assert classify("aes-256").exposure is Exposure.ACCEPTABLE


def test_unknown_is_not_assumed_safe():
    assert classify("some-bespoke-cipher").exposure is Exposure.UNKNOWN


def test_classically_broken_primitives():
    for prim in ("md5", "sha-1", "sha1", "des", "3des", "rc4"):
        finding = classify(prim)
        assert finding.exposure is Exposure.CLASSICALLY_BROKEN


def test_readme_sha256_and_grover_primitives():
    f = classify("sha256")
    assert f.primitive == "SHA-256"
    assert f.exposure is Exposure.WEAKENED
    assert f.category is Category.HASH

    assert classify("aes128-gcm").exposure is Exposure.WEAKENED
    assert classify("sha-384").exposure is Exposure.ACCEPTABLE
    assert classify("chacha20-poly1305").exposure is Exposure.ACCEPTABLE


def test_aliases_and_nist_pqc_standards():
    assert classify("rsa-2048").primitive == "RSA"
    assert classify("ssh-ed25519").primitive == "Ed25519"
    assert classify("ecdsa-sha2-nistp256").primitive == "ECDSA"
    assert classify("ecdhe").category is Category.KEY_EXCHANGE

    for pqc in ("ml-kem", "ml-kem-768", "ml-dsa", "slh-dsa", "x25519mlkem768"):
        finding = classify(pqc)
        assert finding.exposure is Exposure.ACCEPTABLE


def test_list_primitives_and_cli_json():
    primitives = list_primitives()
    assert "rsa" in primitives
    assert "sha-256" in primitives
    assert "ml-kem" in primitives

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(["classify", "rsa-4096", "--format", "json"])
    assert code == 0
    payload = json.loads(buf.getvalue())
    assert payload["primitive"] == "RSA"
    assert payload["exposure"] == "broken_by_shor"

    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        code2 = main(["classify", "--list"])
    assert code2 == 0
    assert "ml-kem" in buf2.getvalue().splitlines()
