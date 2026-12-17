from qrc.classify import Exposure
from qrc.tls import (
    TLSProbeResult,
    discoveries_from_tls_probe,
    parse_cipher_primitives,
    parse_host_port,
)


def test_parse_host_port_variants():
    assert parse_host_port("example.com") == ("example.com", 443)
    assert parse_host_port("example.com:8443") == ("example.com", 8443)
    assert parse_host_port("https://clinic.org/login") == ("clinic.org", 443)
    assert parse_host_port("https://clinic.org:8443/api") == ("clinic.org", 8443)
    assert parse_host_port("[::1]:443") == ("::1", 443)


def test_parse_cipher_primitives_tls13_and_tls12():
    tls13 = dict(parse_cipher_primitives("TLS_AES_256_GCM_SHA384", "TLSv1.3"))
    assert "ecdh" in tls13
    assert "aes-256" in tls13
    assert "sha-384" in tls13

    tls12 = dict(parse_cipher_primitives("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2"))
    assert "ecdh" in tls12
    assert "rsa" in tls12
    assert "aes-128" in tls12
    assert "sha-256" in tls12

    legacy = dict(parse_cipher_primitives("DES-CBC3-SHA", "TLSv1.2"))
    assert "3des" in legacy
    assert "sha-1" in legacy


def test_discoveries_from_tls_probe():
    probe = TLSProbeResult(
        host="clinic.example",
        port=443,
        protocol="TLSv1.3",
        cipher_name="TLS_AES_128_GCM_SHA256",
        cipher_bits=128,
        cert_subject="commonName=clinic.example",
        cert_not_after="Dec 31 23:59:59 2027 GMT",
        cert_key_algorithm="rsa",
        cert_key_bits=2048,
        cert_sig_hash="sha-256",
    )
    items = discoveries_from_tls_probe(probe)
    assert all(item.internet_facing for item in items)
    by_prim = {item.finding.primitive: item for item in items}
    assert by_prim["ECDH"].finding.exposure is Exposure.BROKEN
    assert by_prim["RSA"].finding.exposure is Exposure.BROKEN
    assert by_prim["AES-128"].finding.exposure is Exposure.WEAKENED
    assert by_prim["SHA-256"].finding.exposure is Exposure.WEAKENED

    err_probe = TLSProbeResult(
        host="unreachable.invalid",
        port=443,
        protocol=None,
        cipher_name=None,
        cipher_bits=None,
        cert_subject=None,
        cert_not_after=None,
        cert_key_algorithm=None,
        cert_key_bits=None,
        cert_sig_hash=None,
        error="timed out",
    )
    assert discoveries_from_tls_probe(err_probe) == ()
