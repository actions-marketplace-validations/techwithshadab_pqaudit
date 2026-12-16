from qrc.classify import Exposure, classify


def test_rsa_is_broken():
    assert classify("rsa").exposure is Exposure.BROKEN


def test_aes256_is_acceptable():
    assert classify("aes-256").exposure is Exposure.ACCEPTABLE


def test_unknown_is_not_assumed_safe():
    assert classify("some-bespoke-cipher").exposure is Exposure.UNKNOWN
