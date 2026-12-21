"""Test-fixture exclusion and the consensus-bound rubric.

Two scoring defects, both of which produced numbers nobody could act on:

1. Test suites and fixture corpora deliberately contain weak and expired
   cryptography, because that is what they exist to exercise. Scoring them as
   production debt destroys the score of any project that tests its own
   cryptography. pyca/cryptography scored 0/100 (F) because 320 of its 331
   findings were test vectors under `cryptography_vectors/`; excluding them
   gives 88/100 (B).

2. A public chain cannot migrate secp256k1 or RIPEMD-160 without network-wide
   agreement, so grading those against a migration deadline is not actionable.
"""

from __future__ import annotations

import pqaudit
from pqaudit.risk import (
    UsageRole,
    build_remediation_plan,
    compute_readiness_score,
    is_test_fixture_path,
)


def _items(spec, source="code"):
    return [
        pqaudit.make_discovery(source=source, location=loc, primitive=prim, detail=detail)
        for prim, loc, detail in spec
    ]


def _score(items, target_type="app"):
    plan = build_remediation_plan(items, data_lifetime_years=10.0, target_type=target_type)
    return compute_readiness_score(plan, target_type=target_type)


# --------------------------------------------------------------------------
# Test-fixture detection
# --------------------------------------------------------------------------

def test_detects_test_and_fixture_paths():
    for path in [
        "tests/test_rsa.py:4",
        "test/fixtures/key.pem",
        "cryptography_vectors/asymmetric/DSA/key.pem",
        "src/testdata/cert.pem",
        "docs/development/custom-vectors/generate.py:9",
        "examples/demo.go:2",
        "benchmarks/hash.py:1",
        "pkg/foo_test.go:12",
        "test_crypto.py:3",
        "conftest.py:1",
    ]:
        assert is_test_fixture_path(path), path


def test_does_not_flag_production_paths():
    for path in [
        "src/crypto/rsa.c:10",
        "pqaudit/tls.py:88",
        "internal/protocol/handshake.go:4",
        "lib/contest.py:2",
        "app/latest/main.py:1",
    ]:
        assert not is_test_fixture_path(path), path


def test_test_fixtures_do_not_deduct_score():
    fixtures = _items(
        [
            ("md5", "tests/fixtures/a.pem", "MD5 signed test certificate"),
            ("sha-1", "cryptography_vectors/x509/b.pem", "SHA-1 test vector"),
            ("3des", "tests/vectors/c.pem", "3DES test vector"),
        ],
        source="certificate",
    )
    score, grade = _score(fixtures)
    assert score == 100 or grade == "N/A", f"test fixtures must not deduct, got {score}/{grade}"
    plan = build_remediation_plan(fixtures, data_lifetime_years=10.0)
    assert all(e.usage_role is UsageRole.TEST_FIXTURE for e in plan)
    assert all(e.confidence_weight == 0.0 for e in plan)


def test_production_crypto_is_still_scored_next_to_fixtures():
    """Exclusion is scoped to test paths, never blanket amnesty."""
    mixed = _items(
        [("md5", "tests/fixtures/a.pem", "MD5 test certificate")], source="certificate"
    ) + _items([("md5", "src/auth.py:12", "MD5 password hashing")])
    score, _ = _score(mixed)
    assert score is not None and score < 100, "production MD5 must still cost score"


def test_waterfall_discloses_the_exclusion():
    fixtures = _items(
        [("md5", "tests/fixtures/a.pem", "MD5 test cert")], source="certificate"
    ) + _items([("rsa", "src/app.py:3", "RSA-2048 key generation")])
    plan = build_remediation_plan(fixtures, data_lifetime_years=10.0)
    assessment = pqaudit.compute_readiness_assessment(plan)
    labels = " ".join(step.label for step in assessment.waterfall)
    assert "Test material excluded" in labels


# --------------------------------------------------------------------------
# Consensus-bound rubric
# --------------------------------------------------------------------------

def test_consensus_primitives_are_not_scored_as_debt():
    chain = _items([
        ("secp256k1", "src/key.cpp:1", "secp256k1 consensus signature"),
        ("ripemd-160", "src/hash.cpp:1", "RIPEMD-160 address hashing"),
    ])
    plan = build_remediation_plan(chain, data_lifetime_years=10.0, target_type="consensus-bound")
    assert all(e.usage_role is UsageRole.IMPLEMENTATION for e in plan)
    ctx, _ = _score(chain, "consensus-bound")
    app, _ = _score(chain, "app")
    assert app is not None
    assert ctx is None or ctx > app, "consensus primitives must not be graded as migration debt"


def test_consensus_bound_does_not_excuse_non_consensus_crypto():
    items = _items([
        ("secp256k1", "src/key.cpp:1", "secp256k1 consensus signature"),
        ("md5", "src/tool.py:3", "MD5 of a downloaded release artifact"),
    ])
    plan = build_remediation_plan(items, data_lifetime_years=10.0, target_type="consensus-bound")
    roles = {e.item.finding.primitive: e.usage_role for e in plan}
    assert roles.get("secp256k1") is UsageRole.IMPLEMENTATION
    assert roles.get("MD5") is not UsageRole.IMPLEMENTATION, "MD5 is not a consensus rule"


def test_consensus_bound_is_a_valid_target_type():
    assert "consensus-bound" in pqaudit.risk.TARGET_TYPES


# --------------------------------------------------------------------------
# crypto-library rubric
# --------------------------------------------------------------------------

CRYPTO_LIB_SOURCE = [
    ("md5", "src/cryptography/hazmat/_oid.py:134", "MD5 OID constant declaration"),
    ("sha-1", "src/cryptography/hazmat/_oid.py:135", "SHA-1 OID constant declaration"),
    ("sha-1", "src/cryptography/x509/extensions.py:78", "SHA-1 X.509 key identifier (RFC 5280)"),
]


def test_crypto_library_inventories_primitives_it_provides():
    """pyca/cryptography declares MD5 and SHA-1 OIDs so callers can read old data."""
    app_score, _ = _score(_items(CRYPTO_LIB_SOURCE), "app")
    lib_score, _ = _score(_items(CRYPTO_LIB_SOURCE), "crypto-library")
    assert app_score is not None
    assert lib_score is None or lib_score > app_score


def test_plain_library_still_consumes_rather_than_provides():
    """curl consumes crypto; it must not get the crypto-library exemption."""
    app_score, _ = _score(_items(CRYPTO_LIB_SOURCE), "app")
    plain_score, _ = _score(_items(CRYPTO_LIB_SOURCE), "library")
    assert plain_score == app_score


def test_crypto_library_is_still_scored_on_its_dependencies():
    """The exemption covers what a library implements, not what it depends on."""
    items = _items(CRYPTO_LIB_SOURCE) + _items(
        [("ecdh", "Cargo.lock (openssl)", "Transitive Rust crate openssl")], source="lockfile"
    )
    score, _ = _score(items, "crypto-library")
    assert score is not None, "dependency findings must still be scored"
    assert score < 100


def test_crypto_library_is_a_valid_target_type():
    assert "crypto-library" in pqaudit.risk.TARGET_TYPES
