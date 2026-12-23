"""What RSA is used for decides how urgent it is: a recorded message can be read later, a signature cannot."""

from __future__ import annotations

from pathlib import Path

import pytest

from pqaudit.filescan import scan_path
from pqaudit.inventory import make_discovery
from pqaudit.risk import UsageRole, build_remediation_plan, compute_readiness_assessment

TOKEN, SIGNS = UsageRole.EPHEMERAL_AUTH, UsageRole.LONG_TERM_SIGNING
STORED, SENT = UsageRole.CONFIDENTIALITY_AT_REST, UsageRole.CONFIDENTIALITY_TRANSIT


def rated(primitive: str, detail: str, source: str = "code") -> tuple[UsageRole, str, bool]:
    item = make_discovery(
        source=source, location="a.src:1", primitive=primitive, detail=detail, confidence="high"
    )
    (entry,) = build_remediation_plan([item], data_lifetime_years=10, quantum_horizon_years=10)
    return entry.usage_role, entry.priority.value, entry.hndl_at_risk


@pytest.mark.parametrize(
    "name", ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
)
def test_every_token_algorithm_is_rated_the_same(name):
    primitive = {"R": "rsa", "P": "rsa"}.get(name[0], "ed25519" if name == "EdDSA" else "ecdsa")
    assert rated(primitive, f"JavaScript `{name}` (in a list of algorithms)") == (TOKEN, "P2", False)


@pytest.mark.parametrize(
    "detail",
    [
        "Java `Signature.getInstance` (`SHA256withRSA`)",
        "Java `RSASSA-PSS`",
        "Go `rsa.SignPSS`",
        "Go `rsa.VerifyPKCS1v15`",
        "Go `x509.SHA256WithRSA` (certificate signature)",
        "JavaScript `crypto.createSign` (`RSA-SHA256`)",
        "Rust `RSA_PSS_2048_8192_SHA256_LEGACY_KEY`",
        "Rust `signature.RSA_PKCS1_2048_8192_SHA384`",
        "Go `kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256` (RSA-2048)",
    ],
)
def test_an_rsa_signature_cannot_be_read_later(detail):
    assert rated("rsa", detail) == (SIGNS, "P1", False)


@pytest.mark.parametrize(
    "detail",
    [
        "JavaScript `RSA-OAEP`",
        "Go `jose.RSA_OAEP_256`",
        "Go `rsa.EncryptPKCS1v15`",
        "Java `Cipher.getInstance` (`RSA/ECB/PKCS1Padding`)",
        "Go `rsa.GenerateKey` (RSA-2048)",  # not said what for, so the worse of the two
        "C# `RSA.Create`",
        "Go `design.NewRSA`",
    ],
)
def test_rsa_that_encrypts_or_does_not_say_counts_as_encryption(detail):
    assert rated("rsa", detail) == (STORED, "P1", True)


@pytest.mark.parametrize("source", ["config", "code", "cloud_iac"])
def test_suites_are_rated_the_same_in_code_and_in_configs(source):
    signs, carries = (
        "RSA authentication in `ECDHE-RSA-AES128-GCM-SHA256`",
        "RSA key exchange in `AES128-SHA`",
    )
    if source == "code":
        signs, carries = (
            "Go `tls.X` (TLS cipher suite)",
            "Go `tls.X` (RSA key exchange in a TLS cipher suite)",
        )
    assert rated("rsa", signs, source)[0] is TOKEN and rated("ecdsa", signs, source)[0] is TOKEN
    assert rated("rsa", carries, source) == (SENT, "P1", True)


def test_rsa_that_carries_the_key_is_not_hidden_by_rsa_that_signs(tmp_path: Path):
    """Suites count once per file and algorithm, and these are two different uses of RSA."""
    (tmp_path / "server.go").write_text(
        'package a\n\nimport "crypto/tls"\n\nvar c = tls.Config{CipherSuites: []uint16{\n'
        "\ttls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\n\ttls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,\n"
        "\ttls.TLS_RSA_WITH_AES_128_CBC_SHA,\n\ttls.TLS_RSA_WITH_AES_256_CBC_SHA,\n}}\n",
        encoding="utf-8",
    )
    plan = build_remediation_plan(scan_path(tmp_path), data_lifetime_years=10, quantum_horizon_years=10)
    rsa = [(e.item.location, e.usage_role) for e in plan if e.item.finding.primitive == "RSA"]
    assert sorted(rsa) == [("server.go:6", TOKEN), ("server.go:8", SENT)]


@pytest.mark.parametrize(
    "note",
    [
        "Node dependency `jws`: Node JWS signing library; review RS*/ES* asymmetric signature algorithms",
        "Java dependency `jjwt`: Java JJWT library; audit RS*/ES* asymmetric token signing",
        ".NET package `Microsoft.IdentityModel.Tokens`: .NET IdentityModel token library; audit RSA/ECDSA signing",
        "Node dependency `jose`: Node JOSE library; review RSA/EC key exchange and signature algorithms",
    ],
)
def test_libraries_for_tokens(note):
    assert rated("rsa", note, "manifest") == (TOKEN, "P2", False)


def test_an_algorithm_is_not_charged_again_for_its_less_urgent_uses():
    signs = make_discovery(
        source="code", location="a.go:1", primitive="rsa", detail="Go `rsa.SignPSS`", confidence="high"
    )
    token = make_discovery(
        source="code",
        location="b.go:1",
        primitive="rsa",
        detail="Go `jwt.SigningMethodRS256`",
        confidence="high",
    )
    other = make_discovery(
        source="code",
        location="c.go:1",
        primitive="ecdsa",
        detail="Go `jwt.SigningMethodES256`",
        confidence="high",
    )

    def score(*items):
        plan = build_remediation_plan(list(items), data_lifetime_years=10, quantum_horizon_years=10)
        done = compute_readiness_assessment(plan)
        assert 100 + sum(step.delta for step in done.waterfall if step.category != "base") == done.score
        return done

    both = score(signs, token)
    assert both.score == score(signs).score < score(token).score
    assert [(s.label, s.delta) for s in both.waterfall if "RSA" in s.label] == [
        ("P1: RSA", -12),
        ("P2: RSA", 0),
    ]
    assert "already counted at P1" in both.waterfall[2].detail
    assert score(signs, other).score < both.score, "another algorithm still costs points"
    assert all(win.score_gain > 0 for win in both.quick_wins)
