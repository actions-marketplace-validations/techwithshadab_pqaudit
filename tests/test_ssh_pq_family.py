"""Regression tests: SSH post-quantum KEX families must not be conflated.

Before this was fixed, any KEX name containing "mlkem", "sntrup" or "kyber" was
reported as the primitive `x25519mlkem768`. A server offering only
sntrup761x25519-sha512@openssh.com was therefore recorded as having FIPS 203
ML-KEM, and silently PASSED the CNSA 2.0 gate, which requires ML-KEM.
"""

from __future__ import annotations

import pqaudit
from pqaudit.policy import evaluate_policy
from pqaudit.ssh import SSHProbeResult, is_mlkem_ssh_kex, ssh_kex_pq_family

SNTRUP = "sntrup761x25519-sha512@openssh.com"
MLKEM = "mlkem768x25519-sha256"
KYBER_DRAFT = "x25519kyber768draft00"
CLASSICAL = "curve25519-sha256"


def _probe(*kex: str) -> SSHProbeResult:
    algs = tuple(kex)
    pq = tuple(a for a in algs if ssh_kex_pq_family(a))
    mlkem = tuple(a for a in algs if is_mlkem_ssh_kex(a))
    families = {ssh_kex_pq_family(a) for a in pq}
    family = next((f for f in ("ml-kem", "sntrup", "kyber-draft") if f in families), None)
    return SSHProbeResult(
        host="example.test",
        port=22,
        banner="SSH-2.0-OpenSSH_9.6",
        kex_algorithms=algs,
        pq_kex_supported=bool(pq),
        pq_kex_algorithms=pq,
        mlkem_kex_algorithms=mlkem,
        pq_kex_family=family,
    )


def test_families_are_distinguished():
    assert ssh_kex_pq_family(MLKEM) == "ml-kem"
    assert ssh_kex_pq_family(SNTRUP) == "sntrup"
    assert ssh_kex_pq_family(KYBER_DRAFT) == "kyber-draft"
    assert ssh_kex_pq_family(CLASSICAL) is None
    assert is_mlkem_ssh_kex(MLKEM)
    assert not is_mlkem_ssh_kex(SNTRUP)
    assert not is_mlkem_ssh_kex(KYBER_DRAFT)


def test_sntrup_only_server_is_pq_but_not_mlkem():
    probe = _probe(SNTRUP, CLASSICAL)
    assert probe.pq_kex_supported is True
    assert probe.mlkem_kex_supported is False
    assert probe.pq_kex_family == "sntrup"
    assert probe.to_dict()["mlkem_kex_supported"] is False


def test_sntrup_is_not_reported_as_mlkem_in_discoveries():
    items = pqaudit.discoveries_from_ssh_probe(_probe(SNTRUP, CLASSICAL))
    primitives = {i.primitive for i in items}
    assert "sntrup761x25519-sha512" in primitives
    # The core regression: no ML-KEM primitive may be invented from an sntrup name.
    assert not any("mlkem" in p for p in primitives)


def test_mlkem_server_reports_the_concrete_hybrid():
    items = pqaudit.discoveries_from_ssh_probe(_probe(MLKEM, CLASSICAL))
    primitives = {i.primitive for i in items}
    assert MLKEM in primitives


def _ssh_report(probe: SSHProbeResult) -> pqaudit.AuditReport:
    plan = pqaudit.build_remediation_plan([], data_lifetime_years=10.0, quantum_horizon_years=10.0)
    return pqaudit.AuditReport(
        environment=pqaudit.ScanResult("3.12.0", "OpenSSL 3.5.0", ()),
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        plan=plan,
        ssh_probes=(probe,),
    )


def test_cnsa2_rejects_sntrup_only_endpoint():
    """CNSA 2.0 requires ML-KEM. sntrup761 must not satisfy it."""
    result = evaluate_policy(_ssh_report(_probe(SNTRUP, CLASSICAL)), policy_id="cnsa-2.0")
    rules = {v.rule for v in result.violations}
    assert "CNSA-2.0_SSH_PQ_KEX_REQUIRED" in rules
    assert result.passed is False


def test_cnsa2_accepts_mlkem_endpoint():
    result = evaluate_policy(_ssh_report(_probe(MLKEM, CLASSICAL)), policy_id="cnsa-2.0")
    assert not any(v.rule.endswith("SSH_PQ_KEX_REQUIRED") for v in result.violations)


def test_eo_14412_requires_mlkem_but_hyperscaler_accepts_any_pq():
    sntrup_report = _ssh_report(_probe(SNTRUP, CLASSICAL))
    eo = evaluate_policy(sntrup_report, policy_id="eo-14412")
    assert any(v.rule.endswith("SSH_PQ_KEX_REQUIRED") for v in eo.violations)
    hyper = evaluate_policy(sntrup_report, policy_id="hyperscaler-2029")
    assert not any(v.rule.endswith("SSH_PQ_KEX_REQUIRED") for v in hyper.violations)
