import contextlib
import io
import json
from pathlib import Path
import tempfile

from pqaudit.cli import main
from pqaudit.inventory import make_discovery
from pqaudit.report import AuditReport, exceeds_fail_threshold, render_json, render_markdown, render_text
from pqaudit.risk import Effort, Priority, assess_item, build_remediation_plan
from pqaudit.scan import ScanResult, discover_environment


def test_mosca_hndl_prioritisation():
    tls_kex = make_discovery(
        source="tls_endpoint",
        location="clinic.example:443",
        primitive="ecdh",
        detail="TLSv1.3 ECDH key exchange",
        internet_facing=True,
    )
    # 15-year patient confidentiality lifetime + 0.25y migration >= 10y horizon -> P0 HNDL!
    high_risk = assess_item(tls_kex, data_lifetime_years=15.0, quantum_horizon_years=10.0)
    assert high_risk.priority is Priority.P0
    assert high_risk.hndl_at_risk is True
    assert high_risk.effort is Effort.LOW

    # Short 1-year data lifetime -> not HNDL today, still P1 internet-facing Shor-broken
    short_lived = assess_item(tls_kex, data_lifetime_years=1.0, quantum_horizon_years=10.0)
    assert short_lived.priority is Priority.P1
    assert short_lived.hndl_at_risk is False


def test_classically_broken_always_p0_and_pqc_is_ok():
    sha1 = make_discovery(
        source="certificate",
        location="old.pem",
        primitive="sha-1",
        detail="SHA-1 cert",
    )
    pqc = make_discovery(
        source="manifest",
        location="Cargo.toml (ml-kem)",
        primitive="ml-kem",
        detail="ML-KEM crate",
    )
    plan = build_remediation_plan([pqc, sha1], data_lifetime_years=1.0, quantum_horizon_years=15.0)
    assert plan[0].priority is Priority.P0
    assert plan[0].item.finding.primitive == "SHA-1"
    assert plan[1].priority is Priority.OK
    assert plan[1].effort is Effort.NONE


def test_discover_environment_flags_openssl_and_crypto_packages():
    items = discover_environment(
        packages=[("rsa", "4.9.1"), ("liboqs-python", "0.10.0"), ("click", "8.1.7")],
        openssl_version="OpenSSL 3.0.15 3 Sep 2024",
    )
    locs = {i.location for i in items}
    assert "python:ssl" in locs
    assert "python:rsa==4.9.1" in locs
    assert "python:liboqs-python==0.10.0" in locs

    items_35 = discover_environment(packages=[], openssl_version="OpenSSL 3.5.0 8 Apr 2025")
    assert len(items_35) == 1
    assert items_35[0].finding.primitive == "Hybrid X25519MLKEM768"


def test_report_renderers_and_fail_threshold():
    items = [
        make_discovery(source="manifest", location="requirements.txt (rsa)", primitive="rsa", detail="RSA dep"),
        make_discovery(source="manifest", location="Cargo.toml (ml-kem)", primitive="ml-kem", detail="ML-KEM"),
    ]
    plan = build_remediation_plan(items, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    report = AuditReport(
        environment=ScanResult("3.12.8", "OpenSSL 3.0.15", ()),
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        plan=plan,
        scanned_paths=(".",),
    )

    text = render_text(report)
    assert "Prioritised Remediation Plan" in text
    assert "RSA" in text

    md = render_markdown(report)
    assert "# pqaudit: Post-Quantum Readiness Audit" in md
    assert "## Scope & Parameters" in md
    assert "| # | Priority |" in md

    parsed = json.loads(render_json(report))
    assert parsed["summary"]["P1"] == 1
    assert parsed["summary"]["OK"] == 1

    assert not exceeds_fail_threshold(plan, "p0")
    assert exceeds_fail_threshold(plan, "p1")
    assert exceeds_fail_threshold(plan, "p2")


def test_cli_audit_end_to_end_with_output_and_fail_on():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "requirements.txt").write_text("rsa==4.9.1\n", encoding="utf-8")
        out_file = root / "report.md"

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main([
                "audit",
                "--no-env",
                "--path",
                str(root),
                "--data-lifetime",
                "12",
                "--format",
                "markdown",
                "--output",
                str(out_file),
                "--fail-on",
                "p1",
            ])
        assert code == 2
        assert out_file.exists()
        content = out_file.read_text(encoding="utf-8")
        assert "requirements.txt (rsa)" in content
        assert "(HNDL)" in content


def test_readiness_score_distinct_primitives_and_pqc_bonus():
    from pqaudit.risk import compute_readiness_score

    # 30 repeated occurrences of the same P1 primitive should not collapse score to 0
    repeated = [
        make_discovery(source="code", location=f"mod_{i}.go:10", primitive="bls12-381", detail="BLS12-381")
        for i in range(30)
    ]
    plan_only_classical = build_remediation_plan(repeated, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    score_classical, grade_classical = compute_readiness_score(plan_only_classical)
    assert score_classical == 87  # 100 - 12 (1 distinct P1) - 1 (29 extra sites // 25)
    assert grade_classical == "B"

    # Adding a PQC hybrid primitive with zero P0s grants the +8 PQC adoption credit
    with_pqc = repeated + [
        make_discovery(source="manifest", location="go.mod (circl)", primitive="x25519mlkem768", detail="Hybrid PQC")
    ]
    plan_pqc = build_remediation_plan(with_pqc, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    score_pqc, grade_pqc = compute_readiness_score(plan_pqc)
    assert score_pqc == 95
    assert grade_pqc == "A"
