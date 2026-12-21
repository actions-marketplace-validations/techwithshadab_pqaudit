"""Unit tests for Scoring v2 and AI/Agentic (MCP, RAG, Model Weights, NHI) scanning."""

from __future__ import annotations

import json
from pathlib import Path

import pqaudit
from pqaudit.aiscan import extract_mcp_remote_hosts, scan_ai_text
from pqaudit.cli import main
from pqaudit.config import load_config
from pqaudit.diff import diff_reports, render_diff_markdown, render_diff_text
from pqaudit.htmlreport import render_badge_svg, render_html
from pqaudit.report import AuditReport, render_agent_json, render_markdown, render_text
from pqaudit.risk import (
    DataTier,
    Priority,
    QubitTier,
    UsageRole,
    assess_item,
    build_remediation_plan,
    compute_readiness_assessment,
    compute_readiness_score,
    filter_plan_by_confidence,
)


# ---------------------------------------------------------------------------
# 1. Empty / Unverified scans report N/A instead of 100/100
# ---------------------------------------------------------------------------


def test_empty_scan_reports_na_but_counts_as_inspected(tmp_path: Path, capsys):
    """Nothing scanned is unverified; scanned-and-clean is verified with no score.

    Coverage reflects what was inspected, so walking a directory that holds no
    cryptography is a verified result with nothing to score, not an unverified
    one. Maturity still requires an inventory, so it stays at L0.
    """
    empty_dir = tmp_path / "docs_only"
    empty_dir.mkdir()
    (empty_dir / "README.md").write_text("# Just documentation\n", encoding="utf-8")

    score, grade = compute_readiness_score(())
    assert score is None
    assert grade == "N/A"

    assessment = compute_readiness_assessment(())
    assert assessment.score is None
    assert assessment.grade == "N/A"
    assert assessment.verified is False
    assert assessment.coverage.status == "unverified"
    assert assessment.maturity.level == "L0"

    badge = render_badge_svg(None, "N/A")
    assert "N/A (Unverified)" in badge

    rc = main(["audit", "--no-env", "--path", str(empty_dir), "--format", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["readiness"]["score"] is None
    assert payload["readiness"]["grade"] == "N/A"
    assert payload["readiness"]["verified"] is True, "the directory was inspected"
    assert payload["crypto_agility"]["score"] is None
    assert payload["crypto_agility"]["grade"] == "N/A"
    assert payload["coverage"]["status"] == "partial"
    assert payload["coverage"]["score_pct"] == 80, "four of five core planes, no probes"
    assert "code" in payload["coverage"]["inspected_planes"]
    assert payload["maturity"]["level"] == "L0", "no inventory, so no maturity"

    rc2 = main(["audit", "--no-env", "--path", str(empty_dir), "--format", "html"])
    assert rc2 == 0
    html_out = capsys.readouterr().out
    assert "Unverified (N/A)" in html_out


# ---------------------------------------------------------------------------
# 2. Confidence weighting (usedforsecurity=False -> 0 pts, transitive weighting)
# ---------------------------------------------------------------------------


def test_usedforsecurity_false_incurs_zero_deduction_and_confidence_weights_deductions():
    non_sec_md5 = pqaudit.make_discovery(
        source="code",
        location="cache.py:14",
        primitive="md5",
        detail="Python AST hashlib.md5(usedforsecurity=False)",
        confidence="low",
    )
    direct_ok = pqaudit.make_discovery(
        source="config",
        location="nginx.conf",
        primitive="x25519mlkem768",
        detail="Hybrid ML-KEM enabled",
        confidence="high",
    )
    plan = build_remediation_plan([non_sec_md5, direct_ok])
    md5_entry = [e for e in plan if e.item.finding.primitive == "MD5"][0]
    assert md5_entry.usage_role is UsageRole.NON_SECURITY
    assert md5_entry.priority is Priority.OK
    assert md5_entry.confidence_weight == 0.0

    assessment = compute_readiness_assessment(plan)
    assert assessment.score == 100
    assert assessment.grade == "A"
    assert any(s.category == "info" and "Non-security" in s.label for s in assessment.waterfall)

    # Medium-confidence transitive lockfile deducts less than high-confidence direct call
    direct_rsa = pqaudit.make_discovery(
        source="code", location="auth.py:5", primitive="rsa", detail="RSA-2048", confidence="high"
    )
    lock_rsa = pqaudit.make_discovery(
        source="lockfile", location="uv.lock (rsa)", primitive="rsa", detail="Transitive RSA", confidence="medium"
    )
    s_direct, _ = compute_readiness_score(build_remediation_plan([direct_rsa], data_lifetime_years=10.0))
    s_lock, _ = compute_readiness_score(build_remediation_plan([lock_rsa], data_lifetime_years=10.0))
    assert s_direct is not None and s_lock is not None
    assert s_lock > s_direct

    # Low-confidence non-security-free item caps at P2 max
    low_rsa = pqaudit.make_discovery(
        source="sbom",
        location="sbom.json (rsa)",
        primitive="rsa",
        detail="Unverified SBOM hint",
        internet_facing=True,
        confidence="low",
    )
    assessed_low = assess_item(low_rsa, data_lifetime_years=15.0, quantum_horizon_years=10.0)
    assert assessed_low.priority is Priority.P2

    # --min-confidence filter
    mixed_plan = build_remediation_plan([direct_rsa, lock_rsa, low_rsa])
    high_only = filter_plan_by_confidence(mixed_plan, "high")
    assert len(high_only) == 1
    assert high_only[0].item.confidence == "high"


# ---------------------------------------------------------------------------
# 3. Usage-role separation (HNDL vs Ephemeral Auth vs Long-Term Signing) & Qubit Tiers
# ---------------------------------------------------------------------------


def test_usage_roles_ephemeral_jwt_qubit_tiers_and_migration_safety():
    # Short-lived JWT RS256 is ephemeral_auth -> NOT HNDL P0
    jwt_item = pqaudit.make_discovery(
        source="code",
        location="auth/jwt.py:22",
        primitive="rsa",
        detail="JWT signing using RS256",
        internet_facing=True,
    )
    assessed_jwt = assess_item(jwt_item, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    assert assessed_jwt.usage_role is UsageRole.EPHEMERAL_AUTH
    assert assessed_jwt.hndl_at_risk is False
    assert assessed_jwt.priority is Priority.P2
    assert assessed_jwt.caraf_treatment == "Shorten Credential TTL"

    # Internet-facing TLS ECDH key exchange IS HNDL P0
    tls_kex = pqaudit.make_discovery(
        source="tls_endpoint",
        location="tls://api.example.com:443",
        primitive="ecdh",
        detail="Negotiated classical ECDHE P-256",
        internet_facing=True,
    )
    assessed_kex = assess_item(tls_kex, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    assert assessed_kex.usage_role is UsageRole.CONFIDENTIALITY_TRANSIT
    assert assessed_kex.hndl_at_risk is True
    assert assessed_kex.priority is Priority.P0
    assert assessed_kex.qubit_tier is QubitTier.T1_SHOR_ECC_RSA2048

    # RSA-4096 falls into T2_SHOR_LARGE while secp256k1 is T1_SHOR_ECC_RSA2048
    rsa4096 = pqaudit.make_discovery(
        source="certificate", location="root.pem", primitive="rsa", detail="RSA-4096 certificate"
    )
    secp = pqaudit.make_discovery(
        source="code", location="wallet.py:9", primitive="secp256k1", detail="secp256k1 curve"
    )
    assert assess_item(rsa4096).qubit_tier is QubitTier.T2_SHOR_LARGE
    assert assess_item(secp).qubit_tier is QubitTier.T1_SHOR_ECC_RSA2048

    # Draft Kyber-512 does NOT grant +8 PQC adoption credit (Dan Boneh migration safety guardrail)
    draft_kyber = pqaudit.make_discovery(
        source="config",
        location="legacy-pqc.conf",
        primitive="x25519mlkem768",
        detail="Experimental X25519Kyber768Draft00 draft00 group",
    )
    assessed_draft = assess_item(draft_kyber)
    assert "Migration safety warning" in assessed_draft.migration_safety_note
    plan_with_draft = build_remediation_plan([secp, draft_kyber], data_lifetime_years=5.0)
    ass_draft = compute_readiness_assessment(plan_with_draft)
    assert all(step.category != "credit" for step in ass_draft.waterfall)


# ---------------------------------------------------------------------------
# 4. Org profiles, opt-in --target-type, CARAF toml, Waterfall & What-If Simulator
# ---------------------------------------------------------------------------


def test_org_profiles_opt_in_target_type_caraf_and_what_if(tmp_path: Path, capsys):
    # A cryptographic library implements legacy algorithms for its callers. Those are
    # inventory, not debt, so library mode reports N/A rather than a grade, while the
    # same findings under the application rubric are scored as debt.
    lib_items = [
        pqaudit.make_discovery(source="code", location="src/rsa.go:10", primitive="rsa", detail="RSA-2048"),
        pqaudit.make_discovery(source="code", location="src/mlkem.go:10", primitive="ml-kem-768", detail="FIPS 203 ML-KEM"),
    ]
    app_score, _ = compute_readiness_score(build_remediation_plan(lib_items, data_lifetime_years=10.0, target_type="app"), target_type="app")
    lib_score, _ = compute_readiness_score(build_remediation_plan(lib_items, data_lifetime_years=10.0, target_type="library"), target_type="library")
    assert app_score is not None and lib_score is not None
    assert lib_score > app_score

    # What-If simulator ranks highest-ROI quick win first
    mixed = [
        pqaudit.make_discovery(source="config", location="nginx.conf", primitive="sha-1", detail="TLS 1.0 enabled", internet_facing=True),
        pqaudit.make_discovery(source="code", location="crypto.py:4", primitive="ecdsa", detail="ECDSA P-256"),
    ]
    plan = build_remediation_plan(mixed, data_lifetime_years=10.0)
    assessment = compute_readiness_assessment(plan)
    assert len(assessment.quick_wins) >= 1
    assert assessment.quick_wins[0].primitive == "SHA-1"
    assert assessment.quick_wins[0].score_gain == 25
    assert assessment.quick_wins[0].projected_score > (assessment.score or 0)

    # CARAF pqaudit.toml overrides + persona views (executive, auditor, agent)
    toml_path = tmp_path / "pqaudit.toml"
    toml_path.write_text(
        """
[audit]
no_env = true

[scoring]
org_profile = "regulated-fin-health"
target_type = "app"

[assets."payments.py*"]
data_lifetime_years = 20
data_tier = "regulated"
usage_role = "confidentiality_transit"
""",
        encoding="utf-8",
    )
    cfg = load_config(toml_path)
    assert cfg.org_profile == "regulated-fin-health"
    assert cfg.resolve_asset_policy("payments.py:10").data_tier == "regulated"

    report = AuditReport(
        environment=pqaudit.ScanResult("3.12.0", "OpenSSL 3.5.0", ()),
        data_lifetime_years=15.0,
        quantum_horizon_years=7.0,
        plan=plan,
        org_profile="regulated-fin-health",
        target_type="app",
    )
    exec_md = render_markdown(report, view="executive")
    assert "## Score Waterfall" in exec_md
    assert "## Top What-If Quick Wins" in exec_md
    assert "## Prioritised Remediation Plan" not in exec_md  # executive 1-pager omits full line dump

    auditor_txt = render_text(report, view="auditor")
    assert "Suppressed Findings Audit Trail (0):" in auditor_txt

    agent_payload = json.loads(render_agent_json(report))
    assert agent_payload["view"] == "agent"
    assert len(agent_payload["next_best_actions"]) >= 1
    assert "caraf_treatment" in agent_payload["next_best_actions"][0]

    html_doc = render_html(report)
    assert "Score Waterfall (Exact Point Ledger)" in html_doc
    assert "Top What-If Quick Wins (Highest ROI)" in html_doc


# ---------------------------------------------------------------------------
# 5. AI & Agentic (MCP, RAG/Vector DB, Model Weights, NHI) Scanner
# ---------------------------------------------------------------------------


def test_ai_agentic_mcp_rag_model_weights_and_nhi_scanner(tmp_path: Path, capsys):
    # 1. MCP config with plaintext HTTP, remote HTTPS, and static API key
    mcp_cfg = tmp_path / "mcp.json"
    mcp_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "insecure-crm": {"url": "http://crm-mcp.internal.example.com/sse"},
                    "remote-docs": {
                        "url": "https://mcp.example.com/v1",
                        "headers": {"Authorization": "Bearer super_secret_static_token_123456"},
                    },
                    "local-dev": {"url": "http://127.0.0.1:8080/sse"},
                }
            }
        ),
        encoding="utf-8",
    )

    # 2. RAG / Vector DB client with unverified TLS and HTTP endpoint
    rag_py = tmp_path / "rag_pipeline.py"
    rag_py.write_text(
        'import qdrant_client\n'
        'client = qdrant_client.QdrantClient(url="http://qdrant.prod.example.com:6333", verify=False)\n'
        'pinecone_url = "https://index.pinecone.io/vectors"\n',
        encoding="utf-8",
    )

    # 3. Model weights pipeline with AES-128 & unencrypted storage
    model_tf = tmp_path / "model_weights.tf"
    model_tf.write_text(
        '# model_weights bucket for fine_tuning checkpoints (.safetensors)\n'
        'server_side_encryption = false\n'
        'model_weights_cipher = "AES-128"\n',
        encoding="utf-8",
    )

    # 4. Non-Human Identity: static service-account JSON + long-lived agent RS256 token
    sa_json = tmp_path / "agent-sa.json"
    sa_json.write_text(
        json.dumps({"type": "service_account", "private_key": "-----BEGIN RSA PRIVATE KEY-----\n..."}),
        encoding="utf-8",
    )
    nhi_ts = tmp_path / "agent_auth.ts"
    nhi_ts.write_text(
        'const agentToken = jwt.sign({ agent: "mcp-worker" }, privKey, { algorithm: "RS256", expiresIn: "90d" });\n',
        encoding="utf-8",
    )

    # Verify remote HTTPS MCP host extraction (local 127.0.0.1 excluded)
    mcp_hosts = extract_mcp_remote_hosts(tmp_path)
    assert mcp_hosts == ("mcp.example.com",)

    # End-to-end audit with opt-in --target-type ai-agent and --view agent
    rc = main(
        [
            "audit",
            "--no-env",
            "--path",
            str(tmp_path),
            "--target-type",
            "ai-agent",
            "--view",
            "agent",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    sources = {a["source"] for a in out["next_best_actions"]}
    assert "ai_mcp" in sources
    assert "ai_rag" in sources
    assert "ai_model" in sources
    assert "ai_nhi" in sources
    assert "ai_agentic" in out["coverage"]["inspected_planes"]
    assert any(s["code"] == "STATIC_OR_LONG_LIVED_NHI" for s in out["crypto_agility"]["signals"])
    # Verify secret token value is NEVER leaked in output
    assert "super_secret_static_token_123456" not in json.dumps(out)


# ---------------------------------------------------------------------------
# 6. pqaudit diff includes Readiness, Agility, and Maturity progression
# ---------------------------------------------------------------------------


def test_diff_tracks_readiness_agility_and_maturity_deltas():
    base_plan = build_remediation_plan(
        [pqaudit.make_discovery(source="code", location="a.py:1", primitive="md5", detail="MD5")],
        data_lifetime_years=5.0,
    )
    curr_plan = build_remediation_plan(
        [pqaudit.make_discovery(source="config", location="nginx.conf", primitive="x25519mlkem768", detail="Hybrid KEM")],
        data_lifetime_years=5.0,
    )
    base_rep = AuditReport(pqaudit.ScanResult("3.12", None, ()), 5.0, 10.0, base_plan).to_dict()
    curr_rep = AuditReport(pqaudit.ScanResult("3.12", None, ()), 5.0, 10.0, curr_plan).to_dict()

    diff = diff_reports(base_rep, curr_rep)
    assert diff.readiness_delta == 25  # 75 -> 100
    assert diff.baseline_maturity == "L1"
    assert diff.current_maturity == "L3"
    assert "Readiness: 75 -> 100 (+25)" in render_diff_text(diff)
    assert "Maturity: L1 -> L3" in render_diff_text(diff)
    assert "**PQC Maturity:** `L1` -> `L3`" in render_diff_markdown(diff)
