"""Unit tests for v2.0.0 Milestone D: portfolio aggregation, config remediator, interactive HTML, and GitHub Action."""

from __future__ import annotations

import json
from pathlib import Path

import pqaudit
from pqaudit.aggregate import (
    aggregate_report_files,
    render_portfolio_cbom,
    render_portfolio_html,
    render_portfolio_markdown,
    render_portfolio_text,
)
from pqaudit.cli import main
from pqaudit.configs import (
    parse_apache_config,
    parse_caddyfile,
    parse_haproxy_config,
    parse_nginx_config,
    parse_postgresql_config,
    parse_sshd_config,
)
from pqaudit.htmlreport import render_html
from pqaudit.mcp import handle_mcp_request
from pqaudit.remediate import (
    apply_remediation_patches,
    generate_config_patch,
    generate_remediation_patches,
)


REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. Org-wide Portfolio Aggregation (`pqaudit aggregate`)
# ---------------------------------------------------------------------------


def test_portfolio_aggregation_reports_cbom_trends_and_cli(tmp_path: Path, capsys):
    # Create two sample repos and audit them to JSON + CBOM
    repo_a = tmp_path / "payments-api"
    repo_a.mkdir()
    (repo_a / "app.py").write_text("import hashlib\nh = hashlib.md5(b'card')\n", encoding="utf-8")

    repo_b = tmp_path / "edge-gateway"
    repo_b.mkdir()
    (repo_b / "nginx.conf").write_text(
        "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
        encoding="utf-8",
    )

    rep_a = tmp_path / "reports" / "payments-api.json"
    rep_b = tmp_path / "reports" / "edge-gateway.cbom.json"

    assert main(["audit", "--no-env", "--path", str(repo_a), "--format", "json", "--output", str(rep_a)]) == 0
    assert main(["audit", "--no-env", "--path", str(repo_b), "--format", "cbom", "--output", str(rep_b)]) == 0
    capsys.readouterr()

    # Aggregate directory directly
    portfolio = aggregate_report_files([tmp_path / "reports"])
    assert len(portfolio.repos) == 2
    # Worst-readiness repo sorted first
    assert portfolio.repos[0].name == "payments-api"
    assert portfolio.repos[0].p0 >= 1
    assert portfolio.summary["P0"] >= 1
    assert "MD5" in portfolio.primitive_counts

    # Render all output formats
    assert "Organization Portfolio Summary" in render_portfolio_text(portfolio)
    assert "## Repository Readiness Leaderboard" in render_portfolio_markdown(portfolio)
    cbom_doc = json.loads(render_portfolio_cbom(portfolio))
    assert cbom_doc["bomFormat"] == "CycloneDX"
    assert cbom_doc["specVersion"] == "1.6"
    assert len(cbom_doc["components"]) == len(portfolio.findings)

    html_doc = render_portfolio_html(portfolio)
    assert "Organization Post-Quantum Portfolio Dashboard" in html_doc
    assert 'id="repoFilter"' in html_doc
    assert 'id="hndlOnly"' in html_doc
    assert 'id="searchBox"' in html_doc

    # Baseline burn-down trend comparison
    baseline_file = tmp_path / "prev-portfolio.json"
    prev_payload = portfolio.to_dict()
    prev_payload["portfolio_readiness"]["score"] = max(0, portfolio.portfolio_readiness_score - 15)
    prev_payload["summary"]["P0"] = portfolio.summary["P0"] + 2
    baseline_file.write_text(json.dumps(prev_payload), encoding="utf-8")

    rc = main(
        [
            "aggregate",
            str(tmp_path / "reports"),
            "--baseline",
            str(baseline_file),
            "--format",
            "json",
            "--fail-on",
            "p0",
        ]
    )
    assert rc == 2
    agg_json = json.loads(capsys.readouterr().out)
    assert agg_json["trend"]["readiness_delta"] == 15
    assert agg_json["trend"]["p0_delta"] == -2

    # MCP aggregate_portfolio tool
    mcp_resp = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 88,
            "method": "tools/call",
            "params": {
                "name": "aggregate_portfolio",
                "arguments": {"paths": [str(rep_a), str(rep_b)]},
            },
        }
    )
    assert mcp_resp is not None
    assert mcp_resp["result"]["isError"] is False
    mcp_data = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert mcp_data["repo_count"] == 2


# ---------------------------------------------------------------------------
# 2. Guided Config Remediation Patch Generator (`pqaudit remediate`)
# ---------------------------------------------------------------------------


def test_remediate_all_six_server_and_db_configs_and_verify_hardening():
    samples = [
        (
            "nginx.conf",
            "nginx",
            "server {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n  ssl_ciphers RC4-SHA:AES128-SHA;\n}\n",
            parse_nginx_config,
        ),
        (
            "httpd.conf",
            "apache",
            "SSLProtocol all -SSLv2\nSSLCipherSuite HIGH:3DES:MD5\n",
            parse_apache_config,
        ),
        (
            "Caddyfile",
            "caddy",
            "example.com {\n  tls {\n    protocols tls1.0 tls1.2\n    ciphers TLS_RSA_WITH_3DES_EDE_CBC_SHA\n  }\n}\n",
            parse_caddyfile,
        ),
        (
            "haproxy.cfg",
            "haproxy",
            "global\n  ssl-default-bind-options force-tlsv10\n  ssl-default-bind-ciphers AES128-SHA:RC4-SHA\n",
            parse_haproxy_config,
        ),
        (
            "sshd_config",
            "openssh",
            "KexAlgorithms diffie-hellman-group14-sha1,curve25519-sha256\n"
            "Ciphers 3des-cbc,aes128-ctr\n"
            "MACs hmac-sha1,hmac-md5\n"
            "HostKeyAlgorithms ssh-dss,ssh-rsa\n",
            parse_sshd_config,
        ),
        (
            "postgresql.conf",
            "postgresql",
            "ssl = on\nssl_min_protocol_version = 'TLSv1.1'\nssl_ciphers = 'AES128-SHA:RC4-MD5'\n",
            parse_postgresql_config,
        ),
    ]

    for fname, expected_type, original, parser_fn in samples:
        patch = generate_config_patch(original, fname)
        assert patch is not None, f"Expected patch for {fname}"
        assert patch.config_type == expected_type
        assert "--- a/" in patch.unified_diff and "+++ b/" in patch.unified_diff
        assert len(patch.changes) >= 1

        # Re-scanning the patched config must contain zero classically broken primitives
        post_items = parser_fn(patch.patched_text, fname)
        assert all(
            it.finding.exposure is not pqaudit.Exposure.CLASSICALLY_BROKEN for it in post_items
        ), f"Classically broken primitive remained in patched {fname}: {post_items}"
        # Caddy offers the hybrid group by default, so no line is added. PostgreSQL gets one only
        # where the file shows that its version knows the setting.
        if expected_type not in ("postgresql", "caddy"):
            assert any(
                it.finding.primitive == "Hybrid X25519MLKEM768" for it in post_items
            ), f"Hybrid ML-KEM not enabled in patched {fname}"


def test_remediate_cli_dry_run_apply_backup_and_mcp(tmp_path: Path, capsys):
    cfg = tmp_path / "nginx.conf"
    orig = "ssl_protocols TLSv1.1 TLSv1.2;\nssl_ciphers RC4-SHA;\n"
    cfg.write_text(orig, encoding="utf-8")

    # Dry-run by default: does not modify file
    rc = main(["remediate", str(tmp_path), "--format", "diff"])
    assert rc == 0
    diff_out = capsys.readouterr().out
    assert "+ssl_protocols TLSv1.3 TLSv1.2;" in diff_out
    assert "+ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;" in diff_out
    assert cfg.read_text(encoding="utf-8") == orig

    # MCP dry-run patch generation
    mcp_resp = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "generate_remediation_patches", "arguments": {"path": str(cfg)}},
        }
    )
    assert mcp_resp is not None
    assert mcp_resp["result"]["isError"] is False
    mcp_data = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert mcp_data["patch_count"] == 1

    # Apply with backup
    patches = generate_remediation_patches(tmp_path)
    written = apply_remediation_patches(patches, backup=True)
    assert len(written) == 1
    assert (tmp_path / "nginx.conf.bak").read_text(encoding="utf-8") == orig
    assert "X25519MLKEM768" in cfg.read_text(encoding="utf-8")
    # Second run finds nothing more to patch
    assert generate_remediation_patches(cfg) == ()


# ---------------------------------------------------------------------------
# 3. Interactive HTML Report Filtering & Search
# ---------------------------------------------------------------------------


def test_interactive_html_report_controls_and_metadata():
    items = [
        pqaudit.make_discovery(source="code", location="auth.py:10", primitive="md5", detail="MD5 hash", internet_facing=True),
        pqaudit.make_discovery(source="config", location="nginx.conf", primitive="rsa", detail="RSA-2048", internet_facing=True),
        pqaudit.make_discovery(source="tls_endpoint", location="tls://example.com:443", primitive="x25519mlkem768", detail="Hybrid PQC", internet_facing=True),
    ]
    plan = pqaudit.build_remediation_plan(items, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    report = pqaudit.AuditReport(
        environment=pqaudit.ScanResult("3.12.0", "OpenSSL 3.5.0", ()),
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        plan=plan,
        scanned_paths=(".",),
    )
    doc = render_html(report)
    assert 'id="sourceFilter"' in doc
    assert 'id="primitiveFilter"' in doc
    assert 'id="hndlFilter"' in doc
    assert 'id="searchFilter"' in doc
    assert 'id="resetFilters"' in doc
    assert 'aria-live="polite"' in doc
    assert 'data-source="code"' in doc
    assert 'data-primitive="RSA"' in doc
    assert 'data-hndl="true"' in doc
    assert "prefers-color-scheme: dark" in doc


# ---------------------------------------------------------------------------
# 4. Official Reusable GitHub Action (`action.yml`)
# ---------------------------------------------------------------------------


def test_reusable_github_action_manifest_integrity():
    action_file = REPO_ROOT / "action.yml"
    assert action_file.is_file(), "Missing root action.yml for reusable GitHub Action"
    text = action_file.read_text(encoding="utf-8")
    assert 'using: "composite"' in text
    assert "<!-- pqaudit-pr-comment -->" in text
    assert "github/codeql-action/upload-sarif@" in text
    assert "actions/github-script@" in text
    # Enforce GitHub Marketplace action.yml validation rules (description <= 125 chars, branding present)
    desc_lines = [line for line in text.splitlines() if line.startswith("description:")]
    assert desc_lines, "Missing top-level description in action.yml"
    desc_val = desc_lines[0].split(":", 1)[1].strip().strip('"').strip("'")
    assert 1 <= len(desc_val) <= 125, f"action.yml description exceeds GitHub Marketplace 125-char limit ({len(desc_val)} chars)"
    assert "branding:" in text and "icon:" in text and "color:" in text
    for key in (
        "readiness-score:",
        "agility-score:",
        "policy-passed:",
        "comment-pr:",
        "upload-sarif:",
        "targets-file:",
    ):
        assert key in text, f"Missing expected key in action.yml: {key}"
