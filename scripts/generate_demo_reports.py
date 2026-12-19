#!/usr/bin/env python3
"""Generate hosted interactive HTML demos and SVG badge for GitHub Pages (docs/demo/)."""

from __future__ import annotations

import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import pqaudit


def _build_sample_report() -> pqaudit.AuditReport:
    """Build a realistic multi-plane healthcare/AI audit report using Scoring v2."""
    discoveries = [
        # Code / AST findings (including one non-security hash that gets 0 pts under Scoring v2)
        pqaudit.make_discovery(
            source="code",
            location="services/payments/legacy_sign.py:42",
            primitive="sha1",
            detail="Aliased hashlib.sha1() used for webhook HMAC signature verification",
            internet_facing=True,
            confidence="high",
        ),
        pqaudit.make_discovery(
            source="code",
            location="services/payments/cache.py:18",
            primitive="md5",
            detail="hashlib.md5(..., usedforsecurity=False) non-security cache key",
            internet_facing=False,
            confidence="non-security",
        ),
        pqaudit.make_discovery(
            source="code",
            location="services/auth/jwt_issuer.py:88",
            primitive="rsa",
            detail="RSA-2048 RS256 token signing key for partner APIs",
            internet_facing=True,
            confidence="high",
        ),
        # Cloud IaC & server configs
        pqaudit.make_discovery(
            source="iac",
            location="infra/terraform/kms.tf:14",
            primitive="rsa",
            detail="aws_kms_key customer_key_spec = RSA_2048 wrapping 15-year archive DEKs",
            internet_facing=False,
            confidence="high",
        ),
        pqaudit.make_discovery(
            source="config",
            location="infra/nginx/edge.conf:27",
            primitive="x25519mlkem768",
            detail="Nginx TLS 1.3 ssl_ecdh_curve X25519MLKEM768:X25519",
            internet_facing=True,
            confidence="high",
        ),
        pqaudit.make_discovery(
            source="config",
            location="infra/postgres/postgresql.conf:51",
            primitive="aes-256",
            detail="AES-256-GCM transparent data encryption enabled",
            internet_facing=False,
            confidence="high",
        ),
        # Certificates & live transport
        pqaudit.make_discovery(
            source="tls",
            location="api.acme-health.example:443",
            primitive="x25519mlkem768",
            detail="TLSv1.3 negotiated hybrid ML-KEM key exchange (X25519MLKEM768)",
            internet_facing=True,
            confidence="high",
        ),
        pqaudit.make_discovery(
            source="ssh",
            location="bastion.acme-health.example:22",
            primitive="mlkem768x25519-sha256",
            detail="OpenSSH 9.9 hybrid PQC KEX negotiated via RFC 4253 KEXINIT",
            internet_facing=True,
            confidence="high",
        ),
        # Dependencies
        pqaudit.make_discovery(
            source="dependency",
            location="pyproject.toml",
            primitive="ecdsa",
            detail="pyjwt>=2.9.0 using ES256 classical signatures",
            internet_facing=True,
            confidence="medium",
        ),
        # AI / Agentic MCP, RAG & NHI plane
        pqaudit.make_discovery(
            source="ai-mcp",
            location=".cursor/mcp.json",
            primitive="plaintext-transport",
            detail="Remote MCP server endpoint configured over unencrypted http://",
            internet_facing=True,
            confidence="high",
        ),
        pqaudit.make_discovery(
            source="ai-rag",
            location="agents/retrieval/vector_store.py:31",
            primitive="ecdh",
            detail="Pinecone vector index client over classical TLS (long-lived clinical embeddings)",
            internet_facing=True,
            confidence="medium",
        ),
        pqaudit.make_discovery(
            source="ai-nhi",
            location="agents/orchestrator/auth.py:64",
            primitive="rsa",
            detail="Static long-lived RSA service-account key for autonomous agent A2A auth",
            internet_facing=True,
            confidence="high",
        ),
        pqaudit.make_discovery(
            source="ai-model",
            location="models/release/manifest.json",
            primitive="sha-256",
            detail="Safetensors model weights integrity digest (SHA-256; upgrade to SHA-384/ML-DSA)",
            internet_facing=False,
            confidence="medium",
        ),
    ]
    suppressed = (
        pqaudit.SuppressedFinding(
            location="services/payments/etag.py:12",
            primitive="md5",
            reason="HTTP ETag non-cryptographic cache fingerprint",
            detail="hashlib.md5(etag_bytes).hexdigest()  # pqaudit: ignore reason=\"HTTP ETag\"",
        ),
    )
    plan = pqaudit.build_remediation_plan(
        discoveries,
        data_lifetime_years=15.0,
        quantum_horizon_years=10.0,
        target_type="ai-agent",
    )
    report = pqaudit.AuditReport(
        environment=pqaudit.ScanResult(
            "3.12.8",
            "OpenSSL 3.4.0",
            (
                pqaudit.InstalledPackage(name="cryptography", version="44.0.1"),
                pqaudit.InstalledPackage(name="pyjwt", version="2.10.1"),
            ),
        ),
        data_lifetime_years=15.0,
        quantum_horizon_years=10.0,
        plan=plan,
        scanned_paths=("acme-health-ai-platform",),
        suppressed_findings=suppressed,
        org_profile="healthcare",
        target_type="ai-agent",
    )
    policy_eval = pqaudit.evaluate_policy(report, policy_id="nist-ir-8547")
    return pqaudit.AuditReport(
        environment=report.environment,
        data_lifetime_years=report.data_lifetime_years,
        quantum_horizon_years=report.quantum_horizon_years,
        plan=report.plan,
        scanned_paths=report.scanned_paths,
        suppressed_findings=report.suppressed_findings,
        policy_evaluation=policy_eval,
        org_profile=report.org_profile,
        target_type=report.target_type,
    )


def _build_portfolio_demo() -> pqaudit.PortfolioReport:
    """Build a realistic 5-service executive org portfolio demo."""
    env = pqaudit.ScanResult("3.12.8", "OpenSSL 3.4.0", ())

    def _make_repo_dict(name: str, items: list[pqaudit.DiscoveryItem], target_type: str = "app") -> dict:
        plan = pqaudit.build_remediation_plan(
            items,
            data_lifetime_years=10.0,
            quantum_horizon_years=10.0,
            target_type=target_type,
        )
        rep = pqaudit.AuditReport(
            environment=env,
            data_lifetime_years=10.0,
            quantum_horizon_years=10.0,
            plan=plan,
            scanned_paths=(name,),
            target_type=target_type,
        )
        return rep.to_dict()

    repos = [
        (
            "edge-gateway",
            _make_repo_dict(
                "edge-gateway",
                [
                    pqaudit.make_discovery(source="config", location="Caddyfile", primitive="x25519mlkem768", detail="Hybrid TLS 1.3 ML-KEM", internet_facing=True),
                    pqaudit.make_discovery(source="tls", location="edge.acme.example:443", primitive="x25519mlkem768", detail="Live hybrid ML-KEM", internet_facing=True),
                    pqaudit.make_discovery(source="config", location="Caddyfile", primitive="aes-256", detail="AES-256-GCM", internet_facing=True),
                ],
                "infra",
            ),
        ),
        (
            "checkout-api",
            _make_repo_dict(
                "checkout-api",
                [
                    pqaudit.make_discovery(source="code", location="app/tokens.py:21", primitive="ecdsa", detail="ES256 JWT signing", internet_facing=True),
                    pqaudit.make_discovery(source="config", location="nginx.conf", primitive="x25519mlkem768", detail="Hybrid TLS 1.3", internet_facing=True),
                    pqaudit.make_discovery(source="config", location="db.conf", primitive="aes-256", detail="AES-256 at rest", internet_facing=False),
                ],
            ),
        ),
        (
            "ai-agent-hub",
            _make_repo_dict(
                "ai-agent-hub",
                [
                    pqaudit.make_discovery(source="ai-mcp", location=".cursor/mcp.json", primitive="plaintext-transport", detail="Unencrypted MCP server", internet_facing=True),
                    pqaudit.make_discovery(source="ai-rag", location="rag/pinecone.py:12", primitive="ecdh", detail="Classical TLS vector DB", internet_facing=True),
                    pqaudit.make_discovery(source="ai-nhi", location="auth/sa.py:44", primitive="rsa", detail="Static agent RSA key", internet_facing=True),
                ],
                "ai-agent",
            ),
        ),
        (
            "kms-vault-infra",
            _make_repo_dict(
                "kms-vault-infra",
                [
                    pqaudit.make_discovery(source="iac", location="terraform/kms.tf:8", primitive="rsa", detail="AWS KMS RSA_2048", internet_facing=False),
                    pqaudit.make_discovery(source="ssh", location="bastion.acme.example:22", primitive="mlkem768x25519-sha256", detail="Hybrid SSH KEX", internet_facing=True),
                    pqaudit.make_discovery(source="iac", location="terraform/kms.tf:30", primitive="aes-256", detail="Symmetric AES-256", internet_facing=False),
                ],
                "infra",
            ),
        ),
        (
            "legacy-billing",
            _make_repo_dict(
                "legacy-billing",
                [
                    pqaudit.make_discovery(source="code", location="billing/sign.py:19", primitive="sha1", detail="Legacy SHA-1 invoice HMAC", internet_facing=True),
                    pqaudit.make_discovery(source="code", location="billing/encrypt.py:55", primitive="3des", detail="Legacy 3DES archive cipher", internet_facing=False),
                    pqaudit.make_discovery(source="cert", location="certs/billing.pem", primitive="rsa", detail="RSA-2048 TLS leaf cert", internet_facing=True),
                ],
            ),
        ),
    ]
    return pqaudit.aggregate_reports(repos)


def main() -> None:
    out_dir = REPO_ROOT / "docs" / "demo"
    out_dir.mkdir(parents=True, exist_ok=True)

    sample_report = _build_sample_report()
    r_score, r_grade = sample_report.readiness_score_and_grade()
    agility = sample_report.crypto_agility()
    (out_dir / "sample-report.html").write_text(pqaudit.render_html(sample_report), encoding="utf-8")
    (out_dir / "pqc-badge.svg").write_text(
        pqaudit.render_badge_svg(r_score, r_grade),
        encoding="utf-8",
    )

    portfolio = _build_portfolio_demo()
    (out_dir / "portfolio-dashboard.html").write_text(pqaudit.render_portfolio_html(portfolio), encoding="utf-8")

    print(
        f"Generated docs/demo/sample-report.html (Readiness {r_score}/{r_grade}, "
        f"Agility {agility.score}/{agility.grade}), "
        f"docs/demo/portfolio-dashboard.html ({len(portfolio.repos)} services, "
        f"avg readiness {portfolio.portfolio_readiness_score}/{portfolio.portfolio_readiness_grade}), "
        "and docs/demo/pqc-badge.svg"
    )


if __name__ == "__main__":
    main()
