# pqaudit

**Zero-dependency post-quantum cryptography readiness auditor, Scoring v2 engine, compliance policy gate, config remediator, and AI/MCP security scanner.**

> **This page describes the next release, 1.1.0.** PyPI, the container image and the MCP Registry have 1.0.5,
> which does not have everything described here. The [changelog](https://github.com/techwithshadab/pqaudit/blob/main/CHANGELOG.md) lists the difference.

![pqaudit Architecture Overview](assets/pqaudit-architecture-overview.svg)

![pqaudit in action](assets/pqaudit-terminal-demo.svg)

`pqaudit` runs anywhere **Python 3.10+** is installed with **zero external runtime dependencies** (pure Python standard library only) under **Apache License 2.0**.

---

## Try in 1 Second (Zero Install)

```bash
uvx pqaudit scan --host cloudflare.com --ssh github.com:22
uvx pqaudit audit --path .
```

Or install via `pip`, `pipx`, `uv`, Docker (GHCR), or Homebrew:

```bash
pip install pqaudit
# Docker (multi-arch)
docker run --rm -v "$PWD:/workspace:ro" ghcr.io/techwithshadab/pqaudit:latest audit --no-env --path /workspace
```

**Explore without installing:** [Live PQC Readiness Leaderboard](leaderboard/index.md) | [Interactive Dark-Mode HTML Report Demo](demo/index.md) | [GitHub Marketplace Action](https://github.com/marketplace/actions/pqaudit-post-quantum-readiness-audit)

---

## Why Engineering & Security Teams Use pqaudit

| Pillar | What You Get Out of the Box |
|---|---|
| **Full-Stack Discovery** | Source code in 12 languages with [measured accuracy](guides/accuracy.md), 9 manifest ecosystems, 7 transitive lockfiles, Cloud KMS/CloudFormation/K8s `cert-manager`, 7 server/DB configs, `.jar`/`.whl`/OCI `.tar` archives, raw TLS 1.3 hybrid ML-KEM & STARTTLS, live SSHv2 `KEXINIT`, offline `.pcap`/`.pcapng`, and AI/MCP/RAG/NHI stacks. |
| **Transparent Scoring v2** | Four orthogonal metrics (**Readiness `0-100` or `N/A`**, **Crypto-Agility `0-100`**, **Audit Coverage**, and **`L0`-`L4` Maturity**), exact **Score Waterfall**, and a **"What-If" Highest-ROI Quick Wins Simulator**. Never returns a misleading `100/100` on an unverified scan. |
| **Compliance & CI/CD Gating** | 8 built-in policy packs (`nist-ir-8547`, `cnsa-2.0`, `eo-14412`, `omb-m-26-15`, `omb-m-23-02`, `eu-pqc`, `uk-ncsc`, `hyperscaler-2029`), custom `pqaudit.toml` rules, official GitHub Action, SARIF 2.1.0, CycloneDX 1.6 CBOM, and burn-down diffs. |
| **Close the Loop** | Fixes for Nginx, Caddy, Apache, HAProxy, OpenSSH, PostgreSQL, Envoy, Terraform and CloudFormation (`pqaudit remediate`), which `--apply` tests with the server itself and undoes when it refuses them, a check that a fix worked (`pqaudit verify-fix`), org-wide portfolio dashboards (`pqaudit aggregate`), and a zero-dep **MCP server** (`pqaudit mcp`) for AI coding agents. |

---

## Scoring v2 at a Glance

![pqaudit Scoring v2 Model](assets/pqaudit-scoring-v2-model.svg)

## Built for Modern AI & Agentic Infrastructure

![AI & Agentic Post-Quantum Threat Surface](assets/pqaudit-ai-agentic-pqc.svg)

---

## Next Steps

- [Installation & Quick Start](guides/getting-started.md)
- [CLI Reference & Examples](guides/cli-reference.md)
- [Scoring v2 & Risk Model](guides/scoring-v2.md)
- [2026 Flagship OSS Benchmark (11 Repositories)](reports/oss-benchmark-2026.md)
