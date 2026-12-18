# Live Interactive HTML Demos

Explore real dark-mode reports generated directly by `pqaudit` (zero external runtime dependencies, standalone single-file HTML) right in your browser before installing anything.

---

## 1. Interactive Scoring v2 Audit Report

Audits a multi-plane healthcare & AI platform covering Python AST (`usedforsecurity=False` filtering + aliased `SHA-1`), Terraform AWS KMS, Nginx hybrid TLS 1.3 (`X25519MLKEM768`), live SSHv2 hybrid KEX (`mlkem768x25519-sha256`), remote MCP configs, RAG vector databases, static Non-Human Identities (NHI), and a `nist-ir-8547` compliance policy gate.

- **[Open Interactive Audit Report Demo (HTML)](sample-report.html){ target="_blank" }**
- Features live JavaScript priority pills (`P0`-`OK`), source/primitive filters, HNDL-only toggle, instant full-text search, **Score Waterfall**, **What-If Highest-ROI Quick Wins Simulator**, and **Suppressed Findings Audit Trail**.

Generated badge preview (`pqaudit audit --badge pqc-badge.svg`):

![Sample PQC Readiness Badge](pqc-badge.svg)

---

## 2. Executive Org-Wide Portfolio Dashboard

Aggregates 5 service audit snapshots (`edge-gateway`, `checkout-api`, `ai-agent-hub`, `kms-vault-infra`, `legacy-billing`) using `pqaudit aggregate --format html` into a single executive leaderboard and cross-repo filterable findings table.

- **[Open Executive Portfolio Dashboard Demo (HTML)](portfolio-dashboard.html){ target="_blank" }**

---

## Generate Your Own in 1 Second (Zero Install)

```bash
# Single-repository interactive HTML report + SVG badge
uvx pqaudit audit --path . --policy nist-ir-8547 --format html --output audit.html --badge pqc-badge.svg

# Multi-repo executive portfolio dashboard
uvx pqaudit aggregate reports/*.json --format html --output org-dashboard.html
```
