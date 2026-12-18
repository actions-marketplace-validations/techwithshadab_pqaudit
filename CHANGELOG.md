# Changelog

All notable changes to **`pqaudit`** (PostQuantum Commons) are documented here.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-12-18

### GitHub Marketplace Compatibility
- **Shortened `action.yml` tagline (`<= 125` chars):** Trimmed the top-level `description` in `action.yml` from 137 characters to 107 characters to satisfy GitHub Marketplace's 125-character validation limit, and added an automated test guard in `tests/test_v20_portfolio_remediate_action.py`.

## [1.0.1] - 2026-12-18

### Bug Fixes & Scanner Precision
- **AI / Agentic scanner precision (`pqaudit/aiscan.py`):** Skips Python docstrings, comments, and minified JS/CSS bundles (`>400` chars/line) so real-world AI and protocol repositories incur zero false positives from inline documentation examples.

### Documentation, Visuals & Release Polish
- **PyPI & README visuals:** Embeds 3 custom dark-mode infographics (Architecture Overview, Scoring v2 Model, and AI & Agentic PQC Threat Surface) so the live PyPI project page and repository README display full visual architecture and scoring guides.
- **Documentation Site & GitHub Wiki:** Connects the live MkDocs Material documentation site (`https://techwithshadab.github.io/pqaudit/`) and multi-page GitHub Wiki (`https://github.com/techwithshadab/pqaudit/wiki`), updates PyPI project URLs, and refreshes the 11-repository OSS benchmark under Scoring v2.
- **Release workflow & Action tags:** Restricts `.github/workflows/release.yml` to semantic version tags (`v*.*.*`) so floating GitHub Action major tags (`@v1`) update cleanly without triggering duplicate PyPI uploads.

## [1.0.0] - 2026-12-18 (Initial Public Production Release)

Complete zero-dependency (Python 3.10+ standard library only) post-quantum cryptography auditing, scoring, policy gating, and remediation platform under **Apache License 2.0 (`Apache-2.0`)** with `NOTICE` and `CLA.md`.

### Core Discovery & Cryptographic Classification
- **65+ canonical classical and post-quantum rules** (`pqaudit/classify.py`, `pqaudit standards`, `docs/PQC_STANDARDS_LOG.md`): maps algorithms to NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), NIST SP 800-208 (`LMS`/`XMSS`), NIST IR 8547 (2030/2035), and NSA CNSA 2.0, with fail-closed `Exposure.UNKNOWN` handling and `plaintext-transport` detection.
- **11-language static code + Python AST semantic analyzer** (`pqaudit/astscan.py`, `pqaudit/codescan.py`): handles Python import aliasing, multi-line calls, exact RSA key-size extraction (`<2048`-bit RSA escalated to `P0`), `usedforsecurity=False` non-security downgrading, audited `# pqaudit: ignore reason="..."` suppressions, plus JS/TS, Go, C/C++, Rust, C#/.NET, Java/Kotlin, Solidity, PHP, Ruby, and Swift.
- **Dependencies, lockfiles, SBOMs, and archives** (`pqaudit/filescan.py`, `pqaudit/sbom.py`, `pqaudit/archivescan.py`): scans 9 manifest ecosystems, 7 transitive lockfile formats (`uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`), CycloneDX/SPDX SBOM-to-CBOM enrichment (`pqaudit enrich-sbom`), and `.jar`/`.war`/`.whl`/`.zip`/OCI `.tar` archives.
- **Cloud KMS, Kubernetes PKI, server/DB configs, keys, and certs** (`pqaudit/cloudscan.py`, `pqaudit/configs.py`, `pqaudit/filescan.py`): Terraform (AWS/GCP/Azure KMS, ACM, ALB, CloudFront), CloudFormation JSON/YAML, Kubernetes `cert-manager` & Envoy, Dockerfiles, 6 server/DB configs (OpenSSH, Nginx, Apache, Caddy, HAProxy, PostgreSQL), and pure-stdlib X.509 DER/ASN.1, OpenSSH, and PKCS#8 inspection.
- **AI & Agentic cryptographic threat scanner** (`pqaudit/aiscan.py`): inspects MCP transport configs (`mcp.json`, opt-in `--probe-mcp`), RAG/vector DB clients (Pinecone, Weaviate, Qdrant, Milvus, Chroma, pgvector), model weights/training pipelines (`.safetensors`, `.gguf`, checkpoints), and Non-Human Identities (static service-account keys and long-lived classical JWT/A2A signing).

### Network Probing, Fleet Discovery & Passive PCAP Inspection
- **Pure-stdlib live TLS 1.3 hybrid ML-KEM & STARTTLS prober** (`pqaudit/tls.py`): sends a FIPS 203 modulus-valid `X25519MLKEM768` ClientHello (works even on OpenSSL < 3.5), detects middlebox fragmentation drops, probes mail STARTTLS (`smtp://`, `imap://`, `pop3://`, `smtps://`, `imaps://`, `pop3s://`), and fingerprints CDNs/servers.
- **Pure-stdlib live SSHv2 `SSH_MSG_KEXINIT` prober** (`pqaudit/ssh.py`, `--ssh`): inspects hybrid PQC SSH KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) with zero login attempts.
- **Fleet discovery & offline PCAP/PCAPNG analyzer** (`pqaudit/fleet.py`, `pqaudit/pcap.py`): bulk `--targets-file`, opt-in Certificate Transparency (`--discover-ct`), and zero-dep `pqaudit pcap` offline `.pcap`/`.pcapng` TLS and SSH handshake analysis.

### Scoring v2, Compliance Policies & Remediation
- **Multi-dimensional Scoring v2** (`pqaudit/risk.py`, `pqaudit/agility.py`): Readiness Score (`0-100 / A-F`, or `N/A (Unverified)` on 0-finding scans), Crypto-Agility Score (`0-100 / A-F`, or `N/A`), Audit Coverage (`unverified`/`partial`/`comprehensive`), PQC Maturity Level (`L0`-`L4`), confidence weighting (`usedforsecurity=False` -> `0` pts), usage-role separation (HNDL vs. signing vs. ephemeral auth), cryptanalytic qubit tiers (`T0`-`T4`), CARAF `data_tier` overrides, `--org-profile`, opt-in `--target-type`, exact **Score Waterfall**, and **What-If Highest-ROI Quick Wins Simulator**.
- **Built-in & custom compliance policies** (`pqaudit/policy.py`, `--policy`, `pqaudit policies`): `nist-ir-8547`, `cnsa-2.0`, `omb-m-23-02`, `eu-pqc`, `uk-ncsc`, `hyperscaler-2029`, plus custom `[policy]` `allow`/`warn`/`deny` rules in `pqaudit.toml`.
- **Guided config remediation** (`pqaudit/remediate.py`, `pqaudit remediate`): dry-run unified diffs (plus optional `--apply` with `.bak` backups) for Nginx, Caddy, Apache, HAProxy, OpenSSH, and PostgreSQL.

### Reporting, Portfolio Governance, CI/CD & MCP
- **Outputs & persona views** (`pqaudit/report.py`, `pqaudit/htmlreport.py`, `pqaudit/cbom.py`, `pqaudit/sarif.py`, `pqaudit/diff.py`): terminal, Markdown, versioned JSON, interactive dark-mode HTML with multi-filter search, CycloneDX 1.6 CBOM, SARIF 2.1.0, SVG badge (`--badge`), `--view developer|executive|auditor|agent`, and `pqaudit diff` burn-down & score/maturity deltas.
- **Org-wide portfolio aggregation** (`pqaudit/aggregate.py`, `pqaudit aggregate`): merges audit JSONs and CBOMs into an Executive HTML dashboard, consolidated CycloneDX 1.6 CBOM, repository leaderboard, and cross-repo burn-down trends.
- **Official reusable GitHub Action & MCP server** (`action.yml`, `pqaudit/mcp.py`, `.pre-commit-hooks.yaml`): one-line GitHub Action with PR summary comments and SARIF upload, pre-commit hook, and zero-dep JSON-RPC 2.0 MCP server (`pqaudit mcp`) for AI coding agents.
