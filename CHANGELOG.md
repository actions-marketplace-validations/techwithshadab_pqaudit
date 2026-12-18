# Changelog

All notable changes to **`pqaudit`** (PostQuantum Commons) are documented here.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-18 (Consolidated Major Release)
### Changed
- Relicensed from MPL-2.0 to **Apache License 2.0 (`Apache-2.0`)** with `NOTICE` attribution/trademark reservation and a Contributor License Agreement (`CLA.md`) to maximize enterprise adoption, grant eligibility, and IP clarity.
- Empty / zero-finding audits now report **`N/A (Unverified)`** (`score: null`, `grade: "N/A"`, `coverage.status: "unverified"`, `maturity.level: "L0"`) instead of misleadingly returning `100/100 (Grade A)`.

### Added
- **Scoring v2 Engine (`pqaudit/risk.py`)**:
  - **Confidence & CARAF weighting**: `usedforsecurity=False` hashes incur `0` point deduction (`UsageRole.NON_SECURITY`), medium/low confidence transitive hints are scaled cleanly, and optional CARAF `data_tier` (`public` to `sovereign`), `usage_role`, and `migration_years` overrides are supported in `pqaudit.toml`.
  - **Usage-role & cryptanalytic qubit-tier ordering**: separates Confidentiality (HNDL transit / at-rest) from Long-Term Signing and Ephemeral Auth (short-lived JWTs), orders Shor-broken primitives by cryptanalytic tier (`T0_classical` > `T1_shor_ecc_rsa2048` > `T2_shor_large` > `T3_grover` > `T4_pqc_safe`), and enforces Dan Boneh migration-safety guardrails (draft/deprecated PQC never grants `+8` adoption credit).
  - **Four orthogonal scorecard outputs**: Readiness Score (`0-100 / A-F` or `N/A`), Crypto-Agility Score (`0-100 / A-F` or `N/A`), Audit Coverage (`unverified` / `partial` / `comprehensive`), and PQC Maturity Level (`L0` to `L4`).
  - **Explainability & persona UX**: exact **Score Waterfall**, **"What-If" Highest-ROI Quick Wins Simulator**, `--org-profile` (`startup`, `smb`, `enterprise`, `regulated-fin-health`, `gov-defense`), opt-in `--target-type` (`app`, `library`, `protocol`, `infra`, `ai-agent`), `--min-confidence`, `--view executive|developer|auditor|agent`, and Readiness/Agility/Maturity deltas in `pqaudit diff`.
- **AI & Agentic Cryptographic Threat Scanner (`pqaudit/aiscan.py`)**: inspects remote MCP transport configs (`mcp.json`, plus opt-in `--probe-mcp`), RAG / vector databases (Pinecone, Weaviate, Qdrant, Milvus, Chroma, pgvector), model weights & training pipelines (`.safetensors`, `.gguf`, checkpoints), and Non-Human Identities (static service-account keys and long-lived classical JWT/A2A signing).
- **Deep Cloud KMS, CloudFormation, Kubernetes PKI, and Archive/OCI Tarball Scanners (`pqaudit/cloudscan.py`, `pqaudit/archivescan.py`, `pqaudit/agility.py`)**: Terraform/CloudFormation/cert-manager scanning, zero-dep `.jar`/`.war`/`.whl`/`.zip`/OCI `.tar` inspection, and Crypto-Agility Score (`0-100 / A-F`).
- **Fleet Discovery, Offline PCAP/PCAPNG Analyzer, and Built-In Compliance Policies (`pqaudit/fleet.py`, `pqaudit/pcap.py`, `pqaudit/policy.py`)**: `--targets-file`, opt-in `--discover-ct`, pure-stdlib `pqaudit pcap`, and 6 built-in policy packs (`nist-ir-8547`, `cnsa-2.0`, `omb-m-23-02`, `eu-pqc`, `uk-ncsc`, `hyperscaler-2029`) plus custom `[policy]` rules in `pqaudit.toml`.
- **Org-Wide Portfolio Aggregation, Guided Config Remediator, Reusable GitHub Action, and Interactive HTML (`pqaudit/aggregate.py`, `pqaudit/remediate.py`, `action.yml`, `pqaudit/htmlreport.py`)**: `pqaudit aggregate`, dry-run/apply `pqaudit remediate` for 6 server/DB configs, one-line composite GitHub Action (`techwithshadab/pqaudit`), and dark-mode interactive HTML filtering/search.

### Fixed
- Tightened HAProxy (`ssl-min-ver`) and PostgreSQL (`ssl_min_protocol_version`) TLS version regexes in `pqaudit/configs.py` with negative lookahead `(?!\.\d)` so `TLSv1.2` and `TLSv1.3` are never misidentified as legacy `TLSv1`.

## [1.6.0] - 2026-12-18
### Added
- **Pure-stdlib Python AST semantic analyzer** (`pqaudit/astscan.py`): handles import aliasing, multi-line calls, exact RSA key-size extraction (`RSA < 2048` bits escalated to `P0` per NIST SP 800-131A), `SECP256K1` curve detection, 16-byte `AES-128` literal detection, `usedforsecurity=False` confidence downgrading, and `confidence` (`high` / `medium` / `low`) on every `DiscoveryItem`.
- **Transitive dependency lockfile scanners** (`pqaudit/filescan.py`): parses `uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, and `go.sum`.
- **SBOM-to-CBOM enrichment** (`pqaudit/sbom.py`, `pqaudit enrich-sbom`, and MCP tool `enrich_sbom`): ingests CycloneDX or SPDX JSON SBOMs and emits PQC-enriched CycloneDX 1.6 CBOMs and HNDL remediation plans.
- **Audited inline suppressions**: `# pqaudit: ignore reason="..."` records suppressed findings in a dedicated `Suppressed Findings Audit Trail` across JSON, text, Markdown, and HTML reports.

## [1.5.1] - 2026-12-17
### Fixed
- Polished PyPI package page and `README.md` rendering: removed `<div align="center">`, heading backticks, unsupported Mermaid syntax (replaced with a clean 4-stage pipeline table), broken PyPI in-page `#` jump links, and an unescaped pipe inside a Markdown table cell.
- Cleaned up `pyproject.toml` description and author metadata, and updated PyPI/Python/License Shields.io badges to explicit `.svg` endpoints.

## [1.5.0] - 2026-12-17
### Added
- **Pure-stdlib raw TLS 1.3 hybrid ML-KEM wire prober** (`pqaudit/tls.py`): sends a FIPS 203 modulus-valid `X25519MLKEM768` ClientHello so hybrid PQC support (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00`) and firewall/middlebox intolerance are detected accurately even when the local host runs OpenSSL < 3.5.
- **Mail STARTTLS probing**: supports explicit `smtp://`, `imap://`, and `pop3://` STARTTLS upgrades alongside implicit `smtps://`, `imaps://`, and `pop3s://`, plus macOS/Linux OS CA bundle fallback and HTTPS CDN/server fingerprinting (`Cloudflare`, `Nginx`, `Caddy`, `Apache`, `AWS CloudFront`, `Fastly`).
- **Pure-stdlib live SSHv2 `SSH_MSG_KEXINIT` prober** (`pqaudit/ssh.py`, `--ssh host[:port]`): inspects advertised SSH KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), host keys, ciphers, and MACs over raw RFC 4253 packets with zero subprocesses or login attempts.
- **Parallel multi-endpoint probing & `--require-pq-kex` CI policy gate**: probes multiple `--host` and `--ssh` targets concurrently and exits with code 2 if any endpoint lacks hybrid or pure PQC key exchange.
- **Zero-dependency MCP server** (`pqaudit mcp`, `pqaudit/mcp.py`): JSON-RPC 2.0 stdio server exposing `classify_primitive`, `audit_path`, `probe_tls`, `probe_ssh`, and `list_pqc_standards` to AI coding agents.
- **Containerfile / Dockerfile crypto scanning** and Python `MLKEM...PrivateKey.generate()` / `MLDSA...PrivateKey.generate()` PQC detection in `pqaudit/codescan.py`.
- **PyPI publication readiness**: PEP 561 `pqaudit/py.typed` marker, Python 3.10-3.13 classifiers, and Trusted Publishing release pipeline for `pip install pqaudit`.

## [1.4.0] - 2026-12-17
### Added
- Expanded source-code static scanner to 11 languages + IaC: added **C/C++** (OpenSSL, libsecp256k1, Schnorr, RIPEMD-160), **Rust**, **C#/.NET**, **Solidity** (`ecrecover`), **PHP**, **Ruby**, **Swift**, Envoy YAML, plus expanded Go & Python crypto patterns.
- Expanded infrastructure config parsers with **HAProxy** (`haproxy.cfg`) and **PostgreSQL** (`postgresql.conf`).
- Expanded dependency manifest scanners with **Java** (`pom.xml`, `build.gradle`), **.NET** (`*.csproj`), **Ruby** (`Gemfile`), **PHP** (`composer.json`), and modern Web3/AI-SDK packages (`httpx2`, `aiohttp`, `urllib3`, `ethers`, `viem`, `secp256k1`, `blst`).
- Expanded and consolidated the 2026 Open-Source Benchmark Report (`docs/reports/oss-benchmark-2026.md`) to cover 11 flagship and infrastructure repositories (Bitcoin, Ethereum, Anthropic/Claude, OpenAI, Microsoft, Cloudflare, Caddy, Rustls, node-jsonwebtoken, Paramiko, and Requests) under the unified `v1.4.0` scoring model.

## [1.3.0] - 2026-12-17
### Added
- Comprehensive classical & PQC rule coverage in `pqaudit/classify.py` (65+ canonical rules including `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `SLH-DSA`, NIST SP 800-208 `LMS`/`XMSS`, `FN-DSA`/`FALCON`, NIST Round 4 `HQC`, `Classic McEliece`, `FrodoKEM`, plus `secp256k1`, `Brainpool`, `SM2/SM3/SM4`, `BLS12-381`, `ECIES`, `SRP`, `Paillier`, `MD2/MD4`, `RIPEMD-160`, `RC2`, `ARIA`, `Twofish`, `Serpent`, `SHAKE128/256`).
- `standards` and `cnsa2_status` metadata on `Finding`, living standards log (`docs/PQC_STANDARDS_LOG.md`), and `pqaudit standards` CLI subcommand.
- Flagship `README.md` redesign, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, structured GitHub Issue/PR templates, `CODEOWNERS`, Dependabot, PR gatekeeper workflow, stale housekeeping, and monthly PQC standards-watch automation.

## [1.2.0] - 2026-12-17
### Added
- Published 2026 Real-World OSS Benchmark Report (`docs/reports/oss-benchmark-2026.md`).
- Hardened scanners with default test-fixture exclusion (`--include-tests` opt-in), precise Go `MinVersion:`/`MaxVersion:` detection, RSA-PSS OID (`1.2.840.113549.1.1.10`), and Cargo workspace deduplication.

## [1.1.0] - 2026-12-17
### Added
- Static source-code & IaC crypto scanner (`pqaudit/codescan.py`) for Python, JS/TS, Go, Java/Kotlin, Terraform, and YAML with `# pqaudit: ignore` inline suppression.
- SARIF 2.1.0 exporter (`--format sarif`), executive single-file HTML report (`--format html`), Readiness Score (`0-100 / A-F`) + SVG badge (`--badge`), `pqaudit init` sector profiles, and `.pre-commit-hooks.yaml`.
- PKCS#8 private key DER algorithm inspection and bug fixes for OpenSSH `Key=Value` syntax and Python 3.10 multi-line TOML arrays.

## [1.0.0] - 2026-12-17
### Added
- Stable public Python API (`__all__`), versioned JSON/CBOM schemas (`docs/schemas/`), cryptographic methodology (`docs/CRYPTO_METHODOLOGY.md`), and automated PyPI Trusted Publishing release workflow.

## [0.5.0] - 2026-12-17
### Added
- Baseline snapshot burn-down diffing (`pqaudit diff --fail-on-regression`), `pqaudit.toml` per-asset confidentiality lifetimes, and small-org migration playbooks (`docs/playbooks/`).

## [0.4.0] - 2026-12-17
### Added
- Infrastructure config parsers (`sshd_config`, `nginx.conf`, Apache, `Caddyfile`), CycloneDX 1.6 CBOM export (`--format cbom`), hybrid PQC TLS group detection, and X.509 certificate expiry alerting.

## [0.3.0] - 2026-12-17
### Added
- `pyproject.toml`, expanded NIST PQC classifier, pure-stdlib X.509 DER & SSH key scanner, multi-ecosystem manifest scanner, opt-in TLS endpoint prober, Mosca's Theorem HNDL risk engine, and `audit` command.
