# Changelog

All notable changes to **`pqaudit`** (PostQuantum Commons) are documented here.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-18
### Added
- **Org-wide portfolio aggregation (`pqaudit/aggregate.py`, `pqaudit aggregate`, MCP `aggregate_portfolio`)**: merges multiple `pqaudit` JSON audit snapshots and CycloneDX 1.6 CBOM files into a unified Executive HTML dashboard, consolidated CycloneDX 1.6 CBOM, repository readiness leaderboard, primitive breakdown, and cross-repo burn-down trend comparison (`--baseline`).
- **Guided config remediation patch generator (`pqaudit/remediate.py`, `pqaudit remediate`, MCP `generate_remediation_patches`)**: generates dry-run unified diffs (with optional `--apply` and `.bak` backups) to harden Nginx, Caddy, Apache (`mod_ssl`), HAProxy, OpenSSH (`sshd_config`), and PostgreSQL (`postgresql.conf`) toward TLS 1.3, hybrid `X25519MLKEM768` / `mlkem768x25519-sha256`, and AES-256-GCM / ChaCha20-Poly1305.
- **Official reusable GitHub Action (`action.yml`, `techwithshadab/pqaudit`)**: composite action with compliance policy gating, Readiness & Agility Score outputs, baseline delta calculation, idempotent PR summary comments, and optional SARIF upload to GitHub Code Scanning.
- **Interactive HTML report filtering & search (`pqaudit/htmlreport.py`)**: zero-dependency inline filtering by priority (`P0`-`P3`/`OK`), source surface, primitive, HNDL-only toggle, live full-text search, accessible `aria-live` counters, and automatic dark-mode styling.

### Fixed
- Tightened HAProxy (`ssl-min-ver`) and PostgreSQL (`ssl_min_protocol_version`) TLS version regexes in `pqaudit/configs.py` with negative lookahead `(?!\.\d)` so `TLSv1.2` and `TLSv1.3` are never misidentified as legacy `TLSv1`.

## [1.8.0] - 2026-12-18
### Added
- **Fleet target files & opt-in Certificate Transparency discovery (`pqaudit/fleet.py`)**: adds `--targets-file` (newline-delimited HTTPS, STARTTLS, and `ssh://` endpoints) and opt-in `--discover-ct domain.com` (`--ct-max-hosts`) to `pqaudit scan` and `pqaudit audit`.
- **Pure-stdlib passive PCAP / PCAPNG TLS & SSH analyzer (`pqaudit/pcap.py`, `pqaudit pcap`, MCP `analyze_pcap`)**: parses `.pcap` and `.pcapng` packet captures offline with zero `libpcap`/`scapy` dependencies to inspect TLS ClientHello/ServerHello/Certificate and SSHv2 `KEXINIT` handshakes across Ethernet (with 802.1Q VLAN), Raw IP, Loopback, and Linux SLL/SLL2.
- **Built-in compliance policy packs & custom `pqaudit.toml` `[policy]` rules (`pqaudit/policy.py`, `--policy`, `pqaudit policies`, MCP `list_compliance_policies`)**: enforces `nist-ir-8547`, `cnsa-2.0`, `omb-m-23-02`, `eu-pqc`, `uk-ncsc`, and `hyperscaler-2029` plus custom `allow`/`warn`/`deny` rules.

## [1.7.0] - 2026-12-18
### Changed
- Relicensed from MPL-2.0 to **Apache License 2.0 (`Apache-2.0`)** with `NOTICE` attribution/trademark reservation and a Contributor License Agreement (`CLA.md`) to maximize enterprise adoption, grant eligibility, and IP clarity.

### Added
- **Deep Cloud KMS, CloudFormation, and Kubernetes PKI scanners** (`pqaudit/cloudscan.py`): inspects Terraform (`aws_kms_key`, `aws_acm_certificate`, `aws_lb_listener`, `aws_cloudfront_distribution`, `google_kms_crypto_key` including GCP native `PQ_SIGN_ML_DSA`/`SLH_DSA`, `azurerm_key_vault_key`), AWS CloudFormation JSON/YAML templates, and Kubernetes `cert-manager` `Certificate` manifests (including long-lived `>365d` cert alerts and `<2048`-bit RSA `P0` escalation).
- **Zero-dependency archive, JAR, wheel, and OCI container tarball scanner** (`pqaudit/archivescan.py`): uses stdlib `zipfile` and `tarfile` with zip-bomb bounds and nested OCI layer traversal to inspect `.jar`, `.war`, `.whl`, `.zip`, `.tar`, and `.tar.gz` artifacts for embedded X.509 DER/PEM certs, SSH/PKCS#8 keys, BouncyCastle/wheel metadata, embedded server configs, and `libssl`/`liboqs`/`libsecp256k1` shared libraries.
- **Crypto-Agility Score (`0-100 / A-F`) and anti-pattern detection** (`pqaudit/agility.py`): evaluates rotation readiness across hardcoded code crypto, hardcoded public-key pinning (`Public-Key-Pins` / `pin-sha256` / `CertificatePinner.Builder`), primitive sprawl, long-lived/unmanaged certs, classical-only transport, and ML-KEM middlebox drops, surfaced across JSON, text, Markdown, and HTML reports.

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
