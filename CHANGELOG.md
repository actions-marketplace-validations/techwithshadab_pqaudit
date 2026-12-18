# Changelog

All notable changes to **`pqcheck`** (PostQuantum Commons) are documented here.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.0] - 2026-12-17
### Added
- Expanded source-code static scanner to 11 languages + IaC: added **C/C++** (OpenSSL, libsecp256k1, Schnorr, RIPEMD-160), **Rust**, **C#/.NET**, **Solidity** (`ecrecover`), **PHP**, **Ruby**, **Swift**, Envoy YAML, plus expanded Go & Python crypto patterns.
- Expanded infrastructure config parsers with **HAProxy** (`haproxy.cfg`) and **PostgreSQL** (`postgresql.conf`).
- Expanded dependency manifest scanners with **Java** (`pom.xml`, `build.gradle`), **.NET** (`*.csproj`), **Ruby** (`Gemfile`), **PHP** (`composer.json`), and modern Web3/AI-SDK packages (`httpx2`, `aiohttp`, `urllib3`, `ethers`, `viem`, `secp256k1`, `blst`).
- Expanded and consolidated the 2026 Open-Source Benchmark Report (`docs/reports/oss-benchmark-2026.md`) to cover 11 flagship and infrastructure repositories (Bitcoin, Ethereum, Anthropic/Claude, OpenAI, Microsoft, Cloudflare, Caddy, Rustls, node-jsonwebtoken, Paramiko, and Requests) under the unified `v1.4.0` scoring model.

## [1.3.0] - 2026-12-17
### Added
- Comprehensive classical & PQC rule coverage in `pqcheck/classify.py` (65+ canonical rules including `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `SLH-DSA`, NIST SP 800-208 `LMS`/`XMSS`, `FN-DSA`/`FALCON`, NIST Round 4 `HQC`, `Classic McEliece`, `FrodoKEM`, plus `secp256k1`, `Brainpool`, `SM2/SM3/SM4`, `BLS12-381`, `ECIES`, `SRP`, `Paillier`, `MD2/MD4`, `RIPEMD-160`, `RC2`, `ARIA`, `Twofish`, `Serpent`, `SHAKE128/256`).
- `standards` and `cnsa2_status` metadata on `Finding`, living standards log (`docs/PQC_STANDARDS_LOG.md`), and `pqcheck standards` CLI subcommand.
- Flagship `README.md` redesign, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, structured GitHub Issue/PR templates, `CODEOWNERS`, Dependabot, PR gatekeeper workflow, stale housekeeping, and monthly PQC standards-watch automation.

## [1.2.0] - 2026-12-17
### Changed
- Rebranded to **PostQuantum Commons** (org) + **`pqcheck`** (package & CLI) with full backwards-compatible `qrc` shim and CLI alias; renamed GitHub repository to `techwithshadab/pqcheck`.
- Published 2026 Real-World OSS Benchmark Report (`docs/reports/oss-benchmark-2026.md`) across Caddy, node-jsonwebtoken, Rustls, Paramiko, and Requests.
- Hardened scanners with default test-fixture exclusion (`--include-tests` opt-in), precise Go `MinVersion:`/`MaxVersion:` detection, RSA-PSS OID (`1.2.840.113549.1.1.10`), and Cargo workspace deduplication.

## [1.1.0] - 2026-12-17
### Added
- Static source-code & IaC crypto scanner (`pqcheck/codescan.py`) for Python, JS/TS, Go, Java/Kotlin, Terraform, and YAML with `# pqcheck: ignore` inline suppression.
- SARIF 2.1.0 exporter (`--format sarif`), executive single-file HTML report (`--format html`), Readiness Score (`0-100 / A-F`) + SVG badge (`--badge`), `pqcheck init` sector profiles, and `.pre-commit-hooks.yaml`.
- PKCS#8 private key DER algorithm inspection and bug fixes for OpenSSH `Key=Value` syntax and Python 3.10 multi-line TOML arrays.

## [1.0.0] - 2026-12-17
### Added
- Stable public Python API (`__all__`), versioned JSON/CBOM schemas (`docs/schemas/`), cryptographic methodology (`docs/CRYPTO_METHODOLOGY.md`), and automated PyPI Trusted Publishing release workflow.

## [0.5.0] - 2026-12-17
### Added
- Baseline snapshot burn-down diffing (`pqcheck diff --fail-on-regression`), `pqcheck.toml` per-asset confidentiality lifetimes, and small-org migration playbooks (`docs/playbooks/`).

## [0.4.0] - 2026-12-17
### Added
- Infrastructure config parsers (`sshd_config`, `nginx.conf`, Apache, `Caddyfile`), CycloneDX 1.6 CBOM export (`--format cbom`), hybrid PQC TLS group detection, and X.509 certificate expiry alerting.

## [0.3.0] - 2026-12-17
### Added
- `pyproject.toml`, expanded NIST PQC classifier, pure-stdlib X.509 DER & SSH key scanner, multi-ecosystem manifest scanner, opt-in TLS endpoint prober, Mosca's Theorem HNDL risk engine, and `audit` command.
