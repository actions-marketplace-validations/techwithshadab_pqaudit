<div align="center">

# `pqaudit`

**Post-Quantum Readiness Auditing for Small Organisations, by PostQuantum Commons**

[![PyPI](https://img.shields.io/pypi/v/pqaudit)](https://pypi.org/project/pqaudit/)
[![CI](https://github.com/techwithshadab/pqaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/techwithshadab/pqaudit/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero%20stdlib--only-16a34a)](https://github.com/techwithshadab/pqaudit/blob/main/pyproject.toml)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-orange)](https://github.com/techwithshadab/pqaudit/blob/main/LICENSE)
[![Standards: NIST FIPS 203/204/205 & CNSA 2.0](https://img.shields.io/badge/standards-NIST%20PQC%20%26%20CNSA%202.0-2563eb)](https://github.com/techwithshadab/pqaudit/blob/main/docs/PQC_STANDARDS_LOG.md)

*Discover what cryptography you run, weight Harvest-Now-Decrypt-Later (HNDL) exposure against NIST & NSA CNSA 2.0 standards, and ship a prioritised remediation plan in under a second.*

[Quick Start](#quick-start) · [Output Formats](#output-formats--integrations) · [Readiness Scoring](#how-the-readiness-score-works) · [PQC Standards Log](https://github.com/techwithshadab/pqaudit/blob/main/docs/PQC_STANDARDS_LOG.md) · [OSS Benchmark](https://github.com/techwithshadab/pqaudit/blob/main/docs/reports/oss-benchmark-2026.md) · [Playbooks](https://github.com/techwithshadab/pqaudit/tree/main/docs/playbooks) · [Contributing](https://github.com/techwithshadab/pqaudit/blob/main/CONTRIBUTING.md)

</div>

---

## Why `pqaudit`?

Most post-quantum migration tooling is built for enterprises with a dedicated cryptography team. **Small organisations** (clinics, local governments, NGOs, and small firms) run the exact same vulnerable RSA/ECC algorithms, hold sensitive records with 10-25 year confidentiality lifetimes, and have nobody whose full-time job this is. **Harvest-now-decrypt-later does not discriminate by headcount.**

`pqaudit` answers three questions honestly, with **zero external runtime dependencies**:

1. **What cryptography am I actually using?** Source code across **11 programming languages + IaC** (Python, JS/TS, Go, C/C++, Rust, C#/.NET, Java/Kotlin, Solidity, PHP, Ruby, Swift, Terraform, YAML/Envoy/K8s), live TLS endpoints, X.509 certificates, SSH & PKCS#8 keys, server/DB configs (`sshd_config`, `nginx.conf`, `Caddyfile`, Apache, HAProxy, PostgreSQL), and dependency manifests across 9 ecosystems.
2. **How exposed is it?** Classified against finalised **NIST FIPS 203 / 204 / 205**, **NIST SP 800-208**, **NIST IR 8547**, and **NSA CNSA 2.0**, weighted by **Mosca's Theorem** (`X + Y >= Z`).
3. **What do I do first?** A ranked, small-org costed remediation plan (`P0`-`P3` + Readiness Score `0-100 / Grade A-F`), CycloneDX 1.6 CBOM, GitHub Code Scanning SARIF, executive HTML report, and quarter-over-quarter burn-down diffs.

```mermaid
flowchart LR
    A["Discover\nCode · Keys · Certs\nConfigs · Manifests · TLS"] --> B["Classify\n65+ Classical & PQC Rules\nNIST FIPS 203/204/205 · CNSA 2.0"]
    B --> C["HNDL Risk Model\nMosca's Theorem (X + Y >= Z)\nPer-Asset Lifetimes (pqaudit.toml)"]
    C --> D["Act & Report\nRanked Plan · HTML · Badge\nCycloneDX CBOM · SARIF · Diff"]
```

---

## Quick Start

Requires **Python 3.10+** (pure standard library, zero `pip` dependency bloat). Installing `pqaudit` provides the `pqaudit` CLI command (plus backwards-compatible `pqcheck` and `qrc` aliases).

```bash
pip install pqaudit
# Or with pipx / uv:
pipx install pqaudit
# Or run from source without installing:
python3 -m pqaudit --version
```

### 1. Generate a sector-specific config (`pqaudit init`)

```bash
# Built-in presets: clinic, ngo, local-gov, startup, default
pqaudit init --profile clinic
```

### 2. Classify any algorithm & check NIST / NSA CNSA 2.0 guidance

```bash
pqaudit classify rsa-2048
pqaudit classify ml-kem-1024
pqaudit classify lms
pqaudit standards
```

```text
RSA: broken_by_shor
  category:     asymmetric
  replace with: ML-KEM (FIPS 203) / ML-DSA (FIPS 204); CNSA 2.0: ML-KEM-1024 / ML-DSA-87
  standards:    NIST IR 8547 (deprecated 2030, disallowed 2035)
  cnsa 2.0:     deprecated
  why:          Shor's algorithm breaks integer factorisation; larger key sizes do not restore quantum safety.
```

### 3. Scan & Audit your codebase, configs, live TLS/STARTTLS, or SSHv2 servers

```bash
# Full audit with 15-year confidentiality lifetime (e.g., patient/legal records)
pqaudit audit --path . --data-lifetime 15 --horizon 10

# Live TLS 1.3 hybrid ML-KEM probe (works even on OpenSSL < 3.5!), mail STARTTLS, and SSHv2 KEXINIT (no login)
pqaudit scan --host cloudflare.com --host smtp://mail.example.com:587 --ssh github.com:22

# Enforce hybrid PQC key exchange in CI (exits 2 if any probed TLS/SSH endpoint lacks ML-KEM/sntrup)
pqaudit scan --host cloudflare.com --ssh github.com:22 --require-pq-kex

# Generate a board-ready HTML report + README readiness SVG badge
pqaudit audit --path . --format html --output audit.html --badge pqc-badge.svg

# Track remediation burn-down over time (fails CI on regressions)
pqaudit audit --path . --format json --output q1.json
pqaudit diff baseline.json q1.json --fail-on-regression

# Run as a zero-dependency MCP server for AI agents (Antigravity, Claude Desktop, Cursor)
pqaudit mcp
```

> **Suppressing intentional non-security usage in code:** Add `# pqaudit: ignore` (or `// pqaudit: ignore`) on a line (for example, an MD5 cache key).

---

## Output Formats & Integrations

| Format / Command | Flag | Best For |
|---|---|---|
| **Terminal Plan** | `--format text` | Developers & sysadmins triaging `P0`-`P3` quick wins |
| **Executive HTML** | `--format html` | Clinics/NGOs sharing or printing PDF reports for boards & auditors |
| **Markdown Report** | `--format markdown` | GitHub issues, PR comments, and wiki documentation |
| **SARIF 2.1.0** | `--format sarif` | GitHub Code Scanning / Security tab & IDE inline annotations |
| **CycloneDX 1.6 CBOM** | `--format cbom` | Compliance & supply-chain Cryptographic Bill of Materials |
| **Versioned JSON** | `--format json` | Automation, dashboards, and `pqaudit diff` burn-down snapshots |
| **SVG Readiness Badge** | `--badge badge.svg` | Showing `PQC readiness | 88/100 (B)` directly in READMEs |

### GitHub Code Scanning (SARIF)

```yaml
- name: Run pqaudit PQC audit
  run: pqaudit audit --no-env --path . --format sarif --output pqaudit.sarif --fail-on p0

- name: Upload SARIF to GitHub Security tab
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pqaudit.sarif
```

### Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/techwithshadab/pqaudit
    rev: v1.3.0
    hooks:
      - id: pqaudit
```

---

## NIST & NSA CNSA 2.0 Migration Summary

See the living, dated **[PQC Standards & Guidance Log](https://github.com/techwithshadab/pqaudit/blob/main/docs/PQC_STANDARDS_LOG.md)** (or run `pqaudit standards`) for full citations and timelines.

| In Use Today | Quantum Exposure | NIST / IETF Target | NSA CNSA 2.0 Target |
|---|---|---|---|
| MD2/MD4/MD5, SHA-1, DES, 3DES, RC2/RC4, Blowfish | **Classically broken (`P0`)** | SHA-384+ / AES-256-GCM immediately | Prohibited |
| RSA, DSA, DH, ECDSA, ECDH, Ed25519, X25519, secp256k1, BLS12-381 | **Broken by Shor** | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Hybrid `X25519MLKEM768` | `ML-KEM-1024`, `ML-DSA-87`, `LMS`/`XMSS` (firmware) |
| AES-128, SHA-256, SHA3-256, SHAKE128, Camellia-128 | **Weakened by Grover** | AES-256 / SHA-384+ for long-lived data | `AES-256`, `SHA-384`/`SHA-512` |
| AES-256, ChaCha20-Poly1305, SHA-384/512, Argon2id, ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS | **Acceptable (`OK`)** | None required | Approved (at required parameter sets) |

---

## Supported Languages, Tools & Infrastructure (`v1.5.0`)

| Surface | Supported Technologies |
|---|---|
| **Source Code (11 languages)** | Python (including FIPS 203 `MLKEM` / FIPS 204 `MLDSA`), JavaScript / TypeScript, Go, C / C++, Rust, C# / .NET, Java / Kotlin, Solidity, PHP, Ruby, Swift |
| **IaC, Cloud & Containers** | Terraform (`.tf`), Kubernetes / Envoy / YAML TLS configs (`.yml`, `.yaml`), Dockerfiles / Containerfiles |
| **Dependency Manifests (9 ecosystems)** | `requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle(.kts)`, `*.csproj`, `Gemfile`, `composer.json` |
| **Server & DB Configs (6 tools)** | OpenSSH (`sshd_config`), Nginx (`nginx.conf`), Apache (`mod_ssl`), Caddy (`Caddyfile`), HAProxy (`haproxy.cfg`), PostgreSQL (`postgresql.conf`) |
| **Live Network Probing (Zero Deps)** | Raw TLS 1.3 hybrid ML-KEM ClientHello (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00` + middlebox drop detection, works even on OpenSSL < 3.5), mail STARTTLS (`smtp://`, `imap://`, `pop3://`, `smtps://`, `imaps://`, `pop3s://`), live SSHv2 RFC 4253 `KEXINIT` (`--ssh`, no login), parallel multi-endpoint probing, `--require-pq-kex` CI gate, CDN/server fingerprinting |
| **Keys, Certs & AI Agents** | X.509 PEM certificates (ASN.1 DER + expiry + chain), OpenSSH keys, PKCS#8 private keys, local Python/OpenSSL runtime, built-in zero-dependency MCP server (`pqaudit mcp`) |

---

## How the Readiness Score Works

`pqaudit` calculates a **0-100 Post-Quantum Readiness Score** and **A-F Letter Grade** so both engineers and non-technical leadership can track migration progress without getting overwhelmed by raw finding counts.

### Step 1: Prioritise Each Finding via Mosca's Theorem (`X + Y >= Z`)

Each discovered asset is weighted by:
- **`X` (`data_lifetime_years`)**: how long the protected data must remain confidential (configurable globally or per-asset in `pqaudit.toml`, default `5` years),
- **`Y` (`migration_years`)**: estimated small-org migration effort (`0.25y` Low, `0.75y` Medium, `1.5y` High),
- **`Z` (`quantum_horizon_years`)**: estimated years to a cryptographically relevant quantum computer (default `10` years).

| Priority | When Assigned |
|---|---|
| **`P0` (Immediate)** | Classically broken algorithms (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`), expired certificates, or internet-facing Shor-broken confidentiality primitives exceeding Mosca's threshold (**active HNDL risk**) |
| **`P1` (Near-term)** | Internal HNDL-exposed asymmetric assets, internet-facing Shor-broken/unknown assets, or certificates expiring within 30 days |
| **`P2` (Planned)** | Shor-broken internal signatures/keys, unknown primitives pending review, or Grover-weakened (`AES-128`, `SHA-256`, `RIPEMD-160`) assets exceeding Mosca's threshold |
| **`P3` (Monitor)** | Grover-weakened primitives protecting short-lived data |
| **`OK` (Acceptable)** | NIST PQC & hybrid standards (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`/`XMSS`, `X25519MLKEM768`), `AES-256`, `ChaCha20-Poly1305`, `SHA-384`/`512`, `Argon2id` |

### Step 2: Score by Distinct Risk Classes (Capped, Fair to Large Repos)

Starting from **100**, `pqaudit` scores by **distinct `(priority, primitive)` risk classes** with per-tier caps so repeated occurrences of one algorithm across a large codebase do not unfairly collapse the score to `0/100`:

| Factor | Deduction / Credit | Cap |
|---|---|---:|
| **`P0` distinct primitives** | `-25` first primitive, `-15` each additional | max `-55` |
| **`P1` distinct primitives** | `-12` first primitive, `-8` each additional | max `-40` |
| **`P2` distinct primitives** | `-5` per distinct primitive | max `-15` |
| **`P3` distinct primitives** | `-2` per distinct primitive | max `-6` |
| **Breadth penalty** | `-1` per 25 extra `P0`/`P1` call sites beyond distinct classes | max `-10` |
| **PQC adoption credit** | **`+8`** when at least one NIST PQC or hybrid primitive is present and `P0 == 0` | max `100` |

**Grade Bands:** **A** (`90-100`) · **B** (`75-89`) · **C** (`60-74`) · **D** (`40-59`) · **F** (`0-39`).  
Full cryptographic assumptions and review notes live in [docs/CRYPTO_METHODOLOGY.md](https://github.com/techwithshadab/pqaudit/blob/main/docs/CRYPTO_METHODOLOGY.md).

---

## Real-World OSS Benchmark (11 Repositories)

Audited across 11 flagship organisations and core infrastructure packages in **0.23-2.18 seconds each** (`pqaudit v1.4.0`, `X = 10y`, `Z = 10y`). Full 11-repo results, per-project findings, and reproduction commands live in **[docs/reports/oss-benchmark-2026.md](https://github.com/techwithshadab/pqaudit/blob/main/docs/reports/oss-benchmark-2026.md)**.

| Project | Repository | Languages | Score | P0 | P1 | P2 | OK (PQC) | Key Signal |
|---|---|---|---:|---:|---:|---:|---:|---|
| **Caddy** | `caddyserver/caddy` | Go | **96/100 (A)** | 0 | 1 | 0 | **1** | Ships Cloudflare CIRCL hybrid PQC (`X25519MLKEM768`) |
| **Rustls** | `rustls/rustls` | Rust | **96/100 (A)** | 0 | 2 | 0 | **2** | Default `aws-lc-rs` provider supports native `X25519MLKEM768` |
| **Cloudflare** | `cloudflare/circl` | Go | **88/100 (B)** | 0 | 19 | 0 | **4** | **4 Hybrid `X25519MLKEM768` PQC modules** + 18 `BLS12-381` pairing modules |
| **OpenAI** | `openai/openai-python` | Python | **88/100 (B)** | 0 | 3 | 0 | 0 | Clean SDK; TLS via `httpx2`/`aiohttp`/`urllib3` (needs OpenSSL 3.5+) |
| **Auth0** | `auth0/node-jsonwebtoken` | Node.js | **88/100 (B)** | 0 | 1 | 0 | 0 | Asymmetric `jws` token signing (`RS*`/`ES*`) |
| **Microsoft** | `microsoft/semantic-kernel` | C# + Python | **80/100 (B)** | 0 | 5 | 0 | 0 | .NET `System.IdentityModel.Tokens.Jwt` + Python `pyjwt`/`httpx`/`aiohttp` |
| **Paramiko** | `paramiko/paramiko` | Python | **68/100 (C)** | 0 | 9 | 0 | **2** | Adds FIPS 203 `MLKEM768` hybrid SSH KEX (`kex_mlkem.py`) + classical SSH keys |
| **Anthropic (Claude)** | `anthropics/anthropic-sdk-python` | Python | **63/100 (C)** | 1\* | 2 | 0 | 0 | Clean SDK + TLS via `httpx2`/`aiohttp` + 1 Git blob SHA-1 helper (**88/100 B** with `# pqaudit: ignore`) |
| **Ethereum** | `ethereum/go-ethereum` | Go | **53/100 (D)** | 0 | 199 | 0 | 0 | Shor-broken `110 secp256k1`, `77 Schnorr`, `5 ECDSA`, `4 BLS12-381`, `golang-jwt` |
| **Requests** | `psf/requests` | Python | **48/100 (D)** | 3 | 1 | 0 | 0 | Legacy RFC 2617/7616 HTTP Digest Auth (`MD5`/`SHA-1`) + `urllib3` TLS transport |
| **Bitcoin** | `bitcoin/bitcoin` | C / C++ | **42/100 (D)** | 9 | 194 | 14 | 0 | Shor-broken `112 secp256k1`, `82 BIP-340 Schnorr` + legacy `14 RIPEMD-160` & `9 SHA-1` |

---

## Documentation

- [PQC Standards & Guidance Log (NIST / NSA CNSA 2.0 / IETF / NCSC / BSI)](https://github.com/techwithshadab/pqaudit/blob/main/docs/PQC_STANDARDS_LOG.md)
- [Product Roadmap](https://github.com/techwithshadab/pqaudit/blob/main/docs/ROADMAP.md)
- [Public Python API & Versioned JSON/CBOM Schemas](https://github.com/techwithshadab/pqaudit/blob/main/docs/API.md)
- [Cryptographic Classification & Mosca HNDL Methodology](https://github.com/techwithshadab/pqaudit/blob/main/docs/CRYPTO_METHODOLOGY.md)
- [Small-Organisation Migration Playbooks](https://github.com/techwithshadab/pqaudit/tree/main/docs/playbooks) (`tls-hybrid-pqc.md`, `openssh-hybrid-kex.md`, `data-at-rest-aes256.md`)
- [2026 Open-Source Benchmark Report (11 Flagship & Infrastructure Repositories)](https://github.com/techwithshadab/pqaudit/blob/main/docs/reports/oss-benchmark-2026.md)

---

## Community, Governance & Security

- **Contributing:** See [CONTRIBUTING.md](https://github.com/techwithshadab/pqaudit/blob/main/CONTRIBUTING.md) for dev setup, PR conventions, and how to propose new cryptographic rules or scanners.
- **Code of Conduct:** See [CODE_OF_CONDUCT.md](https://github.com/techwithshadab/pqaudit/blob/main/CODE_OF_CONDUCT.md).
- **Security Policy:** See [SECURITY.md](https://github.com/techwithshadab/pqaudit/blob/main/SECURITY.md) for responsible vulnerability disclosure and our no-private-key-leakage guarantee.
- **Changelog:** See [CHANGELOG.md](https://github.com/techwithshadab/pqaudit/blob/main/CHANGELOG.md).
- **Backwards Compatibility:** Installing `pqaudit` provides `pqaudit`, plus legacy `pqcheck` and `qrc` CLI aliases, `import pqcheck` / `import qrc`, `pqcheck.toml` / `qrc.toml`, and `# pqcheck: ignore` / `# qrc: ignore`.

## Licence

Mozilla Public License 2.0 (**MPL-2.0**). See [LICENSE](https://github.com/techwithshadab/pqaudit/blob/main/LICENSE).
