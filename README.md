<div align="center">

# `pqcheck`

**Post-Quantum Readiness Auditing for Small Organisations — by PostQuantum Commons**

[![CI](https://github.com/techwithshadab/pqcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/techwithshadab/pqcheck/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero%20stdlib--only-16a34a)](pyproject.toml)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-orange)](LICENSE)
[![Standards: NIST FIPS 203/204/205 & CNSA 2.0](https://img.shields.io/badge/standards-NIST%20PQC%20%26%20CNSA%202.0-2563eb)](docs/PQC_STANDARDS_LOG.md)

*Discover what cryptography you run, weight Harvest-Now-Decrypt-Later (HNDL) exposure against NIST & NSA CNSA 2.0 standards, and ship a prioritised remediation plan in under a second.*

[Quick Start](#-quick-start) · [Output Formats](#-output-formats--integrations) · [PQC Standards Log](docs/PQC_STANDARDS_LOG.md) · [OSS Benchmark](docs/reports/oss-benchmark-2026.md) · [Playbooks](docs/playbooks/) · [Contributing](CONTRIBUTING.md)

</div>

---

## Why `pqcheck`?

Most post-quantum migration tooling is built for enterprises with a dedicated cryptography team. **Small organisations** — clinics, local governments, NGOs, and small firms — run the exact same vulnerable RSA/ECC algorithms, hold sensitive records with 10–25 year confidentiality lifetimes, and have nobody whose full-time job this is. **Harvest-now-decrypt-later does not discriminate by headcount.**

`pqcheck` answers three questions honestly, with **zero external runtime dependencies**:

1. **What cryptography am I actually using?** Source code (Python, JS/TS, Go, Java, Terraform, YAML), live TLS endpoints, X.509 certificates, SSH & PKCS#8 keys, server configs (`sshd_config`, `nginx.conf`, `Caddyfile`, Apache), and dependency manifests (`requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`).
2. **How exposed is it?** Classified against finalised **NIST FIPS 203 / 204 / 205**, **NIST SP 800-208**, **NIST IR 8547**, and **NSA CNSA 2.0**, weighted by **Mosca's Theorem** ($X + Y \ge Z$).
3. **What do I do first?** A ranked, small-org costed remediation plan (`P0`–`P3` + Readiness Score `0–100 / Grade A–F`), CycloneDX 1.6 CBOM, GitHub Code Scanning SARIF, executive HTML report, and quarter-over-quarter burn-down diffs.

```mermaid
flowchart LR
    A["Discover\nCode · Keys · Certs\nConfigs · Manifests · TLS"] --> B["Classify\n65+ Classical & PQC Rules\nNIST FIPS 203/204/205 · CNSA 2.0"]
    B --> C["HNDL Risk Model\nMosca's Theorem (X + Y >= Z)\nPer-Asset Lifetimes (pqcheck.toml)"]
    C --> D["Act & Report\nRanked Plan · HTML · Badge\nCycloneDX CBOM · SARIF · Diff"]
```

---

## Quick Start

Requires **Python 3.10+** (pure standard library — zero `pip` dependency bloat).

```bash
pip install -e .
# Or run directly without installing:
python3 -m pqcheck --version
```

### 1. Generate a sector-specific config (`pqcheck init`)

```bash
# Built-in presets: clinic, ngo, local-gov, startup, default
pqcheck init --profile clinic
```

### 2. Classify any algorithm & check NIST / NSA CNSA 2.0 guidance

```bash
pqcheck classify rsa-2048
pqcheck classify ml-kem-1024
pqcheck classify lms
pqcheck standards
```

```text
RSA: broken_by_shor
  category:     asymmetric
  replace with: ML-KEM (FIPS 203) / ML-DSA (FIPS 204); CNSA 2.0: ML-KEM-1024 / ML-DSA-87
  standards:    NIST IR 8547 (deprecated 2030, disallowed 2035)
  cnsa 2.0:     deprecated
  why:          Shor's algorithm breaks integer factorisation; larger key sizes do not restore quantum safety.
```

### 3. Scan & Audit your codebase, configs, or live TLS endpoints

```bash
# Full audit with 15-year confidentiality lifetime (e.g., patient/legal records)
pqcheck audit --path . --data-lifetime 15 --horizon 10

# Opt-in live TLS endpoint check (protocol, cipher, hybrid X25519MLKEM768 group, cert expiry)
pqcheck scan --host example.com:443

# Generate a board-ready HTML report + README readiness SVG badge
pqcheck audit --path . --format html --output audit.html --badge pqc-badge.svg

# Track remediation burn-down over time (fails CI on regressions)
pqcheck audit --path . --format json --output q1.json
pqcheck diff baseline.json q1.json --fail-on-regression
```

> **Suppressing intentional non-security usage in code:** Add `# pqcheck: ignore` (or `// pqcheck: ignore`) on a line (for example, an MD5 cache key).

---

## Output Formats & Integrations

| Format / Command | Flag | Best For |
|---|---|---|
| **Terminal Plan** | `--format text` | Developers & sysadmins triaging `P0`–`P3` quick wins |
| **Executive HTML** | `--format html` | Clinics/NGOs sharing or printing PDF reports for boards & auditors |
| **Markdown Report** | `--format markdown` | GitHub issues, PR comments, and wiki documentation |
| **SARIF 2.1.0** | `--format sarif` | GitHub Code Scanning / Security tab & IDE inline annotations |
| **CycloneDX 1.6 CBOM** | `--format cbom` | Compliance & supply-chain Cryptographic Bill of Materials |
| **Versioned JSON** | `--format json` | Automation, dashboards, and `pqcheck diff` burn-down snapshots |
| **SVG Readiness Badge** | `--badge badge.svg` | Showing `PQC readiness | 88/100 (B)` directly in READMEs |

### GitHub Code Scanning (SARIF)

```yaml
- name: Run pqcheck PQC audit
  run: pqcheck audit --no-env --path . --format sarif --output pqcheck.sarif --fail-on p0

- name: Upload SARIF to GitHub Security tab
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pqcheck.sarif
```

### Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/techwithshadab/pqcheck
    rev: v1.3.0
    hooks:
      - id: pqcheck
```

---

## NIST & NSA CNSA 2.0 Migration Summary

See the living, dated **[PQC Standards & Guidance Log](docs/PQC_STANDARDS_LOG.md)** (or run `pqcheck standards`) for full citations and timelines.

| In Use Today | Quantum Exposure | NIST / IETF Target | NSA CNSA 2.0 Target |
|---|---|---|---|
| MD2/MD4/MD5, SHA-1, DES, 3DES, RC2/RC4, Blowfish | **Classically broken (`P0`)** | SHA-384+ / AES-256-GCM immediately | Prohibited |
| RSA, DSA, DH, ECDSA, ECDH, Ed25519, X25519, secp256k1, BLS12-381 | **Broken by Shor** | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Hybrid `X25519MLKEM768` | `ML-KEM-1024`, `ML-DSA-87`, `LMS`/`XMSS` (firmware) |
| AES-128, SHA-256, SHA3-256, SHAKE128, Camellia-128 | **Weakened by Grover** | AES-256 / SHA-384+ for long-lived data | `AES-256`, `SHA-384`/`SHA-512` |
| AES-256, ChaCha20-Poly1305, SHA-384/512, Argon2id, ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS | **Acceptable (`OK`)** | None required | Approved (at required parameter sets) |

---

## Real-World Open-Source Benchmark

Audited across 5 major open-source repos in **214–375 ms each** (`X = 10y`, `Z = 10y`). Full findings and reproduction commands in **[docs/reports/oss-benchmark-2026.md](docs/reports/oss-benchmark-2026.md)**.

| Repository | Ecosystem | Score | P0 | P1 | OK (PQC) | Highlight |
|---|---|---:|---:|---:|---:|---|
| `caddyserver/caddy` | Go | **88/100 (B)** | 0 | 1 | **1** | Ships Cloudflare CIRCL hybrid `X25519MLKEM768` |
| `auth0/node-jsonwebtoken` | Node.js | **88/100 (B)** | 0 | 1 | 0 | Asymmetric `jws` token signing (`RS*`/`ES*`) |
| `rustls/rustls` | Rust | **76/100 (B)** | 0 | 2 | **2** | Default `aws-lc-rs` supports `X25519MLKEM768` |
| `paramiko/paramiko` | Python | **40/100 (D)** | 0 | 5 | 0 | Classical SSHv2 RSA/ECDSA/ECDH/Ed25519 |
| `psf/requests` | Python | **25/100 (F)** | 3 | 0 | 0 | Legacy RFC 2617/7616 HTTP Digest Auth MD5/SHA-1 |

---

## Documentation

- [PQC Standards & Guidance Log (NIST / NSA CNSA 2.0 / IETF / NCSC / BSI)](docs/PQC_STANDARDS_LOG.md)
- [Product Roadmap](docs/ROADMAP.md)
- [Public Python API & Versioned JSON/CBOM Schemas](docs/API.md)
- [Cryptographic Classification & Mosca HNDL Methodology](docs/CRYPTO_METHODOLOGY.md)
- [Small-Organisation Migration Playbooks](docs/playbooks/) (`tls-hybrid-pqc.md`, `openssh-hybrid-kex.md`, `data-at-rest-aes256.md`)
- [2026 Real-World OSS Benchmark Report](docs/reports/oss-benchmark-2026.md)

---

## Community, Governance & Security

- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for dev setup, PR conventions, and how to propose new cryptographic rules or scanners.
- **Code of Conduct:** See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Security Policy:** See [SECURITY.md](SECURITY.md) for responsible vulnerability disclosure and our no-private-key-leakage guarantee.
- **Changelog:** See [CHANGELOG.md](CHANGELOG.md).
- **Backwards Compatibility:** Legacy `qrc` CLI commands, `import qrc`, `qrc.toml`, and `# qrc: ignore` remain supported as aliases to `pqcheck`.

## Licence

Mozilla Public License 2.0 (**MPL-2.0**). See [LICENSE](LICENSE).
