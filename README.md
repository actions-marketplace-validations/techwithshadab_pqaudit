# pqcheck — by PostQuantum Commons

An open-source post-quantum readiness and audit toolkit for small organisations.

Most post-quantum migration tooling is built for enterprises with a cryptography
team. Small organisations — clinics, local government, NGOs, small firms — run the
same vulnerable algorithms, hold data with a long confidentiality lifetime, and
have nobody whose job this is. Harvest-now-decrypt-later does not discriminate by
headcount.

**`pqcheck`** (maintained by **PostQuantum Commons**) gives a small organisation
an honest answer to three questions, without needing a cryptographer:

1. **What cryptography am I actually using?** Source code, TLS endpoints,
   certificates, SSH/PKCS#8 keys, server configs (`sshd_config`, `nginx.conf`,
   `Caddyfile`, Apache), and crypto libraries pulled in by dependencies.
2. **How exposed is it?** Classified against the finalised NIST post-quantum
   standards (FIPS 203/204/205), and weighted by how long the data needs to stay
   confidential.
3. **What do I do first?** A prioritised, costed remediation list, executive HTML
   report, CycloneDX 1.6 CBOM, GitHub SARIF, and quarter-over-quarter burn-down
   diffs — not a wall of findings.

## Status

Stable **`v1.2.0`** release (`pqcheck` CLI + backwards-compatible `qrc` alias).
Zero external runtime dependencies (Python >= 3.10 standard library only).

- Roadmap: [docs/ROADMAP.md](docs/ROADMAP.md)
- Public Python API & schemas: [docs/API.md](docs/API.md)
- Cryptographic methodology & NIST mapping: [docs/CRYPTO_METHODOLOGY.md](docs/CRYPTO_METHODOLOGY.md)
- Real-world OSS benchmark report (Caddy, Rustls, Paramiko, Requests, node-jsonwebtoken): [docs/reports/oss-benchmark-2026.md](docs/reports/oss-benchmark-2026.md)
- Small-organisation migration playbooks: [docs/playbooks/](docs/playbooks/)

## Quick Start

Install in editable mode (or run directly via `python3 -m pqcheck`):

```bash
pip install -e .
```

### 0. Generate a tailored starter config (`pqcheck init`)

```bash
# Presets: clinic, ngo, local-gov, startup, default
pqcheck init --profile clinic
```

### 1. Classify a cryptographic primitive

```bash
pqcheck classify rsa-2048
pqcheck classify sha-256
pqcheck classify argon2id
pqcheck classify ml-kem --format json
pqcheck classify --list
```

### 2. Scan environments, source code, configs, keys, or TLS endpoints

```bash
# Python runtime, OpenSSL version, and installed TLS packages
pqcheck scan

# Scan source code (Python/JS/TS/Go/Java/Terraform/YAML), SSH/PKCS#8 keys,
# X.509 certs, manifests, and nginx/Apache/Caddy/OpenSSH configs
pqcheck scan --path .

# Opt-in live TLS endpoint check (protocol, cipher, hybrid PQC group, cert expiry)
pqcheck scan --host example.com:443
```

### 3. Generate executive HTML reports, GitHub SARIF, CBOMs, and SVG badges

```bash
# Clinic holding patient data for 15 years
pqcheck audit --path . --data-lifetime 15 --horizon 10

# Shareable single-file HTML executive report + README SVG badge
pqcheck audit --path . --format html --output audit.html --badge pqc-badge.svg

# GitHub Code Scanning SARIF 2.1.0, CycloneDX 1.6 CBOM, or Markdown
pqcheck audit --path . --format sarif --output pqcheck.sarif
pqcheck audit --path . --format cbom --output cbom.json
pqcheck audit --path . --format json --output baseline.json --fail-on p0
```

### 4. Pre-commit & GitHub Code Scanning

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/techwithshadab/pqcheck
    rev: v1.2.0
    hooks:
      - id: pqcheck
```

Upload findings directly to the GitHub Security tab:

```yaml
- run: pqcheck audit --no-env --path . --format sarif --output pqcheck.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pqcheck.sarif
```

### 5. Configure per-asset confidentiality lifetimes (`pqcheck.toml`) & track burn-down

```toml
[audit]
data_lifetime_years = 5
quantum_horizon_years = 10
paths = ["."]

[assets."patient-portal.clinic.org:*"]
data_lifetime_years = 25

[assets."marketing.clinic.org:*"]
data_lifetime_years = 1
```

```bash
pqcheck audit --config pqcheck.toml --format json --output q2.json
pqcheck diff baseline.json q2.json --fail-on-regression
```

## Approach

The classification layer maps discovered primitives against the finalised NIST
standards:

| In use today | Quantum exposure | Replacement |
|---|---|---|
| MD5, SHA-1, DES, 3DES, RC4, Blowfish | Classically broken | SHA-384+ / AES-256 immediately |
| RSA (any size) | Broken by Shor | ML-KEM (FIPS 203) for key exchange, ML-DSA (FIPS 204) for signatures |
| ECDSA / ECDH / Ed25519 / X25519 | Broken by Shor | ML-DSA (FIPS 204) / ML-KEM (FIPS 203) |
| Finite-field DH / DSA | Broken by Shor | ML-KEM (FIPS 203) / ML-DSA (FIPS 204) |
| AES-128 | Weakened by Grover | AES-256 |
| SHA-256 | Weakened by Grover | SHA-384 or better for long-lived signatures |
| ML-KEM / ML-DSA / SLH-DSA / Hybrid X25519MLKEM768 | Acceptable | None required |

Hash-based signatures (SLH-DSA, FIPS 205) are recommended where a conservative
security assumption matters more than signature size.

Prioritisation applies **Mosca's Theorem** ($X + Y \ge Z$): if your data
confidentiality lifetime ($X$) plus estimated migration effort ($Y$) meets or
exceeds the quantum horizon ($Z$), asymmetric key exchange and encryption assets
are flagged as **Harvest-Now-Decrypt-Later (HNDL)** priorities (`P0`/`P1`).

## Licence

MPL-2.0. See [LICENSE](LICENSE).
