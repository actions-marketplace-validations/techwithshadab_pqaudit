# Quantum Ready Commons

An open-source post-quantum readiness and audit toolkit for small organisations.

Most post-quantum migration tooling is built for enterprises with a cryptography
team. Small organisations — clinics, local government, NGOs, small firms — run the
same vulnerable algorithms, hold data with a long confidentiality lifetime, and
have nobody whose job this is. Harvest-now-decrypt-later does not discriminate by
headcount.

Quantum Ready Commons gives a small organisation an honest answer to three
questions, without needing a cryptographer:

1. **What cryptography am I actually using?** TLS endpoints, certificates, SSH
   keys, server configs (`sshd_config`, `nginx.conf`, `Caddyfile`, Apache), and
   crypto libraries pulled in by dependencies.
2. **How exposed is it?** Classified against the finalised NIST post-quantum
   standards (FIPS 203/204/205), and weighted by how long the data needs to stay
   confidential.
3. **What do I do first?** A prioritised, costed remediation list, CycloneDX 1.6
   CBOM export, and quarter-over-quarter burn-down diffs — not a wall of findings.

## Status

Stable **`v1.1.0`** release. Zero external runtime dependencies (Python >= 3.10
standard library only).

- Roadmap: [docs/ROADMAP.md](docs/ROADMAP.md)
- Public Python API & schemas: [docs/API.md](docs/API.md)
- Cryptographic methodology & NIST mapping: [docs/CRYPTO_METHODOLOGY.md](docs/CRYPTO_METHODOLOGY.md)
- Small-organisation migration playbooks: [docs/playbooks/](docs/playbooks/)

## Quick Start

Install in editable mode (or run directly via `python3 -m qrc`):

```bash
pip install -e .
```

### 0. Generate a tailored starter config (`qrc init`)

```bash
# Presets: clinic, ngo, local-gov, startup, default
qrc init --profile clinic
```

### 1. Classify a cryptographic primitive

```bash
qrc classify rsa-2048
qrc classify sha-256
qrc classify argon2id
qrc classify ml-kem --format json
qrc classify --list
```

### 2. Scan environments, source code, configs, keys, or TLS endpoints

```bash
# Python runtime, OpenSSL version, and installed TLS packages
qrc scan

# Scan source code (Python/JS/TS/Go/Java/Terraform/YAML), SSH/PKCS#8 keys,
# X.509 certs, manifests, and nginx/Apache/Caddy/OpenSSH configs
qrc scan --path .

# Opt-in live TLS endpoint check (protocol, cipher, hybrid PQC group, cert expiry)
qrc scan --host example.com:443
```

### 3. Generate executive HTML reports, GitHub SARIF, CBOMs, and SVG badges

```bash
# Clinic holding patient data for 15 years
qrc audit --path . --data-lifetime 15 --horizon 10

# Shareable single-file HTML executive report + README SVG badge
qrc audit --path . --format html --output audit.html --badge pqc-badge.svg

# GitHub Code Scanning SARIF 2.1.0, CycloneDX 1.6 CBOM, or Markdown
qrc audit --path . --format sarif --output qrc.sarif
qrc audit --path . --format cbom --output cbom.json
qrc audit --path . --format json --output baseline.json --fail-on p0
```

### 4. Pre-commit & GitHub Code Scanning

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/techwithshadab/quantum-ready-commons
    rev: v1.1.0
    hooks:
      - id: qrc-audit
```

Upload findings directly to the GitHub Security tab:

```yaml
- run: qrc audit --no-env --path . --format sarif --output qrc.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: qrc.sarif
```

### 4. Configure per-asset confidentiality lifetimes (`qrc.toml`) & track burn-down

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
qrc audit --config qrc.toml --format json --output q2.json
qrc diff baseline.json q2.json --fail-on-regression
```

## Approach

The classification layer maps discovered primitives against the finalised NIST
standards:

| In use today | Quantum exposure | Replacement |
|---|---|---|
| MD5, SHA-1, DES, 3DES, RC4 | Classically broken | SHA-384+ / AES-256 immediately |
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
