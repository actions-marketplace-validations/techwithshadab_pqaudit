# Quantum Ready Commons

An open-source post-quantum readiness and audit toolkit for small organisations.

Most post-quantum migration tooling is built for enterprises with a cryptography
team. Small organisations — clinics, local government, NGOs, small firms — run the
same vulnerable algorithms, hold data with a long confidentiality lifetime, and
have nobody whose job this is. Harvest-now-decrypt-later does not discriminate by
headcount.

Quantum Ready Commons aims to give a small organisation an honest answer to three
questions, without needing a cryptographer:

1. **What cryptography am I actually using?** TLS endpoints, certificates, SSH
   keys, and the crypto libraries pulled in by my dependencies.
2. **How exposed is it?** Classified against the NIST post-quantum standards, and
   weighted by how long the data needs to stay confidential.
3. **What do I do first?** A prioritised, costed remediation list, not a wall of
   findings.

## Status

Active alpha (`v0.3.0`). Zero external runtime dependencies (Python >= 3.10 standard
library only). See [docs/ROADMAP.md](docs/ROADMAP.md) for delivered milestones and
upcoming work.

## Quick Start

Install in editable mode (or run directly with `python3 -m qrc`):

```bash
pip install -e .
```

### 1. Classify a cryptographic primitive

```bash
qrc classify rsa-2048
qrc classify sha-256
qrc classify ml-kem --format json
qrc classify --list
```

### 2. Scan your environment, repositories, keys, or TLS endpoints

```bash
# Inspect Python runtime, OpenSSL version, and installed TLS packages
qrc scan

# Also scan a project or key directory (SSH keys, X.509 PEM certs, manifests)
qrc scan --path .

# Opt-in live TLS endpoint check
qrc scan --host example.com:443
```

### 3. Generate a prioritised, HNDL-weighted remediation plan

```bash
# Clinic holding patient data for 15 years
qrc audit --path . --data-lifetime 15 --horizon 10

# Export a board-ready Markdown report or CI JSON report
qrc audit --path . --data-lifetime 10 --format markdown --output audit.md
qrc audit --path . --format json --fail-on p0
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
