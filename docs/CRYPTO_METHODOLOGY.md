# Cryptographic Classification & HNDL Scoring Methodology

This document records the standards references, threat-model assumptions, and review
checklist underlying **`pqcheck`** (PostQuantum Commons, `v1.2.0`). It is designed to support
independent cryptographic review and transparent risk communication for small
organisations.

---

## 1. Authoritative Standards Referenced

- **NIST FIPS 203** (August 2024): *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)* — primary replacement for RSA/ECDH/X25519/DH key establishment.
- **NIST FIPS 204** (August 2024): *Module-Lattice-Based Digital Signature Standard (ML-DSA)* — primary replacement for RSA/ECDSA/Ed25519/DSA signatures.
- **NIST FIPS 205** (August 2024): *Stateless Hash-Based Digital Signature Standard (SLH-DSA)* — conservative hash-based signature alternative.
- **NIST IR 8547** (2024): *Transition to Post-Quantum Cryptography Standards* — transition timelines and deprecation guidance for quantum-vulnerable public-key algorithms.
- **NIST SP 800-131A Rev. 2**: Transitioning the use of cryptographic algorithms and key lengths (disallowing MD5, SHA-1, DES, 3DES, RC4).
- **CycloneDX v1.6 Specification**: Cryptographic Bill of Materials (`cryptoProperties`, OIDs, and NIST quantum security levels).

---

## 2. Classification Invariants (`pqcheck/classify.py`)

1. **Fail-closed on unknown primitives**: Any primitive not matched in `_RULES` or `_ALIASES` is classified as `Exposure.UNKNOWN` (`manual review`), never assumed safe.
2. **Classical breaks outrank quantum risks**: `MD5`, `SHA-1`, `DES`, `3DES`, and `RC4` are classified `Exposure.CLASSICALLY_BROKEN` and always receive `P0 (Immediate)` regardless of data lifetime or horizon.
3. **Key-size agnostic Shor classification**: All classical RSA, DSA, DH, ECDSA, ECDH, Ed25519, Ed448, X25519, X448, and ElGamal variants map to `Exposure.BROKEN` because larger classical key sizes do not defeat polynomial-time Shor's algorithm.
4. **Grover conservatism**: `AES-128`, `SHA-256`, and `SHA3-256` are flagged `Exposure.WEAKENED` to encourage `AES-256` and `SHA-384+` for long-lived archival confidentiality/integrity, while keeping `P2`/`P3` below Shor-broken asymmetric risks.
5. **Hybrid PQC accepted**: `X25519MLKEM768` and OpenSSH `mlkem768x25519-sha256` / `sntrup761x25519-sha512` are classified `Exposure.ACCEPTABLE` because they combine classical and PQ assumptions.

---

## 3. HNDL / Mosca's Theorem Heuristics (`pqcheck/risk.py`)

For each discovered asset:
- $X$ = `data_lifetime_years` (configurable globally or per-asset in `pqcheck.toml`, default `5` years)
- $Y$ = `effort.migration_years` (`0.25`y Low, `0.75`y Medium, `1.5`y High)
- $Z$ = `quantum_horizon_years` (configurable CRQC estimate, default `10` years)

An asset is marked **`hndl_at_risk = True`** when:
1. `exposure == Exposure.BROKEN`,
2. `category in {KEY_EXCHANGE, ASYMMETRIC}` (confidentiality-protecting primitives whose recorded transcripts can be decrypted retroactively), and
3. $X + Y \ge Z$.

Priority mapping:
- **`P0 (Immediate)`**: Classically broken, expired certificates, or `hndl_at_risk` on `internet_facing` assets.
- **`P1 (Near-term)`**: Non-internet-facing `hndl_at_risk`, internet-facing `BROKEN`/`UNKNOWN`, or certificates expiring within 30 days.
- **`P2 (Planned)`**: Internal `BROKEN` signatures/keys, `UNKNOWN`, or `WEAKENED` assets exceeding Mosca's threshold.
- **`P3 (Monitor)`**: `WEAKENED` assets with short confidentiality lifetimes.
- **`OK (Acceptable)`**: NIST PQC standards, hybrids, `AES-192`/`AES-256`/`ChaCha20-Poly1305`, `SHA-384`/`SHA-512`/`BLAKE2b`.

### Readiness Score (`0–100`, Grade `A–F`)
To avoid unfairly collapsing large repositories to `0/100` when a single primitive appears
across many files, `compute_readiness_score()` scores by **distinct `(priority, primitive)`
risk classes** with per-tier caps:
- `P0`: `-25` for the first distinct primitive, `-15` for each additional (capped at `-55`)
- `P1`: `-12` for the first distinct primitive, `-8` for each additional (capped at `-40`)
- `P2`: `-5` per distinct primitive (capped at `-15`); `P3`: `-2` per distinct primitive (capped at `-6`)
- **Breadth penalty**: `-1` per 25 additional `P0`/`P1` call sites beyond distinct classes (capped at `-10`)
- **PQC adoption credit**: `+8` when at least one NIST PQC or hybrid primitive (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`, `XMSS`, `X25519MLKEM768`) is present and `P0 == 0`.

---

## 4. Known Limitations & Independent Review Checklist

Reviewers evaluating `pqcheck` should verify:
- [ ] Whether `SHA-256` in TLS 1.3 HKDF/transcript hashing should remain `WEAKENED` (conservative) or be downgraded to `ACCEPTABLE` for ephemeral sessions.
- [ ] Whether Python/Node/Go/Rust dependency manifest hints over- or under-report risk when a library is pulled transitively without asymmetric usage.
- [ ] Whether pure-stdlib ASN.1 DER parsing handles all real-world enterprise CA extensions and EC named-curve OIDs cleanly.
- [ ] Whether `Effort.migration_years` defaults (`0.25` / `0.75` / `1.5`) match empirical small-organisation timelines.
