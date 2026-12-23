# Cryptographic Classification & Scoring v2 Methodology

This document records the standards references, threat-model assumptions, and review
checklist underlying **`pqaudit`** (`v1.0.2`). It is designed to support
independent cryptographic review, reproducible audits, and transparent risk communication.

---

## 1. Authoritative Standards Referenced

- **NIST FIPS 203** (August 2024): *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*: primary replacement for RSA/ECDH/X25519/DH key establishment.
- **NIST FIPS 204** (August 2024): *Module-Lattice-Based Digital Signature Standard (ML-DSA)*: primary replacement for RSA/ECDSA/Ed25519/DSA signatures.
- **NIST FIPS 205** (August 2024): *Stateless Hash-Based Digital Signature Standard (SLH-DSA)*: conservative hash-based signature alternative.
- **NIST SP 800-208**: Stateful hash-based signatures (`LMS`, `XMSS`) for code and firmware signing.
- **NIST IR 8547** (final, October 2026): *Transition to Post-Quantum Cryptography Standards*: RSA, ECDSA, EdDSA, DH and ECDH deprecated after 2030 and disallowed after 2035, at every approved key size.
- **NSA CNSA 2.0**: US National Security Systems (new acquisitions from 1 January 2027, phase-out of equipment that cannot support it by 31 December 2030, mandated use by 31 December 2031), requiring `ML-KEM-1024`, `ML-DSA-87`, `LMS`/`XMSS`, `AES-256`, and `SHA-384`/`SHA-512`.
- **NIST SP 800-131A Rev. 2**: Disallowing `MD5`, `SHA-1`, `DES`, `3DES`, `RC4`, and `<2048`-bit RSA against classical attackers today.
- **CycloneDX v1.6 Specification**: Cryptographic Bill of Materials (`cryptoProperties`, OIDs, and NIST quantum security levels).

---

## 2. Classification Invariants (`pqaudit/classify.py`)

1. **Fail-closed on unknown primitives**: Any primitive not matched in `_RULES` or `_ALIASES` is classified as `Exposure.UNKNOWN` (`manual review`), never assumed safe.
2. **Classical breaks outrank quantum risks**: `MD2`, `MD4`, `MD5`, `SHA-1`, `DES`, `3DES`, `RC2`, `RC4`, `Blowfish`, `<2048`-bit RSA, expired certs, and `Plaintext / Unverified Transport` are always `P0 (Immediate)` regardless of data lifetime or horizon.
3. **Cryptanalytic qubit-tier ordering (`T0`-`T4`)**: All classical Shor-vulnerable primitives map to `Exposure.BROKEN`, ordered by physical/logical qubit requirements (`T0_classical` > `T1_shor_ecc_rsa2048` [per Gidney 2025 <1M physical qubits for RSA-2048 and <500k for ECC-256/`secp256k1`] > `T2_shor_large` [`RSA-4096`, `P-384`] > `T3_grover` [`AES-128`] > `T4_pqc_safe`). Note: quantum annealing qubit counts (e.g., D-Wave QUBO hardware) do not run Shor's algorithm and are explicitly excluded from CRQC threat timelines.
4. **Migration safety guardrail (Dan Boneh principle)**: Finalized NIST PQC and standardized hybrids (`X25519MLKEM768`, `mlkem768x25519-sha256`, `ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`/`XMSS`) earn `Exposure.ACCEPTABLE` and PQC adoption credit; deprecated or draft PQC parameter sets (`Kyber-512` draft00, `SIKE`, `Rainbow`) trigger a Migration Safety Warning and never receive PQC credit.

---

## 3. Scoring v2 Model (`pqaudit/risk.py` & `pqaudit/agility.py`)

### Four Orthogonal Outputs
1. **Post-Quantum Readiness Score (`0-100 / A-F`, or `N/A (Unverified)` when 0 assets are discovered)**: Prevents empty or unverified scans from misleadingly showing `100/100 (Grade A)`.
2. **Crypto-Agility Score (`0-100 / A-F`, or `N/A`)**: Evaluates rotation readiness across hardcoded code crypto, static pinning (`Public-Key-Pins` / `pin-sha256`), primitive sprawl, long-lived/unmanaged certs (`>365d`), missing hybrid TLS/SSH transport, ML-KEM middlebox drops, and static/long-lived Non-Human Identities.
3. **Audit Coverage (`unverified` / `partial` / `comprehensive`)**: Tracks inspected vs. missing planes (`code`, `dependencies`, `configs_iac`, `certs_keys`, `live_transport`, `ai_agentic`).
4. **PQC Maturity Level (`L0` to `L4`)**: Executive ladder from `L0 Unassessed` -> `L1 Inventoried` -> `L2 Classically Clean & Agile` -> `L3 Hybrid Transit PQC` -> `L4 Full Post-Quantum Ready`.

### Mosca's Theorem + CARAF Weighting
For each discovered asset:
- **X (`data_lifetime_years`)**: confidentiality shelf life (default `5`y, calibrated by `--org-profile` or per-asset in `pqaudit.toml`).
- **Y (`migration_years`)**: effort (`0.25`y Low, `0.75`y Medium, `1.5`y High) scaled by `--org-profile` (`0.35x` startup to `3.0x` gov-defense) or overridden per asset in `pqaudit.toml`.
- **Z (`quantum_horizon_years`)**: the planning horizon. Nobody can say when a quantum computer will break RSA, but NIST has said when it stops allowing it. The default is therefore the whole years left until 2035, the last year in which NIST IR 8547 allows RSA, elliptic curves and Diffie-Hellman (9 in 2026). `--horizon`, `pqaudit.toml` and `--org-profile` override it, and every report prints the number with its reason. `SOURCE_DATE_EPOCH` fixes the date for reproducible reports.

An asset is marked **`hndl_at_risk = True`** only when:
1. `exposure == Exposure.BROKEN`,
2. `usage_role in {confidentiality_transit, confidentiality_at_rest}` (short-lived `ephemeral_auth` JWTs and `long_term_signing` are separated cleanly from HNDL confidentiality), and
3. `X + Y >= Z`.

### Distinct-Primitive Scoring with Confidence & CARAF Multipliers
Starting from **100** (when verified assets > 0), deductions are grouped by distinct `(priority, primitive)` classes with caps (`P0`: `-25`/`-15` cap `-55`; `P1`: `-12`/`-8` cap `-40`; `P2`: `-5` cap `-15`; `P3`: `-2` cap `-6`; breadth `-1` per 25 extra high-priority sites cap `-10`; `+8` NIST PQC credit when `P0 == 0`):
- **Confidence weights**: `high` (`1.0x`), `medium` (`0.6x`, e.g., transitive lockfiles), `low` (`0.25x`, capped at `P2` max), `non_security` / Python `usedforsecurity=False` (`0.0x`, `Priority.OK`, recorded transparently in the Score Waterfall).
- **CARAF data-tier weights**: `public` (`0.5x`), `internal` (`0.8x`), `standard` (`1.0x` default), `confidential` (`1.25x`), `regulated` (`1.4x`), `sovereign` (`1.5x`).
- **Explainability**: Every audit outputs an exact **Score Waterfall** and a counterfactual **What-If Highest-ROI Quick Wins Simulator**.

---

## 4. Independent Review Checklist

Reviewers evaluating `pqaudit` should verify:
- [ ] Whether `AES-128` should stay a `P2`/`P3` finding (smallest margin of the AES sizes, not accepted by CNSA 2.0) or be `ACCEPTABLE`, as NIST IR 8547 plans no transition for it.
- [ ] The judgements behind the [accuracy figures](guides/accuracy.md).
- [ ] Whether pure-stdlib ASN.1 DER parsing covers custom enterprise CA extensions and EC named-curve OIDs cleanly.
- [ ] Whether `--org-profile` migration multipliers (`0.35x` to `3.0x`) match empirical migration timelines for your organization's vendor/HSM estate.
