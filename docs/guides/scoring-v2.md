# Scoring v2 & Risk Model

![pqaudit Scoring v2 Model](../assets/pqaudit-scoring-v2-model.svg)

`pqaudit` Scoring v2 synthesizes best practices from **IBM Guardium Quantum Safe (QSRI)**, **Palo Alto Networks**, **NIST NCCoE SP 1800-38**, **FS-ISAC**, **Oxford CARAF**, **Waterloo IQC (Mosca's Theorem)**, **Google Quantum AI (Gidney 2025)**, and **Stanford (Dan Boneh's migration-safety guidance)** into a 100% deterministic, auditable model.

---

## Four Orthogonal Outputs

1. **Post-Quantum Readiness Score (`0-100` / `A-F`, or `N/A`)**:
   - **Never lies on empty scans:** if 0 cryptographic assets are discovered, `pqaudit` returns `score: null` and `grade: "N/A"` (`Unverified`), never a false `100/100 (Grade A)`.
   - Scores by distinct `(priority, primitive)` classes with per-tier caps (`P0` max `-55`, `P1` max `-40`, `P2` max `-15`, `P3` max `-6`, breadth max `-10`) plus `+8` PQC adoption credit (unlocked when `P0 == 0` and finalized NIST PQC/hybrid is detected). An algorithm that costs points at `P1` is not charged again for its less urgent uses.
2. **Crypto-Agility Score (`0-100` / `A-F`, or `N/A`)**:
   - Measures rotation readiness across hardcoded code crypto, static public-key pinning (`Public-Key-Pins` / `pin-sha256`), primitive sprawl, long-lived/unmanaged certs (`>365d`), missing hybrid TLS/SSH transport, middlebox ML-KEM drops, and static/long-lived Non-Human Identities.
3. **Audit Coverage (`unverified` | `partial` | `comprehensive`)**:
   - Tracks inspected vs. missing planes (`code`, `dependencies`, `configs_iac`, `certs_keys`, `live_transport`, `ai_agentic`).
4. **PQC Maturity Level (`L0` to `L4`)**:
   - `L0 Unassessed`: 0 assets discovered.
   - `L1 Inventoried`: Baseline CBOM exists; `P0` findings or agility blockers (`<75`) remain.
   - `L2 Classically Clean & Agile`: Zero `P0` findings and Agility >= 75.
   - `L3 Hybrid Transit PQC`: `L2` + verified hybrid ML-KEM key exchange (`X25519MLKEM768` / `mlkem768x25519-sha256`).
   - `L4 Full Post-Quantum Ready`: `L3` + NIST PQC signature adoption (`ML-DSA`/`SLH-DSA`/`LMS`/`XMSS`) and zero remaining `P1` findings.

---

## Key Accuracy Improvements in Scoring v2

### Confidence Weighting
- **`high` (`1.0x`)**: live TLS/SSH probes, X.509 certs, configs, direct AST/source security calls.
- **`medium` (`0.6x`)**: transitive lockfile hints, ambiguous regex matches.
- **`low` (`0.25x`, capped at `P2` max)**: unverified heuristic or SBOM hints.
- **`non_security` (`0.0x`, `Priority.OK`)**: Python `usedforsecurity=False` calls (e.g., cache keys, RFC HTTP Digest hashes in `requests`) incur **0 point deduction** while remaining visible in the CBOM and waterfall.

### Usage-Role Separation
- **`confidentiality_transit` & `confidentiality_at_rest`**: triggers active **HNDL** when Mosca's threshold ($X + Y \ge Z$) is exceeded.
- **`long_term_signing`**: tracked for Forge-Later / `ML-DSA` agility rather than confidentiality HNDL. RSA counts here when the code says that it signs, as `SHA256withRSA` or `rsa.SignPSS` do. RSA that encrypts, or does not say, counts as confidentiality.
- **`ephemeral_auth`**: short-lived tokens (`RS256` to `RS512`, `PS256` to `PS512`, `ES256` to `ES512`, `EdDSA`) are not HNDL-vulnerable today and do not trigger false `P0` HNDL alarms. The same goes for RSA and ECDSA that only sign the handshake in a cipher suite, in configs and in code. `TLS_RSA_WITH_...` suites encrypt the key with RSA, so they are `confidentiality_transit`.
- **Classical groups behind a hybrid one** in a config file are `P3`: only clients that cannot do hybrid use them. When the classical group comes first, it is what everybody gets, and it is scored in full.

### Cryptanalytic Qubit Tiers (`T0`-`T4`) & Migration Safety
- Orders urgency by cryptanalytic resource thresholds: `T0_classical` (broken today) > `T1_shor_ecc_rsa2048` (`secp256k1`, `P-256`, `RSA-2048` under Gidney 2025 <1M physical qubits) > `T2_shor_large` (`RSA-4096`, `P-384`) > `T3_grover` (`AES-128`) > `T4_pqc_safe`.
- **Dan Boneh Migration Safety Guardrail**: draft/broken PQC (`Kyber-512` draft00, `SIKE`, `Rainbow`) never receives the `+8` PQC credit and triggers a Migration Safety Warning; finalized hybrid KEM (`X25519MLKEM768`) earns full credit.

---

### Test Material Is Not Production Debt

Test suites, fixture corpora and documentation deliberately contain weak and
expired cryptography, because that is what they exist to exercise. Scoring that
as production debt is how a project gets punished for testing its own
cryptography: `pyca/cryptography` scored **0/100 (F)** because 320 of its 331
findings were test vectors under `cryptography_vectors/`.

Findings in test, fixture, example, benchmark and documentation paths carry the
`test_fixture` usage role, contribute **zero** deduction, and are disclosed as a
line in the Score Waterfall rather than silently dropped:

```text
  0   320 finding(s) in test, fixture or documentation paths   [excluded]
```

Score them anyway with `--include-test-paths`.

### One Finding, Four Meanings

A primitive a project **provides** is inventory. A primitive it **relies on** is
debt. Grading both the same way produces numbers nobody can act on, so
`--target-type` selects the rubric:

| Target type | Example | What a finding means |
|---|---|---|
| `app`, `ai-agent` | FastAPI, OpenAI SDK | Call-site hygiene and agility. Everything is debt. |
| `protocol`, `infra` | Caddy, nginx, rustls | What it negotiates on the wire. |
| `library` | curl, requests, paramiko | Consumes cryptography; graded normally. |
| `crypto-library` | pyca/cryptography, CIRCL | **Provides** primitives. Implemented algorithms are inventoried; dependencies and configuration are still scored. |
| `consensus-bound` | Bitcoin Core, go-ethereum | `secp256k1` and `RIPEMD-160` are network consensus rules, not migration items. Non-consensus cryptography is still scored. |

The distinction is load-bearing. `pyca/cryptography` declares MD5 and SHA-1 OIDs
so downstream callers can read legacy data, and RFC 5280 mandates SHA-1 for X.509
key identifiers. Under `--target-type crypto-library` it scores **88/100 (B)**;
under the application rubric the same repository scores 40/100 (D).

## Explainability: Score Waterfall, What-If Quick Wins & Persona Views

- **Score Waterfall**: every report prints the exact point-by-point deduction/credit ledger.
- **What-If Quick Wins Simulator**: simulates removing each actionable risk class and ranks fixes by **points recovered per engineering day**.
- **Persona Views (`--view`)**:
  - `developer` *(default)*: full waterfall, quick wins, and file:line remediation plan with CARAF treatments.
  - `executive`: concise 1-page summary without verbose line dumps.
  - `auditor`: full parameter lock, policy evidence, and complete suppression audit trail.
  - `agent`: structured JSON with `next_best_actions` for automated coding agents.

---

## Profiles & Opt-In Target Context

| Flag | Options | Effect |
|---|---|---|
| `--org-profile` | `startup`, `smb` *(default)*, `enterprise`, `regulated-fin-health`, `gov-defense` | Calibrates Mosca's default `X`, migration multiplier `Y`, and planning horizon `Z`. `startup` and `smb` use the years left until 2035; the others set 8, 7 and 5 years. |
| `--target-type` | `app` *(default)*, `library`, `crypto-library`, `protocol`, `infra`, `ai-agent`, `consensus-bound` | Opt-in context tuning (e.g., fairer code-implementation weighting for PQC-capable crypto libraries; elevated HNDL lifetimes for `ai-agent` model weights and RAG stores). |
| `--min-confidence` | `high`, `medium`, `low` | Filter scoring and CI gating to higher-confidence findings. |
