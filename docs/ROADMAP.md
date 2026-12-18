# PostQuantum Commons (`pqaudit`): Product Roadmap

## Vision

Give small organisations (clinics, local government, NGOs, small firms) an honest,
jargon-free answer to three questions without needing a dedicated cryptography team:

1. **What cryptography am I actually using?**
2. **How exposed is it?** (classified against finalised NIST PQC standards and weighted by confidentiality lifetime)
3. **What do I do first?** (a prioritised, costed remediation plan, not a wall of findings)

---

## Baseline Audit (v0.0.1) & Identified Gaps

Before Milestone 1, the repository contained an initial scaffold (`pqaudit/classify.py`,
`pqaudit/scan.py`, `pqaudit/cli.py`, 7 unit tests):

| Area | Baseline State | Identified Gaps |
|---|---|---|
| **Classification** | 6 hardcoded primitives (`rsa`, `ecdsa`, `ecdh`, `dh`, `aes-128`, `aes-256`) + unknown fallback | Missing primitives cited in `README.md` (`sha-256`, `slh-dsa`), missing real-world aliases (`rsa-2048`, `ed25519`, `x25519`, `chacha20`, `sha-1`, `md5`, `3des`, `ml-kem`, `ml-dsa`, hybrid PQC), no classically broken distinction, no usage context (key exchange vs. signatures vs. symmetric). |
| **Discovery (`scan`)** | Local Python version, `ssl.OPENSSL_VERSION`, and installed Python TLS packages | No SSH key / X.509 certificate file scanning, no dependency manifest scanning (`requirements.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`), no live TLS endpoint inspection, no broader crypto library inventory, and scan findings are not fed into the classifier. |
| **Risk & Prioritisation** | Not implemented | No Harvest-Now-Decrypt-Later (HNDL) / Mosca's Theorem weighting by data confidentiality lifetime, no prioritisation (`P0`-`P3`), no small-org effort/cost estimation, and no remediation plan generator. |
| **Reporting & Output** | Plain-text stdout only | No JSON/Markdown output, no file export, no CI policy exit gates (`--fail-on`). |
| **Packaging & Engineering** | Raw source directory, no `pyproject.toml` or CI | Not `pip`-installable, no `pqaudit` script entry point or `python -m pqaudit`, no GitHub Actions CI, empty `docs/`, no Quick Start in `README.md`. |

---

## Phased Roadmap

### Milestone 1: Foundation, Packaging & Complete NIST Classifier (`v0.1.0`)
**Goal:** Make `pqaudit` cleanly installable and cover all real-world classical and NIST PQC primitives.

- [x] `pyproject.toml` (PEP 621, MPL-2.0, Python >= 3.10, zero required runtime dependencies, `pqaudit` CLI entry point)
- [x] `python -m pqaudit` support (`pqaudit/__main__.py`)
- [x] Complete NIST PQC rule set in `pqaudit/classify.py`:
  - Classically broken (`md5`, `sha-1`, `des`, `3des`, `rc4`)
  - Broken by Shor (`rsa`, `dsa`, `dh`, `ecdsa`, `ecdh`, `ed25519`, `ed448`, `x25519`, `x448`, `elgamal`)
  - Weakened by Grover (`aes-128`, `sha-256`, `sha3-256`)
  - Quantum-acceptable & NIST PQC (`aes-192`, `aes-256`, `chacha20-poly1305`, `sha-384`, `sha-512`, `sha3-384`, `sha3-512`, `blake2b`, `ml-kem`, `ml-dsa`, `slh-dsa`, `x25519mlkem768`)
  - Alias & parameter-size normalization (`rsa-2048`, `ssh-ed25519`, `ecdsa-sha2-nistp256`, `secp256r1`, `sha256`, `aes128`, etc.)
  - Primitive `Category` metadata (`key_exchange`, `signature`, `asymmetric`, `symmetric`, `hash`, `unknown`) to support HNDL risk modelling
- [x] JSON output option (`--format json`) on CLI commands

### Milestone 2: Multi-Source Cryptographic Discovery (`v0.2.0`)
**Goal:** Answer *"What cryptography am I actually using?"* across environments, codebases, keys/certs, and live TLS endpoints using zero external dependencies.

- [x] **Python runtime & package scanner** (`pqaudit/scan.py`): Python version, OpenSSL version, TLS packages, and broader cryptography packages (`rsa`, `ecdsa`, `paramiko`, `pycryptodome`, `pynacl`, `pyjwt`, `liboqs`, etc.)
- [x] **Dependency manifest scanner** (`pqaudit/filescan.py`): Parse `requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, and `Cargo.toml` for crypto & TLS dependencies
- [x] **SSH key & X.509 certificate file scanner** (`pqaudit/filescan.py`):
  - Pure-stdlib SSH public key parser (`ssh-rsa`, `ssh-dss`, `ecdsa-sha2-*`, `ssh-ed25519`) and PEM key header detector (never outputs private key material)
  - Pure-stdlib DER/ASN.1 `SubjectPublicKeyInfo` OID parser for PEM X.509 certificates (identifies RSA, ECDSA/P-256/P-384, Ed25519, Ed448, DSA, ML-DSA)
- [x] **Live TLS endpoint prober** (`pqaudit/tls.py`): Opt-in (`--host host[:port]`) TLS handshake inspection reporting protocol version, negotiated cipher suite, underlying symmetric/hash/KEX primitives, and certificate subject/expiry/public key algorithm
- [x] Unified `DiscoveryItem` inventory connecting every discovered asset to `classify()`

### Milestone 3: HNDL Risk Weighting & Prioritised Remediation (`v0.3.0`)
**Goal:** Answer *"How exposed is it?"* and *"What do I do first?"* with a prioritised, costed action plan for small organisations.

- [x] **HNDL / Mosca's Theorem risk engine** (`pqaudit/risk.py`):
  - Weights each finding by `Exposure`, primitive category (confidentiality/HNDL vs. authentication), `data_lifetime_years` (X), estimated `migration_years` (Y), and `quantum_horizon_years` (Z)
  - Assigns priority tiers (`P0` Immediate, `P1` Near-term, `P2` Planned, `P3` Monitor, `OK` Acceptable)
  - Provides small-org effort & cost bands (`Low`, `Medium`, `High`) and concrete, plain-language remediation steps
- [x] **Audit & Report pipeline** (`pqaudit/report.py`, `pqaudit audit`):
  - Combines environment, filesystem, and optional TLS endpoint discovery into a single deduplicated, priority-sorted remediation plan
  - Supports `text`, `markdown`, and `json` formats plus `--output <path>`
  - Supports CI policy gating via `--fail-on p0|p1|p2|p3`
- [x] **CI workflow** (`.github/workflows/ci.yml`) running unit and integration tests across Python 3.10-3.12

### Milestone 4: Infrastructure Configs & CBOM Export (`v0.4.0`)
**Goal:** Extend discovery to common small-org servers and enable standards-based compliance exports.

- [x] Config parsers for `sshd_config`, `nginx.conf`, `Caddyfile`, and Apache SSL configs (`pqaudit/configs.py`)
- [x] CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON export (`--format cbom`, `pqaudit/cbom.py`)
- [x] Optional deep TLS group inspection (detecting hybrid `X25519MLKEM768` key share negotiation in `pqaudit/tls.py`)
- [x] Certificate chain validation & expiry alerting (`parse_x509_metadata` UTCTime/GeneralizedTime expiry checks & `P0`/`P1` escalation)

### Milestone 5: Small-Org Playbooks & Continuous Tracking (`v0.5.0`)
**Goal:** Help organisations track migration progress quarter over quarter.

- [x] Baseline snapshot diffing (`pqaudit diff baseline.json current.json` in `pqaudit/diff.py`, with `--fail-on-regression`) to track remediation burn-down
- [x] Actionable small-org migration guides in `docs/playbooks/` (`tls-hybrid-pqc.md`, `openssh-hybrid-kex.md`, `data-at-rest-aes256.md`)
- [x] Configuration file (`pqaudit.toml`, `pqaudit/config.py`) for per-asset confidentiality lifetimes (e.g., patient records: 25 years, marketing site: 1 year)

### Milestone 6: v1.0+ Stability, Adoption & Rebrand (`v1.0.0`-`v1.2.0`)
- [x] Stable public Python API (`pqaudit.__all__`, `docs/API.md`) and versioned JSON/CBOM schemas (`docs/schemas/audit-v1.schema.json`, `diff-v1.schema.json`, `cbom-v1.6.schema.json`)
- [x] Automated PyPI release workflow with wheel/sdist builds, SHA-256 checksums, build provenance attestation, and CBOM artifact (`.github/workflows/release.yml`)
- [x] Cryptographic methodology & rule-set review specification (`docs/CRYPTO_METHODOLOGY.md`) backed by automated rule/alias/schema invariant tests (`tests/test_release.py`)
- [x] Adoption suite (`v1.1.0`): static source/IaC scanner (`pqaudit/codescan.py`), GitHub SARIF 2.1.0 (`pqaudit/sarif.py`), executive HTML report & SVG readiness badge (`pqaudit/htmlreport.py`), `pqaudit init` sector presets, and `.pre-commit-hooks.yaml`
- [x] Brand alignment (`v1.2.0`): **PostQuantum Commons** (org) + **`pqaudit`** (package & CLI) unified under `pqaudit` (`pip install pqaudit`)
