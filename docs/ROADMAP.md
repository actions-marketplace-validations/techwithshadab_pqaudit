# pqaudit: Product Roadmap

## Vision

Make enterprise-grade post-quantum cryptography (PQC) discovery, risk scoring, compliance reporting, and continuous CI/CD gating accessible to every engineering and security team with **Python 3.10+ standard library only (zero external runtime dependencies)**.

Every audit answers three practical questions:
1. **What cryptography am I running?** (source code, lockfiles, containers, keys/certs, server/DB configs, cloud IaC, live TLS/STARTTLS, and live SSHv2)
2. **How exposed is it?** (classified against NIST FIPS 203/204/205, SP 800-208, NIST IR 8547, and NSA CNSA 2.0, weighted by Mosca's Theorem `X + Y >= Z`)
3. **What should I fix first?** (prioritized `P0`-`P3` remediation plan, `0-100` Readiness Score, CycloneDX 1.6 CBOM, SARIF 2.1.0, and burn-down diffs)

---

## Shipped Milestones (`v0.1.0` to `v1.5.1`)

### Phase 1: Core Classifier, Discovery, and Risk Engine (`v0.1.0`-`v0.5.0`)
- [x] Zero-dependency Python 3.10+ package (`pyproject.toml`, `pqaudit` CLI, `python -m pqaudit`, PEP 561 `py.typed`)
- [x] NIST PQC & classical classifier (`pqaudit/classify.py`) with fail-closed `Exposure.UNKNOWN` handling and `Category` metadata
- [x] Pure-stdlib X.509 DER/ASN.1 certificate & expiry parser, OpenSSH key parser, PKCS#8 private key OID inspector (never reads or exposes private key scalars)
- [x] Mosca's Theorem (`X + Y >= Z`) HNDL risk weighting engine (`pqaudit/risk.py`) and per-asset confidentiality lifetimes (`pqaudit.toml`)
- [x] Infrastructure config parsers (`sshd_config`, `nginx.conf`, Apache `mod_ssl`, `Caddyfile`) and migration playbooks (`docs/playbooks/`)
- [x] CycloneDX 1.6 CBOM export (`--format cbom`) and baseline burn-down diffing (`pqaudit diff --fail-on-regression`)

### Phase 2: Multi-Language Coverage, Standards Governance, and Adoption (`v1.0.0`-`v1.4.0`)
- [x] Stable versioned public Python API (`pqaudit.__all__`, `docs/API.md`) and JSON/CBOM schemas (`docs/schemas/`)
- [x] 65+ canonical classical and PQC rules (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`/`XMSS`, `FN-DSA`, `HQC`, `Classic McEliece`, `FrodoKEM`, `secp256k1`, `Schnorr`, `BLS12-381`, `RIPEMD-160`, `SM2/3/4`, `Brainpool`) with `standards` and `cnsa2_status` metadata
- [x] Living PQC standards registry (`docs/PQC_STANDARDS_LOG.md`, `pqaudit standards`, monthly automated standards-watch issue)
- [x] Static source-code and IaC scanner covering **11 languages** (Python including FIPS 203 `MLKEM` / FIPS 204 `MLDSA`, JS/TS, Go, C/C++, Rust, C#/.NET, Java/Kotlin, Solidity, PHP, Ruby, Swift), Terraform, Kubernetes/Envoy YAML, **9 dependency manifest ecosystems**, and **6 server/DB configs** (added HAProxy and PostgreSQL)
- [x] GitHub Code Scanning SARIF 2.1.0 (`--format sarif`), executive single-file HTML report (`--format html`), SVG Readiness Badge (`--badge`), `pqaudit init` sector presets, and `.pre-commit-hooks.yaml`
- [x] Capped distinct-primitive Readiness Score (`0-100 / Grade A-F`, with `+8` PQC adoption credit) validated on 11 flagship & infrastructure OSS repositories (`docs/reports/oss-benchmark-2026.md`)

### Phase 3: Wire-Level Live Probing, MCP Integration, and PyPI Release (`v1.5.0`-`v1.5.1`)
- [x] Pure-stdlib raw TLS 1.3 hybrid ML-KEM ClientHello wire prober (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00`) with FIPS 203 modulus-valid key-share encoding and middlebox/firewall drop detection (works even on OpenSSL < 3.5)
- [x] Explicit mail STARTTLS probing (`smtp://`, `imap://`, `pop3://`) + implicit `smtps://`, `imaps://`, `pop3s://`, OS CA bundle fallback, and HTTPS server/CDN fingerprinting
- [x] Pure-stdlib live SSHv2 RFC 4253 `SSH_MSG_KEXINIT` prober (`--ssh`, zero subprocesses, zero login attempts)
- [x] Parallel multi-endpoint probing (`ThreadPoolExecutor`) and `--require-pq-kex` CI policy gate
- [x] Dockerfile / Containerfile OpenSSL command scanning
- [x] Zero-dependency Model Context Protocol (MCP) server (`pqaudit mcp`) exposing 5 tools over JSON-RPC 2.0 stdio
- [x] Published `pqaudit` to PyPI (`pip install pqaudit`) via automated GitHub Actions Trusted Publishing with digital attestations and CBOM release artifacts

---

## Upcoming Roadmap (`v1.6.0` to `v2.0.0`)

Benchmarked against enterprise PQC security suites (IBM Guardium Quantum Safe / Explorer, Palo Alto Networks Quantum-Safe Security, Google Cloud KMS PQC / Wiz / Tink, Microsoft Quantum Safe Program, SandboxAQ AQtive Guard, DigiCert Trust Lifecycle Manager, and Keyfactor AgileSec) while preserving our **zero external runtime dependencies** invariant.

### Milestone A: Semantic Accuracy & Transitive Supply-Chain Depth (`v1.6.0`, Shipped)
**Goal:** Eliminate regex blind spots and uncover transitive cryptographic exposure in lockfiles and SBOMs.
- [x] **Python AST semantic analyzer** (`pqaudit/astscan.py`, stdlib `ast`): detect multi-line calls, aliased imports (`from hashlib import md5 as h`), exact key sizes (`RSA-1024` vs `RSA-2048` vs `RSA-4096`, `AES-128` vs `AES-256`), and attach `confidence` (`high` / `medium` / `low`) to every code finding.
- [x] **Lockfile & transitive dependency scanners**: parse `uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, and `go.sum` so transitive crypto libraries are inventoried alongside direct dependencies.
- [x] **SBOM-to-CBOM enrichment (`pqaudit enrich-sbom`)**: ingest an existing CycloneDX or SPDX SBOM JSON and output an enriched CycloneDX 1.6 CBOM with PQC exposure and Mosca HNDL risk scores.
- [x] **Inline finding suppression with audit trail**: support `# pqaudit: ignore reason="..."` and report suppressed findings separately in JSON/HTML/text/Markdown for auditor sign-off.

### Milestone B: Cloud KMS, Kubernetes PKI, and Container / Archive Scanning (`v1.7.0`, In PR)
**Goal:** Match cloud-native cryptographic discovery across AWS, GCP, Azure, Kubernetes, and build artifacts.
- [x] **Deep Cloud KMS & PKI IaC rules**: parse Terraform (`aws_kms_key`, `aws_acm_certificate`, `aws_lb_listener`, `aws_cloudfront_distribution`, `google_kms_crypto_key`, `azurerm_key_vault_key`), AWS CloudFormation JSON/YAML, and Kubernetes `cert-manager` (`Certificate`) manifests for RSA/ECC key specs, classical TLS policies, and long certificate lifetimes.
- [x] **Zero-dep archive, JAR, wheel, and OCI container tarball scanner** (stdlib `zipfile` / `tarfile`): inspect `.jar`, `.war`, `.whl`, `.zip`, and `docker save` `.tar` layers for embedded X.509 certificates, keys, BouncyCastle/wheel metadata, embedded server configs, and crypto shared libraries.
- [x] **Crypto-agility scoring**: compute a `0-100` (`A-F`) Crypto-Agility Score flagging hardcoded algorithms, pinned leaf certificates (`Public-Key-Pins` / `pin-sha256`), primitive sprawl, unmanaged/long-lived certs, missing TLS 1.3/hybrid KEX, and ML-KEM middlebox drops.

### Milestone C: Fleet Discovery, Passive PCAP Inspection, and Compliance Policies (`v1.8.0`, Implemented)
**Goal:** Scale from single repositories and single hosts to organization-wide cryptographic posture management.
- [x] **Bulk target files & opt-in Certificate Transparency (CT) discovery**: support `--targets-file targets.txt` (HTTPS, STARTTLS, SSHv2) and opt-in `--discover-ct domain.com` (via CT log JSON API) to inventory an organization's full public TLS surface in one parallel run (`pqaudit/fleet.py`).
- [x] **Pure-stdlib passive PCAP / TLS handshake analyzer (`pqaudit pcap capture.pcap`)**: parse standard `.pcap` / `.pcapng` TLS ClientHello/ServerHello/Certificate and SSH `KEXINIT` frames offline with zero `libpcap`/`scapy` dependencies, enabling passive network discovery without active probing (`pqaudit/pcap.py`).
- [x] **Built-in compliance policy packs (`--policy`, `pqaudit policies`)**: map findings and exit gates directly to **NIST IR 8547 (2030/2035)**, **NSA CNSA 2.0 (2025-2033)**, **US OMB M-23-02**, **EU Coordinated PQC Roadmap (2026/2030/2035)**, **UK NCSC (2028/2031/2035)**, and **2029 Hyperscaler Readiness** (Google/Microsoft targets), plus custom `allow`/`warn`/`deny` rules in `pqaudit.toml` (`pqaudit/policy.py`).

### Milestone D: Org-Wide Aggregation, Active Remediation, and Ecosystem Integrations (`v2.0.0`, Implemented)
**Goal:** Close the loop from discovery to remediation and executive governance.
- [x] **Portfolio aggregation (`pqaudit aggregate reports/*.json`)**: merge audit snapshots and CBOMs across dozens of repositories and endpoints into a unified org-wide Executive HTML dashboard, consolidated CycloneDX 1.6 CBOM, and cross-repo burn-down trend report (`pqaudit/aggregate.py`).
- [x] **Guided remediation patch generator (`pqaudit remediate`)**: output ready-to-apply hardened TLS/SSH config patches for Nginx, Caddy, Apache, HAProxy, OpenSSH, and PostgreSQL (dry-run unified diff by default, optional `--apply` with `.bak` backups, `pqaudit/remediate.py`).
- [x] **Official reusable GitHub Action (`techwithshadab/pqaudit`, `action.yml`)**: one-line CI workflow action with automatic PR comment summaries, Readiness Score delta tracking, and SARIF upload.
- [x] **Interactive HTML report filtering & search**: zero-dependency inline filtering by priority (`P0`-`P3`), primitive, source surface, HNDL flag, and full-text search with dark-mode support for large enterprise reports (`pqaudit/htmlreport.py`).

---

## Next Up: Scoring v2 & Next-Gen Assessment (Implemented)
- [x] **Scoring v2 engine (`pqaudit/risk.py`)**: confidence-weighted deductions (`usedforsecurity=False` -> 0 pts, transitive lockfile weighting, low-confidence cap), usage-role separation (HNDL transit/at-rest vs. long-term signing vs. ephemeral auth), cryptanalytic qubit-tier ordering (`T0`-`T4`), CARAF data tiers & treatments, `N/A (Unverified)` reporting on empty scans, `L0`-`L4` PQC Maturity Level, Coverage rating, Score Waterfall, What-If Quick Wins simulator, `--org-profile`, opt-in `--target-type`, `--min-confidence`, persona views (`--view executive|developer|auditor|agent`), and `pqaudit diff` score/maturity deltas.
- [x] **AI & Agentic cryptographic threat scanner (`pqaudit/aiscan.py`)**: inspects MCP transport configs (`mcp.json`, `--probe-mcp`), RAG / vector databases (Pinecone, Weaviate, Qdrant, Milvus, Chroma, pgvector), model weights & training pipelines (`.safetensors`, `.gguf`, checkpoints), and non-human identities (static service-account keys and long-lived classical JWT/A2A signing).
