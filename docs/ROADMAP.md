# pqaudit: Product Roadmap

## Vision

Make enterprise-grade post-quantum cryptography (PQC) discovery, risk scoring, compliance reporting, active remediation, and continuous CI/CD gating accessible to every engineering and security team with **Python 3.10+ standard library only (zero external runtime dependencies)**.

Every audit answers three practical questions:
1. **What cryptography am I running?** (source code, AST, lockfiles, SBOMs, archives/OCI tarballs, cloud KMS/K8s PKI, AI/agentic MCP/RAG/NHI stacks, keys/certs, server/DB configs, live TLS/STARTTLS, live SSHv2, and offline PCAP/PCAPNG captures)
2. **How exposed is it?** (classified against NIST FIPS 203/204/205, SP 800-208, NIST IR 8547, and NSA CNSA 2.0 using Scoring v2: Mosca HNDL timing, CARAF impact/confidence weighting, usage roles, qubit tiers, Crypto-Agility, Audit Coverage, and `L0`-`L4` Maturity)
3. **What should I fix first?** (Score Waterfall, What-If Quick Wins ROI Simulator, dry-run config hardening patches, CycloneDX 1.6 CBOM, SARIF 2.1.0, org-wide portfolio dashboards, and burn-down diffs)

---

## Shipped in `v1.0.0` (Flagship Public Release)

### 1. Core Classifier, Static & Semantic Discovery
- [x] Zero-dependency Python 3.10+ package (`pyproject.toml`, `pqaudit` CLI, `python -m pqaudit`, PEP 561 `py.typed`, Apache-2.0 + `NOTICE` + `CLA.md`)
- [x] 65+ canonical classical and PQC rules (`pqaudit/classify.py`) with `standards`, `cnsa2_status`, `plaintext-transport`, and living standards registry (`pqaudit standards`, `docs/PQC_STANDARDS_LOG.md`)
- [x] Pure-stdlib Python AST semantic analyzer (`pqaudit/astscan.py`: alias tracking, multi-line calls, exact RSA key sizes, `usedforsecurity=False`, audited `# pqaudit: ignore reason="..."` suppressions) + 11-language static scanner (`pqaudit/codescan.py`)
- [x] 9 manifest ecosystems, 7 transitive lockfile scanners (`uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`), and CycloneDX/SPDX SBOM-to-CBOM enrichment (`pqaudit enrich-sbom`)
- [x] Deep Cloud KMS/CloudFormation/K8s `cert-manager` scanners (`pqaudit/cloudscan.py`), 6 server/DB configs (`pqaudit/configs.py`), pure-stdlib X.509/SSH/PKCS#8 key parsers, and `.jar`/`.war`/`.whl`/`.zip`/OCI `.tar` archive scanning (`pqaudit/archivescan.py`)
- [x] AI & Agentic cryptographic threat scanner (`pqaudit/aiscan.py`): MCP transport configs (`mcp.json`, `--probe-mcp`), RAG/vector DB clients, model weights/training pipelines, and Non-Human Identity static keys & long-lived JWT/A2A tokens

### 2. Wire-Level Probing, Fleet Discovery & Passive PCAP Inspection
- [x] Pure-stdlib raw TLS 1.3 hybrid ML-KEM ClientHello wire prober (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, middlebox drop detection, works on OpenSSL < 3.5) + mail STARTTLS probing
- [x] Pure-stdlib live SSHv2 RFC 4253 `SSH_MSG_KEXINIT` prober (`--ssh`, zero login attempts) + parallel probing & `--require-pq-kex` gate
- [x] Bulk target files (`--targets-file`) and opt-in Certificate Transparency discovery (`--discover-ct`, `pqaudit/fleet.py`)
- [x] Pure-stdlib offline `.pcap` / `.pcapng` TLS & SSH handshake analyzer (`pqaudit pcap`, `pqaudit/pcap.py`)

### 3. Scoring v2, Compliance Policies & Active Remediation
- [x] Scoring v2 engine (`pqaudit/risk.py`): `N/A (Unverified)` on empty scans, confidence weighting (`usedforsecurity=False` -> `0` pts), usage-role separation (HNDL transit/at-rest vs. long-term signing vs. ephemeral auth), cryptanalytic qubit tiers (`T0`-`T4`), Dan Boneh migration-safety guardrails, CARAF `data_tier`/`usage_role`/`migration_years` in `pqaudit.toml`, `L0`-`L4` Maturity, Audit Coverage, exact **Score Waterfall**, and **What-If Quick Wins Simulator**
- [x] Crypto-Agility Score (`0-100 / A-F` or `N/A`, `pqaudit/agility.py`) flagging hardcoded crypto, pinning, primitive sprawl, long-lived certs, classical transport, middlebox drops, and static/long-lived NHI credentials
- [x] `--org-profile` (`startup`, `smb`, `enterprise`, `regulated-fin-health`, `gov-defense`), opt-in `--target-type` (`app`, `library`, `crypto-library`, `protocol`, `infra`, `ai-agent`, `consensus-bound`), `--min-confidence`, and persona views (`--view developer|executive|auditor|agent`)
- [x] Built-in compliance policy packs (`--policy`, `pqaudit policies`: `nist-ir-8547`, `cnsa-2.0`, `omb-m-23-02`, `eu-pqc`, `uk-ncsc`, `hyperscaler-2029`) + custom `[policy]` allow/warn/deny rules
- [x] Guided dry-run/apply config remediation patch generator (`pqaudit remediate`, `pqaudit/remediate.py`) for Nginx, Caddy, Apache, HAProxy, OpenSSH, and PostgreSQL

### 4. Portfolio Governance, Interactive Reports & Ecosystem Integrations
- [x] Org-wide portfolio aggregation (`pqaudit aggregate`, `pqaudit/aggregate.py`): Executive HTML dashboard, consolidated CycloneDX 1.6 CBOM, repository leaderboard, and `--baseline` burn-down trends
- [x] Interactive dark-mode HTML reports (`pqaudit/htmlreport.py`) with priority, surface, primitive, HNDL, and search filtering, plus SARIF 2.1.0, CycloneDX 1.6 CBOM, SVG badges, and `pqaudit diff` score/maturity deltas
- [x] Official reusable GitHub Action (`action.yml`, `techwithshadab/pqaudit`), `.pre-commit-hooks.yaml`, and zero-dependency MCP server (`pqaudit mcp`)

---

## Shipped in `v1.1.0`

- [x] Read Go, TypeScript, Java and eight more languages by the library calls they make, with key sizes, aliases, constants and helper functions (`pqaudit/apiscan.py`, `pqaudit/rules/`), and from file to file in Java, Kotlin, Go, JavaScript and TypeScript (`pqaudit/project.py`)
- [x] Read-only key inventory of AWS KMS and ACM, Google Cloud KMS and Azure Key Vault, opt-in and with nothing to install (`pqaudit/awsinventory.py`, `pqaudit/cloudinventory.py`)
- [x] Container images layer by layer, and the versions of cryptography libraries inside programs (`pqaudit/images.py`, `pqaudit/binaries.py`)
- [x] HTTP/3, DNS over QUIC, PostgreSQL, MySQL and LDAP on the wire (`pqaudit/quic.py`, `pqaudit/tls.py`)
- [x] IPsec configs of strongSwan and Libreswan (`pqaudit/ipsec.py`)
- [x] Fixes tried on real servers in CI, on Linux and macOS (`scripts/real_servers.py`)
- [x] Eleven open-source projects measured again under Scoring v2, with every change since 1.0.5 explained ([report](reports/oss-benchmark-2026.md))
- [x] Fixes for Terraform, CloudFormation and Envoy, and steps for `cert-manager` and KMS keys (`pqaudit/iacfix.py`)
- [x] Fixes that the server itself tests, with a rollback (`pqaudit/safeapply.py`), and `pqaudit verify-fix`
- [x] Detection rules as JSON files, for contributors and in-house libraries (`pqaudit/rulefiles.py`)
- [x] CycloneDX 1.7 output, and the TLS probe checked against a published scanner lab in CI

---

## Future Roadmap

- [ ] Raise the share of uses found in C, C++ and Python, the weakest in the [accuracy measurement](guides/accuracy.md). In C, a name that `#define` gives to an algorithm is not followed yet
- [ ] An independent accuracy score
- [ ] Try that inventory on real accounts, and drop its experimental label
