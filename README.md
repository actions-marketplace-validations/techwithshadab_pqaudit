# pqaudit

**Zero-dependency post-quantum cryptography readiness auditor, Scoring v2 engine, compliance policy gate, config remediator, and AI/MCP security scanner.**

[![PyPI version](https://img.shields.io/pypi/v/pqaudit.svg?v=1.1.0)](https://pypi.org/project/pqaudit/)
[![GitHub Release](https://img.shields.io/github/v/release/techwithshadab/pqaudit.svg?v=1.1.0)](https://github.com/techwithshadab/pqaudit/releases/latest)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-pqaudit-10b981.svg?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/pqaudit-post-quantum-readiness-audit)
[![Python versions](https://img.shields.io/pypi/pyversions/pqaudit.svg?v=1.1.0)](https://pypi.org/project/pqaudit/)
[![CI](https://github.com/techwithshadab/pqaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/techwithshadab/pqaudit/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-MkDocs%20Material-06b6d4.svg)](https://techwithshadab.github.io/pqaudit/)
[![Dependencies: zero](https://img.shields.io/badge/dependencies-zero%20stdlib--only-16a34a.svg)](https://github.com/techwithshadab/pqaudit/blob/main/pyproject.toml)
[![License: Apache-2.0](https://img.shields.io/pypi/l/pqaudit.svg?v=1.1.0)](https://github.com/techwithshadab/pqaudit/blob/main/LICENSE)
[![Glama MCP server](https://glama.ai/mcp/servers/techwithshadab/pqaudit/badges/score.svg)](https://glama.ai/mcp/servers/techwithshadab/pqaudit)

![pqaudit Architecture Overview](docs/assets/pqaudit-architecture-overview.png)

![pqaudit in action](docs/assets/pqaudit-terminal-demo.gif)

Discover what cryptography you run, score post-quantum readiness and crypto-agility against NIST FIPS 203/204/205 and NSA CNSA 2.0 standards, enforce compliance policies, and generate config hardening patches in under a second with **Python 3.10+ standard library only**.

**[Documentation](https://techwithshadab.github.io/pqaudit/)** | **[Live PQC Leaderboard](https://techwithshadab.github.io/pqaudit/leaderboard/)** | **[Interactive HTML Demo](https://techwithshadab.github.io/pqaudit/demo/sample-report.html)** | **[GitHub Marketplace Action](https://github.com/marketplace/actions/pqaudit-post-quantum-readiness-audit)** | **[GitHub Wiki](https://github.com/techwithshadab/pqaudit/wiki)** | **[PyPI](https://pypi.org/project/pqaudit/)**

---

## Why pqaudit?

Most post-quantum migration tooling requires heavy enterprise servers or dozens of third-party dependencies. **pqaudit** runs anywhere with **zero runtime dependencies** and answers three practical questions:

1. **What cryptography am I actually using?** Scans source code in twelve languages ([measured accuracy](https://github.com/techwithshadab/pqaudit/blob/main/docs/guides/accuracy.md)), 9 manifests + 7 transitive lockfiles + SBOMs, Cloud KMS/CloudFormation/K8s `cert-manager`, 7 server/DB configs and IPsec, `.jar`/`.whl` archives, container images layer by layer, crypto library versions inside programs, X.509/SSH/PKCS#8 keys, live TLS 1.3 ML-KEM for web, HTTP/3, mail, databases and LDAP, SSHv2 `KEXINIT`, bulk CT fleet discovery, offline `.pcap`/`.pcapng`, and AI/Agentic MCP/RAG/NHI stacks.
2. **How exposed is it?** Classifies 95+ classical and post-quantum primitives against finalized **NIST FIPS 203 / 204 / 205**, **NIST SP 800-208**, **NIST IR 8547**, and **NSA CNSA 2.0**, scored via **Scoring v2** (Mosca HNDL timing, confidence weighting, usage roles, qubit tiers, Crypto-Agility, Coverage, and `L0`-`L4` Maturity) and 8 built-in compliance policy packs.
3. **What should I fix first?** Outputs an itemized **Score Waterfall**, **What-If Highest-ROI Quick Wins Simulator**, config fixes that are tested by the server and undone when it refuses them (`pqaudit remediate --apply`), a check that a fix worked (`pqaudit verify-fix`), org-wide portfolio dashboards (`pqaudit aggregate`), CycloneDX 1.6 CBOM, SARIF 2.1.0, interactive HTML, official GitHub Action, and a built-in MCP server.

### How It Works

| Stage | Capability |
|---|---|
| **1. Discover** | Source code in 12 languages, 9 manifests + 7 lockfiles + SBOMs, Cloud KMS/K8s, container images, archives and programs, 7 server/DB configs and IPsec, X.509/SSH/PKCS#8 keys, live TLS 1.3 ML-KEM (web, HTTP/3, mail, databases, LDAP) & SSHv2, fleet CT discovery, offline PCAP/PCAPNG, and AI/MCP/RAG/NHI stacks |
| **2. Classify** | 95+ classical and post-quantum rules mapped to NIST FIPS 203/204/205, SP 800-208, NIST IR 8547, NSA CNSA 2.0, plus 8 built-in compliance policy packs (`--policy`) |
| **3. Score v2** | Four orthogonal metrics (`Readiness 0-100 / N/A`, `Crypto-Agility`, `Coverage`, `Maturity L0-L4`), confidence weighting (`usedforsecurity=False` -> `0` pts), usage roles, qubit tiers (`T0`-`T4`), CARAF tiers, Score Waterfall, and What-If Quick Wins |
| **4. Act & Gate** | Interactive dark-mode HTML, Markdown, CycloneDX 1.6 CBOM, SARIF 2.1.0, SVG badge, `pqaudit remediate` fixes with test and rollback, `pqaudit verify-fix`, `pqaudit aggregate` org dashboards, `pqaudit diff` score/maturity deltas, reusable GitHub Action, and MCP server |

---

## How pqaudit Compares

Checked against each project's own source or documentation on 22 December 2026. Corrections are
welcome as an issue or pull request.

| | Live probe | Reads source code | Machine-readable output | Runs as |
|---|---|---|---|---|
| **pqaudit** (this project) | TLS, HTTP/3, DNS over QUIC, mail STARTTLS, PostgreSQL, MySQL, LDAP, SSH, and PCAP files offline | 12 languages, Python parsed and the others by the library calls they make, with [measured accuracy](#how-accurate-is-it) | CycloneDX 1.6 CBOM, SARIF, JSON | Python standard library only |
| [PQCWorld/pqaudit](https://github.com/PQCWorld/pqaudit) | TLS, SSH | JavaScript and TypeScript parsed, others by pattern | CycloneDX 1.6 CBOM, SARIF, JSON | Node.js |
| [YasogaN/pqaudit](https://github.com/YasogaN/pqaudit) | TLS, mail STARTTLS, with cipher suite enumeration | No | CycloneDX 1.6 CBOM, SARIF, JSON | Rust binary |
| [quantakrypto](https://github.com/quantakrypto/pqc-tools) | TLS, SSH | 14 languages, plus infrastructure files | CBOM, SARIF, OpenVEX, JSON | Node.js, no dependencies |
| [pqdoctor](https://pqdoctor.com) | TLS, mail STARTTLS, SSH, QUIC, DTLS, and explains why a server is not post-quantum | None documented | CycloneDX CBOM, JSON | Rust binary |
| [pqcutils](https://github.com/anvilsecure/pqcutils) (pqcscan, pqcdump) | TLS, SSH, and PCAP files offline | No | JSON, CSV, XML | Rust binaries |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | No | Java, Python and C#, with published API coverage; Go and C/C++ in custom builds. Also directories and container images | CycloneDX CBOM | Bundled command line tool (beta), or a web app |
| [sslyze](https://github.com/nabla-c0d3/sslyze) | TLS and STARTTLS, listing the post-quantum groups a server accepts | No | JSON | Python package with its own OpenSSL |
| [testssl.sh](https://github.com/testssl/testssl.sh) | TLS and STARTTLS, listing the ML-KEM groups a server accepts (3.2 and later) | No | JSON, CSV | Bash script |
| [Cloudflare Radar](https://radar.cloudflare.com/post-quantum) | One host at a time, plus internet-wide statistics | No | No | Hosted |

**Which one to use.** For a complete TLS posture review, sslyze and testssl.sh test far more than key
exchange. For source code in Java, C# or Python, look at CBOMkit too: it publishes which calls of each
library it knows. For only the network half, pqcutils, pqdoctor and YasogaN/pqaudit are focused tools.
pqaudit is for the case where you want one command, nothing to install, and one report that covers
the handshake, the codebase, the configuration and the certificates together.

### Which pqaudit is this?

Several unrelated projects share the name. This one is `pqaudit` on **PyPI**, by Shadab Hussain
(`techwithshadab`), and `io.github.techwithshadab/pqaudit` in the MCP Registry. The `pqaudit` package
on **npm** is PQCWorld's, and the one on **crates.io** is YasogaN's. Check which one a review,
benchmark or CVE refers to before applying it to another.

---

## Quick Start

### 1. Generate a Sector Configuration

```bash
# Built-in presets: clinic, ngo, local-gov, startup, default
pqaudit init --profile clinic
```

### 2. Classify Any Algorithm and Check Standards

```bash
pqaudit classify rsa-2048
pqaudit classify ml-kem-1024
pqaudit classify lms
pqaudit standards
```

```text
RSA: broken_by_shor
  category:     asymmetric
  replace with: ML-KEM (FIPS 203) / ML-DSA (FIPS 204); CNSA 2.0: ML-KEM-1024 / ML-DSA-87
  standards:    NIST IR 8547 (deprecated after 2030, disallowed after 2035)
  cnsa 2.0:     deprecated
  why:          Shor's algorithm breaks integer factorisation; larger key sizes do not restore quantum safety.
```

### 3. Audit Codebases, Configs, Live TLS/STARTTLS, and SSHv2 Servers

```bash
# Full repository audit with a 15-year data confidentiality lifetime
pqaudit audit --path . --data-lifetime 15 --horizon 10

# Live TLS 1.3 hybrid ML-KEM probe (works even on OpenSSL < 3.5), mail STARTTLS, and SSHv2 KEXINIT (no login)
pqaudit scan --host cloudflare.com --host smtp://mail.example.com:587 --ssh github.com:22

# Enforce post-quantum key exchange in CI (exits 2 unless every probed TLS endpoint negotiates it and every SSH endpoint offers it)
pqaudit scan --host cloudflare.com --ssh github.com:22 --require-pq-kex

# Stricter: only FIPS 203 ML-KEM counts, not sntrup761 or a Kyber draft (CNSA 2.0, NIST IR 8547)
pqaudit scan --ssh github.com:22 --require-mlkem

# Generate a board-ready HTML report and SVG readiness badge
pqaudit audit --path . --format html --output audit.html --badge pqc-badge.svg

# Track remediation burn-down over time (fails CI on regressions)
pqaudit audit --path . --format json --output q1.json
pqaudit diff baseline.json q1.json --fail-on-regression

# In CI: fail only on findings that were not there before
pqaudit audit --path . --baseline baseline.json --fail-on p1

# Enrich an existing CycloneDX or SPDX JSON SBOM into a CycloneDX 1.6 CBOM
pqaudit enrich-sbom sbom.json --format cbom --output cbom.json

# Fleet probing via target list or opt-in CT log discovery + compliance policy gate
pqaudit audit --targets-file fleet.txt --discover-ct example.com --policy nist-ir-8547

# Offline passive PCAP / PCAPNG TLS and SSH handshake inspection (zero libpcap/scapy)
pqaudit pcap capture.pcapng --policy hyperscaler-2029 --format html --output pcap-audit.html

# Show fixes for Nginx, Caddy, Apache, HAProxy, OpenSSH, PostgreSQL, Envoy, Terraform and CloudFormation
pqaudit remediate ./infra/ --format diff

# Apply them: back up, change, run the server's own test, scan again, and undo what the server refuses
sudo pqaudit remediate /etc/nginx --apply

# Check that it worked, and if not, get the one reason why
pqaudit verify-fix --host example.com

# Aggregate audit snapshots across an organization into an Executive HTML dashboard
pqaudit aggregate reports/*.json --format html --output org-dashboard.html

# Run as a zero-dependency MCP server for AI agents (Antigravity, Claude Desktop, Cursor).
# It reads only the folder it starts in, plus any --root folder.
pqaudit mcp --root ./my-project
```

> **Audited inline suppression:** Add `# pqaudit: ignore reason="non-crypto cache key"` on a line to suppress an intentional non-security usage while recording it in the report's Suppressed Findings Audit Trail.

---

## Output Formats and Integrations

| Format / Command | Flag | Best For |
|---|---|---|
| **Terminal Plan** | `--format text` | Developers and sysadmins triaging `P0`-`P3` quick wins |
| **Executive HTML** | `--format html` | Sharing or printing PDF reports for leadership and auditors |
| **Markdown Report** | `--format markdown` | GitHub issues, PR comments, and wiki documentation |
| **SARIF 2.1.0** | `--format sarif` | GitHub Code Scanning / Security tab and IDE annotations |
| **CycloneDX CBOM** | `--format cbom` (1.6, or 1.7 with `--cbom-spec 1.7`) | Compliance and supply-chain Cryptographic Bill of Materials |
| **Versioned JSON** | `--format json` | Automation, dashboards, and `pqaudit diff` burn-down snapshots |
| **SVG Readiness Badge** | `--badge badge.svg` | Displaying `PQC readiness: 88/100 (B)` directly in READMEs |

### Official Reusable GitHub Action

```yaml
- name: Run pqaudit Post-Quantum Readiness Audit
  uses: techwithshadab/pqaudit@v1
  with:
    path: .
    policy: nist-ir-8547
    fail-on: p0
    comment-pr: "true"
    upload-sarif: "true"
```

### Pre-commit Hook

```yaml
repos:
  - repo: https://github.com/techwithshadab/pqaudit
    rev: v1.1.0
    hooks:
      - id: pqaudit
```

---

## NIST and NSA CNSA 2.0 Migration Summary

See the living **[PQC Standards and Guidance Log](https://github.com/techwithshadab/pqaudit/blob/main/docs/PQC_STANDARDS_LOG.md)** (or run `pqaudit standards`) for full citations and transition deadlines.

| In Use Today | Quantum Exposure | NIST / IETF Target | NSA CNSA 2.0 Target |
|---|---|---|---|
| MD2/MD4/MD5, SHA-1, DES, 3DES, RC2/RC4, Blowfish | **Classically broken (`P0`)** | SHA-384+ / AES-256-GCM immediately | Prohibited |
| RSA, DSA, DH, ECDSA, ECDH, Ed25519, X25519, secp256k1, BLS12-381 | **Broken by Shor** | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Hybrid `X25519MLKEM768` | `ML-KEM-1024`, `ML-DSA-87`, `LMS`/`XMSS` (firmware) |
| AES-128, Camellia-128, SHA-224, SHA3-224, RIPEMD-160 | **Smallest margin (`P2`/`P3`)** | AES-128 stays approved. 112-bit hashes are disallowed in 2030 | `AES-256`, `SHA-384`/`SHA-512` |
| AES-256, ChaCha20-Poly1305, SHA-256, SHA3-256, SHA-384/512, Argon2id, ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS | **Acceptable (`OK`)** | None required | `AES-256`, `SHA-384`/`SHA-512`, `ML-KEM-1024`, `ML-DSA-87` and `LMS`/`XMSS` only |

---

## Supported Languages, Tools, and Infrastructure

| Surface | Supported Technologies |
|---|---|
| **Source code** | Python, Java, Kotlin, Go, C, C++, JavaScript, TypeScript, Rust, C#, PHP, Ruby, Swift and Solidity. Python is parsed. In the others pqaudit follows imports, constants, variables and helper functions to the library call, and in Java, Kotlin, Go, JavaScript and TypeScript it does so from file to file. It knows each language's standard crypto library and the common packages, among them OpenSSL, Bouncy Castle, libsodium, wolfSSL, mbedTLS, liboqs, CIRCL, Tink, RustCrypto, ring, rustls, CryptoKit, WebCrypto, noble and the main JWT libraries, plus TLS versions, suites and groups and SSH key exchange names set in code. **It does not find everything:** see [how accurate it is](#how-accurate-is-it) |
| **IaC, Cloud, and Containers** | Terraform (`aws_kms_key`, `aws_acm_certificate`, `aws_lb_listener`, `google_kms_crypto_key`, `azurerm_key_vault_key`), AWS CloudFormation JSON/YAML, Kubernetes `cert-manager` & Envoy, Dockerfiles, archives (`.jar`, `.war`, `.whl`, `.zip`, `.tar`), and **container images** (`docker save` and OCI), put together layer by layer. Keys in AWS KMS, Google Cloud KMS and Azure Key Vault can be listed too (experimental, read-only) |
| **Compiled programs** | The version of OpenSSL, LibreSSL, GnuTLS, Mbed TLS, AWS-LC, OpenSSH, Go, rustls, Java and Bouncy Castle inside a program, a library or an image, and whether that version has hybrid key exchange |
| **Manifests, Lockfiles & SBOMs** | `requirements*.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`, `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`, `go.sum`, `Cargo.toml`, `Cargo.lock`, `pom.xml`, `build.gradle(.kts)`, `*.csproj`, `Gemfile`, `composer.json`, plus CycloneDX / SPDX SBOM enrichment (`pqaudit enrich-sbom`) |
| **Server, DB and VPN Configs** | OpenSSH (`sshd_config`), Nginx (`nginx.conf`), Apache (`mod_ssl`), Caddy (`Caddyfile`), HAProxy (`haproxy.cfg`), PostgreSQL (`postgresql.conf`), OpenSSL (`openssl.cnf`), strongSwan (`swanctl.conf`, `ipsec.conf`), Libreswan |
| **Live Network Probing (Zero Deps)** | Raw TLS 1.3 hybrid ML-KEM ClientHello (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00` + middlebox drop detection, works even on OpenSSL < 3.5; tells a server that supports hybrid but prefers a classical group apart from one that has no hybrid support, and reports an untrusted certificate without hiding the key exchange), mail STARTTLS (`smtp://`, `imap://`, `pop3://`, `smtps://`, `imaps://`, `pop3s://`), databases and directories (`postgres://`, `mysql://`, `ldap://`), HTTP/3 (`h3://`) and DNS over QUIC (`doq://`), live SSHv2 RFC 4253 `KEXINIT` (`--ssh`, no login), parallel multi-endpoint probing, `--require-pq-kex` CI gate, CDN/server fingerprinting |
| **Keys, Certs, and AI / Agentic Systems** | X.509 PEM certificates (ASN.1 DER + expiry + chain), OpenSSH keys, PKCS#8 private keys, AI/Agentic MCP configs (`mcp.json`, `--probe-mcp`), RAG / vector DB endpoints, model weights pipelines, Non-Human Identities (service-account keys & long-lived JWT/A2A tokens), and built-in zero-dependency MCP server (`pqaudit mcp`) |

---

## How accurate is it?

Measured on 47 open-source projects that were not looked at while the rules were written. Every judgement is
published with its file and line. The [accuracy page](https://github.com/techwithshadab/pqaudit/blob/main/docs/guides/accuracy.md)
has the method, the projects and the limits.

<!-- accuracy-table -->
| Language | Findings that are right | Uses that are found |
|---|---|---|
| Python | **100%** (at least 94%) | **59%** (43% to 73%) |
| Java | **100%** (at least 94%) | **92%** (80% to 97%) |
| Kotlin | **100%** | **67%** |
| Go | **100%** (at least 94%) | **84%** (68% to 93%) |
| C and C++ | **100%** (at least 94%) | **33%** (14% to 59%) |
| JavaScript and TypeScript | **100%** (at least 94%) | **92%** (75% to 98%) |
| Rust | **100%** (at least 94%) | **87%** (54% to 98%) |
| C# | **100%** | **76%** (63% to 86%) |
| PHP | **100%** (at least 94%) | **96%** (92% to 98%) |
| Ruby | **95%** (at least 86%) | **90%** (76% to 96%) |
| Swift | **100%** (at least 94%) | **92%** (74% to 98%) |
<!-- /accuracy-table -->

Read it like this: a finding is nearly always right, and some cryptography is missed in every language, most
of all in C, C++ and Python. A clean result means nothing was recognised, not that nothing is there.
These figures are not an independent score. To get one, there is an
[adapter](https://github.com/techwithshadab/pqaudit/blob/main/scripts/groundtruth_adapter.py) for the groundtruth-pqc benchmark.

---

## How Scoring v2 Works

![pqaudit Scoring v2 Model](docs/assets/pqaudit-scoring-v2-model.png)

`pqaudit` produces four orthogonal, deterministic metrics (never an opaque black-box score):
1. **Post-Quantum Readiness Score (`0-100` / `Grade A-F`, or `N/A (Unverified)` when 0 assets are discovered)**: weighted by Mosca's Theorem (`X + Y >= Z`), discovery confidence (`usedforsecurity=False` incurs `0` points), usage role (HNDL confidentiality transit/at-rest vs. long-term signing vs. ephemeral auth), cryptanalytic qubit tier (`T0`-`T4`), and optional CARAF data impact tiers (`pqaudit.toml`).
2. **Crypto-Agility Score (`0-100` / `Grade A-F`, or `N/A`)**: measures how fast and safely algorithms can rotate (hardcoded code crypto, static public-key pins, primitive sprawl, long-lived certs, middlebox drops, and static/long-lived NHI keys).
3. **Audit Coverage (`unverified` / `partial` / `comprehensive`)**: tracks which security planes were verified (code, dependencies, configs/IaC, certs/keys, live transport, AI/agentic).
4. **PQC Maturity Level (`L0`-`L4`)**: executive milestone ladder from `L0 Unassessed` to `L4 Full Post-Quantum Ready`.

Every report includes a point-by-point **Score Waterfall** and a **"What-If" Highest-ROI Quick Wins Simulator**, plus `--org-profile`, opt-in `--target-type` (`app`, `library`, `crypto-library`, `protocol`, `infra`, `ai-agent`, `consensus-bound`), `--min-confidence`, and persona views (`--view developer|executive|auditor|agent`).

### Step 1: Prioritize Each Finding via Mosca's Theorem (X + Y >= Z)

Each discovered asset is weighted by:
- **`X` (`data_lifetime_years`)**: how long the protected data must remain confidential (configurable globally or per-asset in `pqaudit.toml`, default `5` years)
- **`Y` (`migration_years`)**: estimated migration effort (`0.25y` Low, `0.75y` Medium, `1.5y` High)
- **`Z` (`quantum_horizon_years`)**: the planning horizon. The default is the years left until 2035, after which NIST IR 8547 disallows RSA, elliptic curves and Diffie-Hellman. Every report prints the number and where it came from

| Priority | When Assigned |
|---|---|
| **`P0` (Immediate)** | Classically broken algorithms (`MD5`, `SHA-1`, `DES`, `3DES`, `RC4`), expired certificates, or internet-facing Shor-broken confidentiality primitives exceeding Mosca's threshold (**active HNDL risk**) |
| **`P1` (Near-term)** | Internal HNDL-exposed asymmetric assets, internet-facing Shor-broken/unknown assets, or certificates expiring within 30 days |
| **`P2` (Planned)** | Shor-broken internal signatures/keys, superseded drafts of the NIST algorithms (Kyber, Dilithium, SPHINCS+), unknown primitives pending review, or Grover-weakened (`AES-128`, `RIPEMD-160`) assets exceeding Mosca's threshold |
| **`P3` (Monitor)** | Grover-weakened primitives protecting short-lived data, and algorithms a national authority advises against for new systems (Classic McEliece) |
| **`OK` (Acceptable)** | NIST PQC and hybrid standards (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`/`XMSS`, `X25519MLKEM768`), `AES-256`, `ChaCha20-Poly1305`, `SHA-384`/`512`, `Argon2id` |

### Step 2: Score by Distinct Risk Classes

Starting from **100**, `pqaudit` scores by **distinct `(priority, primitive)` risk classes** with per-tier caps so repeated occurrences of one algorithm across a large codebase do not unfairly collapse the score to `0/100`:

| Factor | Deduction / Credit | Cap |
|---|---|---:|
| **`P0` distinct primitives** | `-25` first primitive, `-15` each additional | max `-55` |
| **`P1` distinct primitives** | `-12` first primitive, `-8` each additional | max `-40` |
| **`P2` distinct primitives** | `-5` per distinct primitive | max `-15` |
| **`P3` distinct primitives** | `-2` per distinct primitive | max `-6` |
| **Breadth penalty** | `-1` per 25 extra `P0`/`P1` call sites beyond distinct classes | max `-10` |
| **PQC adoption credit** | **`+8`** when at least one NIST PQC or hybrid primitive is present and `P0 == 0` | max `100` |

**Grade Bands:** **A** (`90-100`) | **B** (`75-89`) | **C** (`60-74`) | **D** (`40-59`) | **F** (`0-39`).  
Full cryptographic assumptions and review notes live in [docs/CRYPTO_METHODOLOGY.md](https://github.com/techwithshadab/pqaudit/blob/main/docs/CRYPTO_METHODOLOGY.md).

---

## AI & Agentic Post-Quantum Threat Auditing

![AI & Agentic Post-Quantum Threat Surface](docs/assets/pqaudit-ai-agentic-pqc.png)

Run `pqaudit audit --path . --target-type ai-agent --probe-mcp --view agent` to audit remote MCP configs (`mcp.json`), RAG/vector DB clients (Pinecone, Qdrant, Weaviate, Milvus, Chroma, pgvector), model weights/training pipelines, and Non-Human Identities (static service accounts & long-lived RS256/ES256 agent JWTs).

---

## Real-World OSS Benchmark (11 Repositories, Scoring v2)

Eleven well-known projects, scanned with pqaudit 1.1.0 at fixed commits (`X = 10y`, `Z = 10y`), in under
ten seconds each. **A score describes what a scan found, not how well a project is run.** A library that implements
RSA for others gets findings for it, and what is missed is not in the score: see
[how accurate it is](#how-accurate-is-it). The [full report](https://github.com/techwithshadab/pqaudit/blob/main/docs/reports/oss-benchmark-2026.md)
explains each change since 1.0.5 and how to repeat it.

| Project | Repository | Readiness (`app`) | Contextual (`--target-type`) | Agility | Maturity | P0 | P1 | P2 | OK | What stands out |
|---|---|---:|---|---:|:---:|---:|---:|---:|---:|---|
| **Auth0** | `auth0/node-jsonwebtoken` | **92/100 (A)** | `library`: **92/A** | 80/B | **L2** | 0 | 0 | 12 | 2 | Signs and checks short-lived tokens with RSA and ECDSA, which gives nothing to record now and read later |
| **Requests** | `psf/requests` | **88/100 (B)** | `library`: **88/B** | 100/A | **L2** | 0 | 1 | 0 | 5 | TLS through `urllib3`; its MD5 and SHA-1 are marked `usedforsecurity=False` and cost nothing |
| **Anthropic (Claude)** | `anthropics/anthropic-sdk-python` | **85/100 (B)** | `ai-agent`: **85/B** | 100/A | **L2** | 0 | 7 | 1 | 7 | TLS through its dependencies; its one SHA-1 names Git blobs and is not a security use |
| **OpenAI** | `openai/openai-python` | **85/100 (B)** | `ai-agent`: **85/B** | 100/A | **L2** | 0 | 7 | 1 | 6 | TLS through its dependencies, plus token signing in `pyjwt` |
| **Microsoft** | `microsoft/semantic-kernel` | **83/100 (B)** | `ai-agent`: **83/B** | 100/A | **L2** | 0 | 7 | 3 | 9 | TLS and token libraries in .NET and Python |
| **Caddy** | `caddyserver/caddy` | **82/100 (B)** | `infra`: **82/B** | 75/B | **L3** | 0 | 8 | 3 | 13 | Offers `X25519MLKEM768` first, and still offers classical groups, RSA and ECDSA suites for older clients |
| **Rustls** | `rustls/rustls` | **70/100 (C)** | `library`: **83/B** | 75/B | **L3** | 0 | 152 | 22 | 129 | A TLS library implements every algorithm it supports: RSA and ECDSA next to ML-KEM and ML-DSA |
| **Cloudflare CIRCL** | `cloudflare/circl` | **62/100 (C)** | `library`: **81/B** | 70/C | **L1** | 0 | 53 | 15 | 58 | A cryptography library: classical curves and pairings next to ML-KEM, ML-DSA, X-Wing and the older Kyber draft |
| **Bitcoin** | `bitcoin/bitcoin` | **60/100 (C)** | `protocol`: **60/C** | 70/C | **L1** | 1 | 255 | 8 | 28 | `secp256k1` and Schnorr signatures; `OP_SHA1` and RIPEMD-160 are part of the consensus rules |
| **Ethereum** | `ethereum/go-ethereum` | **42/100 (D)** | `protocol`: **47/D** | 65/C | **L1** | 0 | 295 | 3 | 67 | `secp256k1`, Schnorr and BLS12-381 signatures |
| **Paramiko** | `paramiko/paramiko` | **14/100 (F)** | `library`: **21/F** | 70/C | **L1** | 12 | 36 | 1 | 38 | Has hybrid ML-KEM key exchange, and keeps SHA-1 and MD5 for old servers. Those hold back the ML-KEM credit |

---

## Documentation

- [PQC Standards and Guidance Log (NIST / NSA CNSA 2.0 / IETF / NCSC / BSI)](https://github.com/techwithshadab/pqaudit/blob/main/docs/PQC_STANDARDS_LOG.md)
- [Product Roadmap](https://github.com/techwithshadab/pqaudit/blob/main/docs/ROADMAP.md)
- [Public Python API and Versioned JSON/CBOM Schemas](https://github.com/techwithshadab/pqaudit/blob/main/docs/API.md)
- [Cryptographic Classification and Mosca HNDL Methodology](https://github.com/techwithshadab/pqaudit/blob/main/docs/CRYPTO_METHODOLOGY.md)
- [Migration Playbooks](https://github.com/techwithshadab/pqaudit/tree/main/docs/playbooks) (`tls-hybrid-pqc.md`, `openssh-hybrid-kex.md`, `data-at-rest-aes256.md`)
- [2026 Open-Source Benchmark Report (11 Flagship and Infrastructure Repositories)](https://github.com/techwithshadab/pqaudit/blob/main/docs/reports/oss-benchmark-2026.md)

---

## Supply Chain

You are being asked to run this against your own infrastructure, so here is what
is actually guaranteed about a release:

- **No third-party runtime dependencies.** Python 3.10+ standard library only, so
  there is no transitive dependency tree to audit. `pyproject.toml` is the proof.
- **PyPI Trusted Publishing.** Releases are published by
  [`.github/workflows/release.yml`](https://github.com/techwithshadab/pqaudit/blob/main/.github/workflows/release.yml) from a tagged
  commit via OIDC. No long-lived PyPI token exists to be stolen.
- **Build provenance attestations** are generated with
  `actions/attest-build-provenance`, so every artifact can be traced back to the
  workflow run and commit that produced it.
- **SHA-256 checksums** (`SHA256SUMS.txt`) and a **self-audit CycloneDX CBOM**
  (`pqaudit-cbom.json`) are attached to every GitHub Release.
- **The container** is built in CI and published to GHCR from the same tagged
  commit.

Verify a download before you install it, with the [GitHub CLI](https://cli.github.com/):

```bash
pip download --no-deps pqaudit
gh attestation verify --owner techwithshadab pqaudit-*.whl
```

## Community, Governance, and Security

- **Contributing & CLA:** See [CONTRIBUTING.md](https://github.com/techwithshadab/pqaudit/blob/main/CONTRIBUTING.md) and [CLA.md](https://github.com/techwithshadab/pqaudit/blob/main/CLA.md) for development setup, PR conventions, and contributor licensing.
- **Code of Conduct:** See [CODE_OF_CONDUCT.md](https://github.com/techwithshadab/pqaudit/blob/main/CODE_OF_CONDUCT.md).
- **Security Policy:** See [SECURITY.md](https://github.com/techwithshadab/pqaudit/blob/main/SECURITY.md) for responsible vulnerability disclosure and our no-private-key-leakage guarantee.
- **Changelog:** See [CHANGELOG.md](https://github.com/techwithshadab/pqaudit/blob/main/CHANGELOG.md).

## License

Apache License 2.0 (**Apache-2.0**). See [LICENSE](https://github.com/techwithshadab/pqaudit/blob/main/LICENSE) and [NOTICE](https://github.com/techwithshadab/pqaudit/blob/main/NOTICE). The `pqaudit` name and marks are reserved under Section 6 of Apache-2.0.

<!-- mcp-name: io.github.techwithshadab/pqaudit -->
