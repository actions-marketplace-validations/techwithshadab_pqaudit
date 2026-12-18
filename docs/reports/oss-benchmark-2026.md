# `pqcheck` 2026 Open-Source Post-Quantum Benchmark Report

> Published by **PostQuantum Commons** using **`pqcheck v1.4.0`**  
> Methodology: `pqcheck audit --no-env --path <repo> --data-lifetime 10 --horizon 10 --format json`  
> Audit date: **December 17, 2026**

---

## Executive Summary

We audited **11 widely used open-source repositories** spanning **Flagship Organisations & Protocols** (Bitcoin, Ethereum, Anthropic/Claude, OpenAI, Microsoft, Cloudflare) and **Core Infrastructure & Developer Packages** (Caddy, Rustls, node-jsonwebtoken, Paramiko, Requests) across **C/C++, Go, Python, Rust, C#/.NET, and Node.js**.

Every repository was scored under the exact same **`pqcheck v1.4.0`** distinct-primitive scoring model (`0-100 / Grade A-F`, with `+8` PQC adoption credit when `P0 == 0`), a **10-year data confidentiality lifetime** ($X = 10$), and a **10-year quantum horizon** ($Z = 10$). All 11 repositories scanned in **0.23-2.18 seconds** with zero external runtime dependencies.

| Rank | Project / Repo | Group | Languages | Commit | Scan Time | Score | P0 | P1 | P2 | OK (PQC) | Key Cryptographic Signal |
|---:|---|---|---|---|---:|---:|---:|---:|---:|---:|---|
| 1 | [**Caddy** (`caddyserver/caddy`)](https://github.com/caddyserver/caddy) | Infrastructure | Go | `23ef0d1` | 0.48 s | **96/100 (A)** | 0 | 1 | 0 | **1** | Ships Cloudflare CIRCL hybrid PQC (`X25519MLKEM768`) |
| 2 | [**Rustls** (`rustls/rustls`)](https://github.com/rustls/rustls) | Infrastructure | Rust | `8f38b3d` | 0.38 s | **96/100 (A)** | 0 | 2 | 0 | **2** | Default `aws-lc-rs` provider supports native `X25519MLKEM768`; optional `ring`/`openssl` crates remain classical |
| 3 | [**Cloudflare** (`cloudflare/circl`)](https://github.com/cloudflare/circl) | Flagship | Go | `db2e483` | 0.42 s | **88/100 (B)** | 0 | 19 | 0 | **4** | Ships **4 Hybrid `X25519MLKEM768` PQC modules** alongside 18 classical `BLS12-381` pairing modules |
| 4 | [**OpenAI** (`openai/openai-python`)](https://github.com/openai/openai-python) | Flagship | Python | `563d025` | 1.59 s | **88/100 (B)** | 0 | 3 | 0 | 0 | Clean SDK; TLS transport via `httpx2`, `aiohttp`, `urllib3` (depends on host OpenSSL 3.5+) |
| 5 | [**Auth0** (`auth0/node-jsonwebtoken`)](https://github.com/auth0/node-jsonwebtoken) | Infrastructure | Node.js | `b924272` | 0.23 s | **88/100 (B)** | 0 | 1 | 0 | 0 | Asymmetric `jws` token signing (`RS*`/`ES*`) requires future ML-DSA migration planning |
| 6 | [**Microsoft** (`microsoft/semantic-kernel`)](https://github.com/microsoft/semantic-kernel) | Flagship | C#/.NET + Python | `bb8903d` | 1.69 s | **80/100 (B)** | 0 | 5 | 0 | 0 | .NET `System.IdentityModel.Tokens.Jwt` + Python `pyjwt`, `httpx`, `aiohttp` |
| 7 | [**Paramiko** (`paramiko/paramiko`)](https://github.com/paramiko/paramiko) | Infrastructure | Python | `e930732` | 0.30 s | **68/100 (C)** | 0 | 9 | 0 | **2** | Adds FIPS 203 `MLKEM768` hybrid SSH KEX (`kex_mlkem.py`) alongside classical RSA/ECDSA/X25519/Ed25519 |
| 8 | [**Anthropic / Claude** (`anthropics/anthropic-sdk-python`)](https://github.com/anthropics/anthropic-sdk-python) | Flagship | Python | `7258b8c` | 1.66 s | **63/100 (C)** | 1\* | 2 | 0 | 0 | Clean SDK + TLS via `httpx2`/`aiohttp`; 1 non-security Git blob SHA-1 helper (`88/100 B` with `# pqcheck: ignore`) |
| 9 | [**Ethereum** (`ethereum/go-ethereum`)](https://github.com/ethereum/go-ethereum) | Flagship | Go | `34a164e` | 1.15 s | **53/100 (D)** | 0 | 199 | 0 | 0 | Core protocol uses Shor-broken `110 secp256k1`, `77 Schnorr`, `5 ECDSA`, `4 BLS12-381`, `golang-jwt` |
| 10 | [**Requests** (`psf/requests`)](https://github.com/psf/requests) | Infrastructure | Python | `76dfda3` | 0.25 s | **48/100 (D)** | 3 | 1 | 0 | 0 | Legacy RFC 2617/7616 HTTP Digest Auth calls `hashlib.md5` and `hashlib.sha1` + `urllib3` TLS transport |
| 11 | [**Bitcoin** (`bitcoin/bitcoin`)](https://github.com/bitcoin/bitcoin) | Flagship | C / C++ | `8889a69` | 2.18 s | **42/100 (D)** | 9 | 194 | 14 | 0 | Core protocol uses Shor-broken `112 secp256k1`, `82 BIP-340 Schnorr` + legacy `14 RIPEMD-160` (`P2`) & `9 SHA-1` (`OP_SHA1`) |

*\*Notes on interpretation: cryptographic toolkits (like `cloudflare/circl`) intentionally implement both PQC and classical primitives; non-security checksums (like Git blob hashing) can be annotated with `# pqcheck: ignore`.*

---

## Part 1: Flagship Organisations & Protocols

### 1. Cloudflare: `cloudflare/circl` (`db2e483`), **88 / 100 (Grade B)**
- **Findings (`4 OK (PQC)`, `19 P1`, `0 P0`)**: Detects **4 `OK` Hybrid `X25519MLKEM768` PQC modules** alongside 18 classical `BLS12-381` pairing implementations (`abe/cpabe/...`) and `golang.org/x/crypto`.
- **Context**: As a multi-algorithm cryptographic library, CIRCL intentionally implements both classical pairing schemes and modern NIST PQC algorithms. Consumers should import CIRCL's `kem/mlkem` and `sign/mldsa` packages rather than classical pairing primitives for long-lived confidentiality.

### 2. OpenAI: `openai/openai-python` (`563d025`), **88 / 100 (Grade B)**
- **Findings (`3 P1 [HNDL]`, `0 P0`)**: `pyproject.toml` pulls in `httpx2`, `aiohttp`, and `urllib3` for HTTPS transport to the OpenAI API.
- **Takeaway**: The SDK itself contains zero weak classical crypto in code. Harvest-Now-Decrypt-Later exposure on prompts and completions in transit depends on whether your runtime ships **OpenSSL 3.5+** (negotiating hybrid `X25519MLKEM768` TLS 1.3 with OpenAI's edge).

### 3. Microsoft: `microsoft/semantic-kernel` (`bb8903d`), **80 / 100 (Grade B)**
- **Findings (`5 P1 [HNDL]`, `0 P0`)**: Cross-ecosystem audit caught both stacks in one pass:
  - **.NET (`C#`)**: `dotnet/src/Plugins/Plugins.MsGraph/Plugins.MsGraph.csproj` (`System.IdentityModel.Tokens.Jwt`, RSA/ECDSA JWT validation/signing).
  - **Python**: `python/pyproject.toml (aiohttp)`, `python/samples/demos/mcp_with_oauth/server/pyproject.toml` (`httpx` + `pyjwt`), and `copilot_studio_agent` (`aiohttp`).
- **Takeaway**: AI agent frameworks integrating OAuth/Graph/MCP inherit both TLS transport exposure (`httpx`/`aiohttp`) and asymmetric JWT signing exposure (`System.IdentityModel.Tokens.Jwt` / `PyJWT`).

### 4. Anthropic (Claude): `anthropics/anthropic-sdk-python` (`7258b8c`), **63 / 100 (Grade C)**
- **Findings (`1 P0`, `2 P1 [HNDL]`)**:
  - `pyproject.toml (httpx2)` & `pyproject.toml (aiohttp)`: HTTPS/TLS API transport (`P1 [HNDL]`).
  - `scripts/utils/check-dist.py:48`: `hashlib.sha1` (`P0`), verified to be a **Git object blob hash helper** (`git_hash`), not authentication or encryption. Suppressing that line with `# pqcheck: ignore` raises the repo to **88 / 100 (Grade B)**.
- **Takeaway**: Like OpenAI's SDK, production API traffic safety depends on running Python with **OpenSSL 3.5+** so `httpx2` negotiates hybrid PQC TLS 1.3.

### 5. Ethereum: `ethereum/go-ethereum` (`34a164e`), **53 / 100 (Grade D)**
- **Findings (`199 P1`, `0 P0`)**:
  - **`110 secp256k1`** & **`77 Schnorr`** call sites (`crypto/crypto.go`, libsecp256k1): transaction & account signing.
  - **`5 ECDSA`** (`accounts/keystore/key.go:155,167`, `crypto/ecies/ecies.go:100`): wallet key generation & devp2p ECIES encryption.
  - **`4 BLS12-381`**: consensus/beacon pairing signatures.
  - **`2 ECDH`** (`golang.org/x/crypto`) & **`1 RSA`** (`github.com/golang-jwt/jwt`, Engine API JWT).
- **Context**: Reflects Ethereum's active protocol-level post-quantum transition challenge (account abstraction and future ML-DSA/SLH-DSA/hash-based signature migration).

### 6. Bitcoin: `bitcoin/bitcoin` (`8889a69`), **42 / 100 (Grade D)**
- **Findings (`9 P0`, `194 P1`, `14 P2`)**:
  - **`112 secp256k1`** ECDSA call sites & **`82 BIP-340 Schnorr`** (Taproot) call sites: all broken by Shor's algorithm whenever public keys are exposed on-chain.
  - **`14 RIPEMD-160`** (`P2`, weakened 160-bit digest used in HASH160) & **`9 SHA-1`** (`P0`, `src/crypto/sha1.cpp`, `OP_SHA1`).
- **Context**: Confirms Bitcoin Core's exact quantum threat surface: public keys exposed via P2PK, Taproot, or reused addresses are vulnerable to Shor's algorithm, driving ongoing BIP proposals for post-quantum output types.

---

## Part 2: Core Infrastructure & Developer Packages

### 7. Caddy: `caddyserver/caddy` (`23ef0d1`), **96 / 100 (Grade A)**
- **OK (Post-Quantum Ready)**: `go.mod (github.com/cloudflare/circl)` (Hybrid `X25519MLKEM768` post-quantum cryptography support).
- **P1 [HNDL]**: `go.mod (golang.org/x/crypto)` (Classical SSH/crypto package; build with Go 1.24+ so TLS 1.3 negotiates `X25519MLKEM768` by default).
- **Takeaway for small orgs**: Caddy is one of the lowest-effort paths to hybrid post-quantum TLS for clinics, NGOs, and small firms. See [docs/playbooks/tls-hybrid-pqc.md](../playbooks/tls-hybrid-pqc.md).

### 8. Rustls: `rustls/rustls` (`8f38b3d`), **96 / 100 (Grade A)**
- **OK (Post-Quantum Ready)**: `Cargo.toml (aws-lc-rs)` and `rustls-bench/Cargo.toml (aws-lc-rs)` (AWS-LC Rust provider with native NIST ML-KEM / hybrid `X25519MLKEM768`).
- **P1 [HNDL]**: `Cargo.toml (openssl)`, `Cargo.toml (ring)` (Optional/secondary classical providers).
- **Takeaway for small orgs**: Rust services using `rustls` with the default `aws-lc-rs` crypto provider already gain hybrid post-quantum key exchange; avoid pinning to legacy `ring`-only TLS configurations for long-lived confidential traffic.

### 9. node-jsonwebtoken: `auth0/node-jsonwebtoken` (`b924272`), **88 / 100 (Grade B)**
- **P1 [HNDL]**: `package.json (jws)` (Asymmetric JWT/JWS signing, `RS256`/`ES256`).
- **Takeaway for small orgs**: Short-lived access tokens signed with `RS256`/`ES256` are not a harvest-now-decrypt-later confidentiality crisis today, but long-lived identity/signing tokens should be tracked for NIST **ML-DSA (FIPS 204)** support as JOSE/JWT standards mature.

### 10. Paramiko: `paramiko/paramiko` (`e930732`), **68 / 100 (Grade C)**
- **OK (Post-Quantum Ready)**: `paramiko/kex_mlkem.py:75,88` (`mlkem.MLKEM768PrivateKey.generate()`, NIST FIPS 203 ML-KEM hybrid `mlkem768x25519-sha256` SSH key exchange when paired with `cryptography >= 48`).
- **P1 [HNDL] & Classical SSH Primitives (`9 P1`)**:
  - `paramiko/kex_curve25519.py:30,45` & `paramiko/kex_mlkem.py:76,84`: `X25519PrivateKey.generate()`
  - `paramiko/rsakey.py:189`: Python RSA key generation
  - `paramiko/ecdsakey.py:270` & `paramiko/kex_ecdh_nist.py:59`: Python elliptic-curve key generation
  - `pyproject.toml (cryptography)` & `pyproject.toml (pynacl)`: core crypto dependencies
- **Takeaway for small orgs**: Modern Paramiko ships `mlkem768x25519-sha256` hybrid KEX (requiring `cryptography >= 48` + OpenSSL 3.5+). For critical backups or patient/client file transfers over SSH, verify your runtime activates hybrid ML-KEM KEX or use **OpenSSH 9.9+**. See [docs/playbooks/openssh-hybrid-kex.md](../playbooks/openssh-hybrid-kex.md).

### 11. Requests: `psf/requests` (`76dfda3`), **48 / 100 (Grade D)**
- **P0 (Classically Broken)**:
  - `src/requests/auth.py:179`: `hashlib.md5` (RFC 2617 HTTP Digest Auth)
  - `src/requests/auth.py:187`, `src/requests/auth.py:237`: `hashlib.sha1` (RFC 7616 HTTP Digest Auth)
- **P1 [HNDL]**: `pyproject.toml (urllib3)` (HTTPS/TLS transport via host OpenSSL).
- **Nuance & Takeaway**: `requests` retains MD5/SHA-1 inside `HTTPDigestAuth` for backwards compatibility with legacy RFC 2617/7616 servers (passing `usedforsecurity=False` for FIPS compatibility). Small organisations using `requests` should avoid `HTTPDigestAuth` with MD5/SHA-1, use HTTPS + Bearer/OAuth/mTLS tokens instead, and run on **Python + OpenSSL 3.5+** for hybrid PQC TLS.

---

## Scanner & Scoring Improvements Driven by These Benchmarks

Testing `pqcheck` across these 11 real-world codebases drove concrete scanner and scoring upgrades folded directly into `pqcheck v1.4.0`:

1. **Distinct-primitive capped Readiness Score (`pqcheck/risk.py`)**: Scores by distinct `(priority, primitive)` risk classes with per-tier caps, a gentle breadth penalty, and a `+8` PQC adoption credit (when `P0 == 0`) so large multi-file codebases do not collapse to `0/100` from repeated occurrences of one algorithm.
2. **Python NIST PQC detection (`pqcheck/codescan.py`)**: Added `MLKEM(?:512|768|1024)PrivateKey.generate()` and `MLDSA(?:44|65|87)PrivateKey.generate()` detection, directly catching Paramiko's `mlkem768x25519-sha256` hybrid KEX implementation.
3. **Test-fixture filtering by default (`--include-tests` opt-in)**: Excluded intentionally expired/weak test certificates and keys in `tests/`, `test/`, `test-ca/`, `caddytest/`, `bogo/`, and `*_test.go` files so production audits stay high-signal.
4. **Go TLS version precision & RSA-PSS OID**: Restricted Go legacy TLS checks to `MinVersion:` / `MaxVersion:` assignments and added RSA-PSS PKCS#8 OID (`1.2.840.113549.1.1.10`) to the pure-stdlib ASN.1 DER parser.
5. **Cargo workspace deduplication & expanded manifests**: Skipped workspace-internal `path =` / `workspace = true` self-references in `Cargo.toml` and added `aws-lc-rs`, `rustls-post-quantum`, `jws`, `jwa`, `httpx2`, `aiohttp`, `urllib3`, and `.csproj` JWT/crypto hints.

---

## Reproducing All 11 Benchmarks

```bash
mkdir -p /tmp/pqcheck-bench-2026
for repo in \
  caddyserver/caddy \
  rustls/rustls \
  cloudflare/circl \
  openai/openai-python \
  auth0/node-jsonwebtoken \
  microsoft/semantic-kernel \
  paramiko/paramiko \
  anthropics/anthropic-sdk-python \
  ethereum/go-ethereum \
  psf/requests \
  bitcoin/bitcoin
do
  dir="/tmp/pqcheck-bench-2026/$(basename "$repo")"
  git clone --depth 1 "https://github.com/$repo.git" "$dir"
  pqcheck audit --no-env --path "$dir" --data-lifetime 10 --horizon 10
done
```
