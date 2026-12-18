# `pqcheck` Flagship Open-Source Benchmark Report (2026)

> Published by **PostQuantum Commons** using **`pqcheck v1.4.0`**  
> Methodology: `pqcheck audit --no-env --path <repo> --data-lifetime 10 --horizon 10 --format json`  
> Audit date: **December 17, 2026**

---

## Executive Summary

We audited six of the world's most recognizable open-source repositories — spanning **Bitcoin, Ethereum, Anthropic (Claude), OpenAI, Microsoft, and Cloudflare** across **C/C++, Go, Python, and C#/.NET** — under a standard **10-year data confidentiality lifetime** ($X = 10$) and **10-year quantum horizon** ($Z = 10$).

All six repositories (including multi-million-line codebases like Bitcoin Core and Go-Ethereum) scanned in **0.4–2.2 seconds** with zero external runtime dependencies.

| Project | Repository | Languages | Commit | Scan Time | Score | P0 | P1 | P2 | OK (PQC) | Primary Cryptographic Surface Detected |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---|
| **Cloudflare** | [`cloudflare/circl`](https://github.com/cloudflare/circl) | Go | `db2e483` | 0.42 s | **88/100 (B)** | 0 | 19 | 0 | **4** | Ships **4 Hybrid `X25519MLKEM768` PQC modules** alongside 18 classical `BLS12-381` pairing modules |
| **OpenAI** | [`openai/openai-python`](https://github.com/openai/openai-python) | Python | `563d025` | 1.59 s | **88/100 (B)** | 0 | 3 | 0 | 0 | Clean SDK; TLS transport via `httpx2`, `aiohttp`, `urllib3` (depends on host OpenSSL 3.5+) |
| **Microsoft** | [`microsoft/semantic-kernel`](https://github.com/microsoft/semantic-kernel) | C#/.NET + Python | `bb8903d` | 1.69 s | **80/100 (B)** | 0 | 5 | 0 | 0 | .NET `System.IdentityModel.Tokens.Jwt` + Python `pyjwt`, `httpx`, `aiohttp` |
| **Anthropic (Claude)** | [`anthropics/anthropic-sdk-python`](https://github.com/anthropics/anthropic-sdk-python) | Python | `7258b8c` | 1.66 s | **63/100 (C)** | 1\* | 2 | 0 | 0 | Clean SDK + TLS via `httpx2`/`aiohttp`; 1 non-security Git blob SHA-1 helper (`88/100 B` with `# pqcheck: ignore`) |
| **Ethereum** | [`ethereum/go-ethereum`](https://github.com/ethereum/go-ethereum) | Go | `34a164e` | 1.15 s | **53/100 (D)** | 0 | 199 | 0 | 0 | Core protocol uses Shor-broken `110 secp256k1`, `77 Schnorr`, `5 ECDSA`, `4 BLS12-381`, `golang-jwt` |
| **Bitcoin** | [`bitcoin/bitcoin`](https://github.com/bitcoin/bitcoin) | C / C++ | `8889a69` | 2.18 s | **42/100 (D)** | 9 | 194 | 14 | 0 | Core protocol uses Shor-broken `112 secp256k1`, `82 BIP-340 Schnorr` + legacy `14 RIPEMD-160` (`P2`) & `9 SHA-1` (`OP_SHA1`) |

*\*Notes on interpretation below — cryptographic toolkits (like `cloudflare/circl`) intentionally implement both PQC and classical primitives; non-security checksums (like Git blob hashing) can be annotated with `# pqcheck: ignore`.*

---

## Detailed Analysis by Project

### 1. OpenAI — `openai/openai-python` (`563d025`) — **88 / 100 (Grade B)**
- **Findings (`3 P1 [HNDL]`, `0 P0`)**: `pyproject.toml` pulls in `httpx2`, `aiohttp`, and `urllib3` for HTTPS transport to the OpenAI API.
- **What this means for organisations using OpenAI**: The SDK itself contains zero weak classical crypto in code. Your Harvest-Now-Decrypt-Later exposure on prompts/completions in transit depends entirely on whether your runtime's **OpenSSL is ≥ 3.5** (negotiating hybrid `X25519MLKEM768` TLS 1.3 with OpenAI's edge).

### 2. Anthropic (Claude) — `anthropics/anthropic-sdk-python` (`7258b8c`) — **63 / 100 (Grade C)**
- **Findings (`1 P0`, `2 P1 [HNDL]`)**:
  - `pyproject.toml (httpx2)` & `pyproject.toml (aiohttp)` — HTTPS/TLS API transport (`P1 [HNDL]`).
  - `scripts/utils/check-dist.py:48` — `hashlib.sha1` (`P0`): inspected and verified to be a **Git object blob hash helper** (`git_hash`), not authentication/encryption. Suppressing that line with `# pqcheck: ignore` raises the repo to **88 / 100 (Grade B)**!
- **What this means for organisations using Claude**: Like OpenAI's SDK, production API traffic safety depends on running Python with **OpenSSL 3.5+** so `httpx2` negotiates hybrid PQC TLS 1.3.

### 3. Microsoft — `microsoft/semantic-kernel` (`bb8903d`) — **80 / 100 (Grade B)**
- **Findings (`5 P1 [HNDL]`, `0 P0`)**: Cross-ecosystem audit caught both stacks in one pass:
  - **.NET (`C#`)**: `dotnet/src/Plugins/Plugins.MsGraph/Plugins.MsGraph.csproj` (`System.IdentityModel.Tokens.Jwt` — RSA/ECDSA JWT validation/signing).
  - **Python**: `python/pyproject.toml (aiohttp)`, `python/samples/demos/mcp_with_oauth/server/pyproject.toml` (`httpx` + `pyjwt`), and `copilot_studio_agent` (`aiohttp`).
- **What this means for enterprises & small teams**: AI agent frameworks integrating OAuth/Graph/MCP inherit both TLS transport exposure (`httpx`/`aiohttp`) and asymmetric JWT signing exposure (`System.IdentityModel.Tokens.Jwt` / `PyJWT`).

### 4. Cloudflare — `cloudflare/circl` (`db2e483`) — **88 / 100 (Grade B)**
- **Findings**: Accurately detects **4 `OK` Hybrid `X25519MLKEM768` PQC modules** alongside 18 classical `BLS12-381` pairing implementations (`abe/cpabe/...`) and `golang.org/x/crypto`.
- **Context**: As a multi-algorithm cryptographic library, CIRCL intentionally implements both classical pairing schemes and modern NIST PQC algorithms. Consumers should import CIRCL's `kem/mlkem` and `sign/mldsa` packages rather than classical pairing primitives for long-lived confidentiality.

### 5. Ethereum — `ethereum/go-ethereum` (`34a164e`) — **53 / 100 (Grade D)**
- **Findings (`199 P1`, `0 P0`)**:
  - **`110 secp256k1`** & **`77 Schnorr`** call sites (`crypto/crypto.go`, libsecp256k1) — transaction & account signing.
  - **`5 ECDSA`** (`accounts/keystore/key.go:155,167`, `crypto/ecies/ecies.go:100`) — wallet key generation & devp2p ECIES encryption.
  - **`4 BLS12-381`** — consensus/beacon pairing signatures.
  - **`2 ECDH`** (`golang.org/x/crypto`) & **`1 RSA`** (`github.com/golang-jwt/jwt` — Engine API JWT).
- **Context**: Highlights Ethereum's real, active protocol-level post-quantum transition challenge (account abstraction + future ML-DSA/SLH-DSA/hash-based signature migration).

### 6. Bitcoin — `bitcoin/bitcoin` (`8889a69`) — **42 / 100 (Grade D)**
- **Findings (`9 P0`, `194 P1`, `14 P2`)**:
  - **`112 secp256k1`** ECDSA call sites & **`82 BIP-340 Schnorr`** (Taproot) call sites — all broken by Shor's algorithm whenever public keys are exposed on-chain.
  - **`14 RIPEMD-160`** (`P2`, weakened 160-bit digest used in HASH160) & **`9 SHA-1`** (`P0`, `src/crypto/sha1.cpp`, `OP_SHA1`).
- **Context**: Confirms Bitcoin Core's exact quantum threat surface — public keys exposed via P2PK, Taproot, or reused addresses are vulnerable to Shor's algorithm, driving ongoing BIP proposals for post-quantum output types.

---

## Reproducing This Benchmark

```bash
mkdir -p /tmp/pqcheck-flagship-bench
for repo in \
  bitcoin/bitcoin \
  ethereum/go-ethereum \
  anthropics/anthropic-sdk-python \
  openai/openai-python \
  microsoft/semantic-kernel \
  cloudflare/circl
do
  dir="/tmp/pqcheck-flagship-bench/$(basename "$repo")"
  git clone --depth 1 "https://github.com/$repo.git" "$dir"
  pqcheck audit --no-env --path "$dir" --data-lifetime 10 --horizon 10
done
```
