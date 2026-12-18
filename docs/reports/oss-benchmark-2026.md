# `pqaudit` 2026 Open-Source Post-Quantum Benchmark Report

> Published by **PostQuantum Commons** using **`pqaudit v1.0.0` (Scoring v2)**  
> Methodology: `pqaudit audit --no-env --path <repo> --data-lifetime 10 --horizon 10 --format json` (plus opt-in `--target-type` comparison)  
> Audit date: **December 18, 2026**

---

## Executive Summary

We re-audited all **11 widely used open-source repositories** spanning **Flagship Organisations & Protocols** (Bitcoin, Ethereum, Anthropic/Claude, OpenAI, Microsoft, Cloudflare) and **Core Infrastructure & Developer Packages** (Caddy, Rustls, node-jsonwebtoken, Paramiko, Requests) across **C/C++, Go, Python, Rust, C#/.NET, and Node.js** using **`pqaudit v1.0.0` (Scoring v2)**.

Every repository was evaluated under a **10-year data confidentiality lifetime** (X = 10) and **10-year quantum horizon** (Z = 10) with **four orthogonal metrics**: Post-Quantum Readiness (`0-100 / A-F`), Crypto-Agility (`0-100 / A-F`), PQC Maturity (`L0`-`L4`), and opt-in contextual `--target-type` (`library`, `protocol`, `infra`, `ai-agent`). All 11 repositories scanned in **0.01-3.75 seconds** with zero external dependencies.

| Rank | Project / Repo | Group | Commit | Scan Time | Readiness (`app`) | Contextual (`--target-type`) | Crypto-Agility | Maturity | P0 | P1 | P2 | OK | Key Scoring v2 Signal |
|---:|---|---|---|---:|---:|---|---:|:---:|---:|---:|---:|---:|---|
| 1 | [**Caddy** (`caddyserver/caddy`)](https://github.com/caddyserver/caddy) | Infrastructure | `23ef0d1` | 0.24 s | **96/100 (A)** | `infra`: **96/A** | 100/A | **L3** | 0 | 2 | 0 | **2** | Ships Cloudflare CIRCL hybrid `X25519MLKEM768` with 0 P0s |
| 2 | [**Rustls** (`rustls/rustls`)](https://github.com/rustls/rustls) | Infrastructure | `8745f77` | 0.18 s | **96/100 (A)** | `library`: **96/A** | 100/A | **L3** | 0 | 5 | 0 | **4** | Default `aws-lc-rs` provider ships native `X25519MLKEM768` |
| 3 | [**Cloudflare CIRCL** (`cloudflare/circl`)](https://github.com/cloudflare/circl) | Flagship | `db2e483` | 0.18 s | **93/100 (A)** | `library`: **96/A** | 85/B | **L3** | 0 | 21 | 0 | **4** | 4 hybrid `X25519MLKEM768` modules + library weighting for classical pairing code |
| 4 | [**Requests** (`psf/requests`)](https://github.com/psf/requests) | Infrastructure | `76dfda3` | 0.07 s | **88/100 (B)** | `library`: **88/B** | 100/A | **L2** | 0 | 1 | 0 | **3** | **Up from 48/D:** AST + Scoring v2 grants `0` deduction to 3 `usedforsecurity=False` digest hashes |
| 5 | [**Auth0** (`auth0/node-jsonwebtoken`)](https://github.com/auth0/node-jsonwebtoken) | Infrastructure | `b924272` | 0.01 s | **88/100 (B)** | `library`: **88/B** | 100/A | **L2** | 0 | 1 | 0 | 0 | Asymmetric `jws` token signing (`RS*`/`ES*`) tracked for ML-DSA migration |
| 6 | [**OpenAI** (`openai/openai-python`)](https://github.com/openai/openai-python) | Flagship | `daddffa` | 2.80 s | **85/100 (B)** | `ai-agent`: **85/B** | 100/A | **L2** | 0 | 7 | 1 | 0 | Clean SDK; TLS via `httpx`/`aiohttp`/`urllib3` lockfiles + ephemeral JWT (`P2`) |
| 7 | [**Microsoft** (`microsoft/semantic-kernel`)](https://github.com/microsoft/semantic-kernel) | Flagship | `bb8903d` | 2.41 s | **75/100 (B)** | `ai-agent`: **75/B** | 100/A | **L2** | 0 | 10 | 3 | 0 | .NET `System.IdentityModel.Tokens.Jwt` + Python MCP/OAuth `pyjwt`/`httpx`/`aiohttp` (0 P0s) |
| 8 | [**Bitcoin** (`bitcoin/bitcoin`)](https://github.com/bitcoin/bitcoin) | Flagship | `7cdad3b` | 3.75 s | **62/100 (C)** | `protocol`: **62/C** | 70/C | **L1** | 9 | 194 | 14 | 0 | Confidence-scaled regex findings (`112 secp256k1`, `82 Schnorr`, `14 RIPEMD-160`, `9 OP_SHA1`) |
| 9 | [**Anthropic / Claude** (`anthropics/anthropic-sdk-python`)](https://github.com/anthropics/anthropic-sdk-python) | Flagship | `7258b8c` | 2.53 s | **60/100 (C)** | `ai-agent`: **60/C** | 90/A | **L1** | 1\* | 7 | 1 | 0 | Clean SDK + lockfile TLS deps + 1 Git blob `sha1` helper (`85/B` with `# pqaudit: ignore`) |
| 10 | [**Ethereum** (`ethereum/go-ethereum`)](https://github.com/ethereum/go-ethereum) | Flagship | `07542c4` | 1.21 s | **52/100 (D)** | `protocol`: **52/D** | 70/C | **L1** | 0 | 208 | 0 | 0 | Shor-broken `112 secp256k1`, `77 Schnorr`, `8 BLS12-381`, `5 ECDSA`, `4 ECDH`, `2 RSA` |
| 11 | [**Paramiko** (`paramiko/paramiko`)](https://github.com/paramiko/paramiko) | Infrastructure | `e930732` | 0.19 s | **20/100 (F)** | `library`: **30/F** | 70/C | **L1** | 4 | 9 | 0 | **2** | Python AST caught 4 aliased `SHA-1`/`MD5` calls (`config.py`, `hostkeys.py`, `pkey.py`), locking `+8` ML-KEM credit until resolved or annotated |

*\*Notes: `anthropics/anthropic-sdk-python`'s single `P0` is a non-security Git blob SHA-1 helper (`scripts/utils/check-dist.py:48`); adding `# pqaudit: ignore reason="Git blob checksum"` raises it to `85/100 (Grade B, L2)`. `paramiko` ships FIPS 203 `MLKEM768` hybrid SSH KEX (`kex_mlkem.py`), and resolving or annotating its 4 legacy host-key MD5/SHA-1 fingerprint helpers immediately unlocks the `+8` PQC credit and jumps its score from `20/F` to `68/C` (`app`) or `76/B` (`library`).*

---

## Key Takeaways: What Changed Under Scoring v2

1. **False-positive `P0` elimination via AST confidence (`psf/requests`: `48/D` -> `88/B, L2`):** `requests` explicitly passes `usedforsecurity=False` to MD5/SHA-1 inside legacy RFC 2617/7616 HTTP Digest Auth. Scoring v2 records all 3 calls transparently in the CBOM and Score Waterfall with `0` deduction instead of crying wolf.
2. **Deeper true-positive detection via Python AST (`paramiko/paramiko`):** Regex scanning missed aliased `from hashlib import sha1, md5` calls in `paramiko/config.py:449`, `paramiko/hostkeys.py:294,299`, and `paramiko/pkey.py:414`. Our AST semantic analyzer caught all 4, showing how legacy host-key fingerprints keep Paramiko at Maturity `L1` even though it already implements `MLKEM768`.
3. **Fair contextual scoring for crypto toolkits (`cloudflare/circl`: `88/B` -> `96/A, L3`):** With `--target-type library`, PQC-shipping libraries are no longer unfairly penalized for retaining backwards-compatible classical pairing/curve modules.
4. **Transitive lockfile & ephemeral JWT visibility (`openai-python`, `anthropic-sdk-python`, `semantic-kernel`):** Scanning `uv.lock`/`poetry.lock` uncovers transitive TLS/JWT libraries, while Scoring v2 classifies short-lived JWT signing as `ephemeral_auth` (`P2`) rather than false `P0` HNDL alarms.
5. **Real-world benchmark hardening (`pqaudit/aiscan.py`):** Running our new AI/Agentic scanner on `microsoft/semantic-kernel` and `ethereum/go-ethereum` caught and eliminated docstring URL and minified-bundle XML namespace (`www.w3.org`) false positives immediately.

---

## Reproducing All 11 Benchmarks

```bash
mkdir -p /tmp/pqaudit-bench-v1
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
  dir="/tmp/pqaudit-bench-v1/$(basename "$repo")"
  git clone --depth 1 "https://github.com/$repo.git" "$dir"
  pqaudit audit --no-env --path "$dir" --data-lifetime 10 --horizon 10
done
```
