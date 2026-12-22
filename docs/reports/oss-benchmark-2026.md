# `pqaudit` 2026 Open-Source Post-Quantum Benchmark Report

> Published by **Shadab Hussain** using **`pqaudit v1.0.5` (Scoring v2)**  
> Methodology: `pqaudit audit --no-env --path <repo> --data-lifetime 10 --horizon 10 --format json` (plus opt-in `--target-type` comparison)  
> Original audit: **December 18, 2026** on `v1.0.0`. Re-audited **December 21, 2026** on `v1.0.5`, at the **same pinned commits**, so every delta below is attributable to pqaudit and not to upstream change.  
> Scan times are given for scale only. They vary with the machine, and the v1.0.0 run did not
> record its environment, so the two sets of timings are not comparable and no claim is made
> here about pqaudit becoming faster or slower. Scores are environment-independent and were
> cross-checked on a second machine, where they matched exactly.

> **These scores are provisional.** pqaudit parses Python properly. In other languages it matches a
> short list of well-known calls and misses much of the cryptography written any other way, so a high
> score for a Go, Rust, C or C++ project can mean that little was recognised. Read the finding counts
> as a minimum. The benchmark will be rerun after the next detection release.

---

## Executive Summary

We audited **11 widely used open-source repositories** spanning **Flagship Organisations & Protocols** (Bitcoin, Ethereum, Anthropic/Claude, OpenAI, Microsoft, Cloudflare) and **Core Infrastructure & Developer Packages** (Caddy, Rustls, node-jsonwebtoken, Paramiko, Requests) across **C/C++, Go, Python, Rust, C#/.NET, and Node.js**.

Every repository was evaluated under a **10-year data confidentiality lifetime** (X = 10) and **10-year quantum horizon** (Z = 10) with **four orthogonal metrics**: Post-Quantum Readiness (`0-100 / A-F`), Crypto-Agility (`0-100 / A-F`), PQC Maturity (`L0`-`L4`), and opt-in contextual `--target-type` (`library`, `protocol`, `infra`, `ai-agent`). All 11 scanned in **0.09-14.83 seconds** with zero external dependencies.

| Rank | Project / Repo | Group | Commit | Scan Time | Readiness (`app`) | Contextual (`--target-type`) | Crypto-Agility | Maturity | P0 | P1 | P2 | OK | Change since `v1.0.0` |
|---:|---|---|---|---:|---:|---|---:|:---:|---:|---:|---:|---:|---|
| 1 | [**Caddy** (`caddyserver/caddy`)](https://github.com/caddyserver/caddy) | Infrastructure | `23ef0d1` | 0.96 s | **96/100 (A)** | `infra`: **96/A** | 100/A | **L3** | 0 | 2 | 0 | **2** | unchanged |
| 2 | [**Rustls** (`rustls/rustls`)](https://github.com/rustls/rustls) | Infrastructure | `8745f77` | 0.96 s | **96/100 (A)** | `library`: **96/A** | 100/A | **L3** | 0 | 5 | 0 | **4** | unchanged |
| 3 | [**Cloudflare CIRCL** (`cloudflare/circl`)](https://github.com/cloudflare/circl) | Flagship | `db2e483` | 1.00 s | **93/100 (A)** | `library`: **96/A** | 85/B | **L3** | 0 | 21 | 0 | **4** | unchanged |
| 4 | [**Auth0** (`auth0/node-jsonwebtoken`)](https://github.com/auth0/node-jsonwebtoken) | Infrastructure | `b924272` | 0.09 s | **88/100 (B)** | `library`: **88/B** | 100/A | **L2** | 0 | 1 | 0 | 0 | unchanged |
| 5 | [**Requests** (`psf/requests`)](https://github.com/psf/requests) | Infrastructure | `76dfda3` | 0.15 s | **88/100 (B)** | `library`: **88/B** | 100/A | **L2** | 0 | 1 | 0 | **3** | unchanged |
| 6 | [**Anthropic / Claude** (`anthropics/anthropic-sdk-python`)](https://github.com/anthropics/anthropic-sdk-python) | Flagship | `7258b8c` | 2.52 s | **85/100 (B)** | `ai-agent`: **85/B** | 100/A | **L2** | **0** | 7 | 1 | **1** | **60/C -> 85/B**, P0 1 -> 0, L1 -> L2 |
| 7 | [**OpenAI** (`openai/openai-python`)](https://github.com/openai/openai-python) | Flagship | `daddffa` | 3.25 s | **85/100 (B)** | `ai-agent`: **85/B** | 100/A | **L2** | 0 | 7 | 1 | 0 | unchanged |
| 8 | [**Microsoft** (`microsoft/semantic-kernel`)](https://github.com/microsoft/semantic-kernel) | Flagship | `bb8903d` | 4.95 s | **77/100 (B)** | `ai-agent`: **77/B** | 100/A | **L2** | 0 | 8 | 2 | **3** | 75/B -> 77/B, P1 10 -> 8 |
| 9 | [**Bitcoin** (`bitcoin/bitcoin`)](https://github.com/bitcoin/bitcoin) | Flagship | `7cdad3b` | 14.83 s | **63/100 (C)** | `protocol`: **63/C** | 70/C | **L1** | 9 | 185 | 14 | **9** | 62/C -> 63/C, P1 194 -> 185 |
| 10 | [**Ethereum** (`ethereum/go-ethereum`)](https://github.com/ethereum/go-ethereum) | Flagship | `07542c4` | 5.06 s | **53/100 (D)** | `protocol`: **53/D** | 70/C | **L1** | 0 | 204 | 0 | **4** | 52/D -> 53/D, P1 208 -> 204 |
| 11 | [**Paramiko** (`paramiko/paramiko`)](https://github.com/paramiko/paramiko) | Infrastructure | `e930732` | 0.30 s | **20/100 (F)** | `library`: **30/F** | 70/C | **L1** | 4 | 9 | 0 | **2** | unchanged |

*Notes: `paramiko` ships FIPS 203 `MLKEM768` hybrid SSH KEX (`kex_mlkem.py`); resolving or annotating its 4 legacy host-key MD5/SHA-1 fingerprint helpers unlocks the `+8` PQC credit and moves it from `20/F` to `68/C` (`app`) or `76/B` (`library`).*

---

## What Changed Between `v1.0.0` and `v1.0.5`

Same commits, same flags, five releases of scanner work in between.

1. **A documented manual workaround became automatic (`anthropic-sdk-python`: `60/C, L1` -> `85/B, L2`).** The `v1.0.0` report carried a footnote: the SDK's only `P0` was a non-security Git blob SHA-1 helper in `scripts/utils/check-dist.py:48`, and adding `# pqaudit: ignore reason="Git blob checksum"` by hand would raise it to `85/B`. `v1.0.5` recognises the `b"blob %d\0"` Git object-ID prefix on its own, records the call under **Acceptable / Post-Quantum Ready** with a `0` score deduction, and reaches `85/B` with no annotation. Crypto-agility also rises `90/A -> 100/A`.
2. **Fewer false positives on large codebases.** Token-aware source masking (added in `1.0.4`) stops algorithm names inside comments and string literals from registering as findings: Bitcoin `P1 194 -> 185`, go-ethereum `P1 208 -> 204`, semantic-kernel `P1 10 -> 8` and `P2 3 -> 2`.
3. **Verified-clean assets are now counted rather than dropped.** `OK` counts move from `0` to `9` (Bitcoin), `4` (go-ethereum) and `3` (semantic-kernel). Coverage is computed from what was actually inspected, so a repository gets credit for cryptography that is already sound instead of only being penalised for what is not.
4. **Scores barely moved, and that is the point.** Eight of eleven are unchanged to the point. The three that moved did so because specific false positives were removed, not because the scoring model was retuned. A benchmark that shifted everything would mean the model was unstable.
5. **Scan times are for scale, not comparison.** The `v1.0.0` report quoted `0.01-3.75 s` without recording the environment it ran in, so the two sets of numbers cannot be subtracted and no claim is made here about pqaudit getting faster or slower between releases. What the table does support is the absolute statement: a full audit of repositories the size of Bitcoin or go-ethereum finishes in seconds.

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
  # --depth 1 gets current HEAD; to reproduce the table exactly, clone with
  # --filter=blob:none and check out the commit listed for that repository.
  git clone --depth 1 "https://github.com/$repo.git" "$dir"
  pqaudit audit --no-env --path "$dir" --data-lifetime 10 --horizon 10
done
```
