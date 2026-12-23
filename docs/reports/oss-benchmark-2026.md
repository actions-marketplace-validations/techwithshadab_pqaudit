# Open-Source Post-Quantum Benchmark 2026

> By **Shadab Hussain**, with **pqaudit 1.1.0** (Scoring v2) on **23 December 2026**.
> Command: `pqaudit audit --no-env --path <repo> --data-lifetime 10 --horizon 10 --format json`, and once more with `--target-type`.
> First published on 18 December with 1.0.0. The projects are pinned to the same commits since then, so every
> change below comes from pqaudit and none from the projects.

**Read this first.** A score describes what a scan found, not how well a project is run. A library that
implements RSA for other people to use gets findings for it. A blockchain cannot change its signatures without
all its users. And a scan misses things: [the accuracy page](../guides/accuracy.md) says how much, per language.
Take the counts as a minimum.

## Results

| # | Project | Group | Commit | Readiness (`app`) | With `--target-type` | Agility | Maturity | P0 | P1 | P2 | OK | Since 1.0.5 |
|---:|---|---|---|---:|---|---:|:---:|---:|---:|---:|---:|---|
| 1 | [**Auth0** (`auth0/node-jsonwebtoken`)](https://github.com/auth0/node-jsonwebtoken) | Infrastructure | `b924272` | **92/100 (A)** | `library`: **92/A** | 80/B | **L2** | 0 | 0 | 12 | 2 | 88/B -> 92/A |
| 2 | [**Requests** (`psf/requests`)](https://github.com/psf/requests) | Infrastructure | `76dfda3` | **88/100 (B)** | `library`: **88/B** | 100/A | **L2** | 0 | 1 | 0 | 5 | unchanged |
| 3 | [**Anthropic (Claude)** (`anthropics/anthropic-sdk-python`)](https://github.com/anthropics/anthropic-sdk-python) | Flagship | `7258b8c` | **85/100 (B)** | `ai-agent`: **85/B** | 100/A | **L2** | 0 | 7 | 1 | 7 | unchanged |
| 4 | [**OpenAI** (`openai/openai-python`)](https://github.com/openai/openai-python) | Flagship | `daddffa` | **85/100 (B)** | `ai-agent`: **85/B** | 100/A | **L2** | 0 | 7 | 1 | 6 | unchanged |
| 5 | [**Microsoft** (`microsoft/semantic-kernel`)](https://github.com/microsoft/semantic-kernel) | Flagship | `bb8903d` | **83/100 (B)** | `ai-agent`: **83/B** | 100/A | **L2** | 0 | 7 | 3 | 9 | 77/B -> 83/B |
| 6 | [**Caddy** (`caddyserver/caddy`)](https://github.com/caddyserver/caddy) | Infrastructure | `23ef0d1` | **82/100 (B)** | `infra`: **82/B** | 75/B | **L3** | 0 | 9 | 3 | 14 | 96/A -> 82/B |
| 7 | [**Rustls** (`rustls/rustls`)](https://github.com/rustls/rustls) | Infrastructure | `8745f77` | **70/100 (C)** | `library`: **83/B** | 75/B | **L3** | 0 | 152 | 22 | 129 | 96/A -> 70/C |
| 8 | [**Cloudflare CIRCL** (`cloudflare/circl`)](https://github.com/cloudflare/circl) | Flagship | `db2e483` | **62/100 (C)** | `library`: **81/B** | 70/C | **L1** | 0 | 53 | 15 | 58 | 93/A -> 62/C |
| 9 | [**Bitcoin** (`bitcoin/bitcoin`)](https://github.com/bitcoin/bitcoin) | Flagship | `7cdad3b` | **60/100 (C)** | `protocol`: **60/C** | 70/C | **L1** | 1 | 255 | 8 | 28 | 63/C -> 60/C |
| 10 | [**Ethereum** (`ethereum/go-ethereum`)](https://github.com/ethereum/go-ethereum) | Flagship | `07542c4` | **42/100 (D)** | `protocol`: **47/D** | 65/C | **L1** | 0 | 295 | 3 | 67 | 53/D -> 42/D |
| 11 | [**Paramiko** (`paramiko/paramiko`)](https://github.com/paramiko/paramiko) | Infrastructure | `e930732` | **14/100 (F)** | `library`: **21/F** | 70/C | **L1** | 12 | 36 | 1 | 38 | 20/F -> 14/F |

Each project took between half a second and about seven seconds on a two-core cloud machine.

## Why scores changed since 1.0.5

No project changed. pqaudit reads much more of them.

Version 1.0.5 parsed Python and matched a short list of calls in every other language. Its high scores for
Caddy, Rustls and CIRCL came with a warning that little might have been recognised, and that was the case.

- **Rustls, 96 to 70.** 1.0.5 found 9 assets and 1.1.0 finds 303. A TLS library implements RSA, ECDSA and
  X25519 next to ML-KEM and ML-DSA, and both halves now show. Under `--target-type library`, which weighs that, it
  gets 83.
- **CIRCL, 93 to 62.** 126 assets instead of 25: classical curves and pairings, the Kyber draft it keeps for old
  clients, and also ML-KEM, ML-DSA, X-Wing and FrodoKEM.
- **Caddy, 96 to 82.** Its list of default cipher suites and groups is read now. The hybrid group comes first in it.
- **Paramiko, 20 to 14.** SHA-1 and MD5 that are passed around as values, such as `hashlib.sha1` in a table, count now.
- **Bitcoin and Ethereum** lost 3 and 11 points to signature code in C++ and Go that was not recognised before.
  Bitcoin's P0 findings went from 9 to 1: the definition of its own SHA-1 class is no longer counted, only its use for `OP_SHA1`.
- **Auth0 and Semantic Kernel** gained 4 and 6. Both use RSA and ECDSA to sign short-lived tokens. 1.0.5 rated that like
  RSA that encrypts stored data, which somebody could record now and read later. A signature gives nothing to read.
- **SHA-256 no longer costs anything.** NIST plans no transition for it, so it moved to OK everywhere.

## Repeat it

```bash
git clone --filter=blob:none https://github.com/caddyserver/caddy.git
git -C caddy checkout 23ef0d1
pqaudit audit --no-env --path caddy --data-lifetime 10 --horizon 10
```

The commits for the other ten are in the table.
