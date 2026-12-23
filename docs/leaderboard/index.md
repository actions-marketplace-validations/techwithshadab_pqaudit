# Post-Quantum Readiness Leaderboard (Live 2026)

> Measured with **`pqaudit v1.0.5`** (pure Python 3.10+ stdlib, Scoring v2). Every host and project is checked on a schedule; this page was last updated on **`2026-12-22 13:32 UTC`**, and is only republished when a verdict or a score changes. Machine-readable snapshot: [data.json](data.json).

## Snapshot Summary

| Surface Tracked | PQC Adoption / Coverage | Reproduction Command |
|---|---|---|
| **Public HTTPS / TLS 1.3 ML-KEM** | **34 / 36 (94%)** probed domains negotiate hybrid ML-KEM | `uvx pqaudit scan --host cloudflare.com` |
| **Developer Git SSHv2 KEX** | **4 / 5** SSH hosts advertise hybrid PQC KEX, 4 of them ML-KEM | `uvx pqaudit scan --ssh github.com:22` |
| **Top Open-Source Repositories** | **20** flagship repos audited (`X=10y, Z=10y`, Scoring v2) | `uvx pqaudit audit --no-env --path .` |

!!! tip "Test Your Own Domain or Repository in 1 Second"
    ```bash
    uvx pqaudit scan --host yourdomain.com --ssh github.com:22
    uvx pqaudit audit --no-env --path . --data-lifetime 10 --horizon 10
    ```

---

## 1. Live Public TLS 1.3 Hybrid ML-KEM Adoption

Probed live using `pqaudit`'s pure-stdlib FIPS 203 `X25519MLKEM768` ClientHello (works independently of local OpenSSL version). *Negotiated Group* is what a client that offers both hybrid and classical groups ends up with. *Supports hybrid, prefers classical* means the server accepted a hybrid group when it was offered nothing else, so today's visitors still get a classical one. *Classical negotiated* means only that a classical group was picked; whether the server also supports a hybrid one has not been measured yet.

| Organization | Domain | Sector | Status | Negotiated Group | TLS | Leaf Key |
|---|---|---|---|---|---|---|
| **Anthropic** | `anthropic.com` | AI & Developer | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **crates.io** | `crates.io` | AI & Developer | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **GitLab** | `gitlab.com` | AI & Developer | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **Hugging Face** | `huggingface.co` | AI & Developer | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **npm** | `npmjs.com` | AI & Developer | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **OpenAI** | `openai.com` | AI & Developer | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **PyPI** | `pypi.org` | AI & Developer | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **Akamai** | `akamai.com` | Cloud & CDN | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **AWS** | `aws.amazon.com` | Cloud & CDN | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **Cloudflare** | `cloudflare.com` | Cloud & CDN | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Fastly** | `fastly.com` | Cloud & CDN | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **Google** | `google.com` | Cloud & CDN | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Microsoft Azure** | `azure.microsoft.com` | Cloud & CDN | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **Netlify** | `netlify.com` | Cloud & CDN | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Vercel** | `vercel.com` | Cloud & CDN | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **Apple** | `apple.com` | Enterprise & SaaS | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Linear** | `linear.app` | Enterprise & SaaS | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Meta** | `meta.com` | Enterprise & SaaS | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **Notion** | `notion.so` | Enterprise & SaaS | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Salesforce** | `salesforce.com` | Enterprise & SaaS | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Shopify** | `shopify.com` | Enterprise & SaaS | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Slack** | `slack.com` | Enterprise & SaaS | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **Coinbase** | `coinbase.com` | Finance & Payments | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **JPMorgan Chase** | `chase.com` | Finance & Payments | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **PayPal** | `paypal.com` | Finance & Payments | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **Stripe** | `stripe.com` | Finance & Payments | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Visa** | `visa.com` | Finance & Payments | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Wise** | `wise.com` | Finance & Payments | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **CISA** | `cisa.gov` | Standards & Security | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **IETF** | `ietf.org` | Standards & Security | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Let's Encrypt** | `letsencrypt.org` | Standards & Security | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Mozilla** | `mozilla.org` | Standards & Security | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `rsa-2048` |
| **NIST** | `nist.gov` | Standards & Security | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **Signal** | `signal.org` | Standards & Security | **Hybrid PQC Ready** | `X25519MLKEM768` | TLSv1.3 | `ecdsa` |
| **GitHub** | `github.com` | AI & Developer | Classical negotiated | `X25519` | TLSv1.3 | `ecdsa` |
| **Netflix** | `netflix.com` | Enterprise & SaaS | Classical negotiated | `X25519` | TLSv1.3 | `ecdsa` |

---

## 2. Live Developer Git SSHv2 Hybrid PQC KEX

Inspected passively via RFC 4253 `SSH_MSG_KEXINIT` (zero login or auth attempts).

`sntrup761` is genuinely post-quantum but is not a NIST standard, so it does not satisfy CNSA 2.0 or NIST IR 8547. Only FIPS 203 ML-KEM does.

| Platform | Endpoint | Status | Standard | Advertised PQC KEX Algorithms | Server Software |
|---|---|---|---|---|---|
| **Bitbucket SSH** | `bitbucket.org:22` | **ML-KEM Ready** | FIPS 203 | `mlkem768x25519-sha256` | `conker` |
| **Codeberg SSH** | `codeberg.org:22` | **ML-KEM Ready** | FIPS 203 | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` | `OpenSSH_10.6p2` |
| **GitHub SSH** | `github.com:22` | **ML-KEM Ready** | FIPS 203 | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` | - |
| **GitLab SSH** | `gitlab.com:22` | **ML-KEM Ready** | FIPS 203 | `mlkem768x25519-sha256` | `GitLab-SSHD` |
| **Azure DevOps SSH** | `ssh.dev.azure.com:22` | Classical Only | - | None advertised | `SSHBlackbox.10` |

---

## 3. Open-Source Flagship & Infrastructure Leaderboard (Scoring v2)

Audited with `X = 10y` data lifetime and `Z = 10y` quantum horizon. Projects are grouped by what they are and graded against the rubric for that class, because the same finding means different things in a protocol implementation, a cryptographic library and a consensus-bound chain. Ranking is within a class, never across classes.

!!! warning "These scores are provisional"
    pqaudit parses Python properly. In the other ten languages it matches a short list of well-known calls and libraries, and misses much of the cryptography written any other way. A high score for a project in Go, Rust, C or Java can therefore mean that little was recognised, not that little is there. Read the finding counts as a minimum, and do not quote a score as a statement about the project. Measured accuracy per language will be published here with the next detection release.


### 3.1 Protocol Implementations & Infrastructure

Graded on what they negotiate on the wire. Hybrid ML-KEM support is the question.

| # | Project | Repository | Language | Readiness | Agility | Maturity | P0 | P1 | P2 | OK |
|---:|---|---|---|---:|---:|:---:|---:|---:|---:|---:|
| 1 | **Caddy** | [`caddyserver/caddy`](https://github.com/caddyserver/caddy) | Go | **96/100 (A)** | **100/100 (A)** | **L3** | 0 | 2 | 0 | 2 |
| 2 | **Nginx** | [`nginx/nginx`](https://github.com/nginx/nginx) | C | **78/100 (B)** | **80/100 (B)** | **L1** | 7 | 2 | 0 | 0 |
| 3 | **Traefik** | [`traefik/traefik`](https://github.com/traefik/traefik) | Go | **60/100 (C)** | **80/100 (B)** | **L1** | 2 | 9 | 0 | 0 |

### 3.2 Applications & SDKs

Graded on call-site hygiene and crypto-agility: what the project relies on.

| # | Project | Repository | Language | Readiness | Agility | Maturity | P0 | P1 | P2 | OK |
|---:|---|---|---|---:|---:|:---:|---:|---:|---:|---:|
| 1 | **MCP Python SDK** | [`modelcontextprotocol/python-sdk`](https://github.com/modelcontextprotocol/python-sdk) | Python | **90/100 (A)** | **100/100 (A)** | **L2** | 0 | 4 | 1 | 0 |
| 2 | **MCP TypeScript SDK** | [`modelcontextprotocol/typescript-sdk`](https://github.com/modelcontextprotocol/typescript-sdk) | TypeScript | **88/100 (B)** | **100/100 (A)** | **L2** | 0 | 2 | 2 | 0 |
| 3 | **Anthropic Python SDK** | [`anthropics/anthropic-sdk-python`](https://github.com/anthropics/anthropic-sdk-python) | Python | **85/100 (B)** | **100/100 (A)** | **L2** | 0 | 7 | 1 | 1 |
| 4 | **OpenAI Python SDK** | [`openai/openai-python`](https://github.com/openai/openai-python) | Python | **85/100 (B)** | **100/100 (A)** | **L2** | 0 | 7 | 1 | 0 |
| 5 | **FastAPI** | [`fastapi/fastapi`](https://github.com/fastapi/fastapi) | Python | **80/100 (B)** | **100/100 (A)** | **L2** | 0 | 7 | 1 | 0 |
| 6 | **Microsoft Semantic Kernel** | [`microsoft/semantic-kernel`](https://github.com/microsoft/semantic-kernel) | C# / Python | **77/100 (B)** | **100/100 (A)** | **L2** | 0 | 8 | 2 | 3 |
| 7 | **Flask** | [`pallets/flask`](https://github.com/pallets/flask) | Python | **68/100 (C)** | **90/100 (A)** | **L1** | 1 | 3 | 0 | 0 |

### 3.3 Cryptographic Libraries

Projects that *provide* primitives. A legacy algorithm here is inventory, not debt: `pyca/cryptography` declares MD5 and SHA-1 OIDs so downstream callers can read old data, and RFC 5280 mandates SHA-1 for X.509 key identifiers. Implementation findings are inventoried; dependencies and configuration are still scored.

| # | Project | Repository | Language | Readiness | Agility | Maturity | P0 | P1 | P2 | OK |
|---:|---|---|---|---:|---:|:---:|---:|---:|---:|---:|
| 1 | **Cloudflare CIRCL** | [`cloudflare/circl`](https://github.com/cloudflare/circl) | Go | **96/100 (A)** | **85/100 (B)** | **L3** | 0 | 21 | 0 | 4 |
| 2 | **Rustls** | [`rustls/rustls`](https://github.com/rustls/rustls) | Rust | **96/100 (A)** | **100/100 (A)** | **L3** | 0 | 5 | 0 | 4 |
| 3 | **PyCA Cryptography** | [`pyca/cryptography`](https://github.com/pyca/cryptography) | Python / Rust | **88/100 (B)** | **55/100 (D)** | **L1** | 7 | 3 | 0 | 320 |

### 3.4 Libraries & Clients

Projects that *consume* cryptography. Graded normally on what they rely on.

| # | Project | Repository | Language | Readiness | Agility | Maturity | P0 | P1 | P2 | OK |
|---:|---|---|---|---:|---:|:---:|---:|---:|---:|---:|
| 1 | **Auth0 JWT** | [`auth0/node-jsonwebtoken`](https://github.com/auth0/node-jsonwebtoken) | JavaScript | **95/100 (A)** | **100/100 (A)** | **L2** | 0 | 0 | 1 | 0 |
| 2 | **Requests** | [`psf/requests`](https://github.com/psf/requests) | Python | **88/100 (B)** | **100/100 (A)** | **L2** | 0 | 1 | 0 | 3 |
| 3 | **curl** | [`curl/curl`](https://github.com/curl/curl) | C | **76/100 (B)** | **90/100 (A)** | **L1** | 2 | 0 | 0 | 0 |
| 4 | **Paramiko** | [`paramiko/paramiko`](https://github.com/paramiko/paramiko) | Python | **30/100 (F)** | **70/100 (C)** | **L1** | 4 | 9 | 0 | 2 |

### 3.5 Consensus-Bound Projects

Signature and hash choices are fixed by network consensus and cannot be migrated by one project, so these are inventoried rather than graded.

| # | Project | Repository | Language | Readiness | Agility | Maturity | P0 | P1 | P2 | OK |
|---:|---|---|---|---:|---:|:---:|---:|---:|---:|---:|
| 1 | **Bitcoin Core** | [`bitcoin/bitcoin`](https://github.com/bitcoin/bitcoin) | C++ | **75/100 (B)** | **70/100 (C)** | **L1** | 9 | 185 | 14 | 9 |
| 2 | **Ethereum (go-ethereum)** | [`ethereum/go-ethereum`](https://github.com/ethereum/go-ethereum) | Go | **58/100 (D)** | **70/100 (C)** | **L1** | 0 | 204 | 0 | 4 |

!!! note "Self-audit: `techwithshadab/pqaudit`"
    pqaudit reports `N/A` (`L0`) on itself because it contains zero classical cryptographic calls and no third-party crypto dependencies. It is listed here for transparency and excluded from the ranked tables, since a tool should not rank itself against the projects it scores.

---

## Methodology & Open Data

- **Class rubrics:** A primitive a project *provides* is inventory; a primitive a project *relies on* is debt. `pyca/cryptography` implements `MD5`, `SHA-1`, `3DES`, `RSA` and `DSA` so that downstream callers can read legacy data, which is the library doing its job, so it is reported as an inventory rather than graded against a migration deadline. The same applies to consensus-bound chains, where `secp256k1` and `RIPEMD-160` are network rules rather than choices one repository can change. Run any project under a different rubric with `--target-type`.
- **No false 100s:** A scan that finds nothing returns `N/A (Unverified)` rather than a perfect score, and every deduction is itemised in the Score Waterfall.
- **Automated updates:** Checked daily at 06:00 UTC during the launch window (weekly otherwise) by `.github/workflows/leaderboard.yml` using `scripts/update_leaderboard.py`. A pull request is opened only when a verdict or a score changes.
- **Open dataset:** Download the full JSON payload at [data.json](data.json).
- **Want your project or domain added?** Open a PR editing `scripts/leaderboard_targets.json` or add the [pqaudit GitHub Action](https://github.com/marketplace/actions/pqaudit-post-quantum-readiness-audit) to your CI workflow.
