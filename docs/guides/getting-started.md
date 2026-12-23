# Installation & Quick Start

## Requirements

- **Python 3.10 or newer** (tested on Python 3.10, 3.11, 3.12, and 3.13)
- **Zero external runtime dependencies** (standard library only, offline-safe, air-gap friendly)

## Installation

=== "uvx (Zero Install)"
    ```bash
    uvx pqaudit scan --host cloudflare.com --ssh github.com:22
    uvx pqaudit audit --path .
    ```

=== "pip"
    ```bash
    pip install pqaudit
    ```

=== "pipx"
    ```bash
    pipx install pqaudit
    ```

=== "uv"
    ```bash
    uv tool install pqaudit
    ```

=== "Docker (GHCR)"
    ```bash
    docker run --rm -v "$PWD:/workspace:ro" ghcr.io/techwithshadab/pqaudit:latest audit --no-env --path /workspace
    ```

=== "Homebrew"
    ```bash
    brew tap techwithshadab/pqaudit https://github.com/techwithshadab/pqaudit
    brew install techwithshadab/pqaudit/pqaudit
    ```

Verify installation:

```bash
pqaudit --version
```

---

## 5-Minute Walkthrough

### 1. Audit a Repository

```bash
pqaudit audit --no-env --path . --data-lifetime 10 --horizon 10
```

You get an immediate **4-metric scorecard** (`Readiness`, `Crypto-Agility`, `Coverage`, `Maturity L0-L4`), an itemized **Score Waterfall**, **Top What-If Quick Wins**, and a prioritized remediation plan.

### 2. Probe Live TLS 1.3 Hybrid ML-KEM, Mail STARTTLS, and SSHv2

Works even when your local machine runs OpenSSL < 3.5 because `pqaudit` constructs a pure-stdlib FIPS 203 modulus-valid `X25519MLKEM768` ClientHello:

```bash
pqaudit scan \
  --host cloudflare.com \
  --host smtp://mail.example.com:587 \
  --ssh github.com:22 \
  --require-pq-kex
```

### 3. Enforce a Compliance Policy Pack

```bash
pqaudit audit --no-env --path . --policy nist-ir-8547
```

List all 8 built-in policy packs:

```bash
pqaudit policies
```

### 4. Generate Executive HTML Reports, Badges, CBOMs, and SARIF

```bash
# Interactive dark-mode HTML report + Shields-style SVG badge
pqaudit audit --no-env --path . --format html --output audit.html --badge pqc-badge.svg

# CycloneDX 1.6 CBOM
pqaudit audit --no-env --path . --format cbom --output cbom.json

# GitHub Code Scanning SARIF 2.1.0
pqaudit audit --no-env --path . --format sarif --output pqaudit.sarif
```

### 5. Fix It, and Check the Fix

```bash
# Show the changes
pqaudit remediate ./infra/ --format diff

# Make them. The server tests each file, and what it refuses is undone
sudo pqaudit remediate /etc/nginx --apply

# After a reload: do clients get hybrid now? If not, this says why
pqaudit verify-fix --host example.com
```

### 6. Track Quarter-over-Quarter Burn-Down

```bash
pqaudit audit --no-env --path . --format json --output q1.json
# ... fix findings ...
pqaudit audit --no-env --path . --format json --output q2.json
pqaudit diff q1.json q2.json --fail-on-regression
```
