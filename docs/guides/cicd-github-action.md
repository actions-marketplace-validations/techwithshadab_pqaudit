# GitHub Action, CI/CD & Pre-Commit

## Official GitHub Marketplace Action (`techwithshadab/pqaudit`)

Published on the **[GitHub Marketplace](https://github.com/marketplace/actions/pqaudit-post-quantum-readiness-audit)**. Add full post-quantum auditing, compliance policy gating, idempotent PR summary comments, and GitHub Code Scanning SARIF upload in one step:

```yaml
name: Post-Quantum Readiness
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run pqaudit Post-Quantum Readiness Audit
        id: pqc
        uses: techwithshadab/pqaudit@v1
        with:
          path: .
          policy: nist-ir-8547
          fail-on: p0
          comment-pr: "true"
          upload-sarif: "true"
          html-path: pqaudit-report.html
          cbom-path: pqaudit-cbom.json
          badge-path: pqc-badge.svg

      - name: Print Readiness Outputs
        run: |
          echo "Readiness: ${{ steps.pqc.outputs.readiness-score }}/100 (${{ steps.pqc.outputs.readiness-grade }})"
          echo "Agility:   ${{ steps.pqc.outputs.agility-score }}/100 (${{ steps.pqc.outputs.agility-grade }})"
          echo "Policy:    ${{ steps.pqc.outputs.policy-passed }}"
```

### Action Inputs & Outputs

- **Inputs:** `path`, `hosts`, `ssh-hosts`, `targets-file`, `policy`, `data-lifetime`, `horizon`, `fail-on`, `require-pq-kex`, `baseline`, `comment-pr`, `upload-sarif`, `html-path`, `cbom-path`, `badge-path`, `python-version`, `pqaudit-version`.
- **Outputs:** `readiness-score`, `readiness-grade`, `agility-score`, `agility-grade`, `p0-count`, `p1-count`, `policy-passed`, `json-path`, `sarif-path`.

---

## Pre-Commit Hook

Block classical regressions (`MD5`, `SHA-1`, `3DES`, `<2048`-bit RSA, plaintext MCP/RAG configs) locally before commits are even pushed:

```yaml
repos:
  - repo: https://github.com/techwithshadab/pqaudit
    rev: v1.0.4
    hooks:
      - id: pqaudit
```
