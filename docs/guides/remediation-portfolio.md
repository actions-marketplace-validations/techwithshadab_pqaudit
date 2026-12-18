# Remediation Patching & Org-Wide Portfolio Governance

## 1. Guided Config Remediation (`pqaudit remediate`)

`pqaudit remediate` inspects infrastructure configuration files and generates ready-to-apply hardened patches for **6 production server & database configs**:

| Config Type | What `pqaudit remediate` Hardens |
|---|---|
| **Nginx** (`nginx.conf`) | Enforces `ssl_protocols TLSv1.3 TLSv1.2;`, adds/updates `ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;`, replaces weak `ssl_ciphers`. |
| **Caddy** (`Caddyfile`) | Upgrades `protocols tls1.2 tls1.3`, adds `curves x25519mlkem768 x25519 secp384r1`, replaces weak `ciphers`. |
| **Apache** (`httpd.conf` / `ssl.conf`) | Restricts `SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1`, configures `SSLOpenSSLConfCmd Groups X25519MLKEM768:...`, hardens `SSLCipherSuite`. |
| **HAProxy** (`haproxy.cfg`) | Replaces `force-tlsv10`/`11` with `ssl-min-ver TLSv1.2`, adds `ssl-default-bind-curves X25519MLKEM768:...`, hardens bind ciphers. |
| **OpenSSH** (`sshd_config`) | Sets `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`, upgrades `Ciphers`, `MACs`, and `HostKeyAlgorithms`. |
| **PostgreSQL** (`postgresql.conf`) | Sets `ssl_min_protocol_version = 'TLSv1.3'` and replaces weak `ssl_ciphers` with AES-256-GCM / ChaCha20-Poly1305. |

```bash
# Safe dry-run unified diff by default
pqaudit remediate ./infra/ --format diff

# Apply patches in place (automatically creates .bak backups)
pqaudit remediate ./infra/ --apply
```

---

## 2. Organization-Wide Portfolio Aggregation (`pqaudit aggregate`)

Merge audit JSON snapshots and CycloneDX 1.6 CBOMs across dozens of repositories and endpoints into one unified executive view:

```bash
# Generate an interactive org-wide Executive HTML dashboard
pqaudit aggregate ./org-reports/ --format html --output org-dashboard.html

# Emit a consolidated org-wide CycloneDX 1.6 CBOM
pqaudit aggregate ./org-reports/ --format cbom --output org-cbom.json

# Track quarter-over-quarter burn-down trends against a baseline portfolio JSON
pqaudit aggregate ./q2-reports/ \
  --baseline q1-portfolio.json \
  --format markdown \
  --fail-on p0
```

The interactive HTML dashboard includes:
- Organization-wide Readiness Score, Crypto-Agility Score, and Burn-Down Trend Banner
- Repository Readiness Leaderboard (sorted highest-risk first)
- Multi-dimensional live filtering by **Priority**, **Repository**, **Source Surface**, **HNDL-only**, and **Full-Text Search**
