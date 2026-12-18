# Playbook: Migrating Data-at-Rest & Backups to AES-256 and SHA-384+

**Who this is for:** Small organisations storing medical records, financial archives, donor
databases, or encrypted backups that must stay confidential for 7-25+ years.

**Why this matters:** Grover's algorithm reduces the effective strength of symmetric keys and
hash preimage resistance by roughly half. Moving from `AES-128` to `AES-256` and retiring
`3DES`/`MD5`/`SHA-1` restores a comfortable ~128-bit quantum security margin.

---

## 1. Inventory What You Encrypt Today

Run `pqaudit` across your repositories and configuration directories with your true data lifetime:

```bash
pqaudit audit --path . --data-lifetime 15 --format json --output baseline.json
```

Look for:
- **`P0` (Classically broken)**: `DES`, `3DES`, `RC4`, `MD5`, `SHA-1` (replace immediately).
- **`P1` (Asymmetric encryption at rest)**: Any backup or file encryption using direct `RSA` or `ECDH` key wrapping (e.g. legacy PGP/GPG RSA-encrypted archives).
- **`P2`/`P3` (Grover-weakened)**: `AES-128` symmetric encryption or `SHA-256` archival signatures.

## 2. Practical Small-Org Upgrades

| Workload | Recommended Target | Notes |
|---|---|---|
| **Disk / volume encryption** (LUKS, FileVault, BitLocker) | `AES-256-XTS` | Re-encrypt on next hardware refresh or backup restore. |
| **Cloud storage & databases** (S3/GCS/Postgres/SQLite) | `AES-256-GCM` | Default on modern managed KMS/cloud providers; verify custom keys are 256-bit. |
| **Offsite backups** (Borg, Restic, `age`) | `AES-256-GCM` or `ChaCha20-Poly1305` + passphrase / hybrid PQ recipient | Modern `age` and `restic` use 256-bit symmetric ciphers; avoid wrapping backup keys solely with RSA. |
| **Long-lived archival hashes & signatures** | `SHA-384` or `SHA-512` (and `SLH-DSA` / `ML-DSA` when adopting PQ signatures) | Simple drop-in for checksum manifests and integrity logs. |

## 3. Track Your Burn-Down Quarter Over Quarter

Re-run `pqaudit audit` after each migration batch and diff against your baseline:

```bash
pqaudit audit --path . --data-lifetime 15 --format json --output q2.json
pqaudit diff baseline.json q2.json --fail-on-regression
```
