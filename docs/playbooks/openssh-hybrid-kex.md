# Playbook: Hardening OpenSSH with Hybrid Post-Quantum Key Exchange

**Who this is for:** Small teams administering Linux/BSD servers, clinics, or NGOs using SSH
for backups (`rsync`/`sftp`), deployments, or remote maintenance.

**Why do this early:** Recorded SSH sessions (especially database backups or admin sessions
carrying sensitive records) are vulnerable to Harvest-Now-Decrypt-Later. OpenSSH 9.9+ enables
hybrid NIST ML-KEM (`mlkem768x25519-sha256`) by default.

---

## Step 1: Check Your OpenSSH Version

```bash
ssh -V
```

- **OpenSSH 9.9+**: Supports NIST-standardised `mlkem768x25519-sha256` (hybrid ML-KEM-768 + X25519).
- **OpenSSH 9.0-9.8**: Supports `sntrup761x25519-sha512@openssh.com` (interim hybrid PQ KEX).
- **OpenSSH < 9.0**: Upgrade your OS or OpenSSH package before modifying `sshd_config`.

## Step 2: Harden `/etc/ssh/sshd_config`

pqaudit can make this change for you. It uses the best key exchange your version has, runs `sshd -t`, checks with `sshd -T` that no included file overrides it, and puts the old file back if either fails:

```bash
sudo pqaudit remediate /etc/ssh/sshd_config --apply
```

To do it yourself, use the lines below. `KexAlgorithms` must come before the first `Match` line. Written as `KexAlgorithms ^mlkem768x25519-sha256`, it goes first and the defaults stay, which is the safer choice when older clients connect.

```sshdconfig
# Prefer NIST hybrid ML-KEM key exchange, disable SHA-1 and legacy DH groups
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256

# Require 256-bit quantum-resistant symmetric ciphers (avoid AES-128 / 3DES)
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr

# Use SHA-512 MACs (avoid SHA-1 / MD5)
MACs hmac-sha2-512-etm@openssh.com

# Retire legacy ssh-rsa and ssh-dss keys
HostKeyAlgorithms ssh-ed25519
PubkeyAcceptedAlgorithms ssh-ed25519
```

Validate before restarting so you do not lock yourself out:
```bash
sudo sshd -t && sudo systemctl reload sshd
```

## Step 3: Audit & Verify with `pqaudit`

```bash
pqaudit audit --no-env --path /etc/ssh/sshd_config --format markdown
```

You should see `Hybrid X25519MLKEM768`, `ChaCha20-Poly1305`, `AES-256`, and `SHA-512` rated
as `OK`, with zero `P0` legacy `SHA-1` or `3DES` findings. Track `Ed25519` host/user keys
for future **ML-DSA (FIPS 204)** support as OpenSSH adds PQ signature algorithms.
