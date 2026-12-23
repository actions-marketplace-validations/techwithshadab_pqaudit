# Remediation Patching & Org-Wide Portfolio Governance

## 1. Fixes That Are Tested (`pqaudit remediate`)

`pqaudit remediate` shows what to change as a diff and writes nothing. With `--apply` it makes the change, lets the server judge it, and undoes what the server refuses.

| File | What changes |
|---|---|
| **nginx** | `ssl_protocols TLSv1.3 TLSv1.2`, `ssl_ecdh_curve` with `X25519MLKEM768` first, weak `ssl_ciphers` replaced |
| **Apache** | `SSLProtocol` without TLS 1.0 and 1.1, `SSLOpenSSLConfCmd Groups` in every virtual host that sets protocols, weak `SSLCipherSuite` replaced |
| **HAProxy** | `ssl-min-ver TLSv1.2`, `ssl-default-bind-curves`, weak bind ciphers replaced |
| **Caddy** | `protocols tls1.2 tls1.3`, and `x25519mlkem768` added to a `curves` line that lacks it. No line is added, because Caddy offers it by default from 2.10 |
| **OpenSSH** | `KexAlgorithms` with `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com` first, SHA-1, MD5, CBC and `ssh-rsa` removed |
| **PostgreSQL** | `ssl_min_protocol_version = 'TLSv1.2'` where it allowed 1.0 or 1.1, `ssl_max_protocol_version = 'TLSv1.3'` where it stopped earlier, weak `ssl_ciphers` replaced, and `ssl_groups` where the file shows PostgreSQL 18 |
| **Envoy** | `X25519MLKEM768` first in `ecdh_curves` of every TLS context, TLS 1.0 and 1.1 off, in YAML and JSON. A FIPS policy is left to you |
| **Terraform, CloudFormation** | AWS load balancer policies to the matching hybrid one, CloudFront minimum to `TLSv1.2_2021`, Google SSL policies that defer hybrid |

A patch keeps the key exchanges a file already allows, behind the hybrid one, so a client that connects today still connects.

### What `--apply` Does

```bash
sudo pqaudit remediate /etc/nginx --apply
```

If `sudo` does not find a pqaudit that you installed with pipx or uv, use `sudo "$(command -v pqaudit)"`. For each file it

1. asks the server to test the file as it is, and stops there if the server already refuses it,
2. saves a `.bak` copy,
3. writes the change and runs the server's test again,
4. scans the file again to see that the finding is gone, and
5. puts the old file back if either check fails, then tries the next best change.

| Result | Meaning |
|---|---|
| `confirmed` | The server accepts it and the new scan confirms it |
| `partly applied` | The server is too old for hybrid key exchange, as PostgreSQL before 18 and Caddy before 2.10 are. Everything else is in place, and the message names the version and what it takes |
| `applied untested` | The new scan confirms it, but no server tested it, and the message says why |
| `rolled back` | The old file is back |
| `left alone` | Nothing was written: the file did not pass the server's test before, or it changed meanwhile |

Nothing is reloaded or restarted. Do that when you are ready, then run `pqaudit verify-fix --host <host>`. Keep your SSH session open until a new one works.

### What the Server's Own Test Misses

Some tests say yes to a config that then fails, or no for a reason of their own, so pqaudit looks at four more things:

- **Apache and PostgreSQL do not check group names.** `apachectl -t` says `Syntax OK` to a group its OpenSSL does not know, and Apache then does not start. pqaudit asks the OpenSSL library that the server is linked to.
- **`apachectl` can stop before it asks Apache.** On Debian and Ubuntu it makes folders first, which an ordinary user may not, and on Red Hat systems it takes one argument only. pqaudit then runs Apache's own test directly.
- **nginx and HAProxy check a group list only when a TLS listener uses it.** The same question covers that.
- **OpenSSH uses the first `KexAlgorithms` it reads.** An included file can win without a warning, so pqaudit asks `sshd -T` what is really used.

### Tried on Real Servers

CI installs each server, on Linux and on macOS, writes old settings, lets `remediate --apply` fix them and starts the server. Three things have to hold: the old setting is fixed, the server still starts and answers, and `confirmed` means that hybrid is really used on the wire. The versions tried on Linux:

| Server | Hybrid after the fix | Without it, the rest fixed |
|---|---|---|
| nginx | 1.29.4 with OpenSSL 3.5 | 1.24 with OpenSSL 3.0 |
| Apache | 2.4.69 with OpenSSL 3.5 | 2.4.58 with OpenSSL 3.0 |
| HAProxy | 3.5.0 | 2.8.30 |
| Caddy | 2.11.9 | 2.6.2 and 2.9.1 |
| Envoy | 1.40.2 | 1.30.11 |
| PostgreSQL | 18.7 with OpenSSL 3.5 | 16.16 |
| OpenSSH | 10.2, and 9.6 with `sntrup761` | |

To run it on your machine: `python scripts/real_servers.py`. It uses the servers that are installed, in a temporary folder and on local ports.

### Which Files Are Tested

A server's test reads the file as the server would, and some servers load modules or scripts that a config names. So a file is tested without asking only in that server's own folder, such as `/etc/nginx`. For a checkout, add `--test` if you trust the files. pqaudit never runs a program from the folder it is fixing, and the MCP server cannot apply anything.

### Fixes That Need You

Some fixes replace a key or need a decision. `--format text` and `--format json` list them with the text to use, the reason they are not done for you, and the source:

- an RSA or elliptic curve signing key in AWS KMS or Google Cloud KMS, where a new spec means a new key,
- a cert-manager `Certificate`, where ML-DSA takes cert-manager 1.22 with a feature gate, a private CA, and clients that accept it,
- PostgreSQL before 18, which has no hybrid key exchange,
- an IPsec connection, where both ends have to agree. The step has the proposal to use, and it keeps the old key exchange, so the two ends can be changed one after the other.

---

## 2. Organization-Wide Portfolio Aggregation (`pqaudit aggregate`)

Merge audit JSON snapshots and CycloneDX CBOMs across dozens of repositories and endpoints into one unified executive view:

```bash
# Generate an interactive org-wide Executive HTML dashboard
pqaudit aggregate ./org-reports/ --format html --output org-dashboard.html

# Emit a consolidated org-wide CycloneDX CBOM (add --cbom-spec 1.7 for version 1.7)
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
