# `pqcheck` Real-World Open-Source Benchmark Report (2026)

> Published by **PostQuantum Commons** using **`pqcheck v1.2.0`**  
> Methodology: `pqcheck audit --no-env --path <repo> --data-lifetime 10 --horizon 10 --format json`  
> Audit date: **December 17, 2026**

---

## Executive Summary

To validate **`pqcheck`** on real production codebases that small organisations directly depend on — spanning **Python, JavaScript/Node, Go, and Rust** — we audited shallow clones of five widely used open-source repositories under a standard **10-year data confidentiality lifetime** ($X = 10$) and **10-year quantum horizon** ($Z = 10$).

All five scans completed in **214–375 ms** with zero external runtime dependencies.

| Repository | Ecosystem | Commit | Scan Time | Readiness Score | P0 | P1 | P2 | P3 | OK (PQC) | Key Signal |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| [`caddyserver/caddy`](https://github.com/caddyserver/caddy) | Go (HTTPS Server) | `23ef0d1` | 328 ms | **88 / 100 (B)** | 0 | 1 | 0 | 0 | **1** | Ships Cloudflare CIRCL hybrid PQC (`X25519MLKEM768`) |
| [`auth0/node-jsonwebtoken`](https://github.com/auth0/node-jsonwebtoken) | Node.js (Auth/JWT) | `b924272` | 214 ms | **88 / 100 (B)** | 0 | 1 | 0 | 0 | 0 | Asymmetric `jws` token signing (`RS*`/`ES*`) requires migration planning |
| [`rustls/rustls`](https://github.com/rustls/rustls) | Rust (TLS Stack) | `8f38b3d` | 269 ms | **76 / 100 (B)** | 0 | 2 | 0 | 0 | **2** | Default `aws-lc-rs` provider supports native `X25519MLKEM768`; optional `ring`/`openssl` crates remain classical |
| [`paramiko/paramiko`](https://github.com/paramiko/paramiko) | Python (SSHv2) | `e930732` | 282 ms | **40 / 100 (D)** | 0 | 5 | 0 | 0 | 0 | Classical RSA/ECDSA/ECDH/Ed25519 SSHv2 stack; lacks hybrid ML-KEM KEX |
| [`psf/requests`](https://github.com/psf/requests) | Python (HTTP/TLS) | `76dfda3` | 375 ms | **25 / 100 (F)** | 3 | 0 | 0 | 0 | 0 | Legacy RFC 2617 HTTP Digest Auth calls `hashlib.md5` and `hashlib.sha1` |

---

## Per-Repository Findings & Practical Interpretation for Small Organisations

### 1. `caddyserver/caddy` (`23ef0d1`) — **88 / 100 (Grade B)**
- **OK (Post-Quantum Ready)**: `go.mod (github.com/cloudflare/circl)` — Hybrid `X25519MLKEM768` post-quantum cryptography support.
- **P1 [HNDL]**: `go.mod (golang.org/x/crypto)` — Classical SSH/crypto package; ensure Go 1.24+ runtime so TLS 1.3 negotiates `X25519MLKEM768` by default.
- **Takeaway for small orgs**: Caddy is one of the lowest-effort paths to hybrid post-quantum TLS for clinics, NGOs, and small firms. See [docs/playbooks/tls-hybrid-pqc.md](../playbooks/tls-hybrid-pqc.md).

### 2. `auth0/node-jsonwebtoken` (`b924272`) — **88 / 100 (Grade B)**
- **P1 [HNDL]**: `package.json (jws)` — Asymmetric JWT/JWS signing (`RS256`/`ES256`).
- **Takeaway for small orgs**: Short-lived access tokens signed with `RS256`/`ES256` are not a harvest-now-decrypt-later confidentiality crisis today, but long-lived identity/signing tokens should be tracked for NIST **ML-DSA (FIPS 204)** support as JOSE/JWT standards mature.

### 3. `rustls/rustls` (`8f38b3d`) — **76 / 100 (Grade B)**
- **OK (Post-Quantum Ready)**: `Cargo.toml (aws-lc-rs)` and `rustls-bench/Cargo.toml (aws-lc-rs)` — AWS-LC Rust provider with native NIST ML-KEM / hybrid `X25519MLKEM768`.
- **P1 [HNDL]**: `Cargo.toml (openssl)`, `Cargo.toml (ring)` — Optional/secondary classical providers.
- **Takeaway for small orgs**: Rust services using `rustls` with the default `aws-lc-rs` crypto provider already gain hybrid post-quantum key exchange; avoid pinning to legacy `ring`-only TLS configurations for long-lived confidential traffic.

### 4. `paramiko/paramiko` (`e930732`) — **40 / 100 (Grade D)**
- **P1 [HNDL]**:
  - `paramiko/rsakey.py:189` — Python RSA key generation
  - `pyproject.toml (cryptography)` — Core crypto dependency
- **P1 (Near-term)**:
  - `paramiko/ecdsakey.py:270` — Python elliptic-curve key generation
  - `paramiko/kex_ecdh_nist.py:59` — NIST ECDH key exchange
  - `pyproject.toml (pynacl)` — Curve25519/Ed25519 bindings
- **Takeaway for small orgs**: Pure-Python SSH automation scripts using Paramiko currently negotiate classical SSH key exchange. For sensitive backups or patient/client file transfers over SSH, prefer **OpenSSH 9.9+** (`mlkem768x25519-sha256` enabled by default). See [docs/playbooks/openssh-hybrid-kex.md](../playbooks/openssh-hybrid-kex.md).

### 5. `psf/requests` (`76dfda3`) — **25 / 100 (Grade F)**
- **P0 (Classically Broken)**:
  - `src/requests/auth.py:179` — `hashlib.md5` (RFC 2617 HTTP Digest Auth)
  - `src/requests/auth.py:187`, `src/requests/auth.py:237` — `hashlib.sha1` (RFC 7616 HTTP Digest Auth)
- **Nuance & Takeaway**: `requests` retains MD5/SHA-1 inside `HTTPDigestAuth` for backwards compatibility with legacy RFC 2617/7616 servers (passing `usedforsecurity=False` for FIPS compatibility). Small organisations using `requests` should avoid `HTTPDigestAuth` with MD5/SHA-1, use HTTPS + Bearer/OAuth/mTLS tokens instead, and run on **Python + OpenSSL 3.5+** for hybrid PQC TLS.

---

## Scanner Improvements Driven by This Benchmark

Testing `pqcheck` on real production repositories surfaced four high-impact scanner improvements that were folded directly into `pqcheck` before publishing these numbers:

1. **Test-fixture filtering by default (`--include-tests` opt-in)**: Excluded intentionally expired/weak test certificates and keys in `tests/`, `test/`, `test-ca/`, `caddytest/`, `bogo/`, and `*_test.go` files so production audits aren't drowned out by unit-test fixtures.
2. **Go TLS version precision**: Restricted Go legacy TLS checks to `MinVersion:` / `MaxVersion:` assignments rather than lookup/logging tables (eliminating 4 false positives in `caddyserver/caddy`).
3. **RSA-PSS PKCS#8 OID (`1.2.840.113549.1.1.10`)**: Discovered via `auth0/node-jsonwebtoken`'s RSA-PSS test key and added to the pure-stdlib ASN.1 DER parser.
4. **Monorepo Cargo workspace deduplication & PQC crate recognition**: Skipped workspace-internal `path =` / `workspace = true` crate self-references in `Cargo.toml` and added `aws-lc-rs`, `rustls-post-quantum`, `jws`, and `jwa` to dependency hints.

---

## Reproducing This Benchmark

```bash
mkdir -p /tmp/pqcheck-oss-bench
git clone --depth 1 https://github.com/caddyserver/caddy.git /tmp/pqcheck-oss-bench/caddy
git clone --depth 1 https://github.com/auth0/node-jsonwebtoken.git /tmp/pqcheck-oss-bench/node-jsonwebtoken
git clone --depth 1 https://github.com/rustls/rustls.git /tmp/pqcheck-oss-bench/rustls
git clone --depth 1 https://github.com/paramiko/paramiko.git /tmp/pqcheck-oss-bench/paramiko
git clone --depth 1 https://github.com/psf/requests.git /tmp/pqcheck-oss-bench/requests

for repo in caddy node-jsonwebtoken rustls paramiko requests; do
  pqcheck audit --no-env --path "/tmp/pqcheck-oss-bench/$repo" --data-lifetime 10 --horizon 10
done
```
