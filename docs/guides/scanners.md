# Discovery & Scanners

`pqaudit` inspects **6 cryptographic planes** with zero external runtime dependencies.

## 1. Source Code & Python AST Semantic Analyzer
- **Python AST (`pqaudit/astscan.py`)**: parses Python via stdlib `ast` to resolve aliased imports (`from hashlib import md5 as h`), multi-line calls, exact RSA key sizes (`RSA-1024` escalated to `P0`), `SECP256K1`, 16-byte `AES-128` literals, `usedforsecurity=False` (`0` point deduction), and FIPS 203 `MLKEM` / FIPS 204 `MLDSA` APIs.
- **10 Additional Languages (`pqaudit/codescan.py`)**: JavaScript / TypeScript, Go, C / C++, Rust, C# / .NET, Java / Kotlin, Solidity (`ecrecover`), PHP, Ruby, and Swift. These are matched line by line against a short list of well-known calls and imports, not parsed. Cryptography written any other way is often missed, so read a clean result as "nothing recognised", not "nothing there".
- **Smart test filtering**: automatically skips test/fixture directories by default (opt in with `--include-tests`).

## 2. Manifests, Transitive Lockfiles, SBOMs & Archives
- **9 Manifest Ecosystems**: `requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle(.kts)`, `*.csproj`, `Gemfile`, `composer.json`.
- **7 Transitive Lockfiles**: `uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum` (weighted at `medium` confidence).
- **SBOM-to-CBOM Enrichment (`pqaudit enrich-sbom`)**: ingests existing CycloneDX or SPDX JSON SBOMs and emits a PQC-enriched CycloneDX 1.6 CBOM.
- **Zero-Dep Archives & OCI Container Tarballs (`pqaudit/archivescan.py`)**: safely inspects `.jar`, `.war`, `.whl`, `.zip`, `.tar`, and `docker save` OCI layers (with zip-bomb bounds) for embedded X.509 certs, keys, BouncyCastle/wheel metadata, configs, and `libssl`/`liboqs`/`libsecp256k1` shared libraries.

## 3. Cloud KMS, Kubernetes PKI & Server / DB Configs
- **Cloud IaC & Kubernetes (`pqaudit/cloudscan.py`)**: Terraform (`aws_kms_key`, `aws_acm_certificate`, `aws_lb_listener`, `aws_cloudfront_distribution`, `google_kms_crypto_key` including GCP native `PQ_SIGN_ML_DSA`/`SLH_DSA`, `azurerm_key_vault_key`), AWS CloudFormation JSON/YAML, Kubernetes `cert-manager` `Certificate` manifests (flagging `>365d` lifetimes), Envoy YAML, and Dockerfiles.
- **6 Server & Database Configs (`pqaudit/configs.py`)**: OpenSSH (`sshd_config`), Nginx (`nginx.conf`), Apache (`mod_ssl`), Caddy (`Caddyfile`), HAProxy (`haproxy.cfg`), and PostgreSQL (`postgresql.conf`).
- **Pure-Stdlib Keys & Certificates (`pqaudit/filescan.py`)**: X.509 DER/PEM ASN.1 parser (key algorithm, bit size, signature hash, expiry, chain depth), OpenSSH keys, and PKCS#8 private key OID inspection (never reads or exposes private key scalars).

## 4. Wire-Level Live Probing, Fleet CT Discovery & Offline PCAP
- **Raw TLS 1.3 Hybrid ML-KEM Prober (`pqaudit/tls.py`)**: constructs a spec-compliant FIPS 203 `X25519MLKEM768` ClientHello over raw sockets so hybrid PQC support and middlebox fragmentation drops are detected accurately even on hosts running OpenSSL < 3.5. Supports mail STARTTLS (`smtp://`, `imap://`, `pop3://`, `smtps://`, `imaps://`, `pop3s://`) and CDN/server fingerprinting.

    The verdict comes from raw handshakes, so it does not depend on the local OpenSSL or on whether this machine trusts the certificate. Each endpoint gets one `pq_status`:

    | `pq_status` | Meaning | What to do |
    |---|---|---|
    | `negotiated` | A client offering hybrid and classical groups gets a post-quantum one | Nothing |
    | `supported_not_preferred` | The server picked a classical group, but accepts a hybrid one when offered nothing else | Put the hybrid group first in the server's group list |
    | `not_found` | The server refused every post-quantum group offered | Enable a hybrid group, which may need a newer TLS library |
    | `blocked` | The large hybrid handshake went unanswered twice while a small classical one was answered | Look at firewalls and load balancers in between |
    | `unknown` | Not enough answers to tell | Scan again |

    `--require-pq-kex`, `--require-mlkem` and the policy packs pass only on `negotiated`. An untrusted certificate is reported next to the verdict (`cert_trusted`, `cert_trust_error`) and does not decide those gates.
- **Live SSHv2 `KEXINIT` Prober (`pqaudit/ssh.py`)**: reads the SSH-2.0 banner and RFC 4253 `SSH_MSG_KEXINIT` packet with zero login attempts.
- **Fleet Discovery (`pqaudit/fleet.py`)**: bulk `--targets-file` lists + opt-in Certificate Transparency subdomain discovery (`--discover-ct domain.com`).
- **Passive Offline PCAP / PCAPNG Analyzer (`pqaudit/pcap.py`)**: parses `.pcap` and `.pcapng` captures offline across Ethernet (with 802.1Q VLAN), Raw IP, Loopback, and Linux SLL/SLL2 with zero `libpcap` or `scapy` dependencies.

## 5. AI & Agentic Cryptographic Threat Scanner
See [AI & Agentic PQC Auditing](ai-agentic.md) for full details on MCP, RAG/vector DB, model weight, and Non-Human Identity scanning.
