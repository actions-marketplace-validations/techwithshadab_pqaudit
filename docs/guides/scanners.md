# Discovery & Scanners

`pqaudit` inspects **6 cryptographic planes** with zero external runtime dependencies.

## 1. Source Code
- **How well it works is measured**, per language, on projects nobody had looked at before: see [accuracy](accuracy.md). In short, a finding is nearly always right, and some cryptography is missed in every language. Read a clean result as "nothing recognised", not "nothing there".
- **Python (`pqaudit/astscan.py`)** is parsed with the standard library `ast` module: aliased imports (`from hashlib import md5 as h`), calls over several lines, RSA key sizes (`RSA-1024` is `P0`), AES key lengths, `usedforsecurity=False` (no deduction), algorithm tables, and FIPS 203 `MLKEM` and FIPS 204 `MLDSA`. A file that uses syntax newer than the Python running pqaudit loses only the lines it cannot read.
- **Java, Kotlin, Go, C, C++, JavaScript, TypeScript, Rust, C#, PHP, Ruby, Swift and Solidity (`pqaudit/apiscan.py`, `pqaudit/rules/`)** are read by the library calls they make. pqaudit follows imports and their aliases, constants, variables and helper functions to the algorithm, key size and curve.
- **Between files (`pqaudit/project.py`)**, in Java, Kotlin, Go, JavaScript and TypeScript: when a name stays open, the other files of the scan are searched for it. That covers constants (`Specs.CIPHER`, `import { CIPHER } from "./constants"`), helpers (`hash(data, algorithm)`), constructors (`new Digester("MD5")`), enum constants with their getters, and methods that give back a name. A name is followed only where imports, packages and declared types agree. A method with more than three results is a table of what is possible, and a table chooses nothing. The finding is on the line that names the algorithm, and says which file uses it. Scan the whole project for this: a file on its own shows only what is in it.
- **What it knows** in each language is the standard crypto library plus the common packages:

    | Language | Standard library and packages |
    |---|---|
    | Python | `hashlib`, `hmac`, `ssl`, `cryptography`, PyCryptodome, PyNaCl, PyJWT, python-jose, pyOpenSSL, Paramiko, `ecdsa`, liboqs |
    | Java, Kotlin | JCA/JCE, JSSE, Bouncy Castle, Spring Security, Tink, jjwt, Auth0 java-jwt, Nimbus JOSE |
    | Go | `crypto/*`, `x/crypto`, CIRCL, Tink, go-jose, golang-jwt, btcec, liboqs-go |
    | C, C++ | OpenSSL, BoringSSL, libsodium, wolfSSL, mbedTLS, liboqs, GnuTLS, libgcrypt, Nettle, PKCS#11, libsecp256k1 |
    | JavaScript, TypeScript | Node `crypto`, WebCrypto, noble, `jsonwebtoken`, `jose`, node-forge, elliptic, tweetnacl, CryptoJS |
    | Rust | RustCrypto, ring, aws-lc-rs, rustls, dalek, p256 and k256, `openssl`, `jsonwebtoken` |
    | C# | `System.Security.Cryptography`, Bouncy Castle, IdentityModel, NSec, ASP.NET key derivation |
    | PHP, Ruby, Swift | openssl, hash and sodium functions, phpseclib; Ruby `OpenSSL`, `Digest`, `jwt`; CryptoKit, CommonCrypto, Security |
    | Solidity | `ecrecover`, hash built-ins, OpenZeppelin ECDSA |

- **Protocol settings in code**: TLS versions, cipher suites and key exchange groups, SSH key exchange names, and lists of JOSE algorithms.
- **Keys in cloud services**: the names that AWS KMS, Google Cloud KMS, Google's CA Service and Azure Key Vault give to key types and signature algorithms, in Java, Kotlin, Go, JavaScript and TypeScript.
- **What it leaves out on purpose**: code that only asks about an algorithm, such as a comparison, a `case`, a map keyed by algorithm or a list named `unsupportedProtocols`.
- **Smart test filtering**: automatically skips test/fixture directories by default (opt in with `--include-tests`).

## 2. Manifests, Transitive Lockfiles, SBOMs & Archives
- **9 Manifest Ecosystems**: `requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle(.kts)`, `*.csproj`, `Gemfile`, `composer.json`.
- **7 Transitive Lockfiles**: `uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum` (weighted at `medium` confidence).
- **SBOM-to-CBOM Enrichment (`pqaudit enrich-sbom`)**: ingests existing CycloneDX or SPDX JSON SBOMs and emits a PQC-enriched CycloneDX 1.6 CBOM.
- **Archives (`pqaudit/archivescan.py`)**: `.jar`, `.war`, `.whl`, `.zip` and `.tar`, with limits against zip bombs, for certificates, keys, configs, wheel metadata and the libraries inside programs.
- **Container images (`pqaudit/images.py`)**: what `docker save` writes, OCI archives and OCI folders (`skopeo copy ... oci:folder`). Layers are put together in order, so a library that a later layer upgraded and a key that one deleted are not reported. The certificates of public authorities that every image trusts are left out. Nothing is unpacked to disk or run.

    ```bash
    docker save my-app:latest -o my-app.tar
    pqaudit audit --no-env --path my-app.tar
    ```

    Layers packed with zstd can be read with Python 3.14 or newer. Older versions say how many layers they left out.
- **Compiled programs and libraries (`pqaudit/binaries.py`)**: ELF, Mach-O and Windows files and static libraries, on their own, in archives and in images. The version comes from the text a library carries, from the build information in Go programs, and from the crate list or source paths in Rust programs.

    | Library | Hybrid key exchange from | On by default from |
    |---|---|---|
    | OpenSSL | 3.5 | 3.5 |
    | LibreSSL | 4.3 | 4.4 |
    | GnuTLS | 3.8.8, in builds with liboqs or leancrypto | not yet |
    | Mbed TLS | not yet | not yet |
    | AWS-LC | 1.35.1 | 1.68 |
    | Go `crypto/tls` | 1.24, unless a GODEBUG default keeps it off | 1.24 |
    | Go `x/crypto/ssh` | 0.39 | 0.42 |
    | rustls | 0.23.22, not with `ring` alone | 0.23.27 |
    | OpenSSH | 9.9, and `sntrup761` first from 9.0 | 10.0 |
    | Java | 27 | 27 |
    | Bouncy Castle | 1.79 | where a program asks for it |

    The limits were read in the source of each project in December 2026. A version says what a program can do, not what its settings make of it, so an old one is a low-confidence finding and a new one gives no credit in the score. BoringSSL has no versions, so programs with it, such as Envoy and Chrome, give no finding.

## 3. Cloud KMS, Kubernetes PKI & Server / DB Configs
- **Cloud IaC & Kubernetes (`pqaudit/cloudscan.py`)**: Terraform (`aws_kms_key`, `aws_acm_certificate`, `aws_lb_listener`, `aws_cloudfront_distribution`, `google_compute_ssl_policy`, `google_kms_crypto_key` including GCP native `PQ_SIGN_ML_DSA`/`SLH_DSA`, `azurerm_key_vault_key`), AWS CloudFormation JSON/YAML, Kubernetes `cert-manager` `Certificate` manifests (flagging `>365d` lifetimes), Envoy YAML (`ecdh_curves` and TLS versions), and Dockerfiles. AWS load balancer policies are read by name: hybrid, classical, or still allowing TLS 1.0 or 1.1.
- **7 Server & Database Configs (`pqaudit/configs.py`)**: OpenSSH (`sshd_config`), Nginx (`nginx.conf`), Apache (`mod_ssl`), Caddy (`Caddyfile`), HAProxy (`haproxy.cfg`), PostgreSQL (`postgresql.conf`) and OpenSSL (`openssl.cnf`). Envoy is read in YAML and JSON, in every style. A group list that changes OpenSSL's `DEFAULT` gets a low-confidence finding for CVE-2026-2673, because the file cannot say which OpenSSL reads it.
- **IPsec (`pqaudit/ipsec.py`)**: `swanctl.conf`, `ipsec.conf` and Libreswan connections. Each proposal is read the way the daemon reads it: key exchange, additional key exchanges, ciphers and hashes. A connection without ML-KEM gets the change that adds it, for strongSwan 6.0 or Libreswan 5.4 and newer, and IKEv1 is named as what cannot have it. A connection with a pre-shared post-quantum key (RFC 8784) is `P3`.
- **Keys in the cloud (`pqaudit/awsinventory.py`, `pqaudit/cloudinventory.py`)**: opt-in, read-only lists of the keys in AWS KMS, Google Cloud KMS and Azure Key Vault. See the [CLI reference](cli-reference.md#keys-in-the-cloud).
- **Pure-Stdlib Keys & Certificates (`pqaudit/filescan.py`)**: X.509 DER/PEM ASN.1 parser (key algorithm, bit size, signature hash, expiry, chain depth, RFC 10073 composite ML-DSA keys), OpenSSH keys, and PKCS#8 private key OID inspection (never reads or exposes private key scalars).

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

    A server without hybrid also gets a `hybrid_gap`: the one thing to fix first, whatever else is wrong. Its `code` is `blocked_on_the_way`, `offered_not_preferred`, `no_tls13`, `software_too_old`, `not_offered` or `not_determined`, and `cause` and `fix` say it in words. "Too old" is only said when the server names its version, as OpenSSH always does and Apache sometimes.

    `--require-pq-kex`, `--require-mlkem` and the policy packs pass only on `negotiated`. An untrusted certificate is reported next to the verdict (`cert_trusted`, `cert_trust_error`) and does not decide those gates.
- **More than web servers:** PostgreSQL (`postgres://`), MySQL and MariaDB (`mysql://`) and LDAP (`ldap://`, `ldaps://`) are asked to switch to TLS the way their own clients do it.
- **HTTP/3 and DNS over QUIC (`pqaudit/quic.py`)**: `h3://example.org` and `doq://dns.example.org`. HTTP/3 can have another group list than the same server's HTTPS, so probe both. The first packets of a QUIC connection are encrypted with a key that anyone can work out, and pqaudit does that itself, so nothing has to be installed.
- **Live SSHv2 `KEXINIT` Prober (`pqaudit/ssh.py`)**: reads the SSH-2.0 banner and RFC 4253 `SSH_MSG_KEXINIT` packet with zero login attempts.
- **Fleet Discovery (`pqaudit/fleet.py`)**: bulk `--targets-file` lists + opt-in Certificate Transparency subdomain discovery (`--discover-ct domain.com`).
- **Passive Offline PCAP / PCAPNG Analyzer (`pqaudit/pcap.py`)**: parses `.pcap` and `.pcapng` captures offline across Ethernet (with 802.1Q VLAN), Raw IP, Loopback, and Linux SLL/SLL2 with zero `libpcap` or `scapy` dependencies.

## 5. AI & Agentic Cryptographic Threat Scanner
See [AI & Agentic PQC Auditing](ai-agentic.md) for full details on MCP, RAG/vector DB, model weight, and Non-Human Identity scanning.
