# Compliance Policy Packs

Enforce authoritative post-quantum migration policies in CI/CD with `--policy <pack>` (exits with status code `2` on policy violations) or inspect all packs via `pqaudit policies`.

## Built-In Policy Packs

| Policy ID | Aliases | Authority | Deadline | Enforcement Summary |
|---|---|---|---|---|
| `nist-ir-8547` | `nist`, `nist-2030` | NIST (US) | 2030 deprecation / 2035 disallowance | Denies classically broken primitives, `<2048`-bit RSA, expired certs, and internet-facing HNDL; warns on Shor-broken assets needing migration ahead of 2030. |
| `cnsa-2.0` | `cnsa`, `cnsa2` | NSA (US NSS) | 2025-2033 phased transition | Strict CNSA 2.0 check: denies `prohibited` and `deprecated` primitives (`RSA`, `ECDSA`, `ECDH`, `X25519`, `Ed25519`, `AES-128`, `SHA-256`) and classical live TLS/SSH probes. |
| `omb-m-23-02` | `omb`, `m-23-02` | US OMB | Annual inventory + priority HNDL | Denies classically broken/expired assets and active internet-facing HNDL; flags unknown & Shor-broken crypto for federal inventory tracking. |
| `eu-pqc` | `eu`, `eu-nis2` | European Commission | 2026 inventory / 2030 high-risk / 2035 full | Denies classically broken/expired/HNDL assets; warns on Shor-broken primitives and agility blockers (`PINNED_PUBLIC_KEY`, `MIDDLEBOX_MLKEM_DROP`). |
| `uk-ncsc` | `ncsc`, `uk` | UK NCSC | 2028 discovery / 2031 priority / 2035 complete | Denies classically broken/expired/HNDL risks; warns on Shor-broken assets and agility blockers ahead of 2028 planning cutoff. |
| `hyperscaler-2029` | `2029`, `hyperscaler` | Industry Consensus (Google / Microsoft) | 2029 hybrid TLS & core PQC | Denies classically broken, active HNDL, internet-facing classical KEX, and any probed live TLS/SSH endpoint lacking hybrid ML-KEM/PQC KEX. |

## CLI Usage & Custom `pqaudit.toml` Rules

```bash
# Enforce NIST IR 8547 across a repo and live endpoints
pqaudit audit --no-env --path . --host api.example.com --policy nist-ir-8547

# Enforce strict NSA CNSA 2.0 on an offline packet capture
pqaudit pcap capture.pcapng --policy cnsa-2.0
```

Extend or override any built-in pack in `pqaudit.toml`:

```toml
[policy]
pack = "nist-ir-8547"
deny = ["MD5", "SHA-1", "AES-128"]
warn = ["SHA-256"]
allow = ["X25519"]
```
