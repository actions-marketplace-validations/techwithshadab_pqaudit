# Compliance Policy Packs

Enforce authoritative post-quantum migration policies in CI/CD with `--policy <pack>` (exits with status code `2` on policy violations) or inspect all packs via `pqaudit policies`.

## Built-In Policy Packs

| Policy ID | Aliases | Authority | Deadline | Enforcement Summary |
|---|---|---|---|---|
| `nist-ir-8547` | `nist`, `nist-2030` | NIST (US) | 2030 deprecation / 2035 disallowance | Denies classically broken primitives, `<2048`-bit RSA, expired certs, and internet-facing HNDL; warns on Shor-broken assets needing migration ahead of 2030. |
| `cnsa-2.0` | `cnsa`, `cnsa2` | NSA (US NSS) | 2027 acquisitions / 2030 phase-out / 2031 mandated use | Strict CNSA 2.0 check: denies `prohibited` and `deprecated` primitives (`RSA`, `ECDSA`, `ECDH`, `X25519`, `Ed25519`, `AES-128`, `SHA-256`) and classical live TLS/SSH probes. |
| `eo-14412` | `eo`, `14412`, `federal` | US Executive Office of the President | HVA key establishment 2030-12-31 / signatures 2031-12-31 | Accelerated federal posture from EO 14412 (2026-06-22), scheduled by NIST IR 8547. Denies classically broken or expired assets, active internet-facing HNDL, and any probed live TLS/SSH endpoint without **FIPS 203 ML-KEM** key establishment. |
| `omb-m-26-15` | `omb`, `m-26-15`, `omb-2026` | US OMB | Agency migration plan + prioritised HVA remediation | Implements OMB M-26-15 (2026-06-24), which operationalises EO 14412. Denies classically broken/expired assets and active HNDL; treats unknown cryptography as an **inventory gap**, since a complete inventory is a required element of the agency migration plan. |
| `omb-m-23-02` | `m-23-02` | US OMB | Annual inventory + priority HNDL | Denies classically broken/expired assets and active internet-facing HNDL; flags unknown & Shor-broken crypto for federal inventory tracking. |
| `eu-pqc` | `eu`, `eu-nis2` | European Commission | 2026 inventory / 2030 high-risk / 2035 full | Denies classically broken/expired/HNDL assets; warns on Shor-broken primitives and agility blockers (`PINNED_PUBLIC_KEY`, `MIDDLEBOX_MLKEM_DROP`). |
| `uk-ncsc` | `ncsc`, `uk` | UK NCSC | 2028 discovery / 2031 priority / 2035 complete | Denies classically broken/expired/HNDL risks; warns on Shor-broken assets and agility blockers ahead of 2028 planning cutoff. |
| `hyperscaler-2029` | `2029`, `hyperscaler` | Industry Consensus (Google / Microsoft) | 2029 hybrid TLS & core PQC | Denies classically broken, active HNDL, internet-facing classical KEX, and any probed live TLS/SSH endpoint lacking hybrid ML-KEM/PQC KEX. |

!!! info "Which US federal pack should I use?"
    `omb-m-26-15` is the current one. Executive Order 14412 (22 June 2026) and OMB
    M-26-15 (24 June 2026) replaced the 2022 inventory-only posture of M-23-02, and
    final NIST IR 8547 (27 October 2026) set the schedule: quantum-vulnerable
    public-key cryptography is deprecated after 2030 and disallowed after 2035, with
    federal high value assets needing post-quantum key establishment by 31 December
    2030 and post-quantum signatures by 31 December 2031. `omb-m-23-02` is retained
    for historical comparison. The bare alias `omb` resolves to `omb-m-26-15`.

!!! warning "ML-KEM is not the same as any post-quantum algorithm"
    `cnsa-2.0` and `eo-14412` require **FIPS 203 ML-KEM** specifically. A host
    advertising only `sntrup761x25519-sha512@openssh.com`, an OpenSSH default since
    9.0, is genuinely post-quantum but is **not** NIST-standardised and does not
    satisfy either pack. `hyperscaler-2029` accepts any hybrid post-quantum key
    agreement. pqaudit reports the two families separately rather than collapsing
    them into a single yes/no.

## Results Rule by Rule

Text, Markdown and JSON reports list every rule of the pack with its result and where it comes from:

```
Policy Rules (US Executive Order 14412 Accelerated Federal PQC Migration):
  PASS        No certificate has expired [RFC 5280, section 6.1.3 (a pqaudit check)]
  FAIL        TLS servers agree on keys with ML-KEM (FIPS 203) (1) [Executive Order 14412, section 4(b)]
  NOT CHECKED SSH servers offer ML-KEM (FIPS 203) [Executive Order 14412, section 4(b)]
```

- `(a pqaudit check)`, or `"basis": "pqaudit"` in JSON, marks a rule that pqaudit adds to every pack. The document itself does not ask for it, so do not quote it as if it did.
- `NOT CHECKED` means there was nothing to test the rule on, such as an SSH rule without `--ssh`. It is not a pass.

`pqaudit policies` prints the rules and sources of every pack. Agents get the same from the MCP tool `evaluate_policy`. This is a technical check against published text, and not legal advice or a certification.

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
