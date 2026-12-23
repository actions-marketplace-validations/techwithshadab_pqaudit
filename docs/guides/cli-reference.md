# CLI Reference & Examples

`pqaudit` provides **14 focused subcommands** (accessible via `pqaudit <command>` or `python -m pqaudit <command>`).

| Subcommand | Purpose |
|---|---|
| `audit` | Full discovery, Scoring v2 assessment, policy enforcement, and report export |
| `scan` | Fast cryptographic inventory across local paths, fleet files, CT logs, TLS, and SSH |
| `classify` | Look up any primitive against 95+ NIST FIPS 203/204/205 and NSA CNSA 2.0 rules |
| `standards` | Display the living registry of authoritative PQC standards and deadlines |
| `policies` | List all 8 built-in compliance policy packs |
| `pcap` | Passively inspect `.pcap` and `.pcapng` captures offline for TLS & SSH handshakes |
| `remediate` | Show fixes for server configs, Terraform, CloudFormation and Envoy, or `--apply` them with a test and a rollback |
| `verify-fix` | Check that a fix worked: scan the changed file or probe the server again |
| `check-rules` | Run the detection rules of a JSON file on their own examples |
| `aggregate` | Merge JSON audit reports & CBOMs into an org-wide portfolio dashboard |
| `diff` | Compare baseline vs. current JSON snapshots with Readiness/Agility/Maturity deltas |
| `enrich-sbom` | Ingest a CycloneDX or SPDX SBOM JSON and output an enriched CycloneDX CBOM |
| `init` | Generate a sector-tailored `pqaudit.toml` starter configuration |
| `mcp` | Launch the zero-dependency JSON-RPC 2.0 MCP server over stdio |

---

## `pqaudit audit`

```bash
pqaudit audit [options]
```

Key flags:
- `--path PATH`: Directory or file to scan (repeatable)
- `--host TARGET`: Live TLS endpoint (repeatable): `host[:port]`, or with a scheme for mail (`smtp://`, `imap://`, `pop3://`), databases (`postgres://`, `mysql://`), directories (`ldap://`, `ldaps://`), HTTP/3 (`h3://`) and DNS over QUIC (`doq://`)
- `--ssh TARGET`: Live SSHv2 endpoint (`host[:port]` or `ssh://host[:port]`, repeatable)
- `--targets-file FILE`: Bulk newline-delimited TLS/STARTTLS/SSH fleet target file (repeatable)
- `--discover-ct DOMAIN`: Opt-in Certificate Transparency subdomain discovery (`--ct-max-hosts 50`)
- `--probe-mcp`: Opt-in live TLS hybrid ML-KEM probing for remote `https://` MCP servers in `mcp.json`
- `--org-profile PROFILE`: Calibrate Mosca's `X`, `Y`, `Z` (`startup`, `smb`, `enterprise`, `regulated-fin-health`, `gov-defense`)
- `--target-type TYPE`: Opt-in target context (`app`, `library`, `crypto-library`, `protocol`, `infra`, `ai-agent`, `consensus-bound`; default `app`)
- `--include-test-paths`: Score cryptography in test, fixture, example and documentation paths. Excluded by default
- `--data-lifetime YEARS` / `--horizon YEARS`: Override Mosca's `X` and `Z`. Without `--horizon`, `Z` is the years left until 2035, after which NIST IR 8547 disallows RSA, elliptic curves and Diffie-Hellman
- `--baseline REPORT.json`: Compare with an earlier `--format json` report of the same paths. `--fail-on` and `--policy` then fail only on findings that were not in it. A finding that only moved to another line is not new, and the report lists what is. Live endpoint checks (`--require-pq-kex`) always count
- `--policy PACK`: Enforce a compliance pack (`nist-ir-8547`, `cnsa-2.0`, `omb-m-23-02`, `eu-pqc`, `uk-ncsc`, `hyperscaler-2029`)
- `--min-confidence LEVEL`: Minimum discovery confidence (`high`, `medium`, `low`)
- `--view VIEW`: Persona output (`developer`, `executive`, `auditor`, `agent`)
- `--format FORMAT`: `text`, `markdown`, `json`, `cbom`, `sarif`, `html`
- `--cbom-spec 1.6|1.7`: CycloneDX version for `--format cbom`. 1.6 is the default; 1.7 adds algorithm families and curves
- `--rules FILE`: JSON file with [detection rules of your own](rule-files.md) (repeatable)
- `--output FILE` / `--badge FILE`: Save rendered report and/or SVG badge
- `--fail-on LEVEL`: CI exit code `2` on findings at or above `p0`, `p1`, `p2`, or `p3`. Case-insensitive, so the `P0` form printed in the report is accepted too
- `--require-pq-kex`: CI exit code `2` unless every live TLS probe **negotiates** a hybrid or pure PQC group and every SSH probe offers one. A TLS server that supports hybrid but prefers a classical group fails
- `--aws-region REGION`: **experimental.** Inventory AWS KMS keys and ACM
  certificates in that region, read-only. Only `List*` and `Describe*` calls are
  made; nothing is created, changed or deleted. Credentials are read from
  `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`, and are
  never stored or logged. Requests are signed with SigV4 implemented on the
  standard library, so there is still no runtime dependency. Narrow it with
  `--aws-service kms` or `--aws-service acm`.
- `--gcp-project PROJECT` / `--azure-vault VAULT`: **experimental.** The same for Google Cloud KMS and Azure Key
  Vault (repeatable), see [Keys in the Cloud](#keys-in-the-cloud)
- `--require-mlkem`: stricter form of the above. The SSH side must advertise FIPS 203
  ML-KEM; `sntrup761x25519-sha512@openssh.com` alone fails the gate, because it is
  post-quantum but not a NIST standard and satisfies neither CNSA 2.0 nor NIST IR 8547
- `--no-env`: Skip local Python/OpenSSL environment inspection
- `--include-tests`: Include test and fixture directories

### Practical Examples

```bash
# Executive 1-page Markdown summary for regulated banking/healthcare
pqaudit audit --no-env --path . --org-profile regulated-fin-health --view executive --format markdown

# AI/Agentic repo audit with live remote MCP probing and agent JSON output
pqaudit audit --no-env --path . --target-type ai-agent --probe-mcp --view agent

# Cryptographic library audit filtering to high-confidence findings only
pqaudit audit --no-env --path . --target-type library --min-confidence high --fail-on p0

# Fleet audit combining a target file + CT discovery + 2029 Hyperscaler policy
pqaudit audit --no-env --targets-file fleet.txt --discover-ct example.com --policy hyperscaler-2029
```

### Keys in the Cloud

Keys that a cloud service holds are in no file. pqaudit can ask which ones there are. It only lists and reads,
and it needs nothing installed besides itself. These options are experimental: they are tested against recorded
answers, and not against real accounts.

```bash
# AWS: KMS keys and ACM certificates of one region
pqaudit audit --no-env --aws-region eu-west-1

# Google Cloud: every enabled key version of a project, in all locations or in one
export CLOUDSDK_AUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)"
pqaudit audit --no-env --gcp-project my-project --gcp-location europe-west1

# Azure: the enabled keys and certificates of a vault or a Managed HSM
export AZURE_ACCESS_TOKEN="$(az account get-access-token --resource https://vault.azure.net --query accessToken -o tsv)"
pqaudit audit --no-env --azure-vault my-vault
```

The role Cloud KMS Viewer is enough in Google Cloud, and Key Vault Reader in Azure. A Managed HSM takes its address
(`https://my-hsm.managedhsm.azure.net`) and a token for `https://managedhsm.azure.net`. The token goes to the provider
and nowhere else: pqaudit follows no redirect with it, and never stores or shows it.

---

## `pqaudit pcap`

```bash
pqaudit pcap capture.pcapng --policy hyperscaler-2029 --format html --output pcap-report.html
pqaudit pcap capture.pcap --require-pq-kex --format json
```

## `pqaudit remediate`

```bash
# Dry-run unified diff (safe default, writes nothing)
pqaudit remediate ./infra/ --format diff

# Apply: back up, change, let the server test it, scan again, and undo what the server refuses
sudo pqaudit remediate /etc/nginx --apply

# Test files that are not in the server's own folder too. Only for files you trust
pqaudit remediate ./infra/nginx.conf --apply --test
```

- `--test`: also test files outside the server's own config folder. A config can load code, so use it only for files you trust
- `--no-test`: write the changes without asking the server
- `--require-test`: leave a file alone when no server here can test it
- `--no-backup`: keep no `.bak` copy
- `--format diff|text|json`: `text` and `json` also list the fixes that need a decision from you

The exit code with `--apply` is `0` when every change holds, `1` when a file was put back, left alone or fixed in part, and `2` for an error. See [the guide](remediation-portfolio.md) for what each result means.

## `pqaudit verify-fix`

```bash
# After a change: is anything urgent left in this file?
pqaudit verify-fix --path /etc/nginx/nginx.conf

# After a reload: does the server really agree on ML-KEM?
pqaudit verify-fix --host example.com --host ssh://example.com:22

# Are the findings of last week's report gone from this folder?
pqaudit verify-fix --path ./infra --baseline last-week.json
```

`--primitive sha-1` looks at one algorithm only. The exit code is `0` for fixed, `1` for not fixed, and `2` when something could not be checked, which is never reported as fixed.

## `pqaudit check-rules`

```bash
pqaudit check-rules our-rules.json
pqaudit audit --path . --rules our-rules.json
```

## `pqaudit aggregate`

```bash
# Merge a directory of repo JSON reports and CBOMs into an Executive HTML dashboard
pqaudit aggregate ./org-reports/ --format html --output org-dashboard.html

# Compare against a prior quarter portfolio snapshot for burn-down trends
pqaudit aggregate ./q2-reports/ --baseline q1-portfolio.json --format markdown
```

## `pqaudit mcp`

```bash
# File tools read only the folder the server starts in, plus every --root
pqaudit mcp --root ./service-a --root ./service-b

# Also let the probe tools reach loopback, private and metadata addresses
pqaudit mcp --allow-private
```

See the [MCP server guide](mcp-server.md) for what the limits cover.

## `pqaudit classify` & `pqaudit standards`

```bash
pqaudit classify rsa-2048
pqaudit classify secp256k1
pqaudit classify ml-kem-1024 --format json
pqaudit classify --list
pqaudit standards
```
