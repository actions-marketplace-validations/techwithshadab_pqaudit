# Configuration (`pqaudit.toml`) & Inline Suppressions

`pqaudit audit` automatically loads `pqaudit.toml` from the current directory (or pass `--config path/to/pqaudit.toml`).

Generate a sector starter config with `pqaudit init`:

```bash
# Profiles: default, clinic, ngo, local-gov, startup
pqaudit init --profile clinic
```

---

## Complete `pqaudit.toml` Reference

```toml
[audit]
data_lifetime_years = 10
# quantum_horizon_years = 10           # default: the years left until 2035 (NIST IR 8547)
paths = ["src", "infra"]
rules = ["our-rules.json"]             # detection rules of your own, see the rule file guide
hosts = ["api.example.com:443", "smtp://mail.example.com:587"]
ssh_hosts = ["bastion.example.com:22"]
targets_files = ["fleet-targets.txt"]
no_env = true
fail_on = "p0"

[scoring]
org_profile = "regulated-fin-health"   # startup | smb | enterprise | regulated-fin-health | gov-defense
target_type = "app"                    # app | library | crypto-library | protocol | infra | ai-agent | consensus-bound

[policy]
pack = "nist-ir-8547"                  # nist-ir-8547 | cnsa-2.0 | omb-m-23-02 | eu-pqc | uk-ncsc | hyperscaler-2029
deny = ["MD5", "SHA-1", "3DES", "RC4"]
warn = ["AES-128", "SHA-256"]
allow = ["X25519"]

# Per-asset CARAF overrides (longest matching glob pattern wins)
[assets."payments/**"]
data_lifetime_years = 20
data_tier = "regulated"                # public | internal | confidential | regulated | sovereign
usage_role = "confidentiality_transit" # confidentiality_transit | confidentiality_at_rest | long_term_signing | ephemeral_auth | non_security

[assets."auth/jwt.py*"]
data_lifetime_years = 0.01
data_tier = "confidential"
usage_role = "ephemeral_auth"

[assets."vendor/hsm/**"]
data_lifetime_years = 15
migration_years = 3.5                  # Override third-party vendor migration timeline (Mosca Y)
```

---

## Audited Inline Suppressions

Instead of silently ignoring findings, `pqaudit` records every inline suppression into a dedicated **Suppressed Findings Audit Trail** across JSON, text, Markdown, and HTML reports for auditor review.

```python
import hashlib

# Recorded in Suppressed Findings Audit Trail with reason
blob_id = hashlib.sha1(payload).hexdigest()  # pqaudit: ignore reason="Git object blob hash, non-security"
```

```python
# Automatic zero-deduction handling in Python AST (no suppression comment needed):
cache_key = hashlib.md5(raw_key, usedforsecurity=False).hexdigest()
```
