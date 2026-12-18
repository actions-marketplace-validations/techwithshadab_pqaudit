# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` | Yes (active security fixes) |
| `< 1.0` | No (upgrade to `1.x`) |

## Security Guarantees of `pqaudit`

- **Offline by default**: `pqaudit` makes **zero network calls** unless you explicitly opt in via `--host`, `--ssh`, `--targets-file`, `--discover-ct`, or `--probe-mcp`.
- **No private key exposure**: When inspecting SSH or PKCS#8 key files, `pqaudit` reads only unencrypted headers and public algorithm OIDs; private key material is never printed, serialized into reports, or transmitted.
- **Zero third-party runtime dependencies**: Minimises supply-chain attack surface.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please use **GitHub Private Vulnerability Reporting** under the repository's
**Security → Advisories → Report a vulnerability** tab:
`https://github.com/techwithshadab/pqaudit/security/advisories/new`

Please include:
- Affected version (`pqaudit --version`) and Python version
- Steps to reproduce or proof-of-concept input (e.g., malformed DER/PEM/config causing crash or mis-classification)
- Potential impact

We aim to acknowledge reports within **72 hours** and provide a coordinated fix timeline.
