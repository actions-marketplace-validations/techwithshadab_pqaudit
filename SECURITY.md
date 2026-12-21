# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` | Yes (active security fixes) |
| `< 1.0` | No (upgrade to `1.x`) |

## Security Guarantees of `pqaudit`

- **Offline by default**: `pqaudit` makes **zero network calls** unless you explicitly opt in via `--host`, `--ssh`, `--targets-file`, `--discover-ct`, or `--probe-mcp`.
- **No private key exposure**: When inspecting SSH or PKCS#8 key files, `pqaudit` reads only unencrypted headers and public algorithm OIDs; private key material is never printed, serialized into reports, or transmitted.
- **Cloud inventory is read-only and opt-in**: `--aws-region` issues only
  `List*` and `Describe*` calls to KMS and ACM. Credentials are read from the
  standard environment variables, are never written to reports or logs, and are
  never persisted. The feature is experimental: it is unit-tested against
  recorded API responses, not yet integration-tested against a live account.
- **Zero third-party runtime dependencies**: Minimises supply-chain attack surface.

## Security Advisories

### 2026-12-20: `remediate --apply` could write outside the scanned tree and corrupt source files

**Affected:** `pqaudit` 1.0.0 through 1.0.2 (published on PyPI).
**Fixed in:** 1.0.3.
**Affected command:** `pqaudit remediate --apply` only. Remediation is dry-run by
default, so an installation that never passed `--apply` was never exposed. No
other subcommand writes to disk.

Two defects in remediation, both found during a pre-release audit of 1.0.3
rather than reported from the field:

1. **Arbitrary file write through a symlink.** Remediation discovery walked the
   target tree with `rglob` instead of the symlink-skipping walker the other
   scanners use. A symlink inside the scanned tree, named so it looked like a
   config (`sshd_config`, `nginx.conf`) and pointing anywhere on the
   filesystem, became a remediation target, and `--apply` wrote through it,
   along with its `.bak`. Running `--apply` over a tree you do not control, such
   as a fork's pull request in CI or an extracted archive, therefore allowed a
   write to an arbitrary path with the privileges of the running user.

2. **Source and documentation files rewritten as configs.** The config-format
   detector sniffed file *content* for directives such as `Ciphers` or
   `ssl_protocols` without checking the file could be a config at all. A Python
   module, Markdown page or JSON file that merely mentioned one of those
   directives was treated as a server config, and `--apply` rewrote it. For an
   OpenSSH match this appended a `KexAlgorithms` line to the end of the file,
   leaving a Python module with a `SyntaxError`. This required no hostile input:
   `pqaudit remediate . --apply` on an ordinary repository was enough.

**Fixes in 1.0.3.** Symlinks are skipped during discovery;
`apply_remediation_patches` accepts a `root` and validates every target before
writing any of them, aborting the run on an escaping path; content sniffing is
confined to files whose names could plausibly be configs, while unambiguous
names such as `sshd_config` are still detected. Each is covered by regression
tests.

**If you are on 1.0.2 or earlier:** upgrade to 1.0.3. If you cannot upgrade
immediately, drop `--apply` and use the default dry-run output, which only
prints diffs, or restrict `--apply` to trees you control. Check any tree you
previously ran `--apply` over for unintended edits, including stray `.bak`
files and appended `KexAlgorithms` lines at the end of source files.

## Supply Chain

You are being asked to run this against your own infrastructure, so here is
exactly how a release is produced and what you can check independently.

**Releases are built and published by CI from a tag, never from a laptop.**
`.github/workflows/release.yml` runs on a `v*.*.*` tag push and performs the
full test suite before it builds anything.

- **PyPI Trusted Publishing.** Publication uses OIDC (`id-token: write`) against
  a named `pypi` environment. There is no long-lived API token stored in the
  repository to steal or leak.
- **Build provenance attestations.** Both the distributions and the container
  image are attested with `actions/attest-build-provenance`, binding each
  artifact to the workflow, repository and commit that produced it. Verify with:

  ```bash
  gh attestation verify --owner techwithshadab pqaudit-<version>-py3-none-any.whl
  ```

- **SHA-256 checksums** for every distribution are published as a release asset
  (`SHA256SUMS.txt`).
- **pqaudit's own CBOM** is generated during the release and attached as
  `pqaudit-cbom.json`, so the tool's cryptographic inventory ships with it.
- **The container image** is built in CI from the same tag and pushed to
  `ghcr.io/techwithshadab/pqaudit`, attested the same way. It is not built or
  pushed from a developer machine.

**Zero third-party runtime dependencies** is a supply-chain property, not a
convenience claim: there is no transitive dependency tree to compromise. Verify
it yourself in a clean environment:

```bash
python -m venv /tmp/v && /tmp/v/bin/pip install pqaudit && /tmp/v/bin/pip list
```

Nothing but `pqaudit` itself should appear alongside `pip` and `setuptools`.

**What this does not cover.** These controls protect the path from tagged
commit to published artifact. They say nothing about whether the code is
correct, which is what the advisories above are for, and they do not apply to
anything installed from a fork or a branch.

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
