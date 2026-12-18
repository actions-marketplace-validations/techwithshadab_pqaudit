## Summary

<!-- Describe what this PR changes and why. Link any related issues below. -->

Fixes #

## Type of Change

- [ ] Bug fix (`fix:`)
- [ ] New feature or scanner (`feat:`)
- [ ] Cryptographic rule / PQC standard update (`feat:` / `docs:`)
- [ ] Documentation or playbook update (`docs:`)
- [ ] CI / tooling / refactor (`ci:` / `chore:` / `refactor:`)

## Authoritative Standard Citation (if touching `classify.py` or `standards.py`)

<!-- Link NIST FIPS, NSA CNSA 2.0, IETF RFC, BSI, ANSSI, or UK NCSC publication -->
- Source URL:
- Updated `docs/PQC_STANDARDS_LOG.md`? (Yes / N/A)

## Gatekeeper Checklist

- [ ] PR title follows Conventional Commits (`feat:`, `fix:`, `docs:`, `ci:`, `chore:`, `refactor:`, `test:`, `security:`)
- [ ] Preserves **zero external runtime dependencies** (`dependencies = []` in `pyproject.toml`)
- [ ] Does not read, log, or serialize private key material
- [ ] Added/updated unit & integration tests (`pytest -v` passes)
- [ ] Verified `pqaudit audit --no-env --path . --fail-on p0` passes with zero false positives
- [ ] Updated docs/schemas if CLI flags, public API, or JSON schemas changed
- [ ] I agree to the terms of the [Contributor License Agreement (CLA.md)](../CLA.md) for this contribution
