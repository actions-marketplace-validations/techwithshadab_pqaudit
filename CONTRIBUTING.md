# Contributing to `pqcheck` (PostQuantum Commons)

Thank you for helping make post-quantum readiness accessible to small organisations!

## Core Design Principles

Before opening an issue or pull request, keep these non-negotiable invariants in mind:

1. **Zero external runtime dependencies**: `pqcheck` must run on **Python ≥ 3.10 standard library only** so small clinics, NGOs, and municipal teams can run it anywhere without dependency conflicts.
2. **Fail closed on unknown cryptography**: Unrecognised algorithms are always flagged as `Exposure.UNKNOWN` (`manual review`), never assumed safe.
3. **Never expose private key material**: Key scanners may inspect only unencrypted headers and public algorithm OIDs — never read, log, or serialize private key scalars or passphrases.
4. **Authoritative standards citations**: Any change to [`pqcheck/classify.py`](pqcheck/classify.py) or [`pqcheck/standards.py`](pqcheck/standards.py) must cite an authoritative standard (NIST, NSA CNSA 2.0, IETF, ISO, BSI, ANSSI, or UK NCSC) and update [`docs/PQC_STANDARDS_LOG.md`](docs/PQC_STANDARDS_LOG.md).

---

## Development Setup

```bash
git clone https://github.com/techwithshadab/pqcheck.git
cd pqcheck
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

Verify packaging and self-audit locally before opening a PR:

```bash
python3 -m pqcheck audit --no-env --path . --fail-on p0
python3 -m build --no-isolation --outdir /tmp/pqcheck-dist-check
```

---

## Issue & Pull Request Workflow

### Opening an Issue
Use one of our structured [Issue Templates](.github/ISSUE_TEMPLATE/):
- **Bug Report**: include `pqcheck --version`, Python version, OS, and minimal reproduction steps.
- **Feature / Scanner Request**: describe the target ecosystem/format and how it helps small organisations.
- **Crypto Rule / PQC Standard Update**: include the authoritative publication URL (e.g., NIST CSRC, NSA CNSA 2.0, IETF RFC).

### Pull Request Process & Gatekeeping
1. Fork the repository and create a descriptive feature branch (`feat/...`, `fix/...`, `docs/...`).
2. Follow **Conventional Commits** for your PR title (enforced by CI):
   - `feat: add nginx hybrid group detection`
   - `fix: handle multiline TOML arrays on Python 3.10`
   - `docs: update PQC standards log with NIST FIPS 206`
   - `chore:`, `ci:`, `refactor:`, `test:`, `security:`
3. Ensure all automated gates pass:
   - Unit & integration tests across Python `3.10`, `3.11`, and `3.12`
   - Clean wheel/sdist build & zero-runtime-dependency check
   - `pqcheck` self-audit (`--fail-on p0`) & SARIF validity
   - PR title lint & checklist verification
4. **Maintainer approval required**: `main` is branch-protected. No pull request may be merged without CODEOWNER approval (`@techwithshadab`) and passing CI checks.

---

## Adding a Cryptographic Rule or Scanner

1. Add the canonical rule (with `standards` and `cnsa2_status`) and aliases in [`pqcheck/classify.py`](pqcheck/classify.py).
2. Update [`docs/PQC_STANDARDS_LOG.md`](docs/PQC_STANDARDS_LOG.md) and [`pqcheck/standards.py`](pqcheck/standards.py) if introducing a new standard or deadline.
3. Add unit tests in `tests/` covering positive matches, aliases, and edge cases.
4. Run `pytest -v` — `tests/test_release.py` automatically verifies rule and alias invariants.
