# CI Failure Modes & Troubleshooting Guide

This guide documents common CI workflow failure modes observed in `pqcheck` and how to resolve them cleanly.

---

## 1. `ModuleNotFoundError: No module named 'setuptools'` on Python 3.12+
- **Symptom**: `python -m build --no-isolation` fails on GitHub Actions `ubuntu-latest` Python 3.12 runners because Python 3.12 omits `setuptools` from default environments.
- **Root Cause**: `--no-isolation` bypasses PEP 517 build-environment provisioning.
- **Fix**: Always run `python -m build --outdir /tmp/pqcheck-dist` (with build isolation enabled) in CI so `pyproject.toml`'s `[build-system]` installs `setuptools>=77`.

## 2. `PR Gatekeeper / pr-lint` Fails on PR Title
- **Symptom**: `ERROR: PR title does not follow Conventional Commits`.
- **Fix**: Prefix the PR title with one of `feat:`, `fix:`, `docs:`, `style:`, `refactor:`, `perf:`, `test:`, `build:`, `ci:`, `chore:`, `revert:`, or `security:` (optionally with a scope like `feat(scanners): ...`).

## 3. `Rule-change test gate` Fails After Editing `pqcheck/classify.py`
- **Symptom**: `ERROR: Changes to pqcheck/classify.py must include test updates under tests/.`
- **Fix**: Add at least one unit test under `tests/` covering the added/modified primitive or alias, and update `docs/PQC_STANDARDS_LOG.md` with the authoritative citation.

## 4. `pqcheck audit --fail-on p0` Exits With Code `2`
- **Symptom**: `self-audit` or downstream consumer CI exits with code `2`.
- **Root Cause**: One or more `P0` findings (classically broken crypto, expired certificates, or internet-facing HNDL assets exceeding Mosca's threshold) were detected.
- **Fix**:
  - Remediate the finding using the recommended playbook in `docs/playbooks/`.
  - For intentional non-cryptographic uses in source code (e.g., an MD5 cache key), add an explicit inline suppression comment: `# pqcheck: ignore` (or `// pqcheck: ignore`).
  - Test fixture directories (`tests/`, `test/`, `fixtures/`, `testdata/`, `*_test.go`) are excluded by default unless `--include-tests` is passed.

## 5. Dependabot PRs Out-of-Date After Merging Another PR (`strict: true`)
- **Symptom**: Merging one Dependabot PR causes remaining open Dependabot PRs to show *"This branch is out-of-date with the base branch"* under `main` branch protection.
- **Fix**: Dependabot automatically rebases open PRs within ~30 seconds (or comment `@dependabot rebase`). Grouping all `github-actions` updates in `.github/dependabot.yml` minimizes sequential rebases going forward.

## 6. SARIF Upload (`github/codeql-action/upload-sarif`) Permission Errors
- **Symptom**: Fork PRs cannot write `security-events` to the upstream repository.
- **Fix**: The `self-audit` job sets `security-events: write` and marks SARIF upload with `continue-on-error: true` so fork PRs still enforce `--fail-on p0` without failing on fork token permissions.
