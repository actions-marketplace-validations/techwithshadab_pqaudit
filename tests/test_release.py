import json
from pathlib import Path
import re

import pqaudit
from pqaudit.classify import _ALIASES, _RULES, Category, Exposure


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_public_api_exports_and_versions():
    assert re.fullmatch(r"\d+\.\d+\.\d+(\.dev\d+)?", pqaudit.__version__)
    assert pqaudit.ORGANIZATION == "Shadab Hussain"
    assert pqaudit.AUDIT_SCHEMA_VERSION == "1.0.0"
    assert pqaudit.DIFF_SCHEMA_VERSION == "1.0.0"
    assert pqaudit.CBOM_SPEC_VERSION == "1.6"

    for symbol in pqaudit.__all__:
        assert hasattr(pqaudit, symbol), f"Missing exported symbol: {symbol}"


def test_classifier_rule_and_alias_invariants():
    for key, finding in _RULES.items():
        assert finding.primitive.strip()
        assert isinstance(finding.exposure, Exposure)
        assert isinstance(finding.category, Category)
        assert finding.replacement.strip()
        assert finding.rationale.strip()
        assert finding.exposure is not Exposure.UNKNOWN

    for alias, target in _ALIASES.items():
        assert target in _RULES, f"Alias '{alias}' points to missing canonical rule '{target}'"


def test_versioned_schemas_match_generated_outputs():
    schemas_dir = REPO_ROOT / "docs" / "schemas"
    audit_schema = json.loads((schemas_dir / "audit-v1.schema.json").read_text(encoding="utf-8"))
    diff_schema = json.loads((schemas_dir / "diff-v1.schema.json").read_text(encoding="utf-8"))
    cbom_schema = json.loads((schemas_dir / "cbom-v1.6.schema.json").read_text(encoding="utf-8"))

    # Audit report conformance
    items = [
        pqaudit.make_discovery(
            source="config",
            location="nginx.conf",
            primitive="rsa",
            detail="RSA cert",
            internet_facing=True,
        ),
        pqaudit.make_discovery(
            source="config",
            location="sshd_config",
            primitive="x25519mlkem768",
            detail="Hybrid PQC KEX",
            internet_facing=True,
        ),
    ]
    plan = pqaudit.build_remediation_plan(items, data_lifetime_years=10.0, quantum_horizon_years=10.0)
    report = pqaudit.AuditReport(
        environment=pqaudit.ScanResult("3.12.8", "OpenSSL 3.0.15", ()),
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        plan=plan,
        scanned_paths=(".",),
    )
    audit_payload = json.loads(pqaudit.render_json(report))
    for req in audit_schema["required"]:
        assert req in audit_payload, f"Audit output missing required key: {req}"
    assert audit_payload["schema_version"] == audit_schema["properties"]["schema_version"]["const"]
    assert audit_payload["tool"] == "pqaudit"
    assert audit_payload["organization"] == "Shadab Hussain"

    # Diff report conformance
    diff_payload = json.loads(pqaudit.render_diff_json(pqaudit.diff_reports(audit_payload, audit_payload)))
    for req in diff_schema["required"]:
        assert req in diff_payload, f"Diff output missing required key: {req}"
    assert diff_payload["schema_version"] == diff_schema["properties"]["schema_version"]["const"]

    # CBOM conformance
    cbom_payload = json.loads(pqaudit.render_cbom(report))
    for req in cbom_schema["required"]:
        assert req in cbom_payload, f"CBOM output missing required key: {req}"
    assert cbom_payload["bomFormat"] == "CycloneDX"
    assert cbom_payload["specVersion"] == "1.6"
    for comp in cbom_payload["components"]:
        for req in cbom_schema["properties"]["components"]["items"]["required"]:
            assert req in comp


def test_documentation_and_playbooks_present():
    required_docs = [
        REPO_ROOT / "CONTRIBUTING.md",
        REPO_ROOT / "CLA.md",
        REPO_ROOT / "NOTICE",
        REPO_ROOT / "CODE_OF_CONDUCT.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "CHANGELOG.md",
        REPO_ROOT / "docs" / "ROADMAP.md",
        REPO_ROOT / "docs" / "API.md",
        REPO_ROOT / "docs" / "CRYPTO_METHODOLOGY.md",
        REPO_ROOT / "docs" / "PQC_STANDARDS_LOG.md",
        REPO_ROOT / "docs" / "reports" / "oss-benchmark-2026.md",
        REPO_ROOT / "docs" / "playbooks" / "tls-hybrid-pqc.md",
        REPO_ROOT / "docs" / "playbooks" / "openssh-hybrid-kex.md",
        REPO_ROOT / "docs" / "playbooks" / "data-at-rest-aes256.md",
    ]
    for path in required_docs:
        assert path.is_file(), f"Missing documentation file: {path}"
