# pqcheck — Public Python API (`v1.2.0`, PostQuantum Commons)

All symbols listed in `pqcheck.__all__` follow **Semantic Versioning (SemVer 2.0.0)**:
- Breaking changes to function signatures, dataclasses, or JSON schema required fields bump the **major** version.
- Additive primitives, scanners, or optional fields bump the **minor** version.
- Bug fixes and documentation updates bump the **patch** version.

> **Backwards compatibility:** Importing from `qrc` and invoking the `qrc` CLI alias
> remain supported and forward directly to `pqcheck`.

## Core Functions

```python
import pqcheck

# 1. Classify a primitive
finding = pqcheck.classify("rsa-2048")
print(finding.primitive, finding.exposure.value, finding.replacement)

# 2. Discover cryptography across environment, files, and optional TLS endpoints
discoveries = list(pqcheck.discover_environment())
discoveries.extend(pqcheck.scan_path("."))
probe, tls_items = pqcheck.discover_tls_endpoint("example.com:443")
discoveries.extend(tls_items)

# 3. Apply HNDL / Mosca's Theorem weighting & prioritise remediation
plan = pqcheck.build_remediation_plan(
    discoveries,
    data_lifetime_years=15.0,
    quantum_horizon_years=10.0,
)

# 4. Render AuditReport, HTML executive report, SARIF 2.1.0, or CycloneDX 1.6 CBOM
report = pqcheck.AuditReport(
    environment=pqcheck.scan_environment(),
    data_lifetime_years=15.0,
    quantum_horizon_years=10.0,
    plan=plan,
)
print(pqcheck.render_markdown(report))
cbom_json = pqcheck.render_cbom(report)
sarif_json = pqcheck.render_sarif(report)
html_doc = pqcheck.render_html(report)

# 5. Diff two audit JSON reports for remediation burn-down
diff = pqcheck.diff_reports(baseline_dict, report.to_dict())
print(pqcheck.render_diff_text(diff))
```

## Versioned JSON Schemas

- Audit JSON (`schema_version: "1.0.0"`): [docs/schemas/audit-v1.schema.json](schemas/audit-v1.schema.json)
- Diff JSON (`schema_version: "1.0.0"`): [docs/schemas/diff-v1.schema.json](schemas/diff-v1.schema.json)
- CycloneDX 1.6 CBOM (`specVersion: "1.6"`): [docs/schemas/cbom-v1.6.schema.json](schemas/cbom-v1.6.schema.json)
