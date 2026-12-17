# Quantum Ready Commons — Public Python API (`v1.0.0`)

All symbols listed in `qrc.__all__` follow **Semantic Versioning (SemVer 2.0.0)**:
- Breaking changes to function signatures, dataclasses, or JSON schema required fields bump the **major** version.
- Additive primitives, scanners, or optional fields bump the **minor** version.
- Bug fixes and documentation updates bump the **patch** version.

## Core Functions

```python
import qrc

# 1. Classify a primitive
finding = qrc.classify("rsa-2048")
print(finding.primitive, finding.exposure.value, finding.replacement)

# 2. Discover cryptography across environment, files, and optional TLS endpoints
discoveries = list(qrc.discover_environment())
discoveries.extend(qrc.scan_path("."))
probe, tls_items = qrc.discover_tls_endpoint("example.com:443")
discoveries.extend(tls_items)

# 3. Apply HNDL / Mosca's Theorem weighting & prioritise remediation
plan = qrc.build_remediation_plan(
    discoveries,
    data_lifetime_years=15.0,
    quantum_horizon_years=10.0,
)

# 4. Render AuditReport or CycloneDX 1.6 CBOM
report = qrc.AuditReport(
    environment=qrc.scan_environment(),
    data_lifetime_years=15.0,
    quantum_horizon_years=10.0,
    plan=plan,
)
print(qrc.render_markdown(report))
cbom_json = qrc.render_cbom(report)

# 5. Diff two audit JSON reports for remediation burn-down
diff = qrc.diff_reports(baseline_dict, report.to_dict())
print(qrc.render_diff_text(diff))
```

## Versioned JSON Schemas

- Audit JSON (`schema_version: "1.0.0"`): [docs/schemas/audit-v1.schema.json](schemas/audit-v1.schema.json)
- Diff JSON (`schema_version: "1.0.0"`): [docs/schemas/diff-v1.schema.json](schemas/diff-v1.schema.json)
- CycloneDX 1.6 CBOM (`specVersion: "1.6"`): [docs/schemas/cbom-v1.6.schema.json](schemas/cbom-v1.6.schema.json)
