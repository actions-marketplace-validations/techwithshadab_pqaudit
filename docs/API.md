# pqaudit: Public Python API

All symbols listed in `pqaudit.__all__` follow **Semantic Versioning (SemVer 2.0.0)**:
- Breaking changes to function signatures, dataclasses, or JSON schema required fields bump the **major** version.
- Additive primitives, scanners, or optional fields bump the **minor** version.
- Bug fixes and documentation updates bump the **patch** version.

## Core Functions

```python
import pqaudit

# 1. Classify a primitive
finding = pqaudit.classify("rsa-2048")
print(finding.primitive, finding.exposure.value, finding.replacement)

# 2. Discover cryptography across environment, files, and optional TLS endpoints
discoveries = list(pqaudit.discover_environment())
discoveries.extend(pqaudit.scan_path("."))
probe, tls_items = pqaudit.discover_tls_endpoint("example.com:443")
discoveries.extend(tls_items)

# 3. Apply HNDL / Mosca's Theorem weighting & prioritise remediation
plan = pqaudit.build_remediation_plan(
    discoveries,
    data_lifetime_years=15.0,
    quantum_horizon_years=10.0,
)

# 4. Render AuditReport, HTML executive report, SARIF 2.1.0, or CycloneDX 1.6 CBOM
report = pqaudit.AuditReport(
    environment=pqaudit.scan_environment(),
    data_lifetime_years=15.0,
    quantum_horizon_years=10.0,
    plan=plan,
)
print(pqaudit.render_markdown(report))
cbom_json = pqaudit.render_cbom(report)
sarif_json = pqaudit.render_sarif(report)
html_doc = pqaudit.render_html(report)

# 5. Evaluate a built-in compliance policy pack (e.g. nist-ir-8547, cnsa-2.0, hyperscaler-2029)
policy_eval = pqaudit.evaluate_policy(report, policy_id="nist-ir-8547")
print(policy_eval.policy_name, policy_eval.passed, len(policy_eval.violations))

# 6. Passively analyze a .pcap / .pcapng network capture offline
analysis, pcap_report = pqaudit.audit_pcap_file("capture.pcapng")

# 7. Generate fixes, let the installed servers test them, and undo what they refuse
patches = pqaudit.generate_remediation_patches("./infra")
results = pqaudit.apply_safely(patches, root="./infra")
print([(r.path, r.status, r.detail) for r in results])

# Check a fix: "fixed", "not_fixed" or "not_checked"
print(pqaudit.verify_path("./infra/nginx.conf").status, pqaudit.verify_host("example.com").summary)

# 8. Aggregate multiple repo JSON reports or CBOMs into an org-wide portfolio dashboard
portfolio = pqaudit.aggregate_report_files(["reports/api.json", "reports/edge.cbom.json"])
portfolio_html = pqaudit.render_portfolio_html(portfolio)

# 9. Diff two audit JSON reports for remediation burn-down
diff = pqaudit.diff_reports(baseline_dict, report.to_dict())
print(pqaudit.render_diff_text(diff))
```

## Versioned JSON Schemas

- Audit JSON (`schema_version: "1.0.0"`): [docs/schemas/audit-v1.schema.json](schemas/audit-v1.schema.json)
- Diff JSON (`schema_version: "1.0.0"`): [docs/schemas/diff-v1.schema.json](schemas/diff-v1.schema.json)
- CycloneDX 1.6 CBOM (`specVersion: "1.6"`, or CycloneDX's own 1.7 schema with `spec_version="1.7"`): [docs/schemas/cbom-v1.6.schema.json](schemas/cbom-v1.6.schema.json)

## TLS verdicts

`TLSProbeResult` separates three questions:

| Question | Field |
|---|---|
| What does a client that offers hybrid and classical groups get? | `negotiated_group`, `pq_kex_negotiated` |
| What can the server do? | `hybrid_pqc_supported`, `pq_group_supported`, `pq_status` |
| Does this machine trust the certificate? | `cert_trusted`, `cert_trust_error` |

Gate on `pq_kex_negotiated`. A server can support a hybrid group and still give every visitor a
classical one, and then `hybrid_pqc_supported` is `True` while `pq_kex_negotiated` is `False`.

`error` is set only when nothing could be learned about the key exchange. Code that treated `error`
as "the certificate is bad" should read `cert_trusted` instead.

## Embedding the MCP server

`handle_mcp_request(request)` applies no limits of its own. Pass an access object to confine it:

```python
access = pqaudit.MCPAccess.for_server(["/srv/project"], allow_private=False)
response = pqaudit.handle_mcp_request(request, access)
```
