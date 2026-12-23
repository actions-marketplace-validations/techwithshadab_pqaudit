# MCP Server for AI Coding Agents

> **This page describes the next release, 1.1.0.** The limits on files and hosts, and the `--root` and
> `--allow-private` options, are not in 1.0.5, the version on PyPI and in the MCP Registry today.
> 1.0.5 reads any path and probes any host it is asked to, so give it only to agents you trust.

`pqaudit mcp` launches a **zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio**, allowing AI coding agents (Antigravity, Claude Desktop, Cursor, VS Code Copilot) to classify primitives, audit repositories, probe live TLS/SSH endpoints, inspect PCAP captures, generate remediation diffs, and aggregate portfolios directly.

## Registry & One-Line Client Configuration

`pqaudit` ships official MCP Registry (`server.json`, namespace `io.github.techwithshadab/pqaudit`) and Smithery (`smithery.yaml`) manifests. Add `pqaudit` to your MCP client configuration (`mcp_config.json`, `.cursor/mcp.json`, VS Code `.vscode/mcp.json`, or `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "pqaudit": {
      "command": "pqaudit",
      "args": ["mcp"]
    }
  }
}
```

Or via `uvx` without pre-installing globally:

```json
{
  "mcpServers": {
    "pqaudit": {
      "command": "uvx",
      "args": ["pqaudit", "mcp"]
    }
  }
}
```

## What the Server May Read and Reach

The tools are called by an AI agent, and an agent can be steered by the text it reads. So the limits come from how you start the server, never from a tool call.

- **Files:** `audit_path`, `generate_remediation_patches`, `verify_fix`, `evaluate_policy`, `enrich_sbom`, `analyze_pcap` and `aggregate_portfolio` read only inside the folder the server starts in. Add more with `--root`, which can be repeated. Symlinks that lead outside are refused.
- **Changes:** none. No tool writes a file, and `remediate --apply` is not available here.
- **Hosts:** `probe_tls`, `probe_ssh`, `verify_fix` and `evaluate_policy` refuse loopback, private, link-local and cloud metadata addresses. The name is looked up once, every address is checked, and the connection goes to exactly those addresses. Start the server with `--allow-private` to probe internal hosts.

```json
{
  "mcpServers": {
    "pqaudit": {
      "command": "uvx",
      "args": ["pqaudit", "mcp", "--root", "/path/to/your/project"]
    }
  }
}
```

> **Desktop apps such as Claude Desktop** can start servers in the root of the disk (`/`). pqaudit does not treat that as permission to read everything: the file tools stay off until you add a `--root`. Editors such as VS Code and Cursor usually start servers in the open workspace and need no change.

If you embed `pqaudit.handle_mcp_request` in a server of your own, pass it an `MCPAccess`. Without one, nothing is restricted.

## Exposed MCP Tools (12 Tools)

| Tool Name | Description |
|---|---|
| `classify_primitive` | Classify any primitive against NIST FIPS 203/204/205, NIST IR 8547, and NSA CNSA 2.0 |
| `audit_path` | Run Scoring v2 audit on a path with optional `policy`, `org_profile`, `target_type`, and `min_confidence` |
| `probe_tls` | Live raw TLS 1.3 hybrid ML-KEM wire probe, also for mail, databases, LDAP, HTTP/3 and DNS over QUIC: what the server picks, what else it supports, and whether a middlebox drops the handshake |
| `probe_ssh` | Live SSHv2 RFC 4253 `KEXINIT` hybrid PQC probe (zero login attempts) |
| `analyze_pcap` | Offline passive `.pcap` / `.pcapng` TLS and SSH handshake analysis |
| `enrich_sbom` | Ingest a CycloneDX or SPDX JSON SBOM and emit PQC-enriched findings |
| `generate_remediation_patches` | Diffs for Nginx, Caddy, Apache, HAProxy, OpenSSH, PostgreSQL, Envoy, Terraform and CloudFormation, with the version each needs, and the steps that take a person |
| `verify_fix` | Scan a changed file or probe a server again: `fixed`, `not_fixed` or `not_checked`, and for a server the one reason it has no hybrid key exchange |
| `evaluate_policy` | Test a path or servers against a policy pack: a result for every rule, with its source |
| `aggregate_portfolio` | Merge multiple audit JSONs or CBOMs into an org-wide portfolio summary + trend |
| `list_pqc_standards` / `list_compliance_policies` | Return the living standards registry and built-in compliance policy packs |
