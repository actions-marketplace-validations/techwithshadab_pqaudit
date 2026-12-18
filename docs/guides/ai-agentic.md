# AI & Agentic Post-Quantum Auditing

![AI & Agentic Post-Quantum Threat Surface](../assets/pqaudit-ai-agentic-pqc.jpg)

Modern LLM applications, RAG pipelines, and autonomous agents concentrate high-value intellectual property and machine credentials across four cryptographic surfaces that traditional PQC scanners ignore. `pqaudit` inspects all four out of the box with zero external dependencies (`pqaudit/aiscan.py`).

---

## The Four Audited AI / Agentic Layers

### 1. Model Weights & Training Corpora (`source: ai_model`)
- Detects `.safetensors`, `.gguf`, `.ckpt`, `.pt`, `.pth`, `.onnx`, `model_weights`, `fine_tuning`, and `training_corpus` pipelines.
- Flags plaintext `http://` transfers, disabled encryption at rest (`encrypted = false`, `server_side_encryption = false`), and `AES-128` weight storage.
- Under `--target-type ai-agent`, model weights automatically receive an elevated confidentiality lifetime (`>= 10y`) and `confidential` CARAF data tier to reflect high-value HNDL exposure.

### 2. RAG & Vector Databases (`source: ai_rag`)
- Detects clients and configs for **Pinecone, Weaviate, Qdrant, Milvus, ChromaDB, pgvector, OpenSearch, and LanceDB**.
- Flags unencrypted `http://` vector endpoints, disabled TLS certificate verification (`verify=False`, `ssl_verify: false`, `rejectUnauthorized: false`), and remote `https://` embedding stores needing hybrid `X25519MLKEM768` transit.

### 3. Agent-to-MCP Transport (`source: ai_mcp`)
- Parses `mcp.json`, `.mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, and `.cursor/mcp.json`.
- Flags remote `http://` MCP servers as `P0` `Plaintext / Unverified Transport` (local `127.0.0.1` / `localhost` servers are ignored cleanly).
- Pass `--probe-mcp` to automatically probe every remote `https://` MCP server in your config files for live TLS 1.3 hybrid `X25519MLKEM768` support!

### 4. Non-Human Identities (NHI) & Agent Token Signing (`source: ai_nhi`)
- Detects static service-account private key JSON files (`"type": "service_account"`) and hardcoded non-interpolated API/Bearer keys in MCP `env`/`headers` (never logging or echoing secret values!).
- Detects long-lived classical agent JWT/A2A signing (`RS256`/`ES256`/`PS256` with multi-day lifetimes) and deducts Crypto-Agility (`STATIC_OR_LONG_LIVED_NHI`) to highlight **Harvest Now, Forge Later** impersonation risk.

---

## Example Command

```bash
pqaudit audit \
  --no-env \
  --path . \
  --target-type ai-agent \
  --probe-mcp \
  --view agent
```
