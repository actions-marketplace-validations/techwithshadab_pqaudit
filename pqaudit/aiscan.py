"""Zero-dependency AI and Agentic cryptographic threat scanner.

Inspects four AI/agentic security layers using only the Python standard library:
  1. Agent-to-MCP transport configs (`mcp.json`, `mcp_config.json`, `claude_desktop_config.json`)
  2. RAG & Vector Database endpoints and storage (Pinecone, Weaviate, Qdrant, Milvus, Chroma, pgvector)
  3. Model weights & training corpora pipelines (.safetensors, .gguf, checkpoints, S3/GCS/HF)
  4. Non-Human Identities (NHI): static service-account keys and long-lived classical JWT/A2A signing
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from urllib.parse import urlparse

from .inventory import DiscoveryItem, SuppressedFinding, extract_ignore_reason, make_discovery


_MCP_FILENAMES = frozenset(
    {
        "mcp.json",
        ".mcp.json",
        "mcp_config.json",
        "claude_desktop_config.json",
        "claude.json",
    }
)

_AI_SCAN_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".tf",
        ".env",
    }
)

_LOCAL_HOSTS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "host.docker.internal",
        "www.w3.org",
        "w3.org",
        "schemas.xmlsoap.org",
        "schemas.openxmlformats.org",
        "purl.org",
        "creativecommons.org",
        "apache.org",
        "www.apache.org",
        "opensource.org",
        "spdx.org",
    }
)
_DOC_ONLY_HOSTS = frozenset({"github.com", "milvus.io", "weaviate.io", "pinecone.io", "qdrant.tech"})
_URL_CONTEXT_RE = re.compile(
    r"""(?i)(?:url|uri|endpoint|host|base_url|server|client|connect|fetch|download|upload|http\.get|requests\.|httpx\.|aiohttp|qdrant|pinecone|weaviate|milvus|chroma)\s*[\(:=]"""
)

_VECTOR_DB_RE = re.compile(
    r"(?i)\b(pinecone|weaviate|qdrant|milvus|chromadb|chroma_client|pgvector|opensearch|lancedb)\b"
)
_URL_RE = re.compile(r"""(?i)(https?://[a-z0-9._:@\-]+(?::\d+)?(?:/[^\s"'`<>)}\]]*)?)""")
_TLS_VERIFY_OFF_RE = re.compile(
    r"(?i)\b(verify\s*=\s*False|ssl_verify\s*[:=]\s*false|rejectUnauthorized\s*:\s*false|insecure_skip_verify\s*[:=]\s*true|TLS_INSECURE\s*=\s*(?:1|true))\b"
)
_MODEL_ASSET_RE = re.compile(
    r"(?i)(\.(?:safetensors|gguf|ckpt|pt|pth|onnx|bin)\b|\b(?:model_weights|model_checkpoint|fine_tun(?:e|ing)|training_corpus|weights_bucket|lora_weights|huggingface))"
)
_ENCRYPTION_OFF_RE = re.compile(r"(?i)\b(?:encrypted|server_side_encryption)\s*[:=]\s*false\b")
_AES128_ASSIGN_RE = re.compile(
    r"""(?i)\b[a-z0-9_]{0,64}(?:cipher|alg(?:orithm)?|encryption|sse|kms|mode|key_spec)[a-z0-9_]{0,64}\s*[:=]\s*['"]?[^'"#\r\n]{0,200}aes[-_]?128\b"""
)
_NHI_STATIC_KEY_RE = re.compile(
    r"(?i)\b(API_KEY|ACCESS_TOKEN|BEARER_TOKEN|AUTH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|JWT_SECRET)\b"
)
_LONG_TTL_RE = re.compile(
    r"(?i)(?:expiresIn|expires_in|ttl|max_age|token_lifetime|validity)\s*[:=]\s*['\"]?(\d+)\s*(d|days|w|weeks|mo|months|y|years)\b"
)
_CLASSICAL_JWT_RE = re.compile(r"""(?i)\b(RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512)\b""")
_AGENT_CONTEXT_RE = re.compile(
    r"(?i)\b(agent|mcp|a2a|non.?human|service.?account|bot_token|machine_identity|tool_call|langchain|langgraph|autogen|crewai|openai|anthropic|google\.genai)\b"
)


# One of these words has to be there for the expression above to match. Finding out that none is
# takes a tenth of the time, and that is the answer for nearly every file.
_VECTOR_WORDS = ("pinecone", "weaviate", "qdrant", "milvus", "chromadb", "chroma_client", "pgvector", "opensearch", "lancedb")
_MODEL_WORDS = (
    ".safetensors", ".gguf", ".ckpt", ".pt", ".onnx", ".bin", "model_weights", "model_checkpoint", "fine_tun",
    "training_corpus", "weights_bucket", "lora_weights", "huggingface",
)  # fmt: skip
_AGENT_WORDS = (
    "agent", "mcp", "a2a", "human", "service", "bot_token", "machine_identity", "tool_call", "langchain", "langgraph",
    "autogen", "crewai", "openai", "anthropic", "google.genai",
)  # fmt: skip


def _mentions(words: tuple[str, ...], pattern: re.Pattern[str], text: str, lowered: str) -> bool:
    return any(word in lowered for word in words) and pattern.search(text) is not None


# What is said about vector databases and models needs one of these, and most files have none.
_TRANSPORT_TELLS_RE = re.compile(r"(?i)https?://|verify|rejectUnauthorized|TLS_INSECURE|encrypt|aes[-_]?128")


def is_mcp_config_file(path: Path) -> bool:
    name = path.name.lower()
    if name in _MCP_FILENAMES:
        return True
    if path.suffix.lower() == ".json" and ("mcp" in name or ".cursor" in str(path).lower()):
        return True
    return False


def is_supported_ai_file(path: Path) -> bool:
    name = path.name.lower()
    if name.endswith(".min.js") or name.endswith(".bundle.js"):
        return False
    if is_mcp_config_file(path):
        return True
    if name.startswith(".env"):
        return True
    return path.suffix.lower() in _AI_SCAN_EXTENSIONS


def _is_remote_host(url: str) -> tuple[bool, str]:
    try:
        parsed = urlparse(url)
    except ValueError:
        return (False, "")
    host = (parsed.hostname or "").lower()
    if not host or host in _LOCAL_HOSTS or host.endswith(".local"):
        return (False, host)
    if host.startswith("docs.") or host in _DOC_ONLY_HOSTS:
        return (False, host)
    port_suffix = f":{parsed.port}" if parsed.port else ""
    return (True, f"{host}{port_suffix}")


def _scan_mcp_json(
    text: str,
    location: str,
    *,
    suppressed_out: list[SuppressedFinding] | None = None,
) -> tuple[list[DiscoveryItem], list[str]]:
    """Parse MCP JSON config for remote transport URLs and static NHI credentials."""
    items: list[DiscoveryItem] = []
    remote_https_targets: list[str] = []

    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return (items, remote_https_targets)
    if not isinstance(data, dict):
        return (items, remote_https_targets)

    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return (items, remote_https_targets)

    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        # 1. Inspect remote transport URLs
        for key in ("url", "serverUrl", "endpoint", "sse", "httpUrl"):
            val = cfg.get(key)
            if not isinstance(val, str):
                continue
            low = val.strip().lower()
            is_remote, host_port = _is_remote_host(val.strip())
            if not is_remote:
                continue
            if low.startswith("http://"):
                items.append(
                    make_discovery(
                        source="ai_mcp",
                        location=f"{location} (mcp:{srv_name})",
                        primitive="plaintext-transport",
                        detail=(
                            f"Remote MCP server `{srv_name}` uses unencrypted HTTP (`http://{host_port}`), "
                            "exposing aggregated agent prompts, tool outputs, and tokens in plaintext."
                        ),
                        internet_facing=True,
                        confidence="high",
                    )
                )
            elif low.startswith("https://"):
                remote_https_targets.append(host_port)
                items.append(
                    make_discovery(
                        source="ai_mcp",
                        location=f"{location} (mcp:{srv_name})",
                        primitive="ecdh",
                        detail=(
                            f"Remote MCP server `{srv_name}` (`https://{host_port}`) transmits aggregated "
                            "agent context over TLS; verify TLS 1.3 + hybrid X25519MLKEM768 against HNDL."
                        ),
                        internet_facing=True,
                        confidence="medium",
                    )
                )

        # 2. Check static non-interpolated NHI credentials in env / headers (never log values!)
        for section_name in ("env", "headers"):
            section = cfg.get(section_name)
            if not isinstance(section, dict):
                continue
            for k, v in section.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    continue
                val_s = v.strip()
                if not val_s or "${" in val_s or val_s.startswith("$") or val_s.startswith("<"):
                    continue
                if _NHI_STATIC_KEY_RE.search(k) or k.lower() == "authorization":
                    if len(val_s) >= 12 and not val_s.lower().startswith(("your_", "replace_", "example", "changeme")):
                        items.append(
                            make_discovery(
                                source="ai_nhi",
                                location=f"{location} (mcp:{srv_name}.{section_name}.{k})",
                                primitive="rsa",
                                detail=(
                                    f"Static non-human identity credential `{k}` hardcoded in MCP config "
                                    f"for `{srv_name}`; replace with short-lived OIDC/SPIFFE credentials."
                                ),
                                internet_facing=False,
                                confidence="medium",
                            )
                        )

    return (items, remote_https_targets)


def _scan_service_account_json(text: str, location: str) -> list[DiscoveryItem]:
    """Detect static cloud/agent service-account private key JSON files."""
    if '"service_account"' not in text or '"private_key"' not in text:
        return []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, dict) or data.get("type") != "service_account":
        return []
    pkey = str(data.get("private_key", ""))
    prim = "ecdsa" if "BEGIN EC PRIVATE KEY" in pkey else "rsa"
    return [
        make_discovery(
            source="ai_nhi",
            location=location,
            primitive=prim,
            detail=(
                "Static service-account private key JSON file detected (long-lived non-human identity); "
                "migrate to short-lived workload identity federation and roadmap ML-DSA."
            ),
            internet_facing=False,
            confidence="high",
        )
    ]


def scan_ai_text(
    text: str,
    location: str,
    *,
    suppressed_out: list[SuppressedFinding] | None = None,
) -> list[DiscoveryItem]:
    """Scan one file for AI/Agentic MCP, RAG/vector DB, model weight, and NHI crypto risks."""
    items: list[DiscoveryItem] = []
    seen: set[tuple[str, str, str]] = set()
    p = Path(location)

    # 1. MCP JSON config files
    if p.suffix.lower() == ".json":
        if '"mcpServers"' in text or '"servers"' in text and is_mcp_config_file(p):
            mcp_items, _ = _scan_mcp_json(text, location, suppressed_out=suppressed_out)
            items.extend(mcp_items)
        sa_items = _scan_service_account_json(text, location)
        items.extend(sa_items)
        if items:
            return items

    lowered = text.lower()
    has_vector_ctx = _mentions(_VECTOR_WORDS, _VECTOR_DB_RE, text, lowered)
    has_model_ctx = _mentions(_MODEL_WORDS, _MODEL_ASSET_RE, text, lowered) or bool(_MODEL_ASSET_RE.search(location))
    has_agent_ctx = _mentions(_AGENT_WORDS, _AGENT_CONTEXT_RE, text, lowered)
    has_long_ttl = has_agent_ctx and bool(_LONG_TTL_RE.search(text))

    has_transport = (has_vector_ctx or has_model_ctx) and bool(_TRANSPORT_TELLS_RE.search(text))
    if not has_transport and not (has_long_ttl and _CLASSICAL_JWT_RE.search(text)):
        return items

    def _add(source: str, line_no: int, prim: str, detail: str, *, internet: bool, conf: str) -> None:
        loc = f"{location}:{line_no}"
        key = (source, loc, prim)
        if key in seen:
            return
        seen.add(key)
        items.append(
            make_discovery(
                source=source,
                location=loc,
                primitive=prim,
                detail=detail,
                internet_facing=internet,
                confidence=conf,
            )
        )

    lines = text.splitlines()
    in_py_docstring = False
    in_block_comment = False
    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        # Skip multi-line Python docstrings and C/JS block comments
        if in_block_comment:
            if "*/" in stripped:
                in_block_comment = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped[2:]:
                in_block_comment = True
            continue
        triple_cnt = stripped.count('"""') + stripped.count("'''")
        if in_py_docstring:
            if triple_cnt % 2 == 1:
                in_py_docstring = False
            continue
        if stripped.startswith(('"""', "'''")):
            if triple_cnt % 2 == 1:
                in_py_docstring = True
            continue
        if stripped.startswith(("#", "//", "*")):
            continue
        ignore_reason = extract_ignore_reason(raw_line)

        # 2. RAG / Vector database transport & encryption risks
        if has_vector_ctx and (
            _VECTOR_DB_RE.search(raw_line) or _TLS_VERIFY_OFF_RE.search(raw_line) or "encrypted" in raw_line.lower()
        ):
            if _URL_CONTEXT_RE.search(raw_line):
                for url_match in _URL_RE.finditer(raw_line):
                    url = url_match.group(1)
                    is_remote, host_port = _is_remote_host(url)
                    if not is_remote:
                        continue
                    if url.lower().startswith("http://"):
                        if ignore_reason is not None:
                            if suppressed_out is not None:
                                suppressed_out.append(SuppressedFinding(f"{location}:{line_no}", "plaintext-transport", ignore_reason, raw_line.strip()))
                            continue
                        _add(
                            "ai_rag",
                            line_no,
                            "plaintext-transport",
                            f"Vector DB / RAG endpoint uses unencrypted HTTP (`http://{host_port}`); embeddings and retrieved enterprise documents traverse plaintext.",
                            internet=True,
                            conf="high",
                        )
                    elif url.lower().startswith("https://") and _VECTOR_DB_RE.search(raw_line):
                        _add(
                            "ai_rag",
                            line_no,
                            "ecdh",
                            f"Remote RAG / Vector DB endpoint (`https://{host_port}`) handles concentrated enterprise embeddings; verify hybrid X25519MLKEM768 transit against HNDL.",
                            internet=True,
                            conf="medium",
                        )
            if _TLS_VERIFY_OFF_RE.search(raw_line):
                if ignore_reason is not None:
                    if suppressed_out is not None:
                        suppressed_out.append(SuppressedFinding(f"{location}:{line_no}", "plaintext-transport", ignore_reason, raw_line.strip()))
                else:
                    _add(
                        "ai_rag",
                        line_no,
                        "plaintext-transport",
                        "TLS certificate verification disabled in RAG / vector DB client.",
                        internet=True,
                        conf="high",
                    )

        # 3. Model weights & training corpora HNDL exposure
        if has_model_ctx and (
            _MODEL_ASSET_RE.search(raw_line)
            or _TLS_VERIFY_OFF_RE.search(raw_line)
            or _ENCRYPTION_OFF_RE.search(raw_line)
            or _AES128_ASSIGN_RE.search(raw_line)
        ):
            if _URL_CONTEXT_RE.search(raw_line):
                for url_match in _URL_RE.finditer(raw_line):
                    url = url_match.group(1)
                    is_remote, host_port = _is_remote_host(url)
                    if not is_remote:
                        continue
                    if url.lower().startswith("http://"):
                        if ignore_reason is not None:
                            if suppressed_out is not None:
                                suppressed_out.append(SuppressedFinding(f"{location}:{line_no}", "plaintext-transport", ignore_reason, raw_line.strip()))
                            continue
                        _add(
                            "ai_model",
                            line_no,
                            "plaintext-transport",
                            f"Model weight or training corpus transfer uses unencrypted HTTP (`http://{host_port}`).",
                            internet=True,
                            conf="high",
                        )
            if _ENCRYPTION_OFF_RE.search(raw_line):
                _add(
                    "ai_model",
                    line_no,
                    "plaintext-transport",
                    "Model weight or training storage explicitly disables encryption at rest.",
                    internet=False,
                    conf="high",
                )
            elif _AES128_ASSIGN_RE.search(raw_line):
                _add(
                    "ai_model",
                    line_no,
                    "aes-128",
                    "Model weight/checkpoint encryption uses AES-128 (Grover-weakened); upgrade to AES-256-GCM for long-lived model IP.",
                    internet=False,
                    conf="high",
                )

        # 4. Non-Human Identity (NHI) long-lived classical token signing
        if has_agent_ctx:
            m_jwt = _CLASSICAL_JWT_RE.search(raw_line)
            if m_jwt and has_long_ttl:
                alg = m_jwt.group(1).upper()
                prim = "ecdsa" if alg.startswith("ES") else "rsa"
                if ignore_reason is not None:
                    if suppressed_out is not None:
                        suppressed_out.append(SuppressedFinding(f"{location}:{line_no}", prim, ignore_reason, raw_line.strip()))
                else:
                    _add(
                        "ai_nhi",
                        line_no,
                        prim,
                        f"Long-lived non-human / agent identity token uses classical signature `{alg}` (Harvest-Now-Forge-Later risk); shorten TTL <= 1h and roadmap ML-DSA.",
                        internet=True,
                        conf="high",
                    )

    return items


def extract_mcp_remote_hosts(target: str | Path) -> tuple[str, ...]:
    """Discover remote HTTPS MCP server host:port targets from MCP JSON files under `target`."""
    root = Path(target).resolve()
    if not root.exists():
        return ()
    files = (
        [root]
        if root.is_file()
        # Skip symlinks: a scanned tree must not pull in configs from outside it.
        else sorted(p for p in root.rglob("*.json") if p.is_file() and not p.is_symlink())
    )
    hosts: dict[str, None] = {}
    for fp in files:
        if any(part in (".git", "node_modules", "__pycache__", ".venv", "venv") for part in fp.parts):
            continue
        if not is_mcp_config_file(fp):
            continue
        try:
            text = fp.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        _, found = _scan_mcp_json(text, str(fp))
        for h in found:
            hosts.setdefault(h, None)
    return tuple(hosts.keys())
