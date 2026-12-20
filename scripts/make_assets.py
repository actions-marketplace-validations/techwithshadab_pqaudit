#!/usr/bin/env python3
"""Generate pqaudit's brand assets as SVG.

Assets are generated rather than hand-drawn so that figures stay in step with
the tool: when a policy pack is added or a score changes, edit the data at the
top of this file and re-run. Rendered PNGs are produced with rsvg-convert.
"""
from __future__ import annotations
import html, pathlib, sys

OUT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build")
OUT.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------- design tokens
BG      = "#0A1020"
PANEL   = "#121B2E"
PANEL2  = "#0F1829"
STROKE  = "#22314B"
TEXT    = "#E8EEF9"
MUTED   = "#8DA2C0"
DIM     = "#64799A"
CYAN    = "#22D3EE"
TEAL    = "#2DD4BF"
AMBER   = "#F6B93B"
VIOLET  = "#A78BFA"
GREEN   = "#34D399"
ROSE    = "#FB7185"
FONT    = "Inter, 'Helvetica Neue', Arial, sans-serif"
MONO    = "'DejaVu Sans Mono', 'SF Mono', Menlo, monospace"

def e(s): return html.escape(str(s), quote=True)

def txt(x, y, s, size=16, fill=TEXT, weight=400, font=FONT, anchor="start", ls="0"):
    return (f'<text x="{x}" y="{y}" font-family="{font}" font-size="{size}" fill="{fill}" '
            f'font-weight="{weight}" text-anchor="{anchor}" letter-spacing="{ls}">{e(s)}</text>')

def rect(x, y, w, h, r=14, fill=PANEL, stroke=STROKE, sw=1, extra=""):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="{sw}" {extra}/>')

def defs():
    return f'''<defs>
  <linearGradient id="hdr" x1="0" y1="0" x2="1" y2="0">
    <stop offset="0%" stop-color="{CYAN}"/><stop offset="55%" stop-color="{TEAL}"/>
    <stop offset="100%" stop-color="{VIOLET}"/>
  </linearGradient>
  <linearGradient id="bgGrad" x1="0" y1="0" x2="0.7" y2="1">
    <stop offset="0%" stop-color="#0C1324"/><stop offset="100%" stop-color="#080D1A"/>
  </linearGradient>
  <radialGradient id="glow" cx="0.5" cy="0.5" r="0.5">
    <stop offset="0%" stop-color="{CYAN}" stop-opacity="0.20"/>
    <stop offset="100%" stop-color="{CYAN}" stop-opacity="0"/>
  </radialGradient>
  <pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">
    <path d="M32 0H0V32" fill="none" stroke="#16223A" stroke-width="1"/>
  </pattern>
</defs>'''

def frame(w, h, grid=True):
    g = f'<rect width="{w}" height="{h}" fill="url(#grid)" opacity="0.5"/>' if grid else ""
    return (f'<rect width="{w}" height="{h}" fill="url(#bgGrad)"/>{g}'
            f'<ellipse cx="{int(w*0.16)}" cy="{int(h*0.1)}" rx="{int(w*0.42)}" ry="{int(h*0.42)}" fill="url(#glow)"/>')

def logo(x, y, s=1.0):
    """Shield + lattice mark: a lattice motif reads as post-quantum without a literal atom."""
    return f'''<g transform="translate({x},{y}) scale({s})">
  <path d="M22 2 L40 9 V23 C40 33 32 40 22 43 C12 40 4 33 4 23 V9 Z"
        fill="#0E1A2E" stroke="url(#hdr)" stroke-width="2"/>
  <g stroke="{CYAN}" stroke-width="1.6" opacity="0.95" fill="none">
    <path d="M13 16 L22 11 L31 16 L22 21 Z"/><path d="M13 26 L22 21 L31 26 L22 31 Z"/>
    <path d="M13 16 V26"/><path d="M31 16 V26"/><path d="M22 11 V11"/>
  </g>
  <circle cx="22" cy="21" r="2.4" fill="{TEAL}"/>
</g>'''

def svg(w, h, body, grid=True):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
            f'viewBox="0 0 {w} {h}" role="img">{defs()}{frame(w,h,grid)}{body}</svg>')

def wrap(s, n):
    out, line = [], ""
    for word in s.split():
        if len(line) + len(word) + 1 > n:
            out.append(line); line = word
        else:
            line = f"{line} {word}".strip()
    if line: out.append(line)
    return out

def write(name, markup):
    p = OUT / name
    p.write_text(markup, encoding="utf-8")
    print("wrote", p)

# ================================================================= 1. OG card
def og_card():
    W, H = 1200, 630
    b = [logo(72, 56, 1.15)]
    b.append(txt(135, 95, "pqaudit", 50, TEXT, 800, ls="-1"))
    b.append(txt(136, 122, "Apache-2.0  ·  Python 3.10+ standard library  ·  zero dependencies", 15, MUTED))

    b.append(txt(72, 215, "Post-quantum readiness,", 62, TEXT, 800, ls="-1.6"))
    b.append(txt(72, 283, "in one second.", 62, "url(#hdr)", 800, ls="-1.6"))
    b.append(txt(72, 330, "Live TLS 1.3 ML-KEM and SSH probing, source and dependency scanning,", 19, MUTED))
    b.append(txt(72, 358, "CycloneDX CBOM and SARIF. Nothing to install.", 19, MUTED))

    stats = [("33/36", "public endpoints negotiate\nhybrid X25519MLKEM768", CYAN),
             ("4/5", "Git SSH hosts advertise\na post-quantum KEX", TEAL),
             ("0", "third-party runtime\ndependencies", VIOLET)]
    x = 72
    for val, label, col in stats:
        b.append(rect(x, 400, 336, 108, 16, PANEL2, STROKE))
        b.append(f'<rect x="{x}" y="400" width="4" height="108" rx="2" fill="{col}"/>')
        b.append(txt(x + 26, 446, val, 36, col, 800))
        for i, ln in enumerate(label.split("\n")):
            b.append(txt(x + 26, 472 + i * 19, ln, 14, MUTED))
        x += 356

    b.append(rect(72, 536, 1056, 52, 12, "#0B1424", "#1D2C45"))
    b.append(txt(96, 568, "$", 17, TEAL, 700, MONO))
    b.append(txt(116, 568, "uvx pqaudit scan --host yourdomain.com --ssh github.com:22", 17, TEXT, 400, MONO))
    write("pqaudit-og-card.svg", svg(W, H, "".join(b)))

# ============================================================ 2. Architecture
def architecture():
    W, H = 1600, 900
    b = [logo(64, 48, 1.0), txt(120, 84, "pqaudit", 40, TEXT, 800, ls="-0.8")]
    b.append(txt(122, 110, "Zero-dependency post-quantum cryptography readiness auditor", 16, MUTED))
    b.append(f'<line x1="64" y1="146" x2="1536" y2="146" stroke="{STROKE}"/>')

    cols = [
        ("01", "DISCOVER", CYAN, [
            "11 languages + Python AST", "9 manifests, 7 lockfiles",
            "Terraform / CloudFormation / K8s", "X.509, SSH, PKCS#8 keys",
            "Live TLS 1.3 ML-KEM + STARTTLS", "Passive SSHv2 KEXINIT",
            "Offline .pcap / .pcapng", "AI: MCP, RAG, model weights, NHI"]),
        ("02", "CLASSIFY", VIOLET, [
            "65+ primitive rules", "FIPS 203 / 204 / 205, SP 800-208",
            "NIST IR 8547, NSA CNSA 2.0", "Test material separated from production",
            "Implementation separated from use", "ML-KEM distinguished from sntrup761"]),
        ("03", "SCORE v2", AMBER, [
            "Readiness 0-100, or N/A", "Crypto-agility 0-100",
            "Coverage and L0-L4 maturity", "Itemised score waterfall",
            "What-if highest-ROI quick wins", "Per-class rubrics"]),
        ("04", "ACT & GATE", GREEN, [
            "Interactive HTML + SVG badge", "CycloneDX 1.6 CBOM, SARIF 2.1.0",
            "8 compliance policy packs", "Config hardening diffs",
            "GitHub Action + org portfolio", "Built-in MCP server"]),
    ]
    x, cw, gap = 64, 348, 44
    for num, title, col, items in cols:
        b.append(rect(x, 176, cw, 560, 18))
        b.append(f'<path d="M{x} 194 a18,18 0 0 1 18,-18 h{cw-36} a18,18 0 0 1 18,18 v10 h-{cw} z" fill="{col}" opacity="0.9"/>')
        b.append(txt(x + 26, 244, num, 15, col, 800, MONO))
        b.append(txt(x + 64, 245, title, 21, TEXT, 700, ls="0.4"))
        y = 292
        for it in items:
            for j, ln in enumerate(wrap(it, 34)):
                if j == 0:
                    b.append(f'<circle cx="{x+30}" cy="{y-5}" r="3" fill="{col}"/>')
                b.append(txt(x + 46, y, ln, 15, "#C5D3E8" if j == 0 else MUTED))
                y += 21
            y += 11
        x += cw + gap
        if x < 1500:
            ax = x - gap + 6
            b.append(f'<path d="M{ax-28} 456 h22" stroke="{STROKE}" stroke-width="2"/>')
            b.append(f'<path d="M{ax-8} 450 l8,6 -8,6 z" fill="{DIM}"/>')

    chips = ["Python 3.10+ stdlib only", "Zero external dependencies", "Apache-2.0",
             "uvx · pip · Docker · Homebrew", "Runs air-gapped"]
    cx = 64
    for c in chips:
        w = 22 + int(len(c) * 8.0)
        b.append(rect(cx, 772, w, 44, 22, "#0E1829", "#1E2E49"))
        b.append(txt(cx + 18, 799, c, 14, "#AFC1DA", 500))
        cx += w + 14
    write("pqaudit-architecture-overview.svg", svg(W, H, "".join(b)))

# ================================================================ 3. Scoring
def scoring():
    W, H = 1600, 940
    b = [txt(64, 84, "Scoring v2", 44, TEXT, 800, ls="-0.8")]
    b.append(txt(64, 118, "Deterministic, itemised, and willing to say N/A", 17, MUTED))
    b.append(f'<line x1="64" y1="150" x2="1536" y2="150" stroke="{STROKE}"/>')

    # Mosca
    b.append(rect(64, 180, 720, 336, 18))
    b.append(txt(96, 222, "Mosca's inequality   X + Y ≥ Z", 20, TEXT, 700))
    b.append(txt(96, 248, "Data shelf life plus migration time against the quantum horizon", 14, MUTED))
    bx, by, bw = 96, 286, 640
    b.append(f'<rect x="{bx}" y="{by}" width="{int(bw*0.32)}" height="30" rx="6" fill="{CYAN}" opacity="0.85"/>')
    b.append(f'<rect x="{bx+int(bw*0.32)}" y="{by}" width="{int(bw*0.28)}" height="30" fill="{AMBER}" opacity="0.85"/>')
    b.append(f'<rect x="{bx+int(bw*0.60)}" y="{by}" width="{int(bw*0.40)}" height="30" rx="6" fill="{ROSE}" opacity="0.30"/>')
    b.append(f'<line x1="{bx+int(bw*0.60)}" y1="{by-14}" x2="{bx+int(bw*0.60)}" y2="{by+48}" stroke="{TEXT}" stroke-width="2" stroke-dasharray="5 4"/>')
    b.append(txt(bx, by + 56, "X  data shelf life", 13, CYAN, 600))
    b.append(txt(bx + int(bw*0.34), by + 56, "Y  migration time", 13, AMBER, 600))
    b.append(txt(bx + int(bw*0.62), by + 56, "Z  harvest now, decrypt later", 13, ROSE, 600))
    b.append(rect(96, 392, 640, 100, 12, "#0C1424", "#1D2C45"))
    b.append(txt(118, 424, "If X + Y exceeds Z, data you send today is already exposed.", 15, "#C5D3E8", 600))
    b.append(txt(118, 450, "Both X and Z are command-line flags, not assumptions baked into the tool:", 13, DIM))
    b.append(txt(118, 472, "set an 18-month shelf life and pqaudit will tell you to relax.", 13, DIM))

    # Waterfall
    b.append(rect(816, 180, 720, 336, 18))
    b.append(txt(848, 222, "Score waterfall", 20, TEXT, 700))
    b.append(txt(848, 248, "Every deduction is itemised with its rule", 14, MUTED))
    rows = [("100", "Base score", TEXT, None),
            ("-25", "P0  SHA-1, 6 assets, high confidence", ROSE, None),
            ("-12", "P1  ECDH in transit (HNDL)", ROSE, None),
            ("0", "320 findings in test and fixture paths", DIM, "excluded"),
            ("0", "MD5 with usedforsecurity=False", DIM, "excluded"),
            ("+8", "Hybrid ML-KEM adoption credit", GREEN, None)]
    y = 292
    for val, label, col, tag in rows:
        b.append(txt(898, y, val, 17, col, 700, MONO, anchor="end"))
        b.append(txt(918, y, label, 15, "#C5D3E8"))
        if tag:
            b.append(rect(1420, y - 15, 90, 22, 11, "#14233A", "#223354"))
            b.append(txt(1465, y, tag, 11, DIM, 600, anchor="middle"))
        y += 29
    b.append(rect(848, 452, 656, 40, 10, "#0C1E22", "#1C3A3C"))
    b.append(txt(872, 478, "What-if: fix the top 2 items  →  100/100 (A)", 15, TEAL, 600))

    # Rubrics
    b.append(rect(64, 552, 1472, 316, 18))
    b.append(txt(96, 596, "One finding, four meanings", 20, TEXT, 700))
    b.append(txt(96, 622, "A primitive a project provides is inventory. A primitive it relies on is debt. "
                          "Grading both the same way is how a crypto library scores 0/100.", 14, MUTED))
    cards = [
        ("Protocol & infrastructure", CYAN, "Caddy · nginx · rustls",
         "Graded on what it negotiates on the wire."),
        ("Applications & SDKs", VIOLET, "FastAPI · OpenAI SDK",
         "Graded on call-site hygiene and agility."),
        ("Cryptographic libraries", AMBER, "pyca/cryptography · CIRCL",
         "Implemented primitives are inventory; dependencies still scored."),
        ("Consensus-bound", GREEN, "Bitcoin Core · go-ethereum",
         "secp256k1 is a network rule, not a migration item."),
    ]
    x, cw = 96, 344
    for title, col, ex, desc in cards:
        b.append(rect(x, 652, cw, 186, 14, PANEL2, STROKE))
        b.append(f'<rect x="{x}" y="652" width="{cw}" height="4" rx="2" fill="{col}"/>')
        b.append(txt(x + 22, 692, title, 16, TEXT, 700))
        b.append(txt(x + 22, 716, ex, 12, col, 600, MONO))
        yy = 746
        for ln in wrap(desc, 36):
            b.append(txt(x + 22, yy, ln, 13, MUTED)); yy += 19
        x += cw + 24
    b.append(txt(96, 906, "A scan that finds nothing returns N/A (Unverified), never a false 100/100.", 15, TEAL, 600))
    write("pqaudit-scoring-v2-model.svg", svg(W, H, "".join(b)))

# ================================================================ 4. AI / agentic
def ai_agentic():
    W, H = 1600, 900
    b = [txt(64, 84, "The agentic attack surface", 44, TEXT, 800, ls="-0.8")]
    b.append(txt(64, 118, "Cryptography that AI stacks introduce, and that general scanners miss", 17, MUTED))
    b.append(f'<line x1="64" y1="150" x2="1536" y2="150" stroke="{STROKE}"/>')
    items = [
        ("MCP endpoints", CYAN, "mcp.json", [
            "Remote servers over plaintext http://",
            "Classical-only TLS to tool servers",
            "Probed with --probe-mcp"]),
        ("RAG & vector stores", VIOLET, "embeddings", [
            "Pinecone, Qdrant, Weaviate, Milvus,",
            "Chroma, pgvector over classical TLS",
            "Embeddings of proprietary corpora have",
            "a long shelf life: textbook HNDL"]),
        ("Model weights", AMBER, ".safetensors / .gguf", [
            "Checkpoint and manifest pipelines",
            "Missing signatures or weak hashes",
            "No post-quantum signing path"]),
        ("Non-human identity", GREEN, "agent-to-agent", [
            "Long-lived static service keys",
            "Classical RS256 / ES256 tokens",
            "Credentials that outlive the agent"]),
    ]
    x, cw = 64, 356
    for title, col, tag, lines in items:
        b.append(rect(x, 182, cw, 330, 18))
        b.append(f'<rect x="{x}" y="182" width="{cw}" height="4" rx="2" fill="{col}"/>')
        b.append(txt(x + 26, 232, title, 20, TEXT, 700))
        b.append(rect(x + 26, 248, 12 + int(len(tag) * 7.6), 26, 13, "#0E1829", "#1E2E49"))
        b.append(txt(x + 34, 266, tag, 12, col, 600, MONO))
        yy = 312
        for ln in lines:
            b.append(txt(x + 26, yy, ln, 14, "#C0CFE6")); yy += 23
        x += cw + 24

    b.append(rect(64, 548, 1472, 128, 18, PANEL2))
    b.append(txt(96, 592, "Also an MCP server itself, so an agent can audit a repository mid-task", 19, TEXT, 700))
    b.append(txt(96, 622, "Nine tools over stdio: classify_primitive · audit_path · probe_tls · probe_ssh · analyze_pcap ·", 14, MUTED))
    b.append(txt(96, 646, "enrich_sbom · generate_remediation_patches · aggregate_portfolio · list_compliance_policies", 14, MUTED))

    b.append(rect(64, 700, 1472, 128, 14, "#0B1424", "#1D2C45"))
    b.append(txt(96, 742, "$", 16, TEAL, 700, MONO))
    b.append(txt(116, 742, "uvx pqaudit audit --no-env --path . --target-type ai-agent --probe-mcp --view agent", 16, TEXT, 400, MONO))
    b.append(txt(96, 786, "$", 16, TEAL, 700, MONO))
    b.append(txt(116, 786, 'uvx pqaudit mcp      # { "command": "uvx", "args": ["pqaudit", "mcp"] }', 16, "#9FB3CF", 400, MONO))
    write("pqaudit-ai-agentic-pqc.svg", svg(W, H, "".join(b)))

for fn in (og_card, architecture, scoring, ai_agentic):
    fn()


# ============================================================ 5. Terminal demo
# Rendered from a real captured transcript in terminal-demo.txt so the README
# demo cannot drift from what the tool actually prints.
def terminal_demo(src=None):
    import os, pathlib as _pl
    src = _pl.Path(src) if src else (OUT / "terminal-demo.txt")
    lines = src.read_text(encoding="utf-8").rstrip("\n").split("\n")
    LH, PAD, TOP = 23, 28, 58
    W = 1000
    H = TOP + PAD + len(lines) * LH + 18

    def colour(ln):
        s = ln.strip()
        if ln.startswith("$ "): return TEXT, 600
        if s.startswith("-"): return ROSE, 400
        if s.startswith("+0") or s.startswith("+"): return GREEN, 400
        if s.startswith("100"): return MUTED, 400
        if "Grade A" in ln: return GREEN, 600
        if "Grade C" in ln or "[P0]" in ln or "P0:" in ln: return AMBER, 400
        if s.endswith(":"): return CYAN, 600
        if s.startswith("Zero dependencies"): return TEAL, 600
        return "#C7D5EA", 400

    def chrome():
        b = [f'<rect width="{W}" height="{H}" rx="14" fill="#0B1220" stroke="{STROKE}"/>',
             f'<rect width="{W}" height="42" rx="14" fill="#101A2C"/>',
             f'<rect y="28" width="{W}" height="14" fill="#101A2C"/>',
             f'<line x1="0" y1="42" x2="{W}" y2="42" stroke="{STROKE}"/>']
        for i, c in enumerate(("#FF5F57", "#FEBC2E", "#28C840")):
            b.append(f'<circle cx="{26+i*20}" cy="21" r="6" fill="{c}"/>')
        b.append(txt(W // 2, 26, "pqaudit", 13, DIM, 500, MONO, anchor="middle"))
        return "".join(b)

    def body(n):
        out = []
        for i, ln in enumerate(lines[:n]):
            if not ln.strip():
                continue
            fill, weight = colour(ln)
            # xml:space keeps the transcript's own indentation, which SVG would collapse.
            out.append(
                f'<text x="{PAD}" y="{TOP + i * LH}" xml:space="preserve" font-family="{MONO}" '
                f'font-size="14.5" fill="{fill}" font-weight="{weight}">{e(ln)}</text>'
            )
        if n < len(lines):
            out.append(f'<rect x="{PAD}" y="{TOP + n*LH - 12}" width="9" height="16" fill="{TEAL}"/>')
        return "".join(out)

    def doc(n):
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
                f'viewBox="0 0 {W} {H}">{defs()}{chrome()}{body(n)}</svg>')

    write("pqaudit-terminal-demo.svg", doc(len(lines)))
    # Per-frame SVGs are only needed when rebuilding the animated GIF; they are
    # written to PQAUDIT_FRAME_DIR so they never land in docs/assets.
    frame_dir = os.environ.get("PQAUDIT_FRAME_DIR")
    if frame_dir:
        fd = _pl.Path(frame_dir); fd.mkdir(parents=True, exist_ok=True)
        for n in range(len(lines) + 1):
            (fd / f"f{n:03d}.svg").write_text(doc(n), encoding="utf-8")
        print("frames:", len(lines) + 1, "->", fd)

terminal_demo()
