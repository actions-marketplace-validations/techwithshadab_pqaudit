#!/usr/bin/env python3
"""Generate pqaudit's figures as SVG.

Design rules, in priority order:

1. Colour is semantic, never decorative. Red, amber and green mean risk
   severity and nothing else. Structure is neutral slate; a single cyan accent
   carries brand and flow. Spending risk colours on "stage 3 of a pipeline"
   teaches the reader the wrong code in a tool whose whole job is risk.
2. Connectors live in the gutters between panels, inset from both edges, and
   never touch or overlap a panel border.
3. Panels size to their content. Nothing is clipped, nothing overflows.
4. One typographic scale: eyebrow, title, item, detail.
5. Everything on an 8px grid.

Figures are generated rather than drawn so they cannot drift from the tool.
"""
from __future__ import annotations
import html, json, pathlib, sys, os

OUT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "build")
OUT.mkdir(parents=True, exist_ok=True)

# ----------------------------------------------------------------- tokens
INK      = "#060A12"
SURFACE  = "#0D1524"
SURFACE2 = "#101A2B"
LINE     = "#1B2740"
TEXT     = "#E8EFF9"
BODY     = "#B2C2D9"
MUTED    = "#7F92AF"
DIM      = "#5B6D89"
ACCENT   = "#22D3EE"
ACCENT2  = "#2DD4BF"
DANGER   = "#F26D73"
WARN     = "#EDA53C"
SAFE     = "#3DCB91"
SANS = "Inter, 'Helvetica Neue', Arial, sans-serif"
MONO = "'DejaVu Sans Mono', Menlo, monospace"

G = 8  # grid unit

def e(s): return html.escape(str(s), quote=True)

def T(x, y, s, size=15, fill=BODY, weight=400, font=SANS, anchor="start", ls="0", op=1):
    return (f'<text x="{x}" y="{y}" font-family="{font}" font-size="{size}" fill="{fill}" '
            f'font-weight="{weight}" text-anchor="{anchor}" letter-spacing="{ls}" '
            f'opacity="{op}">{e(s)}</text>')

def panel(x, y, w, h, r=14, fill=SURFACE, stroke=LINE):
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}"/>'

def defs():
    return f'''<defs>
  <linearGradient id="brand" x1="0" y1="0" x2="1" y2="0">
    <stop offset="0%" stop-color="{ACCENT}"/><stop offset="100%" stop-color="{ACCENT2}"/>
  </linearGradient>
  <linearGradient id="bg" x1="0.1" y1="0" x2="0.9" y2="1">
    <stop offset="0%" stop-color="#091120"/><stop offset="100%" stop-color="{INK}"/>
  </linearGradient>
  <radialGradient id="halo" cx="0.5" cy="0.5" r="0.5">
    <stop offset="0%" stop-color="{ACCENT}" stop-opacity="0.13"/>
    <stop offset="100%" stop-color="{ACCENT}" stop-opacity="0"/>
  </radialGradient>
</defs>'''

def canvas(w, h):
    return (f'<rect width="{w}" height="{h}" fill="url(#bg)"/>'
            f'<ellipse cx="{int(w*0.22)}" cy="{int(h*-0.05)}" rx="{int(w*0.5)}" ry="{int(h*0.45)}" fill="url(#halo)"/>')

def svg(w, h, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
            f'viewBox="0 0 {w} {h}" role="img">{defs()}{canvas(w,h)}{body}</svg>')

def mark(x, y, s=1.0):
    """Shield over a lattice: post-quantum without a literal atom."""
    return f'''<g transform="translate({x},{y}) scale({s})">
  <path d="M21 2 L38 8.5 V21 C38 30.5 30.6 37.4 21 40.5 C11.4 37.4 4 30.5 4 21 V8.5 Z"
        fill="#0B1526" stroke="url(#brand)" stroke-width="1.8"/>
  <g stroke="{ACCENT}" stroke-width="1.4" fill="none" opacity="0.9">
    <path d="M12 15.5 L21 10.5 L30 15.5 L21 20.5 Z"/>
    <path d="M12 25 L21 20 L30 25 L21 30 Z"/>
    <path d="M12 15.5 V25"/><path d="M30 15.5 V25"/>
  </g>
  <circle cx="21" cy="20.3" r="2.1" fill="{ACCENT2}"/>
</g>'''

def wrap(s, n):
    out, line = [], ""
    for w in s.split():
        if len(line) + len(w) + 1 > n:
            out.append(line); line = w
        else:
            line = f"{line} {w}".strip()
    if line: out.append(line)
    return out

def connector(x_left_edge, x_right_edge, y):
    """Chevron in the gutter. Inset from both panels so it never touches a border."""
    inset = 14
    sx, ex = x_left_edge + inset, x_right_edge - inset
    head = 7
    return (f'<line x1="{sx}" y1="{y}" x2="{ex - head}" y2="{y}" stroke="{ACCENT}" '
            f'stroke-width="1.8" opacity="0.7" stroke-linecap="round"/>'
            f'<path d="M{ex - head} {y - 4.5} L{ex} {y} L{ex - head} {y + 4.5}" fill="none" '
            f'stroke="{ACCENT}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>')

def write(name, markup):
    (OUT / name).write_text(markup, encoding="utf-8")
    print("wrote", OUT / name)


# ====================================================== 1. Architecture
def architecture():
    W, PAD = 1600, 64
    stages = [
        ("01", "Discover", "What cryptography exists", [
            "Source code in 12 languages",
            "9 manifests, 7 transitive lockfiles",
            "Terraform, CloudFormation, cert-manager",
            "Container images and programs",
            "X.509, SSH and PKCS#8 keys",
            "Live TLS 1.3, HTTP/3, mail, databases",
            "Passive SSHv2 KEXINIT, no login",
            "Offline .pcap and .pcapng",
            "MCP, RAG, model weights, NHI",
        ]),
        ("02", "Classify", "What it means", [
            "95+ primitive rules",
            "FIPS 203/204/205, SP 800-208",
            "NIST IR 8547, NSA CNSA 2.0",
            "ML-KEM separated from sntrup761",
            "Test material separated from production",
            "Implementation separated from use",
        ]),
        ("03", "Score", "How urgent it is", [
            "Readiness 0-100, or N/A",
            "Crypto-agility and coverage",
            "L0-L4 maturity ladder",
            "Itemised score waterfall",
            "Highest-ROI quick wins",
            "Per-class rubrics",
        ]),
        ("04", "Act", "What to do about it", [
            "CycloneDX 1.6 CBOM and SARIF 2.1.0",
            "8 compliance policy packs",
            "Config fixes, tested by the server and undone if refused",
            "Interactive HTML and SVG badge",
            "GitHub Action, org portfolio",
            "Built-in MCP server",
        ]),
    ]
    n = len(stages)
    gutter = 40
    cw = (W - 2 * PAD - gutter * (n - 1)) // n

    # Content-driven height so nothing is ever clipped.
    head_h, row_h, pad_in = 104, 26, 24
    rows_max = max(len(wrap(i, 30)) for _, _, _, items in stages for i in items for _ in [0]) if False else 0
    def card_rows(items):
        return sum(len(wrap(i, 34)) for i in items)
    body_rows = max(card_rows(items) for *_, items in stages)
    gaps = max(len(items) for *_, items in stages) - 1
    ch = head_h + body_rows * row_h + gaps * 6 + pad_in
    top = 188
    H = top + ch + 112

    b = [mark(PAD, 44, 1.0), T(PAD + 58, 78, "pqaudit", 34, TEXT, 800, ls="-0.6")]
    b.append(T(PAD + 59, 102, "Zero-dependency post-quantum readiness auditor", 15, MUTED))
    b.append(f'<line x1="{PAD}" y1="140" x2="{W-PAD}" y2="140" stroke="{LINE}"/>')
    b.append(T(PAD, 170, "FOUR STAGES, ONE COMMAND, NOTHING INSTALLED", 12, DIM, 600, ls="1.6"))

    x = PAD
    for i, (num, title, sub, items) in enumerate(stages):
        b.append(panel(x, top, cw, ch))
        # A single accent hairline is the only colour a stage gets.
        b.append(f'<rect x="{x+1}" y="{top}" width="{cw-2}" height="2" rx="1" fill="url(#brand)" opacity="0.8"/>')
        b.append(T(x + pad_in, top + 44, num, 13, ACCENT, 700, MONO, ls="1"))
        b.append(T(x + pad_in, top + 74, title, 22, TEXT, 700, ls="-0.2"))
        b.append(T(x + pad_in, top + 96, sub, 13, DIM))
        b.append(f'<line x1="{x+pad_in}" y1="{top+head_h-4}" x2="{x+cw-pad_in}" y2="{top+head_h-4}" stroke="{LINE}"/>')
        y = top + head_h + 24
        for it in items:
            lines = wrap(it, 34)
            for j, ln in enumerate(lines):
                if j == 0:
                    b.append(f'<circle cx="{x+pad_in+3}" cy="{y-5}" r="2" fill="{DIM}"/>')
                b.append(T(x + pad_in + 16, y, ln, 14.5, BODY if j == 0 else MUTED))
                y += row_h
            y += 6
        if i < n - 1:
            b.append(connector(x + cw, x + cw + gutter, top + ch // 2))
        x += cw + gutter

    fy = top + ch + 56
    facts = [("Python 3.10+ stdlib only", "no third-party runtime packages"),
             ("Runs air-gapped", "offline pcap, no network required"),
             ("Apache-2.0", "uvx, pip, Docker, Homebrew")]
    fw = (W - 2 * PAD) // 3
    for i, (k, v) in enumerate(facts):
        fx = PAD + i * fw
        if i:
            b.append(f'<line x1="{fx-1}" y1="{fy-22}" x2="{fx-1}" y2="{fy+18}" stroke="{LINE}"/>')
        b.append(T(fx + (0 if i == 0 else 28), fy, k, 15, TEXT, 600))
        b.append(T(fx + (0 if i == 0 else 28), fy + 22, v, 13, DIM))
    write("pqaudit-architecture-overview.svg", svg(W, H, "".join(b)))


# ====================================================== 2. Scoring
def scoring():
    W, H, PAD = 1600, 872, 64
    b = [T(PAD, 76, "Scoring v2", 38, TEXT, 800, ls="-0.6")]
    b.append(T(PAD, 104, "Deterministic, itemised, and willing to say N/A", 16, MUTED))
    b.append(f'<line x1="{PAD}" y1="134" x2="{W-PAD}" y2="134" stroke="{LINE}"/>')

    colw = (W - 2 * PAD - 32) // 2
    top, ph = 168, 322

    # Mosca
    b.append(panel(PAD, top, colw, ph))
    b.append(T(PAD + 28, top + 44, "Mosca's inequality", 20, TEXT, 700))
    b.append(T(PAD + 28, top + 68, "X + Y \u2265 Z", 15, ACCENT, 600, MONO))
    bx, by, bw = PAD + 28, top + 104, colw - 56
    segs = [(0.00, 0.32, ACCENT, "X  shelf life"), (0.32, 0.60, ACCENT2, "Y  migration"), (0.60, 1.00, DANGER, "Z  exposure")]
    for s, en, col, _ in segs:
        b.append(f'<rect x="{bx + int(bw*s)}" y="{by}" width="{int(bw*(en-s))}" height="26" '
                 f'fill="{col}" opacity="{0.26 if col == DANGER else 0.85}" rx="3"/>')
    b.append(f'<line x1="{bx+int(bw*0.60)}" y1="{by-12}" x2="{bx+int(bw*0.60)}" y2="{by+40}" '
             f'stroke="{TEXT}" stroke-width="1.5" stroke-dasharray="4 4" opacity="0.8"/>')
    for s, _, col, lab in segs:
        b.append(T(bx + int(bw * s), by + 58, lab, 12.5, col, 600))
    b.append(f'<line x1="{bx}" y1="{by+86}" x2="{bx+bw}" y2="{by+86}" stroke="{LINE}"/>')
    for i, ln in enumerate([
            "If shelf life plus migration time exceeds the horizon,",
            "data sent today is already exposed. Both X and Z are",
            "flags, not assumptions: set 18 months and pqaudit",
            "will tell you to relax."]):
        b.append(T(bx, by + 118 + i * 22, ln, 14, MUTED))

    # Waterfall
    wx = PAD + colw + 32
    b.append(panel(wx, top, colw, ph))
    b.append(T(wx + 28, top + 44, "Score waterfall", 20, TEXT, 700))
    b.append(T(wx + 28, top + 68, "Every deduction carries its rule", 14, MUTED))
    rows = [("100", "Base score", TEXT, None),
            ("\u221225", "P0  SHA-1, 6 assets", DANGER, None),
            ("\u221212", "P1  ECDH in transit", DANGER, None),
            ("0", "320 findings in test paths", DIM, "excluded"),
            ("0", "MD5, usedforsecurity=False", DIM, "excluded"),
            ("+8", "Hybrid ML-KEM credit", SAFE, None)]
    y = top + 108
    for val, label, col, tag in rows:
        b.append(T(wx + 86, y, val, 16, col, 700, MONO, anchor="end"))
        b.append(T(wx + 104, y, label, 14.5, BODY))
        if tag:
            tw = 72
            b.append(f'<rect x="{wx+colw-28-tw}" y="{y-14}" width="{tw}" height="21" rx="10.5" fill="#152136" stroke="{LINE}"/>')
            b.append(T(wx + colw - 28 - tw / 2, y, tag, 11, DIM, 600, anchor="middle"))
        y += 30
    b.append(f'<rect x="{wx+28}" y="{y+6}" width="{colw-56}" height="40" rx="8" fill="#0C1F23" stroke="#1C3A3C"/>')
    b.append(T(wx + 48, y + 32, "What-if: fix the top 2  \u2192  100/100 (A)", 14.5, ACCENT2, 600))

    # Rubrics
    ry, rh = top + ph + 32, 272
    b.append(panel(PAD, ry, W - 2 * PAD, rh))
    b.append(T(PAD + 28, ry + 44, "One finding, four meanings", 20, TEXT, 700))
    b.append(T(PAD + 28, ry + 70, "A primitive a project provides is inventory. A primitive it relies on is debt. "
                                  "Scoring both the same way is how a crypto library lands at 0/100.", 14, MUTED))
    cards = [("Protocol & infrastructure", "Caddy  nginx  rustls", "What it negotiates on the wire."),
             ("Applications & SDKs", "FastAPI  OpenAI SDK", "Call-site hygiene and agility."),
             ("Cryptographic libraries", "pyca/cryptography  CIRCL", "Implemented primitives are inventory; dependencies still scored."),
             ("Consensus-bound", "Bitcoin Core  go-ethereum", "secp256k1 is a network rule, not a migration item.")]
    inner = W - 2 * PAD - 56
    cgap = 20
    ccw = (inner - cgap * 3) // 4
    cx = PAD + 28
    for title, ex, desc in cards:
        b.append(panel(cx, ry + 100, ccw, 144, 10, SURFACE2, LINE))
        b.append(f'<rect x="{cx}" y="{ry+100}" width="{ccw}" height="2" rx="1" fill="{ACCENT}" opacity="0.5"/>')
        b.append(T(cx + 18, ry + 134, title, 15, TEXT, 700))
        b.append(T(cx + 18, ry + 156, ex, 11.5, ACCENT, 600, MONO))
        yy = ry + 184
        for ln in wrap(desc, 30):
            b.append(T(cx + 18, yy, ln, 13, MUTED)); yy += 19
        cx += ccw + cgap
    b.append(T(PAD, H - 30, "A scan that finds nothing returns N/A (Unverified), never a false 100/100.",
               15, ACCENT2, 600))
    write("pqaudit-scoring-v2-model.svg", svg(W, H, "".join(b)))


# ====================================================== 3. AI / agentic
def ai_agentic():
    W, PAD = 1600, 64
    items = [
        ("MCP endpoints", "mcp.json", [
            "Remote servers reached over plaintext http://",
            "Classical-only TLS to tool servers",
            "Probed with --probe-mcp",
        ]),
        ("RAG and vector stores", "embeddings", [
            "Pinecone, Qdrant, Weaviate, Milvus, Chroma, pgvector",
            "Embeddings of proprietary corpora have a long shelf life",
            "Textbook harvest-now-decrypt-later",
        ]),
        ("Model weights", ".safetensors  .gguf", [
            "Checkpoint and manifest pipelines",
            "Missing signatures or weak hashes",
            "No post-quantum signing path yet",
        ]),
        ("Non-human identity", "agent-to-agent", [
            "Long-lived static service-account keys",
            "Classical RS256 and ES256 tokens",
            "Credentials that outlive the agent",
        ]),
    ]
    n = len(items)
    gutter = 28
    cw = (W - 2 * PAD - gutter * (n - 1)) // n
    pad_in, row_h = 24, 23
    body_rows = max(sum(len(wrap(l, 33)) for l in lines) for _, _, lines in items)
    ch = 132 + body_rows * row_h + (max(len(l) for _, _, l in items) - 1) * 8 + pad_in
    top = 188
    H = top + ch + 316

    b = [T(PAD, 76, "The agentic attack surface", 38, TEXT, 800, ls="-0.6")]
    b.append(T(PAD, 104, "Cryptography that AI stacks introduce, and that general scanners miss", 16, MUTED))
    b.append(f'<line x1="{PAD}" y1="134" x2="{W-PAD}" y2="134" stroke="{LINE}"/>')
    b.append(T(PAD, 168, "FOUR SURFACES", 12, DIM, 600, ls="1.6"))

    x = PAD
    for title, tag, lines in items:
        b.append(panel(x, top, cw, ch))
        b.append(f'<rect x="{x+1}" y="{top}" width="{cw-2}" height="2" rx="1" fill="url(#brand)" opacity="0.7"/>')
        b.append(T(x + pad_in, top + 48, title, 19, TEXT, 700, ls="-0.2"))
        tw = 16 + int(len(tag) * 7.1)
        b.append(f'<rect x="{x+pad_in}" y="{top+62}" width="{tw}" height="24" rx="6" fill="#132034" stroke="{LINE}"/>')
        b.append(T(x + pad_in + 8, top + 79, tag, 11.5, ACCENT, 600, MONO))
        b.append(f'<line x1="{x+pad_in}" y1="{top+110}" x2="{x+cw-pad_in}" y2="{top+110}" stroke="{LINE}"/>')
        y = top + 136
        for l in lines:
            for j, ln in enumerate(wrap(l, 33)):
                if j == 0:
                    b.append(f'<circle cx="{x+pad_in+3}" cy="{y-5}" r="2" fill="{DIM}"/>')
                b.append(T(x + pad_in + 16, y, ln, 14, BODY if j == 0 else MUTED))
                y += row_h
            y += 8
        x += cw + gutter

    sy = top + ch + 44
    b.append(panel(PAD, sy, W - 2 * PAD, 108, 14, SURFACE2))
    b.append(T(PAD + 28, sy + 38, "It is also an MCP server, so an agent can audit a repository mid-task", 19, TEXT, 700))
    b.append(T(PAD + 28, sy + 66, "classify_primitive · audit_path · probe_tls · probe_ssh · analyze_pcap · enrich_sbom · "
                                  "generate_remediation_patches · verify_fix", 13.5, MUTED, font=MONO))
    b.append(T(PAD + 28, sy + 88, "evaluate_policy · aggregate_portfolio · list_pqc_standards · list_compliance_policies",
               13.5, MUTED, font=MONO))

    ty = sy + 136
    b.append(f'<rect x="{PAD}" y="{ty}" width="{W-2*PAD}" height="96" rx="12" fill="#070D18" stroke="{LINE}"/>')
    b.append(T(PAD + 28, ty + 40, "$", 15, ACCENT2, 700, MONO))
    b.append(T(PAD + 46, ty + 40, "uvx pqaudit audit --no-env --path . --target-type ai-agent --probe-mcp --view agent",
               15, TEXT, 400, MONO))
    b.append(T(PAD + 28, ty + 72, "$", 15, ACCENT2, 700, MONO))
    b.append(T(PAD + 46, ty + 72, 'uvx pqaudit mcp', 15, TEXT, 400, MONO))
    b.append(T(PAD + 46 + 16 * 9, ty + 72, '# { "command": "uvx", "args": ["pqaudit", "mcp"] }', 15, DIM, 400, MONO))
    write("pqaudit-ai-agentic-pqc.svg", svg(W, H, "".join(b)))


def _leaderboard_ratios() -> tuple[str, str]:
    """Read the hybrid-TLS and post-quantum-SSH ratios from the published
    leaderboard rather than hard-coding them. The card previously said 33/36
    after the real figure had moved on, and a social card is the one asset
    nobody re-reads before sharing."""
    data = json.loads(
        (pathlib.Path(__file__).resolve().parent.parent
         / "docs" / "leaderboard" / "data.json").read_text(encoding="utf-8")
    )
    tls, ssh = data["tls_domains"], data["ssh_hosts"]
    return (
        f"{sum(1 for r in tls if r.get('hybrid_pqc'))}/{len(tls)}",
        f"{sum(1 for r in ssh if r.get('pq_kex_supported'))}/{len(ssh)}",
    )


# ====================================================== 4. Social card
def og_card():
    W, H, PAD = 1200, 630, 64
    b = [mark(PAD, 52, 1.0)]
    b.append(T(PAD + 58, 86, "pqaudit", 34, TEXT, 800, ls="-0.6"))
    b.append(T(PAD + 59, 109, "Apache-2.0 · Python 3.10+ standard library · zero dependencies", 13.5, MUTED))

    b.append(T(PAD, 214, "Post-quantum readiness,", 58, TEXT, 800, ls="-1.6"))
    b.append(T(PAD, 278, "in one second.", 58, "url(#brand)", 800, ls="-1.6"))
    b.append(T(PAD, 322, "Live TLS 1.3 ML-KEM and SSH probing, source and dependency scanning,", 17, MUTED))
    b.append(T(PAD, 348, "CycloneDX CBOM and SARIF. Nothing to install.", 17, MUTED))

    tls_ratio, ssh_ratio = _leaderboard_ratios()
    stats = [(tls_ratio, "endpoints negotiate", "hybrid X25519MLKEM768"),
             (ssh_ratio, "Git SSH hosts advertise", "a post-quantum KEX"),
             ("0", "third-party runtime", "dependencies")]
    sw = (W - 2 * PAD - 2 * 24) // 3
    x = PAD
    for val, l1, l2 in stats:
        b.append(panel(x, 392, sw, 104, 12, SURFACE2))
        b.append(f'<rect x="{x}" y="392" width="3" height="104" rx="1.5" fill="{ACCENT}"/>')
        b.append(T(x + 22, 434, val, 32, TEXT, 800, ls="-0.5"))
        b.append(T(x + 22, 458, l1, 13, MUTED))
        b.append(T(x + 22, 476, l2, 13, MUTED))
        x += sw + 24
    b.append(f'<rect x="{PAD}" y="528" width="{W-2*PAD}" height="50" rx="10" fill="#070D18" stroke="{LINE}"/>')
    b.append(T(PAD + 24, 559, "$", 16, ACCENT2, 700, MONO))
    b.append(T(PAD + 42, 559, "uvx pqaudit scan --host yourdomain.com --ssh github.com:22", 16, TEXT, 400, MONO))
    write("pqaudit-og-card.svg", svg(W, H, "".join(b)))


# ====================================================== 5. Terminal demo
def terminal_demo(src=None):
    import pathlib as _pl
    src = _pl.Path(src) if src else (OUT / "terminal-demo.txt")
    lines = src.read_text(encoding="utf-8").rstrip("\n").split("\n")
    LH, PADX, TOP, W = 23, 28, 58, 1000
    ADVANCE = 14.5 * 0.602  # DejaVu Sans Mono advance width at 14.5px
    H = TOP + PADX + len(lines) * LH + 18

    def colour(ln):
        s = ln.strip()
        if ln.startswith("$ "): return TEXT, 600
        if s.startswith("-"): return DANGER, 400
        if s.startswith("+"): return SAFE, 400
        if s.startswith("100"): return MUTED, 400
        if "Grade A" in ln: return SAFE, 600
        if "Grade C" in ln or "[P0]" in ln or "P0:" in ln: return WARN, 400
        if s.endswith(":"): return ACCENT, 600
        if s.startswith("Zero dependencies"): return ACCENT2, 600
        return "#C3D2E7", 400

    def chrome():
        o = [f'<rect width="{W}" height="{H}" rx="14" fill="#080E1A" stroke="{LINE}"/>',
             f'<path d="M0 14a14 14 0 0 1 14-14h{W-28}a14 14 0 0 1 14 14v28H0z" fill="#0E1828"/>',
             f'<line x1="0" y1="42" x2="{W}" y2="42" stroke="{LINE}"/>']
        for i, c in enumerate(("#FF5F57", "#FEBC2E", "#28C840")):
            o.append(f'<circle cx="{26+i*20}" cy="21" r="6" fill="{c}"/>')
        o.append(T(W // 2, 26, "pqaudit", 13, DIM, 500, MONO, anchor="middle"))
        return "".join(o)

    def body(k):
        o = []
        for i, ln in enumerate(lines[:k]):
            if not ln.strip():
                continue
            fill, weight = colour(ln)
            # Indent via an explicit x offset rather than leading spaces: several
            # SVG rasterisers ignore xml:space, which silently flattens the
            # waterfall and the nested Detail/Action lines to the left margin.
            stripped = ln.lstrip(" ")
            x = PADX + round((len(ln) - len(stripped)) * ADVANCE, 2)
            o.append(f'<text x="{x}" y="{TOP + i*LH}" xml:space="preserve" font-family="{MONO}" '
                     f'font-size="14.5" fill="{fill}" font-weight="{weight}">{e(stripped)}</text>')
        if k < len(lines):
            o.append(f'<rect x="{PADX}" y="{TOP + k*LH - 12}" width="9" height="16" fill="{ACCENT2}"/>')
        return "".join(o)

    def doc(k):
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
                f'viewBox="0 0 {W} {H}">{defs()}{chrome()}{body(k)}</svg>')

    write("pqaudit-terminal-demo.svg", doc(len(lines)))
    fd = os.environ.get("PQAUDIT_FRAME_DIR")
    if fd:
        d = _pl.Path(fd); d.mkdir(parents=True, exist_ok=True)
        for k in range(len(lines) + 1):
            (d / f"f{k:03d}.svg").write_text(doc(k), encoding="utf-8")
        print("frames:", len(lines) + 1, "->", d)


for fn in (architecture, scoring, ai_agentic, og_card, terminal_demo):
    fn()
