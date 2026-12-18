"""Self-contained interactive executive HTML report and Shields-style SVG readiness badge."""

from __future__ import annotations

import html

from . import ORGANIZATION, __version__
from .report import AuditReport


_GRADE_COLORS: dict[str, str] = {
    "A": "#16a34a",
    "B": "#65a30d",
    "C": "#ca8a04",
    "D": "#ea580c",
    "F": "#dc2626",
}


def render_badge_svg(score: int | None, grade: str) -> str:
    """Render a zero-dependency Shields-style SVG badge for READMEs and dashboards."""
    color = _GRADE_COLORS.get(grade, "#475569")
    label = "PQC readiness"
    value = "N/A (Unverified)" if score is None else f"{score}/100 ({grade})"
    label_w = 96
    value_w = 110 if score is None else 88
    total_w = label_w + value_w
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" '
        f'aria-label="{label}: {value}">'
        f"<title>{label}: {value}</title>"
        '<linearGradient id="s" x2="0" y2="100%">'
        '<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/>'
        "</linearGradient>"
        f'<clipPath id="r"><rect width="{total_w}" height="20" rx="3" fill="#fff"/></clipPath>'
        '<g clip-path="url(#r)">'
        f'<rect width="{label_w}" height="20" fill="#334155"/>'
        f'<rect x="{label_w}" width="{value_w}" height="20" fill="{color}"/>'
        f'<rect width="{total_w}" height="20" fill="url(#s)"/>'
        "</g>"
        '<g fill="#fff" text-anchor="middle" '
        'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">'
        f'<text x="{label_w / 2}" y="14">{html.escape(label)}</text>'
        f'<text x="{label_w + value_w / 2}" y="14" font-weight="bold">{html.escape(value)}</text>'
        "</g></svg>"
    )


def render_html(report: AuditReport) -> str:
    """Render a standalone, print-to-PDF friendly interactive HTML audit report."""
    counts = report.summary_counts()
    assessment = report.readiness_assessment()
    score, grade = assessment.score, assessment.grade
    agility = report.crypto_agility()
    cov = assessment.coverage
    mat = assessment.maturity
    grade_color = _GRADE_COLORS.get(grade, "#475569")
    grade_headline = "Unverified (N/A)" if score is None else f"Grade {html.escape(grade)}"
    readiness_sub = "N/A" if score is None else f"{score}/100"
    agility_sub = "N/A" if agility.score is None else f"{agility.score}/100 ({html.escape(agility.grade)})"

    sources = sorted({entry.item.source for entry in report.plan})
    primitives = sorted({entry.item.finding.primitive for entry in report.plan})
    hndl_count = sum(1 for entry in report.plan if entry.hndl_at_risk)

    source_options = "".join(
        f'<option value="{html.escape(src)}">{html.escape(src)}</option>' for src in sources
    )
    prim_options = "".join(
        f'<option value="{html.escape(prim)}">{html.escape(prim)}</option>' for prim in primitives
    )

    rows_html: list[str] = []
    for idx, entry in enumerate(report.plan, start=1):
        d = entry.item
        prio = entry.priority.value
        hndl_flag = "true" if entry.hndl_at_risk else "false"
        hndl_badge = '<span class="badge hndl">HNDL</span>' if entry.hndl_at_risk else ""
        rows_html.append(
            f'<tr data-priority="{html.escape(prio)}" '
            f'data-source="{html.escape(d.source)}" '
            f'data-primitive="{html.escape(d.finding.primitive)}" '
            f'data-hndl="{hndl_flag}">'
            f"<td>{idx}</td>"
            f'<td><span class="badge p-{prio.lower()}">{html.escape(prio)}</span> {hndl_badge}</td>'
            f"<td><code>{html.escape(d.location)}</code><br><small>{html.escape(d.source)}</small></td>"
            f"<td><strong>{html.escape(d.finding.primitive)}</strong><br><small>{html.escape(d.detail)}</small></td>"
            f"<td>{html.escape(entry.effort.value.capitalize())}</td>"
            f"<td>{html.escape(entry.next_step)}</td>"
            "</tr>"
        )

    table_body = (
        "\n".join(rows_html)
        if rows_html
        else '<tr><td colspan="6" class="empty">No cryptographic findings detected (audit coverage: Unverified).</td></tr>'
    )

    waterfall_section = ""
    if assessment.waterfall:
        wf_rows = "".join(
            f"<tr><td><code>{f'{s.delta:+d}' if s.category != 'base' else str(s.delta)}</code></td>"
            f"<td><strong>{html.escape(s.label)}</strong></td>"
            f"<td>{html.escape(s.detail)}</td></tr>"
            for s in assessment.waterfall
        )
        waterfall_section = (
            '<section class="card" style="margin-bottom:20px">'
            '<h2 style="margin:0 0 10px;font-size:1.05rem">Score Waterfall (Exact Point Ledger)</h2>'
            '<table><thead><tr><th>Points</th><th>Component</th><th>Explanation</th></tr></thead>'
            f'<tbody>{wf_rows}</tbody></table></section>'
        )

    quick_wins_section = ""
    if assessment.quick_wins:
        qw_rows = "".join(
            f"<tr><td>{qw.rank}</td>"
            f'<td><span class="badge p-{qw.priority.lower()}">{html.escape(qw.priority)}</span> '
            f"<strong>{html.escape(qw.primitive)}</strong> ({qw.affected_assets} asset(s))</td>"
            f"<td>{html.escape(qw.effort.capitalize())}</td>"
            f"<td><strong>+{qw.score_gain} pts</strong></td>"
            f"<td><code>{qw.projected_score}/100 ({html.escape(qw.projected_grade)})</code></td>"
            f"<td>{html.escape(qw.caraf_treatment)}</td></tr>"
            for qw in assessment.quick_wins
        )
        quick_wins_section = (
            '<section class="card" style="margin-bottom:20px">'
            '<h2 style="margin:0 0 10px;font-size:1.05rem">Top What-If Quick Wins (Highest ROI)</h2>'
            '<table><thead><tr><th>#</th><th>Target</th><th>Effort</th><th>Score Gain</th><th>Projected</th><th>CARAF Treatment</th></tr></thead>'
            f'<tbody>{qw_rows}</tbody></table></section>'
        )

    policy_section = ""
    if report.policy_evaluation is not None:
        pe = report.policy_evaluation
        status_cls = "p-ok" if pe.passed else "p-p0"
        status_lbl = "PASS" if pe.passed else "FAIL"
        p_rows = "".join(
            f'<tr><td><span class="badge {"p-p0" if item.severity == "deny" else "p-p2"}">'
            f"{html.escape(item.severity.upper())}</span></td>"
            f"<td><code>{html.escape(item.rule)}</code></td>"
            f"<td><code>{html.escape(item.location)}</code></td>"
            f"<td>{html.escape(item.primitive)}</td>"
            f"<td>{html.escape(item.message)}</td></tr>"
            for item in (*pe.violations, *pe.warnings)
        )
        p_table = (
            "<table><thead><tr><th>Severity</th><th>Rule</th><th>Asset</th><th>Primitive</th><th>Detail</th></tr></thead>"
            f"<tbody>{p_rows}</tbody></table>"
            if p_rows
            else '<p class="meta">No policy violations or warnings.</p>'
        )
        policy_section = (
            '<section class="card" style="margin-top:18px">'
            '<h2 style="margin:0 0 8px;font-size:1.05rem">'
            f'Compliance Policy: {html.escape(pe.policy_name)} '
            f'<span class="badge {status_cls}">{status_lbl}</span></h2>'
            f'<p class="meta" style="margin:0 0 12px">{html.escape(pe.authority)} &bull; '
            f'Deadline: {html.escape(pe.deadline)} &bull; '
            f'Violations: {len(pe.violations)} &bull; Warnings: {len(pe.warnings)}</p>'
            f"{p_table}</section>"
        )

    suppressed_section = ""
    if report.suppressed_findings:
        sup_rows = "".join(
            f"<tr><td><code>{html.escape(s.location)}</code></td>"
            f"<td>{html.escape(s.primitive)}</td>"
            f"<td>{html.escape(s.reason)}</td>"
            f"<td>{html.escape(s.detail)}</td></tr>"
            for s in report.suppressed_findings
        )
        suppressed_section = (
            '<section class="card" style="margin-top:18px">'
            '<h2 style="margin:0 0 12px;font-size:1.05rem">'
            f'Suppressed Findings Audit Trail ({len(report.suppressed_findings)})</h2>'
            '<table><thead><tr><th>Asset</th><th>Primitive</th><th>Reason</th><th>Detail</th></tr></thead>'
            f'<tbody>{sup_rows}</tbody></table></section>'
        )

    paths_text = ", ".join(report.scanned_paths) if report.scanned_paths else "(environment only)"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Post-Quantum Readiness Audit | pqaudit (PostQuantum Commons)</title>
<style>
  :root {{
    color-scheme: light dark;
    --bg: #f8fafc; --card: #ffffff; --text: #0f172a; --muted: #475569;
    --border: #e2e8f0; --code-bg: #f1f5f9;
    --p0: #dc2626; --p1: #ea580c; --p2: #ca8a04; --p3: #2563eb; --ok: #16a34a;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #0b1120; --card: #111827; --text: #f1f5f9; --muted: #94a3b8;
      --border: #1e293b; --code-bg: #1e293b;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }}
  .container {{ max-width: 1150px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
            background: var(--card); border: 1px solid var(--border); border-radius: 12px;
            padding: 20px 24px; margin-bottom: 20px; gap: 16px; }}
  h1 {{ margin: 0 0 6px; font-size: 1.5rem; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; }}
  .score-box {{ text-align: center; padding: 12px 20px; border-radius: 10px;
                background: {grade_color}; color: #fff; min-width: 170px; }}
  .score-box .grade {{ font-size: 2rem; font-weight: 800; line-height: 1.1; }}
  .score-box .sub {{ font-size: 0.85rem; opacity: 0.95; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
           gap: 12px; margin-bottom: 20px; }}
  .tile {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px;
           padding: 14px 16px; border-top: 4px solid var(--border); }}
  .tile.p0 {{ border-top-color: var(--p0); }} .tile.p1 {{ border-top-color: var(--p1); }}
  .tile.p2 {{ border-top-color: var(--p2); }} .tile.p3 {{ border-top-color: var(--p3); }}
  .tile.ok {{ border-top-color: var(--ok); }}
  .tile .num {{ font-size: 1.8rem; font-weight: 700; }}
  .tile .lbl {{ font-size: 0.85rem; color: var(--muted); }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 12px; }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .filters button, .toolbar button {{ border: 1px solid var(--border); background: var(--bg); color: var(--text);
                     padding: 6px 11px; border-radius: 6px; cursor: pointer; font-weight: 600; font-size: 0.84rem; }}
  .filters button.active {{ background: var(--text); color: var(--bg); border-color: var(--text); }}
  .toolbar select, .toolbar input[type="search"] {{
    padding: 6px 10px; border: 1px solid var(--border); border-radius: 6px;
    background: var(--bg); color: var(--text); font-size: 0.86rem;
  }}
  .toolbar input[type="search"] {{ min-width: 220px; flex: 1 1 220px; }}
  .toolbar label {{ display: inline-flex; align-items: center; gap: 6px; font-size: 0.85rem; cursor: pointer; }}
  .status-line {{ font-size: 0.84rem; color: var(--muted); margin-bottom: 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
  code {{ background: var(--code-bg); padding: 2px 5px; border-radius: 4px; font-size: 0.85em; }}
  small {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 999px; color: #fff;
            font-size: 0.75rem; font-weight: 700; }}
  .p-p0 {{ background: var(--p0); }} .p-p1 {{ background: var(--p1); }}
  .p-p2 {{ background: var(--p2); }} .p-p3 {{ background: var(--p3); }}
  .p-ok {{ background: var(--ok); }} .hndl {{ background: #7c3aed; margin-left: 4px; }}
  .empty {{ text-align: center; color: var(--muted); padding: 24px; }}
  footer {{ margin-top: 20px; font-size: 0.8rem; color: var(--muted); text-align: center; }}
  @media print {{
    body {{ background: #fff; color: #000; padding: 0; }}
    .toolbar, .status-line {{ display: none; }}
    .card, header, .tile {{ box-shadow: none; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Post-Quantum Readiness Audit</h1>
      <div class="meta">
        <strong>pqaudit</strong> v{html.escape(__version__)} ({html.escape(ORGANIZATION)}) &bull;
        Python {html.escape(report.environment.python_version)} &bull;
        {html.escape(report.environment.openssl_version or "SSL unavailable")}<br>
        Data lifetime (X): <strong>{report.data_lifetime_years:g}y</strong> &bull;
        Quantum horizon (Z): <strong>{report.quantum_horizon_years:g}y</strong> &bull;
        Profile: <code>{html.escape(report.org_profile)}</code> &bull;
        Target: <code>{html.escape(report.target_type)}</code> &bull;
        Scope: <code>{html.escape(paths_text)}</code>
      </div>
    </div>
    <div class="score-box">
      <div class="grade">{grade_headline}</div>
      <div class="sub">Readiness: {readiness_sub} &bull; Agility: {agility_sub}</div>
      <div class="sub">Maturity: {html.escape(mat.level)} ({html.escape(mat.label)}) &bull; Coverage: {html.escape(cov.status.capitalize())} ({cov.score_pct}%)</div>
    </div>
  </header>

  <section class="grid">
    <div class="tile p0"><div class="num">{counts['P0']}</div><div class="lbl">P0 Immediate</div></div>
    <div class="tile p1"><div class="num">{counts['P1']}</div><div class="lbl">P1 Near-term</div></div>
    <div class="tile p2"><div class="num">{counts['P2']}</div><div class="lbl">P2 Planned</div></div>
    <div class="tile p3"><div class="num">{counts['P3']}</div><div class="lbl">P3 Monitor</div></div>
    <div class="tile ok"><div class="num">{counts['OK']}</div><div class="lbl">OK Acceptable</div></div>
  </section>

  {waterfall_section}
  {quick_wins_section}

  <section class="card">
    <search class="toolbar" aria-label="Filter and search findings">
      <div class="filters" role="group" aria-label="Filter by priority">
        <button type="button" class="active" data-filter="ALL" aria-pressed="true">All ({len(report.plan)})</button>
        <button type="button" data-filter="P0" aria-pressed="false">P0 ({counts['P0']})</button>
        <button type="button" data-filter="P1" aria-pressed="false">P1 ({counts['P1']})</button>
        <button type="button" data-filter="P2" aria-pressed="false">P2 ({counts['P2']})</button>
        <button type="button" data-filter="P3" aria-pressed="false">P3 ({counts['P3']})</button>
        <button type="button" data-filter="OK" aria-pressed="false">OK ({counts['OK']})</button>
      </div>
      <select id="sourceFilter" aria-label="Filter by source surface">
        <option value="">All surfaces</option>
        {source_options}
      </select>
      <select id="primitiveFilter" aria-label="Filter by primitive">
        <option value="">All primitives</option>
        {prim_options}
      </select>
      <label><input type="checkbox" id="hndlFilter"> HNDL only ({hndl_count})</label>
      <input type="search" id="searchFilter" placeholder="Search asset, primitive, detail, action..." aria-label="Search findings">
      <button type="button" id="resetFilters">Reset</button>
    </search>
    <div id="filterStatus" class="status-line" aria-live="polite">Showing {len(report.plan)} of {len(report.plan)} findings</div>
    <table>
      <thead>
        <tr><th>#</th><th>Priority</th><th>Asset</th><th>Primitive &amp; Detail</th><th>Effort</th><th>Recommended Action</th></tr>
      </thead>
      <tbody id="findingsBody">
        {table_body}
      </tbody>
    </table>
  </section>
  {policy_section}
  {suppressed_section}

  <footer>
    Generated by <a href="https://github.com/techwithshadab/pqaudit" style="color:#38bdf8;text-decoration:none;font-weight:600">pqaudit</a> ({html.escape(ORGANIZATION)}, Apache-2.0) &bull; <a href="https://techwithshadab.github.io/pqaudit/" style="color:#94a3b8;text-decoration:none">Documentation</a> &bull; Classified against NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA).
  </footer>
</div>
<script>
(() => {{
  let activePriority = "ALL";
  const buttons = Array.from(document.querySelectorAll(".filters button[data-filter]"));
  const rows = Array.from(document.querySelectorAll("#findingsBody tr[data-priority]"));
  const sourceSel = document.getElementById("sourceFilter");
  const primSel = document.getElementById("primitiveFilter");
  const hndlBox = document.getElementById("hndlFilter");
  const searchInput = document.getElementById("searchFilter");
  const statusEl = document.getElementById("filterStatus");

  function applyFilters() {{
    const src = sourceSel.value;
    const prim = primSel.value;
    const hndlOnly = hndlBox.checked;
    const query = searchInput.value.trim().toLowerCase();
    let visible = 0;
    for (const row of rows) {{
      const okPrio = activePriority === "ALL" || row.dataset.priority === activePriority;
      const okSrc = !src || row.dataset.source === src;
      const okPrim = !prim || row.dataset.primitive === prim;
      const okHndl = !hndlOnly || row.dataset.hndl === "true";
      const okQuery = !query || row.textContent.toLowerCase().includes(query);
      const show = okPrio && okSrc && okPrim && okHndl && okQuery;
      row.hidden = !show;
      if (show) visible++;
    }}
    statusEl.textContent = "Showing " + visible + " of " + rows.length + " findings";
  }}

  buttons.forEach(btn => {{
    btn.addEventListener("click", () => {{
      activePriority = btn.dataset.filter;
      buttons.forEach(b => {{
        const on = b === btn;
        b.classList.toggle("active", on);
        b.setAttribute("aria-pressed", String(on));
      }});
      applyFilters();
    }});
  }});

  [sourceSel, primSel, hndlBox].forEach(el => el.addEventListener("change", applyFilters));
  searchInput.addEventListener("input", applyFilters);
  document.getElementById("resetFilters").addEventListener("click", () => {{
    activePriority = "ALL";
    buttons.forEach(b => {{
      const on = b.dataset.filter === "ALL";
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    }});
    sourceSel.value = "";
    primSel.value = "";
    hndlBox.checked = false;
    searchInput.value = "";
    applyFilters();
  }});
}})();
</script>
</body>
</html>"""
