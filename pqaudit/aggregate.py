"""Org-wide portfolio aggregation across multiple pqaudit JSON reports and CBOMs.

Merges audit snapshots and CycloneDX CBOMs across repositories and endpoints
into a unified Executive HTML dashboard, consolidated CycloneDX CBOM,
cross-repo burn-down trend analysis, and text/Markdown/JSON summaries.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Any
import uuid

from . import ORGANIZATION, __version__
from .cbom import DEFAULT_CBOM_SPEC, check_spec, spec_17_properties
from .risk import Priority


_GRADE_COLORS: dict[str, str] = {
    "A": "#16a34a",
    "B": "#65a30d",
    "C": "#ca8a04",
    "D": "#ea580c",
    "F": "#dc2626",
}


def _grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


@dataclass(frozen=True)
class PortfolioRepoSummary:
    """Aggregated readiness metrics for one repository or endpoint snapshot."""

    name: str
    source_file: str
    readiness_score: int | None
    readiness_grade: str
    agility_score: int | None
    agility_grade: str
    p0: int
    p1: int
    p2: int
    p3: int
    ok: int
    hndl_count: int
    policy_id: str | None = None
    policy_passed: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "source_file": self.source_file,
            "readiness": {"score": self.readiness_score, "grade": self.readiness_grade},
            "crypto_agility": {"score": self.agility_score, "grade": self.agility_grade},
            "summary": {
                "P0": self.p0,
                "P1": self.p1,
                "P2": self.p2,
                "P3": self.p3,
                "OK": self.ok,
                "HNDL": self.hndl_count,
            },
        }
        if self.policy_id is not None:
            out["policy"] = {"policy_id": self.policy_id, "passed": self.policy_passed}
        return out


@dataclass(frozen=True)
class PortfolioReport:
    """Unified organization-wide PQC posture across multiple repositories and endpoints."""

    repos: tuple[PortfolioRepoSummary, ...]
    portfolio_readiness_score: int
    portfolio_readiness_grade: str
    portfolio_agility_score: int
    portfolio_agility_grade: str
    summary: dict[str, int]
    primitive_counts: dict[str, int]
    findings: tuple[dict[str, Any], ...]
    trend: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": "1.0.0",
            "tool": "pqaudit",
            "report_type": "portfolio",
            "organization": ORGANIZATION,
            "version": __version__,
            "repo_count": len(self.repos),
            "portfolio_readiness": {
                "score": self.portfolio_readiness_score,
                "grade": self.portfolio_readiness_grade,
            },
            "portfolio_agility": {
                "score": self.portfolio_agility_score,
                "grade": self.portfolio_agility_grade,
            },
            "summary": dict(self.summary),
            "primitive_counts": dict(self.primitive_counts),
            "repositories": [r.to_dict() for r in self.repos],
            "findings": list(self.findings),
        }
        if self.trend is not None:
            payload["trend"] = dict(self.trend)
        return payload


def _infer_repo_name(payload: dict[str, Any], source_file: str) -> str:
    params = payload.get("parameters")
    if isinstance(params, dict):
        paths = params.get("scanned_paths")
        if isinstance(paths, list) and paths:
            first = str(paths[0]).strip().rstrip("/")
            if first and first != ".":
                return Path(first).name or first
    stem = Path(source_file).stem
    for suffix in (".audit", "-audit", ".cbom", "-cbom", ".report", "-report"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
    return stem or source_file


def _normalize_single_report(
    payload: dict[str, Any],
    source_file: str,
) -> tuple[PortfolioRepoSummary, list[dict[str, Any]]]:
    """Normalize either a pqaudit JSON audit report or a CycloneDX CBOM dict (1.6 or 1.7)."""
    name = _infer_repo_name(payload, source_file)

    # Case 1: CycloneDX CBOM input
    if payload.get("bomFormat") == "CycloneDX":
        counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "OK": 0}
        hndl = 0
        findings: list[dict[str, Any]] = []
        for comp in payload.get("components") or []:
            if not isinstance(comp, dict) or comp.get("type") != "cryptographic-asset":
                continue
            props = {
                p.get("name"): p.get("value")
                for p in (comp.get("properties") or [])
                if isinstance(p, dict)
            }
            prio = str(props.get("pqaudit:priority", "P2")).upper()
            if prio not in counts:
                prio = "P2"
            counts[prio] += 1
            is_hndl = str(props.get("pqaudit:hndl_at_risk", "false")).lower() == "true"
            if is_hndl:
                hndl += 1
            occs = (comp.get("evidence") or {}).get("occurrences") or []
            loc = str(occs[0].get("location", "unknown")) if occs and isinstance(occs[0], dict) else "unknown"
            if occs and isinstance(occs[0], dict) and isinstance(occs[0].get("line"), int):
                loc = f"{loc}:{occs[0]['line']}"
            ctx = str(occs[0].get("additionalContext", "cbom")) if occs and isinstance(occs[0], dict) else "cbom"
            src = ctx.split("source=", 1)[1] if "source=" in ctx else "cbom"
            findings.append(
                {
                    "repo": name,
                    "priority": prio,
                    "hndl_at_risk": is_hndl,
                    "effort": str(props.get("pqaudit:effort", "medium")),
                    "primitive": str(comp.get("name", "Unknown")),
                    "exposure": str(props.get("pqaudit:exposure", "unknown")),
                    "location": loc,
                    "source": src,
                    "detail": str(comp.get("description", "")),
                    "next_step": f"Migrate to {props.get('pqaudit:replacement', 'NIST PQC standard')}.",
                }
            )
        # Approximate readiness score for CBOM-only input
        ded = min(55, counts["P0"] * 25) + min(40, counts["P1"] * 12) + min(15, counts["P2"] * 5)
        r_score = max(0, 100 - ded)
        summary = PortfolioRepoSummary(
            name=name,
            source_file=source_file,
            readiness_score=r_score,
            readiness_grade=_grade_for_score(r_score),
            agility_score=100,
            agility_grade="A",
            p0=counts["P0"],
            p1=counts["P1"],
            p2=counts["P2"],
            p3=counts["P3"],
            ok=counts["OK"],
            hndl_count=hndl,
        )
        return (summary, findings)

    # Case 2: Standard pqaudit JSON audit report
    if "remediation_plan" not in payload or "summary" not in payload:
        raise ValueError(f"Unsupported JSON report structure in {source_file}")

    readiness = payload.get("readiness") or {}
    r_score_raw = readiness.get("score")
    r_score = int(r_score_raw) if isinstance(r_score_raw, int) else None
    r_grade = str(readiness.get("grade") or (_grade_for_score(r_score) if r_score is not None else "N/A"))

    agility = payload.get("crypto_agility") or {}
    a_score_raw = agility.get("score")
    a_score = int(a_score_raw) if isinstance(a_score_raw, int) else None
    a_grade = str(agility.get("grade") or (_grade_for_score(a_score) if a_score is not None else "N/A"))

    sum_raw = payload.get("summary") or {}
    p0 = int(sum_raw.get("P0", 0))
    p1 = int(sum_raw.get("P1", 0))
    p2 = int(sum_raw.get("P2", 0))
    p3 = int(sum_raw.get("P3", 0))
    ok = int(sum_raw.get("OK", 0))

    policy_raw = payload.get("policy")
    pol_id = str(policy_raw.get("policy_id")) if isinstance(policy_raw, dict) and policy_raw.get("policy_id") else None
    pol_passed = bool(policy_raw.get("passed")) if isinstance(policy_raw, dict) and "passed" in policy_raw else None

    hndl = 0
    findings = []
    for entry in payload.get("remediation_plan") or []:
        if not isinstance(entry, dict):
            continue
        disc = entry.get("discovery") or {}
        finding = disc.get("finding") or {}
        is_hndl = bool(entry.get("hndl_at_risk", False))
        if is_hndl:
            hndl += 1
        findings.append(
            {
                "repo": name,
                "priority": str(entry.get("priority", "P2")).upper(),
                "hndl_at_risk": is_hndl,
                "effort": str(entry.get("effort", "medium")),
                "primitive": str(finding.get("primitive") or disc.get("primitive") or "Unknown"),
                "exposure": str(finding.get("exposure", "unknown")),
                "replacement": str(finding.get("replacement", "")),
                "location": str(disc.get("location", "unknown")),
                "source": str(disc.get("source", "unknown")),
                "detail": str(disc.get("detail", "")),
                "next_step": str(entry.get("next_step", "")),
            }
        )

    summary = PortfolioRepoSummary(
        name=name,
        source_file=source_file,
        readiness_score=r_score,
        readiness_grade=r_grade,
        agility_score=a_score,
        agility_grade=a_grade,
        p0=p0,
        p1=p1,
        p2=p2,
        p3=p3,
        ok=ok,
        hndl_count=hndl,
        policy_id=pol_id,
        policy_passed=pol_passed,
    )
    return (summary, findings)


def _compute_trend(
    current_repos: tuple[PortfolioRepoSummary, ...],
    current_readiness: int,
    current_agility: int,
    current_summary: dict[str, int],
    baseline: dict[str, Any],
) -> dict[str, Any]:
    prev_r = int((baseline.get("portfolio_readiness") or {}).get("score", current_readiness))
    prev_a = int((baseline.get("portfolio_agility") or {}).get("score", current_agility))
    prev_sum = baseline.get("summary") or {}

    prev_by_name: dict[str, int] = {}
    for entry in baseline.get("repositories") or []:
        if isinstance(entry, dict) and entry.get("name"):
            prev_by_name[str(entry["name"])] = int((entry.get("readiness") or {}).get("score", 0))

    improved: list[str] = []
    regressed: list[str] = []
    for repo in current_repos:
        if repo.name in prev_by_name and repo.readiness_score is not None:
            delta = repo.readiness_score - prev_by_name[repo.name]
            if delta > 0:
                improved.append(f"{repo.name} (+{delta})")
            elif delta < 0:
                regressed.append(f"{repo.name} ({delta})")

    return {
        "previous_readiness_score": prev_r,
        "readiness_delta": current_readiness - prev_r,
        "previous_agility_score": prev_a,
        "agility_delta": current_agility - prev_a,
        "p0_delta": current_summary["P0"] - int(prev_sum.get("P0", 0)),
        "p1_delta": current_summary["P1"] - int(prev_sum.get("P1", 0)),
        "hndl_delta": current_summary["HNDL"] - int(prev_sum.get("HNDL", 0)),
        "improved_repos": improved,
        "regressed_repos": regressed,
    }


def aggregate_reports(
    reports: list[tuple[str, dict[str, Any]]] | tuple[tuple[str, dict[str, Any]], ...],
    *,
    baseline: dict[str, Any] | None = None,
) -> PortfolioReport:
    """Merge multiple parsed audit/CBOM dictionaries into a PortfolioReport."""
    if not reports:
        raise ValueError("At least one audit JSON or CBOM file is required for aggregation")

    repo_summaries: list[PortfolioRepoSummary] = []
    all_findings: list[dict[str, Any]] = []
    totals = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "OK": 0, "HNDL": 0}
    prim_counts: dict[str, int] = {}

    for source_file, payload in reports:
        summary, findings = _normalize_single_report(payload, source_file)
        repo_summaries.append(summary)
        all_findings.extend(findings)
        totals["P0"] += summary.p0
        totals["P1"] += summary.p1
        totals["P2"] += summary.p2
        totals["P3"] += summary.p3
        totals["OK"] += summary.ok
        totals["HNDL"] += summary.hndl_count
        for f in findings:
            if f["priority"] != "OK":
                prim = f["primitive"]
                prim_counts[prim] = prim_counts.get(prim, 0) + 1

    # Sort worst-readiness repositories first for executive triage
    repo_summaries.sort(
        key=lambda r: (
            999 if r.readiness_score is None else r.readiness_score,
            -r.p0,
            -r.p1,
            r.name.lower(),
        )
    )
    prio_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "OK": 4}
    all_findings.sort(
        key=lambda f: (
            prio_rank.get(f["priority"], 9),
            0 if f["hndl_at_risk"] else 1,
            f["repo"].lower(),
            f["location"].lower(),
        )
    )
    sorted_prims = dict(sorted(prim_counts.items(), key=lambda kv: (-kv[1], kv[0])))

    scored_r = [r.readiness_score for r in repo_summaries if r.readiness_score is not None]
    scored_a = [r.agility_score for r in repo_summaries if r.agility_score is not None]
    avg_readiness = round(sum(scored_r) / len(scored_r)) if scored_r else 0
    avg_agility = round(sum(scored_a) / len(scored_a)) if scored_a else 0
    repos_tuple = tuple(repo_summaries)

    trend = (
        _compute_trend(repos_tuple, avg_readiness, avg_agility, totals, baseline)
        if baseline is not None
        else None
    )

    return PortfolioReport(
        repos=repos_tuple,
        portfolio_readiness_score=avg_readiness,
        portfolio_readiness_grade=_grade_for_score(avg_readiness),
        portfolio_agility_score=avg_agility,
        portfolio_agility_grade=_grade_for_score(avg_agility),
        summary=totals,
        primitive_counts=sorted_prims,
        findings=tuple(all_findings),
        trend=trend,
    )


def aggregate_report_files(
    paths: list[str | Path] | tuple[str | Path, ...],
    *,
    baseline_path: str | Path | None = None,
) -> PortfolioReport:
    """Load JSON audit/CBOM files (or directories containing *.json) and aggregate them."""
    expanded: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            expanded.extend(sorted(p.glob("*.json")))
        elif p.is_file():
            expanded.append(p)
        else:
            raise FileNotFoundError(f"Report path not found: {raw}")

    if not expanded:
        raise ValueError("No JSON report files found to aggregate")

    loaded: list[tuple[str, dict[str, Any]]] = []
    for fp in expanded:
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"Invalid JSON in {fp}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object in {fp}")
        loaded.append((str(fp), data))

    baseline_data: dict[str, Any] | None = None
    if baseline_path is not None:
        bp = Path(baseline_path)
        if not bp.is_file():
            raise FileNotFoundError(f"Baseline portfolio file not found: {baseline_path}")
        baseline_data = json.loads(bp.read_text(encoding="utf-8"))

    return aggregate_reports(loaded, baseline=baseline_data)


def portfolio_exceeds_fail_threshold(portfolio: PortfolioReport, fail_on: str | None) -> bool:
    """Return True if any aggregated finding meets or exceeds fail_on priority."""
    if not fail_on:
        return False
    threshold = Priority[fail_on.upper()]
    for f in portfolio.findings:
        try:
            prio = Priority[f["priority"]]
        except KeyError:
            continue
        if prio.rank <= threshold.rank:
            return True
    return False


def render_portfolio_json(portfolio: PortfolioReport) -> str:
    return json.dumps(portfolio.to_dict(), indent=2)


def render_portfolio_cbom(
    portfolio: PortfolioReport,
    *,
    timestamp: str | None = None,
    serial_number: str | None = None,
    spec_version: str = DEFAULT_CBOM_SPEC,
) -> str:
    """Render a consolidated organization-wide CycloneDX CBOM, as version 1.6 or 1.7."""
    check_spec(spec_version)
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    serial = serial_number or f"urn:uuid:{uuid.uuid4()}"

    components: list[dict[str, Any]] = []
    for idx, f in enumerate(portfolio.findings, start=1):
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"portfolio-crypto-{idx}",
                "name": f["primitive"],
                "description": f["detail"] or f"Observed in {f['repo']}",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "other",
                        **(spec_17_properties(f["primitive"]) if spec_version != "1.6" else {}),
                    },
                },
                "evidence": {
                    "occurrences": [
                        {
                            "location": f"{f['repo']}:{f['location']}",
                            "additionalContext": f"repo={f['repo']};source={f['source']}",
                        }
                    ]
                },
                "properties": [
                    {"name": "pqaudit:repo", "value": f["repo"]},
                    {"name": "pqaudit:priority", "value": f["priority"]},
                    {"name": "pqaudit:exposure", "value": f["exposure"]},
                    {"name": "pqaudit:hndl_at_risk", "value": str(f["hndl_at_risk"]).lower()},
                    {"name": "pqaudit:effort", "value": f["effort"]},
                ],
            }
        )

    doc = {
        "$schema": f"http://cyclonedx.org/schema/bom-{spec_version}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqaudit",
                        "publisher": ORGANIZATION,
                        "version": __version__,
                    }
                ]
            },
            "properties": [
                {"name": "pqaudit:portfolio_repos", "value": str(len(portfolio.repos))},
                {
                    "name": "pqaudit:portfolio_readiness_score",
                    "value": str(portfolio.portfolio_readiness_score),
                },
                {
                    "name": "pqaudit:portfolio_agility_score",
                    "value": str(portfolio.portfolio_agility_score),
                },
            ],
        },
        "components": components,
    }
    return json.dumps(doc, indent=2)


def render_portfolio_text(portfolio: PortfolioReport) -> str:
    s = portfolio.summary
    lines = [
        f"pqaudit Organization Portfolio Summary (v{__version__})",
        "=" * 68,
        f"Repositories / Targets: {len(portfolio.repos)}",
        f"Portfolio Readiness:    {portfolio.portfolio_readiness_score}/100 (Grade {portfolio.portfolio_readiness_grade})",
        f"Portfolio Agility:      {portfolio.portfolio_agility_score}/100 (Grade {portfolio.portfolio_agility_grade})",
        f"Aggregate Counts:       P0={s['P0']}  P1={s['P1']}  P2={s['P2']}  P3={s['P3']}  OK={s['OK']}  HNDL={s['HNDL']}",
    ]
    if portfolio.trend is not None:
        t = portfolio.trend
        rd = f"{t['readiness_delta']:+d}"
        ad = f"{t['agility_delta']:+d}"
        lines.append(
            f"Burn-Down Trend:        Readiness {rd} | Agility {ad} | "
            f"P0 {t['p0_delta']:+d} | P1 {t['p1_delta']:+d} | HNDL {t['hndl_delta']:+d}"
        )
    lines.append("")
    lines.append("Repository Leaderboard (highest risk first):")
    for r in portfolio.repos:
        pol = ""
        if r.policy_id is not None:
            pol = f" | policy:{r.policy_id}={'PASS' if r.policy_passed else 'FAIL'}"
        lines.append(
            f"  - {r.name}: Readiness {r.readiness_score}/100 ({r.readiness_grade}) | "
            f"Agility {r.agility_score}/100 ({r.agility_grade}) | "
            f"P0={r.p0} P1={r.p1} P2={r.p2} HNDL={r.hndl_count}{pol}"
        )
    if portfolio.primitive_counts:
        lines.append("")
        lines.append("Top Actionable Primitives Across Organization:")
        for prim, count in list(portfolio.primitive_counts.items())[:10]:
            lines.append(f"  - {prim}: {count} occurrence(s)")
    return "\n".join(lines)


def render_portfolio_markdown(portfolio: PortfolioReport) -> str:
    s = portfolio.summary
    lines = [
        f"# pqaudit Organization Portfolio Dashboard (v{__version__})",
        "",
        f"- **Repositories / Endpoints:** `{len(portfolio.repos)}`",
        f"- **Portfolio Readiness Score:** `{portfolio.portfolio_readiness_score}/100` (**Grade {portfolio.portfolio_readiness_grade}**)",
        f"- **Portfolio Crypto-Agility:** `{portfolio.portfolio_agility_score}/100` (**Grade {portfolio.portfolio_agility_grade}**)",
        f"- **Totals:** `P0={s['P0']}` | `P1={s['P1']}` | `P2={s['P2']}` | `P3={s['P3']}` | `OK={s['OK']}` | `HNDL={s['HNDL']}`",
    ]
    if portfolio.trend is not None:
        t = portfolio.trend
        lines.append(
            f"- **Burn-Down Delta:** Readiness `{t['readiness_delta']:+d}`, "
            f"Agility `{t['agility_delta']:+d}`, P0 `{t['p0_delta']:+d}`, "
            f"P1 `{t['p1_delta']:+d}`, HNDL `{t['hndl_delta']:+d}`"
        )
    lines.extend([
        "",
        "## Repository Readiness Leaderboard",
        "",
        "| Repository | Readiness | Agility | P0 | P1 | P2 | HNDL | Policy |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ])
    for r in portfolio.repos:
        pol = (
            f"{r.policy_id} ({'PASS' if r.policy_passed else 'FAIL'})"
            if r.policy_id is not None
            else "-"
        )
        lines.append(
            f"| `{r.name}` | **{r.readiness_score}/100 ({r.readiness_grade})** | "
            f"{r.agility_score}/100 ({r.agility_grade}) | {r.p0} | {r.p1} | {r.p2} | {r.hndl_count} | {pol} |"
        )
    if portfolio.primitive_counts:
        lines.extend([
            "",
            "## Top Actionable Primitives",
            "",
            "| Primitive | Actionable Findings |",
            "|---|---:|",
        ])
        for prim, count in list(portfolio.primitive_counts.items())[:15]:
            lines.append(f"| {prim} | {count} |")
    return "\n".join(lines)


def render_portfolio_html(portfolio: PortfolioReport) -> str:
    """Render an interactive, zero-dependency org-wide Executive HTML dashboard."""
    s = portfolio.summary
    grade_color = _GRADE_COLORS.get(portfolio.portfolio_readiness_grade, "#334155")

    trend_banner = ""
    if portfolio.trend is not None:
        t = portfolio.trend
        trend_banner = (
            '<section class="card" style="margin-bottom:20px">'
            '<h2 style="margin:0 0 8px;font-size:1.05rem">Portfolio Burn-Down Trend</h2>'
            f'<p class="meta" style="margin:0">Readiness Delta: <strong>{t["readiness_delta"]:+d}</strong> &bull; '
            f'Agility Delta: <strong>{t["agility_delta"]:+d}</strong> &bull; '
            f'P0 Delta: <strong>{t["p0_delta"]:+d}</strong> &bull; '
            f'P1 Delta: <strong>{t["p1_delta"]:+d}</strong> &bull; '
            f'HNDL Delta: <strong>{t["hndl_delta"]:+d}</strong></p></section>'
        )

    repo_rows = "".join(
        f"<tr><td><strong>{html.escape(r.name)}</strong></td>"
        f'<td><span class="badge" style="background:{_GRADE_COLORS.get(r.readiness_grade, "#475569")}">'
        f"{r.readiness_score}/100 ({html.escape(r.readiness_grade)})</span></td>"
        f"<td>{r.agility_score}/100 ({html.escape(r.agility_grade)})</td>"
        f"<td>{r.p0}</td><td>{r.p1}</td><td>{r.p2}</td><td>{r.hndl_count}</td></tr>"
        for r in portfolio.repos
    )

    repo_options = "".join(
        f'<option value="{html.escape(r.name)}">{html.escape(r.name)}</option>'
        for r in portfolio.repos
    )
    sources = sorted({str(f["source"]) for f in portfolio.findings})
    source_options = "".join(
        f'<option value="{html.escape(src)}">{html.escape(src)}</option>' for src in sources
    )

    finding_rows: list[str] = []
    for idx, f in enumerate(portfolio.findings, start=1):
        prio = str(f["priority"])
        hndl_flag = "true" if f["hndl_at_risk"] else "false"
        hndl_badge = '<span class="badge hndl">HNDL</span>' if f["hndl_at_risk"] else ""
        finding_rows.append(
            f'<tr data-priority="{html.escape(prio)}" data-repo="{html.escape(f["repo"])}" '
            f'data-source="{html.escape(f["source"])}" data-hndl="{hndl_flag}">'
            f"<td>{idx}</td>"
            f'<td><code>{html.escape(f["repo"])}</code></td>'
            f'<td><span class="badge p-{prio.lower()}">{html.escape(prio)}</span> {hndl_badge}</td>'
            f'<td><code>{html.escape(f["location"])}</code><br><small>{html.escape(f["source"])}</small></td>'
            f'<td><strong>{html.escape(f["primitive"])}</strong><br><small>{html.escape(f["detail"])}</small></td>'
            f'<td>{html.escape(f["next_step"])}</td>'
            "</tr>"
        )
    findings_tbody = (
        "\n".join(finding_rows)
        if finding_rows
        else '<tr><td colspan="6" class="empty">No findings across aggregated snapshots.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Organization Post-Quantum Portfolio | pqaudit</title>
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
  .container {{ max-width: 1200px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
            background: var(--card); border: 1px solid var(--border); border-radius: 12px;
            padding: 20px 24px; margin-bottom: 20px; gap: 16px; }}
  h1 {{ margin: 0 0 6px; font-size: 1.5rem; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; }}
  .score-box {{ text-align: center; padding: 12px 20px; border-radius: 10px;
                background: {grade_color}; color: #fff; min-width: 190px; }}
  .score-box .grade {{ font-size: 2rem; font-weight: 800; line-height: 1.1; }}
  .score-box .sub {{ font-size: 0.85rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .tile {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px;
           padding: 14px 16px; border-top: 4px solid var(--border); }}
  .tile.p0 {{ border-top-color: var(--p0); }} .tile.p1 {{ border-top-color: var(--p1); }}
  .tile.p2 {{ border-top-color: var(--p2); }} .tile.hndl {{ border-top-color: #7c3aed; }}
  .tile.ok {{ border-top-color: var(--ok); }}
  .tile .num {{ font-size: 1.8rem; font-weight: 700; }}
  .tile .lbl {{ font-size: 0.85rem; color: var(--muted); }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 14px; }}
  .controls input[type="search"], .controls select {{
    padding: 7px 10px; border: 1px solid var(--border); border-radius: 6px;
    background: var(--bg); color: var(--text); font-size: 0.88rem;
  }}
  .controls button {{ border: 1px solid var(--border); background: var(--bg); color: var(--text);
                      padding: 6px 11px; border-radius: 6px; cursor: pointer; font-weight: 600; font-size: 0.85rem; }}
  .controls button.active {{ background: var(--text); color: var(--bg); border-color: var(--text); }}
  .status-line {{ font-size: 0.85rem; color: var(--muted); margin-bottom: 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 9px 11px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
  code {{ background: var(--code-bg); padding: 2px 5px; border-radius: 4px; font-size: 0.85em; }}
  small {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 999px; color: #fff; font-size: 0.75rem; font-weight: 700; }}
  .p-p0 {{ background: var(--p0); }} .p-p1 {{ background: var(--p1); }}
  .p-p2 {{ background: var(--p2); }} .p-p3 {{ background: var(--p3); }}
  .p-ok {{ background: var(--ok); }} .hndl {{ background: #7c3aed; margin-left: 4px; }}
  .empty {{ text-align: center; color: var(--muted); padding: 24px; }}
  @media print {{ .controls {{ display: none; }} body {{ padding: 0; }} }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Organization Post-Quantum Portfolio Dashboard</h1>
      <div class="meta">
        <strong>pqaudit</strong> v{html.escape(__version__)} &bull;
        <strong>{len(portfolio.repos)}</strong> repositories / targets aggregated
      </div>
    </div>
    <div class="score-box">
      <div class="grade">Grade {html.escape(portfolio.portfolio_readiness_grade)}</div>
      <div class="sub">Readiness: {portfolio.portfolio_readiness_score}/100 &bull; Agility: {portfolio.portfolio_agility_score}/100 ({html.escape(portfolio.portfolio_agility_grade)})</div>
    </div>
  </header>

  <section class="grid">
    <div class="tile p0"><div class="num">{s['P0']}</div><div class="lbl">P0 Immediate</div></div>
    <div class="tile p1"><div class="num">{s['P1']}</div><div class="lbl">P1 Near-term</div></div>
    <div class="tile p2"><div class="num">{s['P2']}</div><div class="lbl">P2 Planned</div></div>
    <div class="tile hndl"><div class="num">{s['HNDL']}</div><div class="lbl">HNDL At-Risk</div></div>
    <div class="tile ok"><div class="num">{s['OK']}</div><div class="lbl">OK Acceptable</div></div>
  </section>

  {trend_banner}

  <section class="card">
    <h2 style="margin:0 0 12px;font-size:1.05rem">Repository Readiness Leaderboard</h2>
    <table>
      <thead>
        <tr><th>Repository</th><th>Readiness</th><th>Crypto-Agility</th><th>P0</th><th>P1</th><th>P2</th><th>HNDL</th></tr>
      </thead>
      <tbody>{repo_rows}</tbody>
    </table>
  </section>

  <section class="card">
    <h2 style="margin:0 0 12px;font-size:1.05rem">Consolidated Findings ({len(portfolio.findings)})</h2>
    <search class="controls" aria-label="Filter portfolio findings">
      <div role="group" aria-label="Priority filters">
        <button type="button" class="active" data-prio="ALL" aria-pressed="true">All</button>
        <button type="button" data-prio="P0" aria-pressed="false">P0</button>
        <button type="button" data-prio="P1" aria-pressed="false">P1</button>
        <button type="button" data-prio="P2" aria-pressed="false">P2</button>
        <button type="button" data-prio="P3" aria-pressed="false">P3</button>
        <button type="button" data-prio="OK" aria-pressed="false">OK</button>
      </div>
      <select id="repoFilter" aria-label="Filter by repository"><option value="">All repositories</option>{repo_options}</select>
      <select id="srcFilter" aria-label="Filter by source"><option value="">All sources</option>{source_options}</select>
      <label><input type="checkbox" id="hndlOnly"> HNDL only</label>
      <input type="search" id="searchBox" placeholder="Search primitive, location, action..." aria-label="Search findings">
      <button type="button" id="resetBtn">Reset</button>
    </search>
    <div id="countStatus" class="status-line" aria-live="polite">Showing {len(portfolio.findings)} of {len(portfolio.findings)} findings</div>
    <table>
      <thead>
        <tr><th>#</th><th>Repo</th><th>Priority</th><th>Asset</th><th>Primitive &amp; Detail</th><th>Recommended Action</th></tr>
      </thead>
      <tbody id="findingsBody">{findings_tbody}</tbody>
    </table>
  </section>
  <footer style="margin-top:20px;color:#94a3b8;font-size:.82rem;text-align:center">
    Generated by <a href="https://github.com/techwithshadab/pqaudit" style="color:#38bdf8;text-decoration:none;font-weight:600">pqaudit</a> (Apache-2.0) &bull; <a href="https://techwithshadab.github.io/pqaudit/" style="color:#94a3b8;text-decoration:none">Documentation</a>
  </footer>
</div>
<script>
(() => {{
  let activePrio = "ALL";
  const rows = Array.from(document.querySelectorAll("#findingsBody tr[data-priority]"));
  const repoSel = document.getElementById("repoFilter");
  const srcSel = document.getElementById("srcFilter");
  const hndlBox = document.getElementById("hndlOnly");
  const searchBox = document.getElementById("searchBox");
  const statusEl = document.getElementById("countStatus");
  const prioBtns = Array.from(document.querySelectorAll("button[data-prio]"));

  function applyFilters() {{
    const repo = repoSel.value;
    const src = srcSel.value;
    const hndl = hndlBox.checked;
    const q = searchBox.value.trim().toLowerCase();
    let visible = 0;
    for (const row of rows) {{
      const okPrio = activePrio === "ALL" || row.dataset.priority === activePrio;
      const okRepo = !repo || row.dataset.repo === repo;
      const okSrc = !src || row.dataset.source === src;
      const okHndl = !hndl || row.dataset.hndl === "true";
      const okQ = !q || row.textContent.toLowerCase().includes(q);
      const show = okPrio && okRepo && okSrc && okHndl && okQ;
      row.hidden = !show;
      if (show) visible++;
    }}
    statusEl.textContent = "Showing " + visible + " of " + rows.length + " findings";
  }}

  prioBtns.forEach(btn => btn.addEventListener("click", () => {{
    activePrio = btn.dataset.prio;
    prioBtns.forEach(b => {{
      const on = b === btn;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    }});
    applyFilters();
  }}));
  [repoSel, srcSel, hndlBox].forEach(el => el.addEventListener("change", applyFilters));
  searchBox.addEventListener("input", applyFilters);
  document.getElementById("resetBtn").addEventListener("click", () => {{
    activePrio = "ALL";
    prioBtns.forEach(b => {{
      const on = b.dataset.prio === "ALL";
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    }});
    repoSel.value = ""; srcSel.value = ""; hndlBox.checked = false; searchBox.value = "";
    applyFilters();
  }});
}})();
</script>
</body>
</html>"""
