#!/usr/bin/env python3
"""Generate the live Post-Quantum Readiness Leaderboard (TLS 1.3 ML-KEM, SSHv2, and OSS repos)."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import io
import json
import pathlib
import re
import sys
import tarfile
import tempfile
import time
from typing import Any
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import pqaudit
from pqaudit.tls import _create_ssl_context

TARGETS_FILE = REPO_ROOT / "scripts" / "leaderboard_targets.json"
OUT_DIR = REPO_ROOT / "docs" / "leaderboard"


def _server_software(banner: str) -> str:
    """Reduce an SSH banner to the software it names.

    Several hosts put a build, node or connection identifier in the banner. Those
    change on every probe and say nothing about the server, so they are cut off.
    """
    name = banner.split(" ", 1)[0].removeprefix("SSH-2.0-")
    kept: list[str] = []
    for part in re.split(r"([_-])", name):
        if re.fullmatch(r"(?=.*\d)[0-9a-f]{6,}|\d{4,}", part):
            break
        kept.append(part)
    return "".join(kept).strip("_-")


def _probe_tls_entry(entry: dict[str, str], timeout: float) -> dict[str, Any]:
    host = entry["host"]
    res = pqaudit.probe_tls_endpoint(host, timeout=timeout)
    if res.error or res.pq_status == "unknown":  # one slow answer is not a verdict
        res = pqaudit.probe_tls_endpoint(host, timeout=timeout * 2)
    group = res.negotiated_group or "unknown"
    cert_key = ""
    if res.cert_key_algorithm:
        cert_key = f"{res.cert_key_algorithm}-{res.cert_key_bits}" if res.cert_key_bits else res.cert_key_algorithm
    return {
        "host": host,
        "org": entry["org"],
        "sector": entry["sector"],
        "tls_version": res.protocol or "error",
        "key_exchange_group": group,
        "hybrid_pqc": res.pq_kex_negotiated,
        "pq_status": res.pq_status,
        "pq_group_supported": res.pq_group_supported,
        "cipher": res.cipher_name or "",
        "cert_key": cert_key,
        "server": res.server_hint or "",
        "middlebox_drop": res.middlebox_intolerance,
        "error": res.error or "",
    }


def _probe_ssh_entry(entry: dict[str, str], timeout: float) -> dict[str, Any]:
    raw_host = entry["host"]
    host, port = pqaudit.parse_ssh_target(raw_host)
    res = pqaudit.probe_ssh_endpoint(host, port, timeout=timeout)
    if res.error:
        res = pqaudit.probe_ssh_endpoint(host, port, timeout=timeout * 2)
    pq_algos = list(res.pq_kex_algorithms)
    return {
        "host": raw_host,
        "org": entry["org"],
        "server_software": _server_software(res.banner or ""),
        "pq_kex_supported": res.pq_kex_supported,
        "mlkem_kex_supported": res.mlkem_kex_supported,
        "pq_kex_family": res.pq_kex_family,
        "pq_kex_algorithms": pq_algos,
        "error": res.error or "",
    }


def _scan_oss_entry(entry: dict[str, str], work_dir: pathlib.Path) -> dict[str, Any]:
    repo_slug = entry["repo"]
    target_type = entry.get("target_type", "app")
    if repo_slug == "techwithshadab/pqaudit":
        scan_dir = REPO_ROOT / "pqaudit"
    else:
        scan_dir = work_dir / repo_slug.replace("/", "__")
        scan_dir.mkdir(parents=True, exist_ok=True)
        tarball_url = f"https://github.com/{repo_slug}/archive/HEAD.tar.gz"
        try:
            req = urllib.request.Request(tarball_url, headers={"User-Agent": "pqaudit-leaderboard/1.0"})
            with urllib.request.urlopen(req, context=_create_ssl_context(), timeout=45) as resp:
                raw_tar = resp.read()
            with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:gz") as tf:
                members = [m for m in tf.getmembers() if m.isfile() and not m.name.startswith("/") and ".." not in m.name]
                if sys.version_info >= (3, 12):
                    tf.extractall(path=scan_dir, members=members, filter="data")
                else:
                    tf.extractall(path=scan_dir, members=members)
        except Exception as exc:
            return {
                "name": entry["name"],
                "repo": repo_slug,
                "language": entry["language"],
                "target_type": target_type,
                "error": str(exc)[:160],
            }

    t0 = time.perf_counter()
    discoveries = pqaudit.scan_path(scan_dir)
    print(f"     scanned {repo_slug} in {time.perf_counter() - t0:.2f}s", flush=True)

    env = pqaudit.ScanResult(python_version="", openssl_version="", tls_packages=())

    plan_app = pqaudit.build_remediation_plan(
        discoveries,
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        target_type="app",
    )
    rep_app = pqaudit.AuditReport(
        environment=env,
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        plan=plan_app,
        scanned_paths=(repo_slug,),
        target_type="app",
    )
    assess_app = rep_app.readiness_assessment()
    agility = rep_app.crypto_agility()
    counts = rep_app.summary_counts()

    plan_ctx = pqaudit.build_remediation_plan(
        discoveries,
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        target_type=target_type,
    )
    rep_ctx = pqaudit.AuditReport(
        environment=env,
        data_lifetime_years=10.0,
        quantum_horizon_years=10.0,
        plan=plan_ctx,
        scanned_paths=(repo_slug,),
        target_type=target_type,
    )
    assess_ctx = rep_ctx.readiness_assessment()

    top_primitives: dict[str, int] = {}
    for item in plan_app:
        key = item.item.finding.primitive
        top_primitives[key] = top_primitives.get(key, 0) + 1
    top_3 = ", ".join(f"{k} ({v})" for k, v in sorted(top_primitives.items(), key=lambda kv: (-kv[1], kv[0]))[:3])

    return {
        "name": entry["name"],
        "repo": repo_slug,
        "language": entry["language"],
        "target_type": target_type,
        "readiness_score": assess_app.score,
        "readiness_grade": assess_app.grade,
        "contextual_score": assess_ctx.score,
        "contextual_grade": assess_ctx.grade,
        "agility_score": agility.score,
        "agility_grade": agility.grade,
        "maturity_level": assess_app.maturity.level,
        "maturity_label": assess_app.maturity.label,
        "counts": counts,
        "top_primitives": top_3 or "none",
        "error": "",
    }


def _fmt_score(score: int | None, grade: str) -> str:
    if score is None:
        return "N/A"
    return f"**{score}/100 ({grade})**"


# Projects are graded against the rubric for what they are. A cryptographic
# library implements legacy algorithms for its callers, and a public chain
# cannot change its consensus primitives unilaterally; in both cases a readiness
# grade would not be actionable, so the inventory is reported instead.
_CLASS_GROUPS: tuple[tuple[str, tuple[str, ...], str], None] | tuple = (
    (
        "Protocol Implementations & Infrastructure",
        ("protocol", "infra"),
        "Graded on what they negotiate on the wire. Hybrid ML-KEM support is the question.",
    ),
    (
        "Applications & SDKs",
        ("app", "ai-agent"),
        "Graded on call-site hygiene and crypto-agility: what the project relies on.",
    ),
    (
        "Cryptographic Libraries",
        ("crypto-library",),
        (
            "Projects that *provide* primitives. A legacy algorithm here is inventory, not "
            "debt: `pyca/cryptography` declares MD5 and SHA-1 OIDs so downstream callers can "
            "read old data, and RFC 5280 mandates SHA-1 for X.509 key identifiers. "
            "Implementation findings are inventoried; dependencies and configuration are still "
            "scored."
        ),
    ),
    (
        "Libraries & Clients",
        ("library",),
        "Projects that *consume* cryptography. Graded normally on what they rely on.",
    ),
    (
        "Consensus-Bound Projects",
        ("consensus-bound",),
        (
            "Signature and hash choices are fixed by network consensus and cannot be migrated "
            "by one project, so these are inventoried rather than graded."
        ),
    ),
)


SELF = "techwithshadab/pqaudit"


def _about_itself(row: dict[str, Any]) -> str:
    """What the page says about pqaudit's own score, from the numbers it was measured with."""
    if row.get("readiness_score") is None:
        result = f"pqaudit reports `N/A` (`{row['maturity_level']}`) on itself, because it finds no cryptography to rate."
    else:
        result = (
            f"pqaudit gives itself {row['readiness_score']}/100 (`{row['maturity_level']}`). What it finds are mostly "
            f"the names of algorithms it looks for: {row.get('top_primitives') or 'none'}. It has no dependencies to check."
        )
    return (
        f"{result} It is listed here for transparency and left out of the ranked tables, since a tool "
        "should not rank itself against the projects it scores."
    )


def _class_of(target_type: str) -> int:
    for idx, (_, types, _desc) in enumerate(_CLASS_GROUPS):
        if target_type in types:
            return idx
    return 1


def _row_mlkem(row: dict) -> bool:
    """True when this SSH row advertises FIPS 203 ML-KEM.

    Derived from the recorded algorithm names rather than read from a field, so
    rows captured before mlkem_kex_supported existed are classified correctly
    instead of being mislabelled as non-NIST.
    """
    if row.get("mlkem_kex_supported") is not None:
        return bool(row["mlkem_kex_supported"])
    return any(pqaudit.is_mlkem_ssh_kex(a) for a in row.get("pq_kex_algorithms") or ())


def _row_pq_family(row: dict) -> str | None:
    if row.get("pq_kex_family"):
        return row["pq_kex_family"]
    for algo in row.get("pq_kex_algorithms") or ():
        fam = pqaudit.ssh_kex_pq_family(algo)
        if fam:
            return fam
    return None


# What each row says, as opposed to how it was measured. Only a change in one of
# these is worth a pull request; the count of low-priority findings in a busy
# repository moves every day without the score moving.
_VERDICT_FIELDS: dict[str, tuple[str, ...]] = {
    "tls_domains": (
        "host", "org", "sector", "tls_version", "key_exchange_group", "hybrid_pqc", "pq_status",
        "pq_group_supported", "cert_key", "middlebox_drop",
    ),
    "ssh_hosts": (
        "host", "org", "pq_kex_supported", "mlkem_kex_supported", "pq_kex_family", "pq_kex_algorithms",
    ),
    "oss_repos": (
        "name", "repo", "target_type", "readiness_score", "readiness_grade", "contextual_score",
        "contextual_grade", "agility_score", "agility_grade", "maturity_level",
    ),
}  # fmt: skip


def verdicts(payload: dict[str, Any]) -> dict[str, Any]:
    """Reduce a leaderboard payload to the statements it makes about each host and project."""
    view: dict[str, Any] = {"pqaudit_version": payload.get("pqaudit_version")}
    for section, fields in _VERDICT_FIELDS.items():
        view[section] = [
            {**{f: row.get(f) for f in fields}, "failed": bool(row.get("error"))}
            for row in payload.get(section, [])
        ]
    return view


def describe_changes(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Say in words what changed between two payloads, for the pull request."""
    old, new = verdicts(before), verdicts(after)
    lines: list[str] = []
    if old["pqaudit_version"] != new["pqaudit_version"]:
        lines.append(f"Measured with pqaudit {new['pqaudit_version']} (was {old['pqaudit_version']})")
    for section, key in (("tls_domains", "host"), ("ssh_hosts", "host"), ("oss_repos", "repo")):
        was = {row[key]: row for row in old[section]}
        now = {row[key]: row for row in new[section]}
        lines += [f"`{name}`: removed" for name in sorted(was.keys() - now.keys())]
        lines += [f"`{name}`: added" for name in sorted(now.keys() - was.keys())]
        for name in sorted(now.keys() & was.keys()):
            fields = [f for f in now[name] if now[name][f] != was[name][f]]
            if fields:
                parts = ", ".join(f"{f} {was[name][f]} -> {now[name][f]}" for f in fields)
                lines.append(f"`{name}`: {parts}")
    return lines


def _drop_volatile(payload: dict[str, Any]) -> None:
    """Bring rows written by older versions to the current shape, in place."""
    for row in payload.get("ssh_hosts", []):
        if "server_banner" in row:
            row["server_software"] = _server_software(row.pop("server_banner"))
        row.pop("kex_count", None)
    for row in payload.get("oss_repos", []):
        row.pop("scan_seconds", None)


_TLS_STATUS_TEXT: dict[str, str] = {
    "negotiated": "**Hybrid PQC Ready**",
    "supported_not_preferred": "Supports hybrid, prefers classical",
    "not_found": "No hybrid support found",
    "blocked": "Hybrid handshake dropped on the way",
}


def _tls_status(row: dict[str, Any]) -> str:
    if row.get("error"):
        return "Probe timeout/error"
    if row.get("hybrid_pqc"):
        return _TLS_STATUS_TEXT["negotiated"]
    # Rows measured before pq_status existed only show what one handshake picked.
    # That does not say whether the server supports hybrid, so do not claim it.
    return _TLS_STATUS_TEXT.get(row.get("pq_status") or "", "Classical negotiated")


def _render_markdown(payload: dict[str, Any]) -> str:
    updated = payload["updated_utc"]
    version = payload["pqaudit_version"]
    tls_rows = payload.get("tls_domains", [])
    ssh_rows = payload.get("ssh_hosts", [])
    oss_rows = payload.get("oss_repos", [])

    tls_ok = [r for r in tls_rows if not r.get("error")]
    tls_pq = [r for r in tls_ok if r.get("hybrid_pqc")]
    tls_pct = round(100 * len(tls_pq) / len(tls_ok)) if tls_ok else 0

    ssh_ok = [r for r in ssh_rows if not r.get("error")]
    ssh_pq = [r for r in ssh_ok if r.get("pq_kex_supported")]
    ssh_mlkem = [r for r in ssh_ok if _row_mlkem(r)]

    oss_ok = [r for r in oss_rows if not r.get("error")]
    oss_sorted = sorted(
        oss_ok,
        key=lambda r: (
            -(r["readiness_score"] if r["readiness_score"] is not None else -1),
            -(r["agility_score"] if r["agility_score"] is not None else -1),
            r["name"].lower(),
        ),
    )

    lines = [
        "# Post-Quantum Readiness Leaderboard (Live 2026)",
        "",
        (
            f"> Measured with **`pqaudit v{version}`** (pure Python 3.10+ stdlib, Scoring v2). "
            f"Every host and project is checked on a schedule; this page was last updated on **`{updated}`**, "
            "and is only republished when a verdict or a score changes. Machine-readable snapshot: "
            "[data.json](data.json)."
        ),
        "",
        "## Snapshot Summary",
        "",
        "| Surface Tracked | PQC Adoption / Coverage | Reproduction Command |",
        "|---|---|---|",
        (
            f"| **Public HTTPS / TLS 1.3 ML-KEM** | **{len(tls_pq)} / {len(tls_ok)} ({tls_pct}%)** "
            f"probed domains negotiate hybrid ML-KEM | `uvx pqaudit scan --host cloudflare.com` |"
        ),
        (
            f"| **Developer Git SSHv2 KEX** | **{len(ssh_pq)} / {len(ssh_ok)}** "
            f"SSH hosts advertise hybrid PQC KEX, {len(ssh_mlkem)} of them ML-KEM | `uvx pqaudit scan --ssh github.com:22` |"
        ),
        (
            f"| **Top Open-Source Repositories** | **{sum(r['repo'] != SELF for r in oss_ok)}** projects audited "
            f"(`X=10y, Z=10y`, Scoring v2) | `uvx pqaudit audit --no-env --path .` |"
        ),
        "",
        "!!! tip \"Test Your Own Domain or Repository in 1 Second\"",
        "    ```bash",
        "    uvx pqaudit scan --host yourdomain.com --ssh github.com:22",
        "    uvx pqaudit audit --no-env --path . --data-lifetime 10 --horizon 10",
        "    ```",
        "",
        "---",
        "",
        "## 1. Live Public TLS 1.3 Hybrid ML-KEM Adoption",
        "",
        (
            "Probed live using `pqaudit`'s pure-stdlib FIPS 203 `X25519MLKEM768` ClientHello "
            "(works independently of local OpenSSL version). *Negotiated Group* is what a client that "
            "offers both hybrid and classical groups ends up with. *Supports hybrid, prefers classical* "
            "means the server accepted a hybrid group when it was offered nothing else, so today's "
            "visitors still get a classical one. *Classical negotiated* means only that a classical group "
            "was picked; whether the server also supports a hybrid one has not been measured yet."
        ),
        "",
        "| Organization | Domain | Sector | Status | Negotiated Group | TLS | Leaf Key |",
        "|---|---|---|---|---|---|---|",
    ]

    tls_sorted = sorted(
        tls_rows,
        key=lambda r: (
            0 if r.get("hybrid_pqc") else (1 if not r.get("error") else 2),
            r["sector"],
            r["org"].lower(),
            str(r.get("host", "")),
        ),
    )
    for r in tls_sorted:
        status = _tls_status(r)
        group = "`-`" if r.get("error") else f"`{r['key_exchange_group']}`"
        if r.get("pq_group_supported"):
            group += f" (also accepts `{r['pq_group_supported']}`)"
        leaf = f"`{r['cert_key']}`" if r.get("cert_key") else "-"
        tls_v = r.get("tls_version") or "-"
        lines.append(
            f"| **{r['org']}** | `{r['host']}` | {r['sector']} | {status} | {group} | {tls_v} | {leaf} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. Live Developer Git SSHv2 Hybrid PQC KEX",
            "",
            "Inspected passively via RFC 4253 `SSH_MSG_KEXINIT` (zero login or auth attempts).",
            "",
            "`sntrup761` is genuinely post-quantum but is not a NIST standard, so it does "
            "not satisfy CNSA 2.0 or NIST IR 8547. Only FIPS 203 ML-KEM does.",
            "",
            "| Platform | Endpoint | Status | Standard | Advertised PQC KEX Algorithms | Server Software |",
            "|---|---|---|---|---|---|",
        ]
    )
    for r in ssh_rows:
        if r.get("error"):
            status = "Probe error"
            standard = "-"
            algos = "-"
        elif _row_mlkem(r):
            status = "**ML-KEM Ready**"
            standard = "FIPS 203"
            algos = ", ".join(f"`{a}`" for a in r["pq_kex_algorithms"][:3])
        elif r.get("pq_kex_supported"):
            status = "Post-Quantum, non-NIST"
            standard = {"sntrup": "none (sntrup761)", "kyber-draft": "none (Kyber draft)"}.get(
                _row_pq_family(r) or "", "none"
            )
            algos = ", ".join(f"`{a}`" for a in r["pq_kex_algorithms"][:3])
        else:
            status = "Classical Only"
            standard = "-"
            algos = "None advertised"
        software = f"`{r['server_software'][:42]}`" if r.get("server_software") else "-"
        lines.append(
            f"| **{r['org']}** | `{r['host']}` | {status} | {standard} | {algos} | {software} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. Open-Source Flagship & Infrastructure Leaderboard (Scoring v2)",
            "",
            (
                "Audited with `X = 10y` data lifetime and `Z = 10y` quantum horizon. "
                "Projects are grouped by what they are and graded against the rubric for that "
                "class, because the same finding means different things in a protocol "
                "implementation, a cryptographic library and a consensus-bound chain. "
                "Ranking is within a class, never across classes."
            ),
            "",
            "!!! warning \"A score describes what a scan found, not how well a project is run\"",
            "    A library that implements RSA for other people to use gets findings for it, and a "
            "scan does not find everything. [The accuracy page](../guides/accuracy.md) says how much is "
            "missed in each language. Take the counts as a minimum, and do not quote "
            "a score as a judgement of the project.",
            "",
        ]
    )

    self_rows = [r for r in oss_sorted if r["repo"] == SELF]
    ranked = [r for r in oss_sorted if r["repo"] != SELF]

    for gidx, (title, types, blurb) in enumerate(_CLASS_GROUPS):
        members = [r for r in ranked if r.get("target_type", "app") in types]
        if not members:
            continue
        members.sort(
            key=lambda r: (
                r["contextual_score"] is None,
                -(r["contextual_score"] or 0),
                r["name"].lower(),
            )
        )
        lines.extend(
            [
                "",
                f"### 3.{gidx + 1} {title}",
                "",
                blurb,
                "",
                "| # | Project | Repository | Language | Readiness | Agility | Maturity | P0 | P1 | P2 | OK |",
                "|---:|---|---|---|---:|---:|:---:|---:|---:|---:|---:|",
            ]
        )
        for idx, r in enumerate(members, start=1):
            c = r["counts"]
            ag = _fmt_score(r["agility_score"], r["agility_grade"])
            readiness = _fmt_score(r["contextual_score"], r["contextual_grade"])
            if r["contextual_score"] is None and r.get("target_type") in ("library", "consensus-bound"):
                readiness = "N/A *(inventory)*"
            lines.append(
                f"| {idx} | **{r['name']}** | [`{r['repo']}`](https://github.com/{r['repo']}) | "
                f"{r['language']} | {readiness} | "
                f"{ag} | **{r['maturity_level']}** | {c['P0']} | {c['P1']} | {c['P2']} | {c['OK']} |"
            )

    for r in self_rows:
        lines.extend(
            [
                "",
                f"!!! note \"Self-audit: `{r['repo']}`\"\n    {_about_itself(r)}",
            ]
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## Methodology & Open Data",
            "",
            "- **Class rubrics:** A primitive a project *provides* is inventory; a primitive a project *relies on* is debt. `pyca/cryptography` implements `MD5`, `SHA-1`, `3DES`, `RSA` and `DSA` so that downstream callers can read legacy data, which is the library doing its job, so it is reported as an inventory rather than graded against a migration deadline. The same applies to consensus-bound chains, where `secp256k1` and `RIPEMD-160` are network rules rather than choices one repository can change. Run any project under a different rubric with `--target-type`.",
            "- **No false 100s:** A scan that finds nothing returns `N/A (Unverified)` rather than a perfect score, and every deduction is itemised in the Score Waterfall.",
            "- **Automated updates:** Checked daily at 06:00 UTC during the launch window (weekly otherwise) by `.github/workflows/leaderboard.yml` using `scripts/update_leaderboard.py`. A pull request is opened only when a verdict or a score changes.",
            "- **Open dataset:** Download the full JSON payload at [data.json](data.json).",
            "- **Want your project or domain added?** Open a PR editing `scripts/leaderboard_targets.json` or add the [pqaudit GitHub Action](https://github.com/marketplace/actions/pqaudit-post-quantum-readiness-audit) to your CI workflow.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Update the pqaudit Post-Quantum Readiness Leaderboard.")
    parser.add_argument("--probe-live", action="store_true", help="Probe live TLS 1.3 ML-KEM and SSHv2 endpoints.")
    parser.add_argument("--scan-repos", action="store_true", help="Shallow-clone and audit OSS repositories.")
    parser.add_argument("--timeout", type=float, default=6.0, help="Network probe timeout in seconds.")
    parser.add_argument(
        "--render-only",
        action="store_true",
        help="Re-render the Markdown page from the existing data.json without any network access.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Write the files even when no verdict or score changed.",
    )
    parser.add_argument(
        "--summary-file",
        type=pathlib.Path,
        help="Also write what changed to this file, as a Markdown list.",
    )
    args = parser.parse_args()

    if args.render_only:
        args.probe_live = False
        args.scan_repos = False
    elif not args.probe_live and not args.scan_repos:
        args.probe_live = True
        args.scan_repos = True

    targets = json.loads(TARGETS_FILE.read_text(encoding="utf-8"))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    data_path = OUT_DIR / "data.json"
    existing: dict[str, Any] = {}
    if data_path.is_file():
        existing = json.loads(data_path.read_text(encoding="utf-8"))
    _drop_volatile(existing)

    tls_results: list[dict[str, Any]] = existing.get("tls_domains", [])
    ssh_results: list[dict[str, Any]] = existing.get("ssh_hosts", [])
    oss_results: list[dict[str, Any]] = existing.get("oss_repos", [])

    if args.probe_live:
        print(f"Probing {len(targets['tls_domains'])} live TLS endpoints...")
        tls_results = []
        with ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(_probe_tls_entry, e, args.timeout) for e in targets["tls_domains"]]
            for fut in as_completed(futs):
                tls_results.append(fut.result())

        print(f"Probing {len(targets['ssh_hosts'])} live SSHv2 endpoints...")
        ssh_results = []
        with ThreadPoolExecutor(max_workers=5) as pool:
            futs = [pool.submit(_probe_ssh_entry, e, args.timeout) for e in targets["ssh_hosts"]]
            for fut in as_completed(futs):
                ssh_results.append(fut.result())

    if args.scan_repos:
        print(f"Auditing {len(targets['oss_repos'])} open-source repositories in parallel...")
        oss_results = []
        with tempfile.TemporaryDirectory(prefix="pqaudit-lb-") as tmp:
            work_dir = pathlib.Path(tmp)
            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = {pool.submit(_scan_oss_entry, e, work_dir): e["repo"] for e in targets["oss_repos"]}
                for fut in as_completed(futs):
                    res = fut.result()
                    status = res.get("error") or f"{res.get('readiness_score')}/{res.get('readiness_grade')}"
                    print(f"  -> {futs[fut]}: {status}", flush=True)
                    oss_results.append(res)

    # ThreadPoolExecutor hands results back through as_completed, i.e. in network
    # latency order, so the committed file reshuffled on every nightly run. The
    # figures never moved but the diff ran to hundreds of lines, which buries the
    # one thing this page exists to show: a host flipping to hybrid PQC. Order on a
    # stable identity at the single point of write, so the file is a function of the
    # findings rather than of which probe answered first, and a re-render of
    # untouched data is byte-identical.
    tls_results.sort(key=lambda r: str(r.get("host", "")))
    ssh_results.sort(key=lambda r: str(r.get("host", "")))
    oss_results.sort(key=lambda r: str(r.get("repo", "")))

    payload = {
        # A re-render probes nothing, so keep the timestamp of the data it renders:
        # bumping it would present stale measurements as fresh ones.
        "updated_utc": (
            existing.get("updated_utc")
            if args.render_only and existing.get("updated_utc")
            else datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        ),
        # Rendering again measures nothing, so it must not credit the current version.
        "pqaudit_version": (args.render_only and existing.get("pqaudit_version")) or pqaudit.__version__,
        "tls_domains": tls_results,
        "ssh_hosts": ssh_results,
        "oss_repos": oss_results,
    }
    if not args.render_only and not args.force and verdicts(payload) == verdicts(existing):
        print("Everything was measured again and no verdict or score changed, so nothing was written.")
        return
    if args.summary_file:
        changes = describe_changes(existing, payload) or ["No verdict or score changed."]
        args.summary_file.write_text("".join(f"- {c}\n" for c in changes), encoding="utf-8")
    data_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "index.md").write_text(_render_markdown(payload), encoding="utf-8")

    tls_pq = sum(1 for r in tls_results if r.get("hybrid_pqc"))
    ssh_pq = sum(1 for r in ssh_results if r.get("pq_kex_supported"))
    ssh_mlkem = sum(1 for r in ssh_results if _row_mlkem(r))
    oss_ok = sum(1 for r in oss_results if not r.get("error"))
    print(f"Leaderboard updated: TLS hybrid PQC={tls_pq}/{len(tls_results)}, SSH PQ={ssh_pq}/{len(ssh_results)} (ML-KEM={ssh_mlkem}), OSS audited={oss_ok}/{len(oss_results)}")


if __name__ == "__main__":
    main()
