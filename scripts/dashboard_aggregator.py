#!/usr/bin/env python3
"""
TIRtcp Centralized Multi-Project & Target Management Dashboard (v3.5.0)
Scans a workspace of TIRtcp JSON reports across multiple projects/applications and builds:
  1. portfolio_dashboard.json (aggregated posture scores, severity counts, coverage %, trends)
  2. portfolio_dashboard.html (standalone interactive dashboard with search, severity/status filter & sort)
"""

from __future__ import annotations

import argparse
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def build_management_dashboard(reports_root: Path, out_dir: Path) -> Dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    projects: List[Dict[str, Any]] = []
    all_findings: List[Dict[str, Any]] = []

    sev_totals = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    total_resolved = 0
    total_actionable = 0

    for jf in sorted(reports_root.rglob("tirtcp_*.json")):
        try:
            rep = json.loads(jf.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(rep, dict) or "findings" not in rep:
            continue

        proj_name = jf.parent.name
        target_name = str(rep.get("target") or jf.stem)
        risk_score = rep.get("risk_score") if rep.get("risk_score") is not None else 0
        cov_pct = ((rep.get("attack_surface_inventory") or {}).get("coverage") or {}).get("overall_coverage_pct", 0.0)
        findings = rep.get("findings") or []

        p_sevs = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in findings:
            st = str(f.get("status") or "")
            sv = str(f.get("severity") or "Info").capitalize()
            if st == "Verified Pass":
                total_resolved += 1
            elif st in ("Fail", "Observation"):
                total_actionable += 1
                if sv in p_sevs:
                    p_sevs[sv] += 1
                    sev_totals[sv] += 1
            all_findings.append({
                "project": proj_name,
                "check_id": f.get("check_id", ""),
                "title": f.get("title", ""),
                "status": st,
                "severity": sv,
                "affected_asset": f.get("affected_asset", ""),
            })

        projects.append({
            "project": proj_name,
            "target": target_name,
            "engagement_id": rep.get("engagement_id") or "N/A",
            "risk_score": risk_score,
            "surface_coverage_pct": cov_pct,
            "severity_breakdown": p_sevs,
            "total_findings": len(findings),
            "report_file": str(jf),
        })

    remediation_pct = round((total_resolved / max(1, total_resolved + total_actionable)) * 100.0, 1)
    avg_posture = round(sum(p["risk_score"] for p in projects) / max(1, len(projects)), 1)

    summary_payload = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "projects_indexed": len(projects),
        "average_risk_score": avg_posture,
        "remediation_progress_pct": remediation_pct,
        "severity_totals": sev_totals,
        "projects": projects,
        "findings": all_findings,
    }

    json_out = out_dir / "portfolio_dashboard.json"
    json_out.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    rows_html = "\n".join(
        f"<tr data-sev='{html.escape(r['severity'])}' data-status='{html.escape(r['status'])}'>"
        f"<td>{html.escape(str(r['project']))}</td>"
        f"<td><code>{html.escape(str(r['check_id']))}</code></td>"
        f"<td>{html.escape(str(r['title']))}</td>"
        f"<td>{html.escape(str(r['severity']))}</td>"
        f"<td>{html.escape(str(r['status']))}</td>"
        f"<td>{html.escape(str(r['affected_asset']))}</td>"
        f"</tr>"
        for r in all_findings[:500]
    )

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TIRtcp Enterprise Security Management Dashboard</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 24px; }}
  .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 20px; }}
  .card {{ background: #1e293b; padding: 16px; border-radius: 8px; border: 1px solid #334155; }}
  .card h3 {{ margin: 0 0 6px 0; font-size: 13px; color: #94a3b8; }}
  .card .val {{ font-size: 24px; font-weight: 700; color: #38bdf8; }}
  input, select {{ background: #1e293b; color: #e2e8f0; border: 1px solid #475569; padding: 8px 12px; border-radius: 6px; margin-right: 10px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 14px; background: #1e293b; }}
  th, td {{ padding: 10px; border-bottom: 1px solid #334155; text-align: left; font-size: 13px; cursor: pointer; }}
  th {{ background: #020617; color: #38bdf8; }}
</style>
</head>
<body>
<h1>TIRtcp Enterprise Security Posture Dashboard (v3.5.0)</h1>
<div class="cards">
  <div class="card"><h3>Projects / Targets</h3><div class="val">{len(projects)}</div></div>
  <div class="card"><h3>Average Risk Score</h3><div class="val">{avg_posture}/100</div></div>
  <div class="card"><h3>Critical / High</h3><div class="val">{sev_totals['Critical']} / {sev_totals['High']}</div></div>
  <div class="card"><h3>Remediation Progress</h3><div class="val">{remediation_pct}%</div></div>
</div>
<div>
  <input id="q" type="text" placeholder="Search check ID, title, asset..." onkeyup="filterRows()">
  <select id="sevFilter" onchange="filterRows()">
    <option value="">All Severities</option>
    <option value="Critical">Critical</option>
    <option value="High">High</option>
    <option value="Medium">Medium</option>
    <option value="Low">Low</option>
    <option value="Info">Info</option>
  </select>
  <select id="statusFilter" onchange="filterRows()">
    <option value="">All Statuses</option>
    <option value="Fail">Fail</option>
    <option value="Observation">Observation</option>
    <option value="Verified Pass">Verified Pass</option>
  </select>
</div>
<table id="tbl">
  <thead><tr>
    <th onclick="sortCol(0)">Project</th>
    <th onclick="sortCol(1)">Check ID</th>
    <th onclick="sortCol(2)">Title</th>
    <th onclick="sortCol(3)">Severity</th>
    <th onclick="sortCol(4)">Status</th>
    <th onclick="sortCol(5)">Asset</th>
  </tr></thead>
  <tbody>{rows_html}</tbody>
</table>
<script>
let sortAsc = true;
function filterRows() {{
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sevFilter').value;
  const st = document.getElementById('statusFilter').value;
  for (const tr of document.querySelectorAll('#tbl tbody tr')) {{
    const txt = tr.innerText.toLowerCase();
    const rsev = tr.getAttribute('data-sev');
    const rst = tr.getAttribute('data-status');
    tr.style.display = ((!q || txt.includes(q)) && (!sev || rsev === sev) && (!st || rst === st)) ? '' : 'none';
  }}
}}
function sortCol(idx) {{
  const tbody = document.querySelector('#tbl tbody');
  const rows = Array.from(tbody.querySelectorAll('tr'));
  rows.sort((a, b) => {{
    const ta = a.children[idx].innerText.toLowerCase();
    const tb = b.children[idx].innerText.toLowerCase();
    return sortAsc ? ta.localeCompare(tb) : tb.localeCompare(ta);
  }});
  sortAsc = !sortAsc;
  rows.forEach(r => tbody.appendChild(r));
}}
</script>
</body>
</html>
"""
    html_out = out_dir / "portfolio_dashboard.html"
    html_out.write_text(html_doc, encoding="utf-8")
    return {"json": json_out, "html": html_out}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--reports-root", type=Path, default=Path("reports"))
    ap.add_argument("--out", type=Path, default=Path("reports/dashboard"))
    args = ap.parse_args()
    res = build_management_dashboard(args.reports_root, args.out)
    print(f"[+] Dashboard built -> {res['html']} & {res['json']}")
