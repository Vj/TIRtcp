from __future__ import annotations

import csv
import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer.core.schema import Finding
from analyzer.modules.tirnet.compliance_and_scoring import compute_infrastructure_score

SEV_COLORS = {
    "critical": "#991b1b",
    "high": "#c2410c",
    "medium": "#b45309",
    "low": "#1d4ed8",
    "info": "#475569",
}


def render_attack_path_svg(acl_graph: Dict[str, Any]) -> str:
    """Render an offline, XSS-safe SVG diagram visualizing AD privilege relationships (non-invasive)."""
    edges = (acl_graph or {}).get("edges") or []
    if not edges:
        return ""

    visible_edges = edges[:18]
    row_h = 54
    svg_h = max(120, 48 + len(visible_edges) * row_h)
    svg_w = 880

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_w} {svg_h}" '
        f'style="width:100%;max-width:{svg_w}px;height:auto;background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;">',
        "<defs><marker id='arr' markerWidth='10' markerHeight='7' refX='9' refY='3.5' orient='auto'>"
        "<polygon points='0 0, 10 3.5, 0 7' fill='#b91c1c'/></marker></defs>",
        '<text x="16" y="26" font-family="Segoe UI,Arial,sans-serif" font-size="13" font-weight="700" fill="#0f172a">'
        "Active Directory Privilege &amp; ACL Relationship Graph (Read-Only Analysis)</text>",
    ]

    for idx, edge in enumerate(visible_edges):
        y = 46 + idx * row_h
        src = html.escape(str(edge.get("source", ""))[:30])
        rel = html.escape(str(edge.get("relation", ""))[:26])
        dst = html.escape(str(edge.get("target", ""))[:38])
        parts.append(
            f'<rect x="16" y="{y}" width="210" height="32" rx="6" fill="#eff6ff" stroke="#2563eb"/>'
            f'<text x="26" y="{y + 20}" font-family="Segoe UI,Arial,sans-serif" font-size="11" fill="#1e3a8a">{src}</text>'
            f'<line x1="226" y1="{y + 16}" x2="540" y2="{y + 16}" stroke="#b91c1c" stroke-width="2" marker-end="url(#arr)"/>'
            f'<rect x="295" y="{y + 4}" width="180" height="22" rx="4" fill="#fef2f2" stroke="#fca5a5"/>'
            f'<text x="385" y="{y + 19}" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="10" font-weight="700" fill="#991b1b">{rel}</text>'
            f'<rect x="546" y="{y}" width="318" height="32" rx="6" fill="#fff7ed" stroke="#ea580c"/>'
            f'<text x="556" y="{y + 20}" font-family="Segoe UI,Arial,sans-serif" font-size="11" fill="#7c2d12">{dst}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def _finding_to_16_fields(f: Finding) -> Dict[str, Any]:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    sev = str(getattr(f.severity, "value", f.severity))
    status = str(getattr(f.status, "value", f.status))
    cvss = ev.get("cvss", "N/A")
    cwe = ev.get("cwe") or ev.get("cve") or "N/A"
    frameworks = ev.get("compliance_frameworks") or {}
    fw_text = "; ".join(f"{k}: {', '.join(v)}" for k, v in frameworks.items()) if isinstance(frameworks, dict) else ""

    return {
        "finding_id": f.check_id,
        "finding_title": f.title,
        "status": status,
        "asset_details": f.affected_asset,
        "affected_service": str(ev.get("service") or f.category),
        "affected_component": str(ev.get("hostname") or ev.get("domain") or f.affected_asset),
        "severity": sev,
        "cvss": str(cvss),
        "observation": f.summary,
        "expected_result": str(ev.get("expected_config") or "Compliant with CIS / Microsoft Security Baseline"),
        "actual_result": str(ev.get("actual_config") or f.summary),
        "proof_of_concept": str(ev.get("detection_method") or "Read-only protocol negotiation / directory configuration inspection"),
        "evidence": json.dumps({k: v for k, v in ev.items() if k != "compliance_frameworks"}, default=str)[:900],
        "impact": f"{sev} risk exposure affecting internal network confidentiality, integrity, or domain privilege boundaries.",
        "recommendation": f.remediation or "Apply vendor security baseline and verify via retest.",
        "references": f"{cwe}" + (f" | {fw_text}" if fw_text else ""),
    }


def _try_export_pdf(html_path: Path, pdf_path: Path) -> Optional[str]:
    try:
        from weasyprint import HTML
        HTML(filename=str(html_path)).write_pdf(str(pdf_path))
        return str(pdf_path)
    except Exception:
        return None


def export_tirnet_tirad_reports(
    out_dir: Path,
    engagement_id: str,
    scope: str,
    methodology: str,
    tirnet_summary: Dict[str, Any],
    tirad_summary: Dict[str, Any],
    findings: List[Finding],
    auth_comparison: Optional[Dict[str, Any]] = None,
    ai_triage: Optional[Dict[str, Any]] = None,
    v420_intel: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Generate consolidated Management Executive Report (HTML/PDF), Technical Report (HTML/PDF),
    JSON output, and CSV export covering all TIRnet/TIRad reporting requirements.
    """
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).isoformat()
    score_info = compute_infrastructure_score(findings)
    tech_rows = [_finding_to_16_fields(f) for f in findings]
    fail_rows = [r for r in tech_rows if r["status"].lower() == "fail"]
    critical_ad = [r for r in fail_rows if r["finding_id"].startswith("TIRAD-") and r["severity"].lower() in ("critical", "high")]
    major_infra = [r for r in fail_rows if r["finding_id"].startswith("TIRNET-") and r["severity"].lower() in ("critical", "high")]
    svg_graph = render_attack_path_svg(tirad_summary.get("acl_graph") or {})

    hosts_disc = int(tirnet_summary.get("hosts_discovered") or 0)
    svcs_assessed = int(tirnet_summary.get("smb_hosts_assessed") or 0) + int(tirnet_summary.get("tls_endpoints_assessed") or 0) + len(tirad_summary.get("ldap_records") or [])

    base_css = (
        "body{font-family:'Segoe UI',Arial,sans-serif;color:#0f172a;margin:28px;line-height:1.45;font-size:13px;}"
        "h1{font-size:22px;border-bottom:2px solid #1e293b;padding-bottom:6px;}"
        "h2{font-size:16px;color:#1e293b;margin-top:22px;border-left:4px solid #2563eb;padding-left:8px;}"
        "table{border-collapse:collapse;width:100%;margin:10px 0;font-size:12px;}"
        "th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;vertical-align:top;}"
        "th{background:#f1f5f9;font-weight:700;}"
        ".kpi{display:inline-block;border:1px solid #cbd5e1;border-radius:8px;padding:10px 14px;margin:6px 8px 6px 0;background:#f8fafc;}"
        ".card{border:1px solid #cbd5e1;border-radius:8px;padding:12px;margin:12px 0;break-inside:avoid;page-break-inside:avoid;}"
        ".badge{display:inline-block;padding:2px 7px;border-radius:4px;color:#fff;font-size:11px;font-weight:700;}"
    )

    # 1. Management / Executive Report (all 12 required sections)
    ai_triage_html = ""
    if ai_triage:
        ai_actions = "".join(
            f"<li>{html.escape(str(act))}</li>" for act in (ai_triage.get("immediate_actions") or [])[:6]
        )
        ai_mode = html.escape(str(ai_triage.get("mode", "offline")))
        ai_model = html.escape(str(ai_triage.get("model", "")))
        ai_triage_html = (
            "<div class='card' id='tirtcp-ai-triage' style='background:#f8fafc;border-left:4px solid #0f766e;'>"
            f"<h2 style='margin-top:0;border:none;padding:0;'>AI-Assisted Executive Triage &amp; Attack-Chain Synthesis ({ai_mode} / {ai_model})</h2>"
            f"<p><b>Executive Narrative:</b> {html.escape(str(ai_triage.get('executive_narrative', '')))}</p>"
            f"<p><b>Potential Attack Chain:</b> {html.escape(str(ai_triage.get('top_attack_chain', '')))}</p>"
            + (f"<p><b>Priority Actions:</b></p><ul>{ai_actions}</ul>" if ai_actions else "")
            + "</div>"
        )
    auth_delta_html = ""
    if auth_comparison:
        auth_delta_html = (
            "<h2>Authenticated vs. Unauthenticated Visibility Comparison</h2>"
            f"<p>Unauthenticated findings: <b>{auth_comparison['unauthenticated_count']}</b> | "
            f"Authenticated findings: <b>{auth_comparison['authenticated_count']}</b> | "
            f"Additional risks unlocked with credentials: <b>{auth_comparison['newly_exposed_with_credentials_count']}</b></p>"
        )

    roadmap_rows = "".join(
        f"<tr><td>{idx + 1}</td><td>{html.escape(r['finding_id'])}</td><td>{html.escape(r['severity'])}</td>"
        f"<td>{html.escape(r['finding_title'])}</td><td>{html.escape(r['recommendation'])}</td></tr>"
        for idx, r in enumerate(sorted(fail_rows, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"].lower(), 4))[:15])
    ) or "<tr><td colspan='5'>No failed controls requiring urgent remediation.</td></tr>"

    v420_html = ""
    if v420_intel:
        vs = v420_intel.get("validation_summary") or {}
        ev_i = v420_intel.get("evidence_intelligence") or {}
        fp_g = v420_intel.get("false_positive_governance") or {}
        ar = v420_intel.get("advanced_risk_summary") or {}
        rem = v420_intel.get("remediation_verification") or {}
        rem_html = ""
        if rem:
            rr = rem.get("residual_risk") or {}
            rem_html = (
                f"<p><b>Remediation Verification (M25):</b> Verified Closed={rem.get('verified_closed_count', 0)} | "
                f"Still Open={rem.get('still_open_count', 0)} | Reopened={rem.get('reopened_count', 0)} | "
                f"Residual Risk={rr.get('residual_risk_points', 0)} (Reduction: {rr.get('risk_reduction_pct', 0)}%)</p>"
            )
        v420_html = (
            "<div class='card' id='tirtcp-v420-intelligence'>"
            "<h2 style='margin-top:0;border:none;padding:0;'>Validation, Evidence Intelligence &amp; Contextual Risk (v4.2.0)</h2>"
            f"<p><b>Validation (M21):</b> Confirmed={vs.get('confirmed_count', 0)} | Probable={vs.get('probable_count', 0)} | "
            f"Potential={vs.get('potential_count', 0)} | Conflicts={vs.get('conflicted_count', 0)} | Stale={vs.get('stale_count', 0)}</p>"
            f"<p><b>Evidence Intelligence (M22):</b> Items={ev_i.get('total_evidence_items', 0)} | "
            f"Mapped Findings={ev_i.get('findings_mapped', 0)} | Integrity Verified={ev_i.get('integrity_ok', True)}</p>"
            f"<p><b>False Positive Governance (M23):</b> Suppressed FP={fp_g.get('suppressed_false_positive', 0)} | "
            f"Accepted Risk={fp_g.get('accepted_risk', 0)} | Expired={fp_g.get('expired_suppressions', 0)} | "
            f"Reopened={fp_g.get('reopened_count', 0)}</p>"
            f"<p><b>Advanced Risk Scoring (M24):</b> Max Finding Risk={ar.get('max_finding_risk_10', 0)}/10 "
            f"({html.escape(str(ar.get('overall_risk_band', 'N/A')))}) | Avg Fail Risk={ar.get('average_fail_risk_10', 0)}/10</p>"
            f"{rem_html}"
            "</div>"
        )

    exec_html = (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>TIRnet/TIRad Executive Report - {html.escape(engagement_id)}</title>"
        f"<style>{base_css}</style></head><body>"
        f"<h1>TIRnet / TIRad — Internal Infrastructure &amp; Active Directory Executive Report</h1>"
        f"<p><b>Engagement ID:</b> {html.escape(engagement_id)} | <b>Generated (UTC):</b> {ts}</p>"
        f"<h2>1. Scope &amp; Methodology</h2>"
        f"<p><b>Scope:</b> {html.escape(scope)}<br><b>Methodology:</b> {html.escape(methodology)}</p>"
        f"<h2>2. Overall Internal Security Posture</h2>"
        f"<div class='kpi'><b>Security Score:</b> {score_info['score']}/100 ({html.escape(score_info['rating'])})</div>"
        f"<div class='kpi'><b>Hosts Discovered:</b> {hosts_disc}</div>"
        f"<div class='kpi'><b>Services Assessed:</b> {svcs_assessed}</div>"
        f"<div class='kpi'><b>Total Failures:</b> {score_info['total_fail']}</div>"
        f"<table><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Verified Pass</th><th>Observations</th></tr>"
        f"<tr><td>{score_info['fail_by_severity']['critical']}</td><td>{score_info['fail_by_severity']['high']}</td>"
        f"<td>{score_info['fail_by_severity']['medium']}</td><td>{score_info['fail_by_severity']['low']}</td>"
        f"<td>{score_info['total_pass']}</td><td>{score_info['total_observation']}</td></tr></table>"
        f"<h2>3. Critical Active Directory Risks ({len(critical_ad)})</h2><ul>"
        + ("".join(f"<li><b>[{html.escape(r['finding_id'])}]</b> {html.escape(r['finding_title'])} — {html.escape(r['observation'])}</li>" for r in critical_ad[:10]) or "<li>No High/Critical Active Directory findings identified.</li>")
        + "</ul>"
        f"<h2>4. Major Infrastructure Weaknesses ({len(major_infra)})</h2><ul>"
        + ("".join(f"<li><b>[{html.escape(r['finding_id'])}]</b> {html.escape(r['finding_title'])} ({html.escape(r['asset_details'])})</li>" for r in major_infra[:10]) or "<li>No High/Critical infrastructure findings identified.</li>")
        + "</ul>"
        f"<h2>5. Business Impact</h2>"
        f"<p>Unmitigated signing, Kerberos, delegation, and Active Directory ACL weaknesses increase the likelihood of lateral movement, unauthorized credential compromise, and domain-wide administrative escalation.</p>"
        f"{auth_delta_html}"
        f"{ai_triage_html}"
        f"{v420_html}"
        f"<h2>6. Priority Remediation Roadmap</h2>"
        f"<table><tr><th>#</th><th>Finding ID</th><th>Severity</th><th>Weakness</th><th>Recommended Corrective Action</th></tr>{roadmap_rows}</table>"
        f"<h2>7. Overall Conclusion</h2>"
        f"<p>Internal security posture is rated <b>{html.escape(score_info['rating'])} ({score_info['score']}/100)</b>. "
        f"Prioritize High/Critical signing, directory ACL, and Kerberos remediation items, followed by controlled verification retesting.</p>"
        "</body></html>"
    )

    # 2. Detailed Technical Report (all 16 fields + Attack-Path SVG)
    cards_html = []
    for r in tech_rows:
        col = SEV_COLORS.get(r["severity"].lower(), "#475569")
        cards_html.append(
            "<div class='card'>"
            f"<div><span class='badge' style='background:{col}'>{html.escape(r['severity'].upper())}</span> "
            f"<b>{html.escape(r['finding_id'])}</b> — {html.escape(r['finding_title'])} "
            f"<i>({html.escape(r['status'])})</i></div>"
            "<table>"
            f"<tr><th style='width:22%'>Asset / Component</th><td>{html.escape(r['asset_details'])} | {html.escape(r['affected_service'])}</td></tr>"
            f"<tr><th>CVSS / References</th><td>CVSS: {html.escape(r['cvss'])} | {html.escape(r['references'])}</td></tr>"
            f"<tr><th>Observation</th><td>{html.escape(r['observation'])}</td></tr>"
            f"<tr><th>Expected vs. Actual</th><td><b>Expected:</b> {html.escape(r['expected_result'])}<br><b>Actual:</b> {html.escape(r['actual_result'])}</td></tr>"
            f"<tr><th>Safe PoC / Method</th><td>{html.escape(r['proof_of_concept'])}</td></tr>"
            f"<tr><th>Evidence</th><td><code>{html.escape(r['evidence'])}</code></td></tr>"
            f"<tr><th>Impact</th><td>{html.escape(r['impact'])}</td></tr>"
            f"<tr><th>Recommendation</th><td>{html.escape(r['recommendation'])}</td></tr>"
            "</table></div>"
        )

    tech_html = (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>TIRnet/TIRad Technical Report - {html.escape(engagement_id)}</title>"
        f"<style>{base_css}</style></head><body>"
        f"<h1>TIRnet / TIRad — Detailed Technical Assessment Report</h1>"
        f"<p><b>Engagement ID:</b> {html.escape(engagement_id)} | <b>Score:</b> {score_info['score']}/100 ({html.escape(score_info['rating'])}) | <b>Generated (UTC):</b> {ts}</p>"
        + (f"<h2>Active Directory Attack-Path Visualization</h2>{svg_graph}" if svg_graph else "")
        + f"<h2>Technical Findings ({len(tech_rows)})</h2>"
        + "".join(cards_html)
        + "</body></html>"
    )

    exec_html_p = out_path / "tirnet_tirad_executive.html"
    tech_html_p = out_path / "tirnet_tirad_technical.html"
    json_p = out_path / "tirnet_tirad_report.json"
    csv_p = out_path / "tirnet_tirad_findings.csv"

    exec_html_p.write_text(exec_html, encoding="utf-8")
    tech_html_p.write_text(tech_html, encoding="utf-8")

    # 3. CSV Export (16 technical fields)
    fieldnames = [
        "finding_id", "finding_title", "status", "severity", "cvss", "asset_details",
        "affected_service", "affected_component", "observation", "expected_result",
        "actual_result", "proof_of_concept", "evidence", "impact", "recommendation", "references",
    ]
    with csv_p.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(tech_rows)

    # 4. JSON Export
    report_payload = {
        "engagement_id": engagement_id,
        "timestamp_utc": ts,
        "scope": scope,
        "methodology": methodology,
        "security_score": score_info,
        "tirnet_summary": tirnet_summary,
        "tirad_summary": tirad_summary,
        "auth_vs_unauth_comparison": auth_comparison,
        "ai_triage": ai_triage,
        "v420_intelligence": v420_intel,
        "findings": tech_rows,
    }
    json_p.write_text(json.dumps(report_payload, indent=2, default=str), encoding="utf-8")

    # 5. Optional Executive & Technical PDFs via WeasyPrint
    exec_pdf = _try_export_pdf(exec_html_p, out_path / "tirnet_tirad_executive.pdf")
    tech_pdf = _try_export_pdf(tech_html_p, out_path / "tirnet_tirad_technical.pdf")

    return {
        "executive_html": str(exec_html_p),
        "technical_html": str(tech_html_p),
        "executive_pdf": exec_pdf,
        "technical_pdf": tech_pdf,
        "json_report": str(json_p),
        "csv_report": str(csv_p),
        "score": score_info,
    }
