"""
TIRtcp Client Report Attack-Surface Appendix & Candidate-to-Confirmed Triage Filter
Generates the HTML Attack-Surface Inventory table (showing per-surface coverage %
and explicit Blocked / Not-Tested reasons) and filters Candidate leads when
--confirmed-only is requested for client-facing deliverables.
"""

from __future__ import annotations

import html
from typing import List

from analyzer.core.schema import Finding, FindingStatus
from analyzer.core.surface_inventory import AttackSurfaceInventory


def filter_confirmed_findings(findings: List[Finding], confirmed_only: bool = False) -> List[Finding]:
    """
    When confirmed_only=True, retain only Confirmed findings (Fail, Verified Pass,
    Evidence of Retention) and suppress unverified heuristic Observations/Tooling Gaps
    from client-facing reports.
    """
    if not confirmed_only:
        return findings
    return [
        f for f in findings
        if f.status in (FindingStatus.FAIL, FindingStatus.VERIFIED_PASS, FindingStatus.RETENTION_EVIDENCE)
    ]


def render_surface_inventory_html(inv: AttackSurfaceInventory) -> str:
    """Render an audit-defensible HTML Attack-Surface Appendix section."""
    cov = inv.coverage_summary()
    overall = cov["overall_coverage_pct"]
    surfaces = cov["surfaces"]

    summary_rows = []
    for s_name, stats in surfaces.items():
        summary_rows.append(
            f"<tr>"
            f"<td><code>{html.escape(s_name)}</code></td>"
            f"<td>{stats['total']}</td>"
            f"<td>{stats['tested']}</td>"
            f"<td>{stats['blocked']}</td>"
            f"<td>{stats['not_tested']}</td>"
            f"<td><strong>{stats['coverage_pct']}%</strong></td>"
            f"</tr>"
        )

    entry_rows = []
    for e in inv.entries[:200]:
        badge_color = "#16a34a" if e.state == "Pass" else ("#dc2626" if e.state == "Fail" else "#d97706")
        entry_rows.append(
            f"<tr>"
            f"<td><code>{html.escape(e.surface)}</code></td>"
            f"<td><code>{html.escape(e.identifier)}</code></td>"
            f"<td>{html.escape(e.discovered_by)}</td>"
            f"<td><span style='color:{badge_color};font-weight:bold;'>{html.escape(e.state)}</span></td>"
            f"<td>{html.escape(e.reason or '-')}</td>"
            f"</tr>"
        )

    return f"""
<section id="attack-surface-appendix" style="margin-top:28px;border-top:2px solid #cbd5e1;padding-top:16px;">
  <h2>Appendix: 6-Surface Attack Inventory &amp; Coverage Matrix (Overall Coverage: {overall}%)</h2>
  <p>Every discovered endpoint, entry point, IPC channel, storage artifact, execution path, and binary is tracked with an explicit verification state.</p>
  <table border="1" cellspacing="0" cellpadding="6" style="border-collapse:collapse;width:100%;margin-bottom:16px;">
    <thead>
      <tr style="background:#f1f5f9;">
        <th>Surface</th><th>Total</th><th>Tested</th><th>Blocked</th><th>Not Tested</th><th>Coverage %</th>
      </tr>
    </thead>
    <tbody>
      {''.join(summary_rows)}
    </tbody>
  </table>
  <table border="1" cellspacing="0" cellpadding="6" style="border-collapse:collapse;width:100%;">
    <thead>
      <tr style="background:#f1f5f9;">
        <th>Surface</th><th>Normalized Identifier</th><th>Discovered By</th><th>State</th><th>Verification / Blocked Reason</th>
      </tr>
    </thead>
    <tbody>
      {''.join(entry_rows)}
    </tbody>
  </table>
</section>
"""
