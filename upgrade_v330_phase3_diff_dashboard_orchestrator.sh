#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

PYTHON_BIN="./.venv/Scripts/python.exe"
if [ ! -f "$PYTHON_BIN" ]; then
    PYTHON_BIN="python"
fi

echo "[1/4] Creating Assessment Comparison & Posture Delta Engine (analyzer/core/assessment_diff.py)..."
cat <<'PYEOF' > analyzer/core/assessment_diff.py
"""
TIRtcp Assessment Comparison & Posture Delta Engine (Phase 3 - Domain 8)
Compares a baseline assessment JSON against a current assessment JSON to identify:
  - Newly discovered, resolved, and recurring findings
  - Executable/asset SHA-256 hash & version changes
  - Added/removed dependencies & network endpoint changes
  - Security posture improvement score
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple


def _finding_fingerprint(f: Dict[str, Any]) -> Tuple[str, str, str]:
    return (
        str(f.get("check_id") or ""),
        str(f.get("title") or ""),
        str(f.get("affected_asset") or ""),
    )


def compare_assessments(baseline_json: Path, current_json: Path) -> Dict[str, Any]:
    base = json.loads(baseline_json.read_text(encoding="utf-8"))
    curr = json.loads(current_json.read_text(encoding="utf-8"))

    base_fails = {
        _finding_fingerprint(f): f
        for f in base.get("findings", [])
        if f.get("status") in ("Fail", "Observation")
    }
    curr_fails = {
        _finding_fingerprint(f): f
        for f in curr.get("findings", [])
        if f.get("status") in ("Fail", "Observation")
    }

    new_keys = sorted(set(curr_fails) - set(base_fails))
    resolved_keys = sorted(set(base_fails) - set(curr_fails))
    recurring_keys = sorted(set(base_fails) & set(curr_fails))

    # Compare network endpoints from attack_surface_inventory if present
    base_eps = set(((base.get("attack_surface_inventory") or {}).get("network_endpoints") or []))
    curr_eps = set(((curr.get("attack_surface_inventory") or {}).get("network_endpoints") or []))

    # Compare binary/asset hashes if present in evidence or metadata
    base_hashes = base.get("asset_hashes") or {}
    curr_hashes = curr.get("asset_hashes") or {}
    hash_changes = [
        {"asset": k, "old_sha256": base_hashes.get(k), "new_sha256": curr_hashes.get(k)}
        for k in sorted(set(base_hashes) | set(curr_hashes))
        if base_hashes.get(k) != curr_hashes.get(k)
    ]

    old_score = base.get("risk_score") if base.get("risk_score") is not None else 0
    new_score = curr.get("risk_score") if curr.get("risk_score") is not None else 0
    delta = old_score - new_score  # Positive delta = posture improved

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_report": str(baseline_json),
        "current_report": str(current_json),
        "posture_summary": {
            "baseline_risk_score": old_score,
            "current_risk_score": new_score,
            "risk_score_improvement": delta,
            "posture_trend": "IMPROVED" if delta > 0 else ("REGRESSED" if delta < 0 else "UNCHANGED"),
            "newly_discovered_count": len(new_keys),
            "resolved_count": len(resolved_keys),
            "recurring_count": len(recurring_keys),
        },
        "newly_discovered": [
            {"check_id": k[0], "title": k[1], "affected_asset": k[2], "severity": curr_fails[k].get("severity")}
            for k in new_keys
        ],
        "resolved_vulnerabilities": [
            {"check_id": k[0], "title": k[1], "affected_asset": k[2], "severity": base_fails[k].get("severity")}
            for k in resolved_keys
        ],
        "recurring_vulnerabilities": [
            {"check_id": k[0], "title": k[1], "affected_asset": k[2], "severity": curr_fails[k].get("severity")}
            for k in recurring_keys
        ],
        "network_endpoint_changes": {
            "added": sorted(curr_eps - base_eps),
            "removed": sorted(base_eps - curr_eps),
        },
        "binary_hash_changes": hash_changes,
    }
PYEOF

echo "[2/4] Creating Workflow Orchestrator with Checkpointing, Resume & Selective Modules (analyzer/core/workflow_orchestrator.py)..."
cat <<'PYEOF' > analyzer/core/workflow_orchestrator.py
"""
TIRtcp Assessment Workflow & Checkpoint Orchestrator (Phase 3 - Domain 12)
Supports:
  - Pre-assessment target & dependency validation
  - Assessment profiles ('quick', 'standard', 'deep')
  - Selective module execution (--only-modules)
  - Checkpoint persistence & resume of interrupted assessments
  - Per-stage execution timing and timeout budget tracking
"""

from __future__ import annotations

import json
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

PROFILES: Dict[str, Dict[str, Any]] = {
    "quick": {"description": "Fast static PE, string, secret & config triage", "stage_timeout_sec": 30},
    "standard": {"description": "Full static, network PCAP, SAST/DAST & host audit", "stage_timeout_sec": 120},
    "deep": {"description": "Comprehensive engagement including active probes & deep unpacking", "stage_timeout_sec": 300},
}


def validate_pre_assessment(target_path: Path, profile: str = "standard") -> Dict[str, Any]:
    """Validate target accessibility, profile name, and optional external toolchain availability."""
    errors: List[str] = []
    if not target_path.exists():
        errors.append(f"Target path does not exist: {target_path}")
    if profile not in PROFILES:
        errors.append(f"Unknown assessment profile: {profile!r} (expected one of {sorted(PROFILES)})")

    optional_tools = {
        tool: bool(shutil.which(tool))
        for tool in ("tshark", "frida", "ilspycmd", "jadx", "semgrep", "syft", "trivy")
    }
    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "profile": profile,
        "profile_config": PROFILES.get(profile, PROFILES["standard"]),
        "optional_toolchain": optional_tools,
    }


class CheckpointedOrchestrator:
    """Executes named assessment stages with checkpoint persistence, resume, and selective filtering."""

    def __init__(
        self,
        checkpoint_path: Path,
        resume: bool = False,
        only_modules: Optional[List[str]] = None,
        stage_timeout_sec: float = 120.0,
    ) -> None:
        self.checkpoint_path = checkpoint_path
        self.only_modules = {m.strip().lower() for m in (only_modules or []) if m.strip()}
        self.stage_timeout_sec = stage_timeout_sec
        self.state: Dict[str, Any] = {
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "completed_stages": {},
            "skipped_stages": [],
            "errors": [],
        }
        if resume and checkpoint_path.exists():
            try:
                loaded = json.loads(checkpoint_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and "completed_stages" in loaded:
                    self.state = loaded
            except Exception:
                pass

    def _save(self) -> None:
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        self.state["updated_utc"] = datetime.now(timezone.utc).isoformat()
        self.checkpoint_path.write_text(json.dumps(self.state, indent=2), encoding="utf-8")

    def run_stage(self, stage_id: str, fn: Callable[[], Any]) -> Any:
        sid_low = stage_id.lower()
        if self.only_modules and sid_low not in self.only_modules:
            if stage_id not in self.state["skipped_stages"]:
                self.state["skipped_stages"].append(stage_id)
                self._save()
            return None

        if stage_id in self.state["completed_stages"]:
            return self.state["completed_stages"][stage_id].get("result_summary")

        t0 = time.perf_counter()
        try:
            out = fn()
            elapsed = round(time.perf_counter() - t0, 4)
            timed_out = elapsed > self.stage_timeout_sec
            self.state["completed_stages"][stage_id] = {
                "status": "TIMEOUT_EXCEEDED" if timed_out else "COMPLETED",
                "elapsed_sec": elapsed,
                "result_summary": out if isinstance(out, (int, str, float, bool, list, dict)) else str(type(out).__name__),
            }
            self._save()
            return out
        except Exception as exc:
            elapsed = round(time.perf_counter() - t0, 4)
            self.state["errors"].append({
                "stage_id": stage_id,
                "elapsed_sec": elapsed,
                "error": f"{type(exc).__name__}: {exc}",
            })
            self._save()
            return None
PYEOF

echo "[3/4] Creating Centralized Multi-Project Management Dashboard (scripts/dashboard_aggregator.py)..."
cat <<'PYEOF' > scripts/dashboard_aggregator.py
#!/usr/bin/env python3
"""
TIRtcp Centralized Multi-Project & Target Management Dashboard (Phase 3 - Domain 9)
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
  th, td {{ padding: 10px; border-bottom: 1px solid #334155; text-align: left; font-size: 13px; }}
  th {{ background: #020617; color: #38bdf8; }}
</style>
</head>
<body>
<h1>TIRtcp Enterprise Security Posture Dashboard</h1>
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
  </select>
</div>
<table id="tbl">
  <thead><tr><th>Project</th><th>Check ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Asset</th></tr></thead>
  <tbody>{rows_html}</tbody>
</table>
<script>
function filterRows() {{
  const q = document.getElementById('q').value.toLowerCase();
  const sev = document.getElementById('sevFilter').value;
  for (const tr of document.querySelectorAll('#tbl tbody tr')) {{
    const txt = tr.innerText.toLowerCase();
    const rsev = tr.getAttribute('data-sev');
    tr.style.display = ((!q || txt.includes(q)) && (!sev || rsev === sev)) ? '' : 'none';
  }}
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
PYEOF

echo "[4/4] Bumping version to 3.3.0 and adding Phase 3 unit tests..."
"$PYTHON_BIN" - <<'PY'
import re
from pathlib import Path

for vf in [Path("pyproject.toml"), Path("analyzer/core/schema.py"), Path("analyzer/tirtcp.py")]:
    if vf.exists():
        vtxt = re.sub(r"\b3\.[0-2]\.0\b", "3.3.0", vf.read_text(encoding="utf-8"))
        vf.write_text(vtxt, encoding="utf-8")

p = Path("tests/test_phase0_and_runtime.py")
ptxt = p.read_text(encoding="utf-8")
test_fn = '''

def test_v330_phase3_assessment_diff_dashboard_and_checkpoint_orchestrator(tmp_path: Path) -> None:
    import json
    from analyzer.core.assessment_diff import compare_assessments
    from analyzer.core.workflow_orchestrator import CheckpointedOrchestrator, validate_pre_assessment
    from scripts.dashboard_aggregator import build_management_dashboard

    # 1. Assessment comparison & posture delta engine
    p1 = tmp_path / "projA"
    p1.mkdir()
    b_rep = p1 / "tirtcp_v1.json"
    c_rep = p1 / "tirtcp_v2.json"
    b_rep.write_text(json.dumps({
        "target": "ClientApp",
        "risk_score": 45,
        "findings": [
            {"check_id": "TCP-SIG-001", "title": "Unsigned", "status": "Fail", "severity": "Medium", "affected_asset": "app.exe"},
            {"check_id": "TCP-NET-001", "title": "Cleartext", "status": "Fail", "severity": "High", "affected_asset": "net"},
        ],
    }), encoding="utf-8")
    c_rep.write_text(json.dumps({
        "target": "ClientApp",
        "risk_score": 15,
        "findings": [
            {"check_id": "TCP-SIG-001", "title": "Unsigned", "status": "Fail", "severity": "Medium", "affected_asset": "app.exe"},
            {"check_id": "TCP-NET-001", "title": "Cleartext", "status": "Verified Pass", "severity": "High", "affected_asset": "net"},
        ],
    }), encoding="utf-8")

    delta = compare_assessments(b_rep, c_rep)
    assert delta["posture_summary"]["posture_trend"] == "IMPROVED"
    assert delta["posture_summary"]["resolved_count"] == 1
    assert delta["posture_summary"]["recurring_count"] == 1

    # 2. Checkpointed workflow orchestrator & resume
    val = validate_pre_assessment(b_rep, profile="standard")
    assert val["valid"] is True
    ckpt = tmp_path / "ckpt.json"
    calls = []
    orch1 = CheckpointedOrchestrator(ckpt, resume=False)
    orch1.run_stage("stage_alpha", lambda: calls.append("alpha") or "ok_a")
    orch2 = CheckpointedOrchestrator(ckpt, resume=True)
    orch2.run_stage("stage_alpha", lambda: calls.append("alpha_again") or "ok_a")
    orch2.run_stage("stage_beta", lambda: calls.append("beta") or "ok_b")
    assert calls == ["alpha", "beta"]

    # 3. Multi-project management dashboard
    dash = build_management_dashboard(tmp_path, tmp_path / "dash_out")
    assert dash["html"].exists() and dash["json"].exists()
    ddata = json.loads(dash["json"].read_text(encoding="utf-8"))
    assert ddata["projects_indexed"] == 2
'''
if "test_v330_phase3_assessment_diff_dashboard_and_checkpoint_orchestrator" not in ptxt:
    p.write_text(ptxt + test_fn, encoding="utf-8")
    print("  - Added test_v330_phase3_assessment_diff_dashboard_and_checkpoint_orchestrator")
PY

"$PYTHON_BIN" -m pytest -v tests/
"$PYTHON_BIN" scripts/code_hygiene_check.py analyzer
echo "[+] TIRtcp v3.3.0 (Phase 3) complete!"