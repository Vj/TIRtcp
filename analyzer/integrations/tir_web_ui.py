from __future__ import annotations

import argparse
import hmac
import json
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyzer import __version__
from analyzer.core.enterprise_manager import (
    TokenPrincipal,
    authenticate_principal,
    authorize_principal,
    get_run_client_id,
    list_clients,
    query_central_assets,
    register_client,
)
from analyzer.core.enterprise_workflow import (
    create_schedule,
    list_schedules,
    list_workflows,
    transition_workflow,
)
from analyzer.core.distributed_coordinator import list_distributed_tasks
from analyzer.core.tir_database import (
    compare_latest_runs,
    get_historical_trend,
    get_prior_finding_lifecycle,
    get_run_evidence_rows,
    get_run_remediation_rows,
    get_run_validation_rows,
    init_and_migrate_db,
)
from analyzer.integrations.api_and_webhooks import SlidingWindowRateLimiter
from analyzer.integrations.siem_exporter import (
    findings_to_cef_lines,
    findings_to_leef_lines,
    findings_to_ocsf_events,
    findings_to_sarif_dict,
)

WORKBENCH_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>TIRtcp / TIRnet / TIRad — Local Security Workbench (v1.0.0)</title>
<style>
  body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#f1f5f9;color:#0f172a;font-size:13px;}
  header{background:#0f172a;color:#f8fafc;padding:14px 24px;display:flex;justify-content:space-between;align-items:center;}
  header h1{margin:0;font-size:18px;}
  main{max-width:1240px;margin:20px auto;padding:0 18px;}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:16px;}
  .card{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:14px;box-shadow:0 1px 2px rgba(0,0,0,.04);}
  .kpi-val{font-size:24px;font-weight:700;margin-top:4px;}
  .toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px;}
  select,input,button{padding:6px 10px;border:1px solid #cbd5e1;border-radius:6px;font-size:12px;}
  button{background:#1d4ed8;color:#fff;border:none;cursor:pointer;font-weight:600;}
  button.sec{background:#334155;}
  table{width:100%;border-collapse:collapse;font-size:12px;background:#fff;}
  th,td{border:1px solid #e2e8f0;padding:7px 9px;text-align:left;vertical-align:top;}
  th{background:#f8fafc;font-weight:700;}
  .sev{display:inline-block;padding:2px 7px;border-radius:4px;color:#fff;font-weight:700;font-size:11px;}
  .sev-critical{background:#991b1b;} .sev-high{background:#c2410c;} .sev-medium{background:#b45309;}
  .sev-low{background:#1d4ed8;} .sev-info{background:#475569;}
</style>
</head>
<body>
<header>
  <h1>TIRtcp v1.0.0 — Local Infrastructure &amp; AD Security Workbench</h1>
  <span style="font-size:12px;color:#94a3b8;">Loopback-Only Offline Console (127.0.0.1)</span>
</header>
<main>
  <div class="toolbar card">
    <label><b>Assessment Run:</b> <select id="runSelect"></select></label>
    <label><b>Severity:</b>
      <select id="sevFilter">
        <option value="">All</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
    </label>
    <label><b>Status:</b>
      <select id="statusFilter">
        <option value="">All</option>
        <option value="fail">Fail</option>
        <option value="verified pass">Verified Pass</option>
        <option value="observation">Observation</option>
      </select>
    </label>
    <input id="searchBox" type="text" placeholder="Filter check ID, asset, title..." style="min-width:210px;">
    <button onclick="downloadExport('cef')">Export CEF (SIEM)</button>
    <button class="sec" onclick="downloadExport('sarif')">Export SARIF v2.1</button>
  </div>

  <div class="grid" id="kpiGrid"></div>

  <div class="card" style="margin-bottom:16px;">
    <h3 style="margin:0 0 8px 0;">Findings Explorer</h3>
    <table>
      <thead>
        <tr><th>Check ID</th><th>Severity</th><th>Status</th><th>Affected Asset</th><th>Title &amp; Summary</th><th>Remediation</th></tr>
      </thead>
      <tbody id="findingsBody"><tr><td colspan="6">Loading runs...</td></tr></tbody>
    </table>
  </div>

  <div class="card">
    <h3 style="margin:0 0 8px 0;">Compliance Control Failures (Selected Run)</h3>
    <table>
      <thead><tr><th>Framework</th><th>Control Reference</th><th>Failed Findings</th></tr></thead>
      <tbody id="compBody"><tr><td colspan="3">Loading...</td></tr></tbody>
    </table>
  </div>
</main>
<script>
let allRuns = [];
let currentFindings = [];
const qsToken = new URLSearchParams(window.location.search).get('token') || '';
const apiHeaders = qsToken ? {'Authorization': 'Bearer ' + qsToken} : {};

function esc(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

async function apiGet(path) {
  const r = await fetch(path, {headers: apiHeaders});
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return r.json();
}

async function loadRuns() {
  const data = await apiGet('/api/runs');
  allRuns = data.runs || [];
  const sel = document.getElementById('runSelect');
  sel.innerHTML = '';
  if (!allRuns.length) {
    document.getElementById('findingsBody').innerHTML = '<tr><td colspan="6">No assessment runs recorded in database yet.</td></tr>';
    return;
  }
  allRuns.slice().reverse().forEach(r => {
    const opt = document.createElement('option');
    opt.value = r.run_id;
    opt.textContent = '#' + r.run_id + ' — ' + r.engagement_id + ' (' + r.score + '/100, ' + r.timestamp_utc.slice(0,19) + ')';
    sel.appendChild(opt);
  });
  sel.onchange = () => loadRunDetail(sel.value);
  await loadRunDetail(sel.value);
}

async function loadRunDetail(runId) {
  const run = allRuns.find(x => String(x.run_id) === String(runId)) || {};
  const [fData, cData, dData] = await Promise.all([
    apiGet('/api/runs/' + runId + '/findings'),
    apiGet('/api/runs/' + runId + '/compliance'),
    apiGet('/api/runs/' + runId + '/delta')
  ]);
  currentFindings = fData.findings || [];
  const deltaTxt = dData.delta ? ((dData.delta.score_delta >= 0 ? '+' : '') + dData.delta.score_delta + ' vs Run #' + dData.delta.previous_run_id) : 'Baseline run';

  document.getElementById('kpiGrid').innerHTML =
    '<div class="card"><div>Security Score</div><div class="kpi-val">' + esc(run.score) + '/100</div><div>' + esc(run.rating) + ' (' + esc(deltaTxt) + ')</div></div>' +
    '<div class="card"><div>Critical / High</div><div class="kpi-val">' + esc(run.critical_count) + ' / ' + esc(run.high_count) + '</div><div>Total Fail: ' + esc(run.total_fail) + '</div></div>' +
    '<div class="card"><div>Medium / Low</div><div class="kpi-val">' + esc(run.medium_count) + ' / ' + esc(run.low_count) + '</div><div>Mode: ' + esc(run.assessment_mode) + '</div></div>' +
    '<div class="card"><div>Hosts Discovered</div><div class="kpi-val">' + esc(run.hosts_discovered) + '</div><div>Run #' + esc(run.run_id) + '</div></div>';

  renderFindings();
  const cRows = cData.controls || [];
  document.getElementById('compBody').innerHTML = cRows.length
    ? cRows.map(c => '<tr><td>' + esc(c.framework) + '</td><td>' + esc(c.control_ref) + '</td><td><b>' + esc(c.fail_count) + '</b></td></tr>').join('')
    : '<tr><td colspan="3">No failed compliance controls recorded for this run.</td></tr>';
}

function renderFindings() {
  const sev = document.getElementById('sevFilter').value.toLowerCase();
  const st = document.getElementById('statusFilter').value.toLowerCase();
  const q = document.getElementById('searchBox').value.toLowerCase();
  const rows = currentFindings.filter(f => {
    if (sev && String(f.severity || '').toLowerCase() !== sev) return false;
    if (st && String(f.status || '').toLowerCase() !== st) return false;
    if (q && !(f.check_id + ' ' + f.title + ' ' + f.affected_asset + ' ' + f.summary).toLowerCase().includes(q)) return false;
    return true;
  });
  document.getElementById('findingsBody').innerHTML = rows.length
    ? rows.map(f => {
        const sc = 'sev-' + String(f.severity || 'info').toLowerCase();
        return '<tr><td><b>' + esc(f.check_id) + '</b></td><td><span class="sev ' + sc + '">' + esc(f.severity) + '</span></td>' +
          '<td>' + esc(f.status) + '</td><td>' + esc(f.affected_asset) + '</td>' +
          '<td><b>' + esc(f.title) + '</b><br>' + esc(f.summary) + '</td><td>' + esc(f.remediation) + '</td></tr>';
      }).join('')
    : '<tr><td colspan="6">No findings match the current filter.</td></tr>';
}

function downloadExport(fmt) {
  const runId = document.getElementById('runSelect').value;
  if (!runId) return;
  const suffix = qsToken ? ('?token=' + encodeURIComponent(qsToken)) : '';
  window.location.href = '/api/runs/' + runId + '/export/' + fmt + suffix;
}

document.getElementById('sevFilter').onchange = renderFindings;
document.getElementById('statusFilter').onchange = renderFindings;
document.getElementById('searchBox').oninput = renderFindings;
loadRuns().catch(e => {
  document.getElementById('findingsBody').innerHTML = '<tr><td colspan="6">Failed to load API: ' + esc(e) + '</td></tr>';
});
</script>
</body>
</html>
"""


def _fetch_run_findings(db_path: Path, run_id: int) -> Tuple[str, List[Dict[str, Any]]]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        eng = conn.execute("SELECT engagement_id FROM engagements WHERE run_id = ?", (run_id,)).fetchone()
        eng_id = str(eng["engagement_id"]) if eng else f"RUN-{run_id}"
        rows = conn.execute(
            """
            SELECT check_id, title, category, status, severity, affected_asset, summary, remediation, evidence_json
            FROM findings WHERE run_id = ? ORDER BY finding_row_id ASC
            """,
            (run_id,),
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                item["evidence"] = json.loads(item.pop("evidence_json", "{}") or "{}")
            except ValueError:
                item["evidence"] = {}
            out.append(item)
        return eng_id, out
    finally:
        conn.close()


def _fetch_run_compliance(db_path: Path, run_id: int) -> List[Dict[str, Any]]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT framework, control_ref, fail_count FROM compliance_summary WHERE run_id = ? ORDER BY fail_count DESC, framework ASC",
            (run_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def create_workbench_server(
    db_path: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    api_token: Optional[str] = None,
    principals: Optional[List[TokenPrincipal]] = None,
    rate_limit_per_min: int = 240,
    require_auth: bool = False,
) -> ThreadingHTTPServer:
    """Create a loopback-only local HTTP workbench & versioned RBAC REST API server backed by tirtcp_history.db."""
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Refusing non-loopback bind host '{host}' to protect local assessment data.")

    db_file = Path(db_path)
    init_and_migrate_db(db_file)
    expected_token = (api_token or "").strip() or None
    if require_auth and not expected_token and not principals:
        raise ValueError("Fail-closed: require_auth=True requires api_token or principals to be configured.")
    limiter = SlidingWindowRateLimiter(max_requests=rate_limit_per_min, window_seconds=60.0)

    class WorkbenchHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(self, code: int, content_type: str, payload: bytes, filename: Optional[str] = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
            self.send_header("Cache-Control", "no-store")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(payload)

        def _send_json(self, code: int, obj: Any) -> None:
            self._send_bytes(code, "application/json; charset=utf-8", json.dumps(obj, indent=2).encode("utf-8"))

        def _check_rate_limit(self) -> bool:
            client_ip = self.client_address[0] if self.client_address else "local"
            if not limiter.allow(client_ip):
                self._send_json(429, {"error": "Rate limit exceeded"})
                return False
            return True

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 1_048_576))
            try:
                loaded = json.loads(raw.decode("utf-8"))
                return loaded if isinstance(loaded, dict) else {}
            except ValueError:
                return {}

        def _extract_principal(self, query: Dict[str, List[str]]) -> Optional[TokenPrincipal]:
            hdr = (self.headers.get("Authorization") or "").strip()
            supplied = hdr[7:].strip() if hdr.lower().startswith("bearer ") else ""
            if not supplied and query.get("token"):
                supplied = str(query["token"][0]).strip()
            return authenticate_principal(supplied, static_admin_token=expected_token, principals=principals)

        def _require(self, principal: Optional[TokenPrincipal], action: str, client_id: Optional[str] = None) -> bool:
            if principal is None:
                self._send_json(401, {"error": "Unauthorized: valid Bearer token required"})
                return False
            if not authorize_principal(principal, action, client_id=client_id):
                self._send_json(403, {"error": f"Forbidden: role '{principal.role}' not authorized for '{action}' or tenant scope"})
                return False
            return True

        def do_GET(self) -> None:
            if not self._check_rate_limit():
                return
            parsed = urllib.parse.urlparse(self.path)
            raw_path = parsed.path.rstrip("/") or "/"
            query = urllib.parse.parse_qs(parsed.query)

            if raw_path == "/":
                self._send_bytes(200, "text/html; charset=utf-8", WORKBENCH_HTML.encode("utf-8"))
                return

            if raw_path in ("/api/health", "/api/v1/health"):
                self._send_json(200, {"status": "ok", "version": __version__, "api_version": "v1", "db_path": str(db_file)})
                return

            principal = self._extract_principal(query)
            if principal is None:
                self._send_json(401, {"error": "Unauthorized: valid Bearer token required"})
                return

            # Normalize /api/v1/... -> /api/... for shared routing
            path = "/api/" + raw_path[len("/api/v1/"):] if raw_path.startswith("/api/v1/") else raw_path
            req_client = str(query["client_id"][0]).strip() if query.get("client_id") else None

            if path == "/api/runs":
                if not self._require(principal, "run:read", client_id=req_client):
                    return
                if req_client:
                    runs = get_historical_trend(db_file, limit=100, client_id=req_client)
                elif principal.client_ids:
                    runs = []
                    for cid in principal.client_ids:
                        runs.extend(get_historical_trend(db_file, limit=100, client_id=cid))
                else:
                    runs = get_historical_trend(db_file, limit=100)
                self._send_json(200, {"runs": runs})
                return

            if path == "/api/clients":
                if not self._require(principal, "run:read"):
                    return
                self._send_json(200, {"clients": list_clients(db_file, allowed_client_ids=principal.client_ids or None)})
                return

            if path == "/api/assets":
                if not self._require(principal, "run:read", client_id=req_client):
                    return
                self._send_json(200, {"assets": query_central_assets(db_file, client_id=req_client, allowed_client_ids=principal.client_ids or None)})
                return

            if path == "/api/workflows":
                if not self._require(principal, "run:read"):
                    return
                self._send_json(200, {"workflows": list_workflows(db_file, allowed_client_ids=principal.client_ids or None)})
                return

            if path == "/api/schedules":
                if not self._require(principal, "run:read"):
                    return
                self._send_json(200, {"schedules": list_schedules(db_file, allowed_client_ids=principal.client_ids or None)})
                return

            if path == "/api/distributed/tasks":
                if not self._require(principal, "run:read"):
                    return
                self._send_json(200, {"tasks": list_distributed_tasks(db_file)})
                return

            if path == "/api/lifecycle":
                if not self._require(principal, "finding:read"):
                    return
                self._send_json(200, {"lifecycle": get_prior_finding_lifecycle(db_file)})
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) >= 4 and parts[0] == "api" and parts[1] == "runs" and parts[2].isdigit():
                run_id = int(parts[2])
                run_client = get_run_client_id(db_file, run_id)
                if not self._require(principal, "finding:read", client_id=run_client):
                    return
                sub = parts[3]
                if sub == "findings":
                    eng_id, items = _fetch_run_findings(db_file, run_id)
                    self._send_json(200, {"run_id": run_id, "engagement_id": eng_id, "findings": items})
                    return
                if sub == "compliance":
                    self._send_json(200, {"run_id": run_id, "controls": _fetch_run_compliance(db_file, run_id)})
                    return
                if sub == "delta":
                    self._send_json(200, {"run_id": run_id, "delta": compare_latest_runs(db_file, run_id)})
                    return
                if sub == "validation":
                    self._send_json(200, {"run_id": run_id, "validation": get_run_validation_rows(db_file, run_id)})
                    return
                if sub == "evidence":
                    self._send_json(200, {"run_id": run_id, "evidence": get_run_evidence_rows(db_file, run_id)})
                    return
                if sub == "remediation":
                    self._send_json(200, {"run_id": run_id, "remediation": get_run_remediation_rows(db_file, run_id)})
                    return
                if sub == "export" and len(parts) == 5:
                    fmt = parts[4].lower()
                    eng_id, items = _fetch_run_findings(db_file, run_id)
                    if fmt == "cef":
                        body = ("\n".join(findings_to_cef_lines(items, engagement_id=eng_id)) + "\n").encode("utf-8")
                        self._send_bytes(200, "text/plain; charset=utf-8", body, filename=f"{eng_id}_run{run_id}.cef")
                        return
                    if fmt == "leef":
                        body = ("\n".join(findings_to_leef_lines(items, engagement_id=eng_id)) + "\n").encode("utf-8")
                        self._send_bytes(200, "text/plain; charset=utf-8", body, filename=f"{eng_id}_run{run_id}.leef")
                        return
                    if fmt == "ocsf":
                        body = json.dumps({"events": findings_to_ocsf_events(items, engagement_id=eng_id, client_id=run_client or "default")}, indent=2).encode("utf-8")
                        self._send_bytes(200, "application/json; charset=utf-8", body, filename=f"{eng_id}_run{run_id}.ocsf.json")
                        return
                    if fmt == "sarif":
                        sarif = findings_to_sarif_dict(items, engagement_id=eng_id)
                        body = json.dumps(sarif, indent=2).encode("utf-8")
                        self._send_bytes(200, "application/sarif+json; charset=utf-8", body, filename=f"{eng_id}_run{run_id}.sarif")
                        return

            self._send_json(404, {"error": f"Endpoint not found: {raw_path}"})

        def do_POST(self) -> None:
            if not self._check_rate_limit():
                return
            parsed = urllib.parse.urlparse(self.path)
            raw_path = parsed.path.rstrip("/") or "/"
            query = urllib.parse.parse_qs(parsed.query)
            principal = self._extract_principal(query)
            if principal is None:
                self._send_json(401, {"error": "Unauthorized: valid Bearer token required"})
                return

            path = "/api/" + raw_path[len("/api/v1/"):] if raw_path.startswith("/api/v1/") else raw_path
            body = self._read_json_body()

            if path == "/api/clients":
                if not self._require(principal, "client:manage"):
                    return
                cid = str(body.get("client_id") or "").strip()
                name = str(body.get("name") or cid).strip()
                if not cid:
                    self._send_json(400, {"error": "client_id is required"})
                    return
                self._send_json(201, register_client(db_file, client_id=cid, name=name, industry=str(body.get("industry") or ""), tier=str(body.get("tier") or "standard")))
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workflows" and parts[3] == "transition":
                eng_id = parts[2]
                target_st = str(body.get("target_state") or "").strip()
                cid = str(body.get("client_id") or "default").strip()
                req_perm = "report:approve" if target_st.upper() in ("APPROVED", "ARCHIVED") else "workflow:transition"
                if not self._require(principal, req_perm, client_id=cid):
                    return
                try:
                    wf = transition_workflow(
                        db_file,
                        engagement_id=eng_id,
                        target_state=target_st,
                        actor=principal.operator,
                        role=principal.role,
                        note=str(body.get("note") or ""),
                        client_id=cid,
                    )
                    self._send_json(200, wf)
                except (ValueError, PermissionError) as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/schedules":
                cid = str(body.get("client_id") or "default").strip()
                if not self._require(principal, "schedule:manage", client_id=cid):
                    return
                sid = str(body.get("schedule_id") or "").strip()
                eng_id = str(body.get("engagement_id") or "").strip()
                if not sid or not eng_id:
                    self._send_json(400, {"error": "schedule_id and engagement_id are required"})
                    return
                try:
                    sched = create_schedule(
                        db_file,
                        schedule_id=sid,
                        engagement_id=eng_id,
                        target_specs=list(body.get("target_specs") or []),
                        client_id=cid,
                        profile_name=str(body.get("profile_name") or "unauth_quick"),
                        cadence=str(body.get("cadence") or "weekly"),
                    )
                    self._send_json(201, sched)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            self._send_json(404, {"error": f"POST endpoint not found: {raw_path}"})

    return ThreadingHTTPServer((host, int(port)), WorkbenchHandler)


def serve_workbench(
    db_path: Path,
    port: int = 8765,
    api_token: Optional[str] = None,
) -> None:
    srv = create_workbench_server(db_path=db_path, host="127.0.0.1", port=port, api_token=api_token)
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"[+] TIRtcp v{__version__} Local Web Workbench running at {url} (Press Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Local Web Workbench.")
    finally:
        srv.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Launch the local offline TIRtcp/TIRnet/TIRad Web Workbench.")
    parser.add_argument("--db", type=Path, default=Path("reports/tirnet_acceptance_demo/tirnet_tirad/tirtcp_history.db"))
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--token", type=str, default=None, help="Optional Bearer API token for REST API access")
    args = parser.parse_args()
    serve_workbench(db_path=args.db, port=args.port, api_token=args.token)


if __name__ == "__main__":
    main()
