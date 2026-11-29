#!/usr/bin/env python3
"""
TIRtcp Consolidated Hardening & Bypass Matrix Aggregator (scripts/hardening_matrix_aggregator.py)
Collects JSON outputs from all active hardening/bypass harnesses in an engagement directory:
  - hardening_tamper_results.json (Business-logic & parameter tampering)
  - input_boundary_results.json   (CLI/XML/JSON boundary & crash resilience)
  - session_hardening_results.json (Token replay, IDOR, vertical privilege & logout revocation)
  - ipc_pipe_tamper_results.json  (Windows Named Pipe unauthenticated IPC writes)
  - tirtcp_dll_canary_proof.json  (DLL search-order sideloading proof)
  - update_harness_results.json   (Update-channel manifest/signature/downgrade integrity)
Renders a consolidated JSON + HTML Hardening Matrix for client deliverables.
"""

from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Any, Dict, List


def aggregate_hardening_reports(reports_dir: Path, out_prefix: Path) -> int:
    rows: List[Dict[str, str]] = []

    # 1. Business logic tamper
    f_tamper = reports_dir / "hardening_tamper_results.json"
    if f_tamper.exists():
        d = json.loads(f_tamper.read_text(encoding="utf-8"))
        for r in d.get("results", []):
            rows.append({
                "harness": "Business-Logic Tamper",
                "test_id": r.get("test_id", ""),
                "check": r.get("name", ""),
                "outcome": r.get("outcome", ""),
                "detail": f"HTTP {r.get('http_status')} | {r.get('response_snippet', '')[:80]}",
            })

    # 2. Input boundary
    f_inp = reports_dir / "input_boundary_results.json"
    if f_inp.exists():
        d = json.loads(f_inp.read_text(encoding="utf-8"))
        for r in d.get("results", []):
            rows.append({
                "harness": "Input Boundary & Parser",
                "test_id": r.get("test_id", ""),
                "check": r.get("name", ""),
                "outcome": r.get("outcome", ""),
                "detail": f"Exit {r.get('exit_code')} | {r.get('stderr_snippet', '')[:80]}",
            })

    # 3. Session hardening
    f_sess = reports_dir / "session_hardening_results.json"
    if f_sess.exists():
        d = json.loads(f_sess.read_text(encoding="utf-8"))
        for c in d.get("checks", []):
            rows.append({
                "harness": "Session & AuthZ Boundary",
                "test_id": c.get("test_id", ""),
                "check": c.get("name", ""),
                "outcome": c.get("outcome", ""),
                "detail": f"HTTP {c.get('http_status')}",
            })

    # 4. Named Pipe IPC
    f_ipc = reports_dir / "ipc_pipe_tamper_results.json"
    if f_ipc.exists():
        d = json.loads(f_ipc.read_text(encoding="utf-8"))
        for r in d.get("results", []):
            rows.append({
                "harness": "Named Pipe IPC",
                "test_id": r.get("test_id", ""),
                "check": r.get("name", ""),
                "outcome": r.get("outcome", ""),
                "detail": r.get("detail") or r.get("response_preview", "")[:80],
            })

    # 5. DLL Canary
    f_dll = reports_dir / "tirtcp_dll_canary_proof.json"
    if f_dll.exists():
        d = json.loads(f_dll.read_text(encoding="utf-8"))
        rows.append({
            "harness": "DLL Search-Order Sideloading",
            "test_id": "HARD-DLL-01",
            "check": f"Canary Load Test ({Path(d.get('canary_dll', '')).name})",
            "outcome": d.get("load_attempted_or_blocked", ""),
            "detail": d.get("notes", "")[:100],
        })

    # 6. Update Channel
    f_upd = reports_dir / "update_harness_results.json"
    if f_upd.exists():
        d = json.loads(f_upd.read_text(encoding="utf-8"))
        reqs = d.get("requests_observed", [])
        rows.append({
            "harness": "Update-Channel Integrity",
            "test_id": "HARD-UPD-01",
            "check": "Adversarial Manifest / Unsigned / Downgrade / Hash Mismatch",
            "outcome": "PAYLOAD_FETCHED" if reqs else "NO_UNSAFE_FETCH_OBSERVED",
            "detail": f"{len(reqs)} update request(s) observed on port {d.get('port')}",
        })

    bypass_count = sum(1 for r in rows if "BYPASS" in r["outcome"] or "CONFIRMED" in r["outcome"] or "CRASH" in r["outcome"] or "ACCEPTED" in r["outcome"])
    summary = {"total_hardening_checks": len(rows), "bypasses_or_failures": bypass_count, "rows": rows}

    json_out = out_prefix.with_suffix(".json")
    html_out = out_prefix.with_suffix(".html")
    json_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    tr_html = []
    for r in rows:
        is_bad = "BYPASS" in r["outcome"] or "CONFIRMED" in r["outcome"] or "CRASH" in r["outcome"] or "ACCEPTED" in r["outcome"]
        color = "#dc2626" if is_bad else "#16a34a"
        tr_html.append(
            f"<tr><td>{html.escape(r['harness'])}</td><td><code>{html.escape(r['test_id'])}</code></td>"
            f"<td>{html.escape(r['check'])}</td><td style='color:{color};font-weight:bold;'>{html.escape(r['outcome'])}</td>"
            f"<td>{html.escape(r['detail'])}</td></tr>"
        )

    html_doc = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>TIRtcp Hardening &amp; Bypass Resilience Matrix</title></head>
<body style="font-family:Segoe UI,Arial,sans-serif;margin:24px;">
  <h1>TIRtcp Application Hardening &amp; Bypass Resilience Matrix</h1>
  <p>Total Active Checks: <strong>{len(rows)}</strong> | Bypasses / Faults Detected: <strong style="color:#dc2626;">{bypass_count}</strong></p>
  <table border="1" cellspacing="0" cellpadding="6" style="border-collapse:collapse;width:100%;">
    <thead><tr style="background:#f1f5f9;"><th>Harness</th><th>Test ID</th><th>Verification Check</th><th>Outcome</th><th>Observed Behavior / Output</th></tr></thead>
    <tbody>{''.join(tr_html)}</tbody>
  </table>
</body></html>
"""
    html_out.write_text(html_doc, encoding="utf-8")
    print(f"[+] Consolidated Hardening Matrix -> {json_out} & {html_out} (Checks: {len(rows)}, Bypasses/Faults: {bypass_count})")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--reports-dir", type=Path, default=Path("reports"))
    ap.add_argument("--out-prefix", type=Path, default=Path("reports/hardening_resilience_matrix"))
    args = ap.parse_args()
    raise SystemExit(aggregate_hardening_reports(args.reports_dir, args.out_prefix))
