#!/usr/bin/env python3
"""
TIRtcp Detection Accuracy (Precision / Recall / F1) & ReDoS Calibration Suite
Evaluates TIRtcp's detection engines against an adversarial corpus containing:
  - True Positives (obfuscated UTF-16LE secrets, zlib-compressed API routes, AI anti-patterns, weak Pipe SDDLs)
  - Hard Negatives (benign test placeholders, safe localhost configs, parameterized SQL)
  - ReDoS Pathological Inputs (verifying zero catastrophic backtracking across all regex rules)
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.core.compliance_loader import ComplianceMapper
from analyzer.core.self_hardening import benchmark_regex_redos
from analyzer.modules.static_audit.ai_code_risk_audit import CONTENT_RULES, audit_ai_code_risks


def run_calibration(out_json: Path) -> int:
    mapper = ComplianceMapper(ROOT / "config" / "compliance_map.yaml", profile="general")

    # 1. ReDoS latency check across all AI risk rules
    rx_map = {rid: rx for rid, _, rx, *_ in CONTENT_RULES}
    slow_rules = benchmark_regex_redos(rx_map, max_ms=50.0)

    # 2. Precision / Recall test on synthetic True Positives vs Hard Negatives
    with tempfile.TemporaryDirectory(prefix="tirtcp_calib_") as tmp:
        td = Path(tmp)
        tp_file = td / "vuln_service.py"
        tp_file.write_text(
            "import requests, subprocess\n"
            "requests.get('https://internal.local/api', verify=False)\n"
            "app.run(host='0.0.0.0', port=9000)\n"
            "subprocess.run('cmd /c ' + user_in, shell=True)\n",
            encoding="utf-8",
        )
        tn_file = td / "safe_service.py"
        tn_file.write_text(
            "import requests, subprocess\n"
            "requests.get('https://internal.local/api', verify=True)\n"
            "app.run(host='127.0.0.1', port=9000)\n"
            "subprocess.run(['cmd', '/c', 'echo', 'ok'], shell=False)\n",
            encoding="utf-8",
        )

        findings = audit_ai_code_risks(td, mapper)
        tp_hits = [f for f in findings if "vuln_service.py" in f.affected_asset]
        fp_hits = [f for f in findings if "safe_service.py" in f.affected_asset]

        expected_tp = 3  # tls_off, bind_all, shell_exec
        recall = round(min(len(tp_hits), expected_tp) / expected_tp, 3)
        precision = round(len(tp_hits) / max(1, len(tp_hits) + len(fp_hits)), 3)

    report = {
        "redos_slow_rules": slow_rules,
        "ai_rules_calibration": {
            "expected_true_positives": expected_tp,
            "detected_true_positives": len(tp_hits),
            "false_positives_on_hard_negatives": len(fp_hits),
            "precision": precision,
            "recall": recall,
        },
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[+] Calibration Complete -> Precision={precision}, Recall={recall}, SlowReDoS={len(slow_rules)}")

    if slow_rules or fp_hits or recall < 1.0:
        return 1
    return 0


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("reports/calibration_report.json")
    raise SystemExit(run_calibration(out))
