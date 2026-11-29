#!/usr/bin/env python3
"""
TIRtcp Enterprise 13-Field Automated Testing Framework Runner (scripts/test_framework_runner.py)
Executes positive & negative security test cases in offline or online mode and emits
complete 13-field structured test records:
  1. test_id                 8. actual_output
  2. test_name               9. status (PASS / FAIL)
  3. security_objective     10. evidence_location
  4. input_artifact         11. severity_risk
  5. required_dependencies  12. remediation
  6. execution_instructions 13. reference_links
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.modules.online_intel.intel_enricher import resolve_operating_mode


@dataclass
class TestExecutionRecord:
    test_id: str
    test_name: str
    security_objective: str
    input_artifact: str
    required_dependencies: List[str]
    execution_instructions: str
    expected_output: str
    actual_output: str
    status: str
    evidence_location: str
    severity_risk: str
    remediation: str
    reference_links: List[str]
    case_type: str = "positive"
    operating_mode: str = "offline"


def load_catalog(catalog_path: Path) -> List[Dict[str, Any]]:
    data = yaml.safe_load(catalog_path.read_text(encoding="utf-8")) or {}
    return data.get("test_cases", [])


def execute_single_case(
    tc: Dict[str, Any],
    out_root: Path,
    mode: str,
) -> TestExecutionRecord:
    tid = tc["test_id"]
    case_dir = out_root / tid
    case_dir.mkdir(parents=True, exist_ok=True)
    input_path = ROOT / tc["input_artifact"]

    cmd = [
        sys.executable,
        "-m",
        "analyzer.tirtcp",
        "--target",
        str(input_path),
        "--compliance",
        tc.get("compliance", "general"),
        "--engagement-id",
        f"TFW-{tid}",
        "--output",
        str(case_dir),
    ]
    if mode == "offline":
        cmd.append("--no-active-probe")
    for extra in tc.get("extra_args", []):
        expanded = extra.replace("{ROOT}", str(ROOT))
        cmd.append(expanded)

    subprocess.call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    rep_files = list(case_dir.glob("tirtcp_*.json"))
    if not rep_files:
        actual = "ERROR: No JSON report generated."
        passed = False
        ev_loc = str(case_dir)
    else:
        rep_json = rep_files[0]
        ev_loc = str(rep_json)
        rep = json.loads(rep_json.read_text(encoding="utf-8"))
        findings = rep.get("findings", [])
        fail_ids = sorted({f.get("check_id") for f in findings if f.get("status") == "Fail"})
        obs_ids = sorted({f.get("check_id") for f in findings if f.get("status") == "Observation"})
        expected_check = tc.get("expected_check_id", "")
        case_type = tc.get("case_type", "positive")

        if case_type == "negative":
            # Negative test case expects 0 Fail findings for the target check (or 0 Fails overall)
            if expected_check:
                passed = expected_check not in fail_ids
            else:
                passed = len(fail_ids) == 0
        else:
            # Positive test case expects the target check to trigger (Fail or Observation)
            all_triggered = set(fail_ids) | set(obs_ids)
            passed = (expected_check in all_triggered) if expected_check else (len(fail_ids) > 0)

        actual = f"FailChecks={fail_ids}, ObservationChecks={obs_ids}, TotalFindings={len(findings)}"

    return TestExecutionRecord(
        test_id=tid,
        test_name=tc["test_name"],
        security_objective=tc["security_objective"],
        input_artifact=tc["input_artifact"],
        required_dependencies=tc.get("required_dependencies", ["python>=3.11"]),
        execution_instructions=tc.get("execution_instructions", f"python scripts/test_framework_runner.py --test-id {tid}"),
        expected_output=tc["expected_output"],
        actual_output=actual,
        status="PASS" if passed else "FAIL",
        evidence_location=ev_loc,
        severity_risk=tc.get("severity_risk", "Medium"),
        remediation=tc.get("remediation", ""),
        reference_links=tc.get("reference_links", []),
        case_type=tc.get("case_type", "positive"),
        operating_mode=mode,
    )


def run_framework(
    catalog_path: Path,
    out_dir: Path,
    test_id: Optional[str] = None,
    requested_mode: str = "offline",
    regression_baseline: Optional[Path] = None,
) -> int:
    mode = resolve_operating_mode(requested_mode)
    cases = load_catalog(catalog_path)
    if test_id:
        cases = [c for c in cases if c.get("test_id") == test_id]
        if not cases:
            print(f"[!] Unknown test_id: {test_id}")
            return 2

    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / "test_execution.log"
    records: List[TestExecutionRecord] = []

    with log_path.open("a", encoding="utf-8") as lf:
        lf.write(f"[{datetime.now(timezone.utc).isoformat()}] Starting Test Framework Run (mode={mode}, count={len(cases)})\n")
        for tc in cases:
            rec = execute_single_case(tc, out_dir, mode)
            records.append(rec)
            lf.write(f"  {rec.test_id} ({rec.case_type}) -> {rec.status} | {rec.actual_output}\n")
            print(f"  [{rec.status}] {rec.test_id} - {rec.test_name} ({rec.actual_output})")

    # Regression comparison if baseline provided
    regressions: List[str] = []
    if regression_baseline and regression_baseline.exists():
        prev = json.loads(regression_baseline.read_text(encoding="utf-8"))
        prev_map = {r["test_id"]: r["status"] for r in prev.get("results", [])}
        for r in records:
            if prev_map.get(r.test_id) == "PASS" and r.status == "FAIL":
                regressions.append(r.test_id)

    json_out = out_dir / "test_execution_report.json"
    json_out.write_text(
        json.dumps(
            {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "operating_mode": mode,
                "total": len(records),
                "passed": sum(1 for r in records if r.status == "PASS"),
                "failed": sum(1 for r in records if r.status == "FAIL"),
                "regressions": regressions,
                "results": [asdict(r) for r in records],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    csv_out = out_dir / "test_execution_report.csv"
    if records:
        with csv_out.open("w", encoding="utf-8-sig", newline="") as cf:
            w = csv.DictWriter(cf, fieldnames=list(asdict(records[0]).keys()))
            w.writeheader()
            for r in records:
                row = asdict(r)
                row["required_dependencies"] = "; ".join(row["required_dependencies"])
                row["reference_links"] = "; ".join(row["reference_links"])
                w.writerow(row)

    failed_cnt = sum(1 for r in records if r.status == "FAIL")
    print(f"[+] Test Framework Report -> {json_out} & {csv_out} (Passed: {len(records) - failed_cnt}/{len(records)}, Regressions: {len(regressions)})")
    return 1 if (failed_cnt or regressions) else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--catalog", type=Path, default=ROOT / "test_scenarios" / "catalog.yaml")
    ap.add_argument("--out", type=Path, default=ROOT / "reports" / "test_framework_run")
    ap.add_argument("--test-id", default=None, help="Run a single test by Test ID (e.g. TCP-TEST-001)")
    ap.add_argument("--mode", choices=["online", "offline", "auto"], default="offline")
    ap.add_argument("--regression-baseline", type=Path, default=None)
    args = ap.parse_args()
    raise SystemExit(run_framework(args.catalog, args.out, args.test_id, args.mode, args.regression_baseline))
