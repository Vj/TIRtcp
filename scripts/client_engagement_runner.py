#!/usr/bin/env python3
"""
TIRtcp End-to-End Client Engagement Orchestrator (scripts/client_engagement_runner.py)
Executes a complete, audit-defensible thick-client pentest workflow in one command:
  1. Generates Client Intake Checklist + target SHA-256 provenance
  2. Captures pre-execution host storage/pipe/registry baseline snapshot
  3. Runs TIRtcp full static + live-host + SBOM + PDF assessment
  4. Runs Active 6-Surface Verifier (if --base-url is supplied)
  5. Generates Verification Test Plan for any remaining Manual/Blocked leads
  6. Enforces scripts/report_qa.py secret-leak & integrity gate
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--client", required=True, help="Client organization name")
    ap.add_argument("--app", required=True, help="Application name")
    ap.add_argument("--target", type=Path, required=True, help="Target binary or unpacked runtime directory")
    ap.add_argument("--engagement-id", default="ENG-CLIENT-2026-01")
    ap.add_argument("--compliance", default="bfsi")
    ap.add_argument("--base-url", default="", help="Optional staging/local HTTP API URL for active verification")
    ap.add_argument("--token-user-a", default="")
    ap.add_argument("--token-user-b", default="")
    ap.add_argument("--confirmed-only", action="store_true", help="Emit only Confirmed findings in final report")
    ap.add_argument("--output", type=Path, default=Path("reports/client_engagement"))
    args = ap.parse_args()

    args.output.mkdir(parents=True, exist_ok=True)
    stem = args.target.stem

    # 1. Intake & provenance
    subprocess.check_call([
        sys.executable, "scripts/intake_checklist.py",
        "--client", args.client,
        "--app", args.app,
        "--binary", str(args.target),
        "--out", str(args.output / "01_client_intake_checklist.json"),
    ])

    # 2. Pre-scan host snapshot
    watch_dir = args.target if args.target.is_dir() else args.target.parent
    subprocess.check_call([
        sys.executable, "scripts/host_state_snapshot.py", "snap",
        "--dir", str(watch_dir),
        "--keyword", stem,
        "--out", str(args.output / "02_host_snapshot_before.json"),
    ])

    # 3. Full TIRtcp assessment
    scan_cmd = [
        sys.executable, "-m", "analyzer.tirtcp",
        "--target", str(args.target),
        "--compliance", args.compliance,
        "--engagement-id", args.engagement_id,
        "--authorized",
        "--live-host",
        "--sbom",
        "--pdf",
        "--output", str(args.output),
    ]
    if args.confirmed_only:
        scan_cmd.append("--confirmed-only")
    if args.base_url:
        scan_cmd.extend(["--local-url", args.base_url])

    scan_rc = subprocess.call(scan_cmd)
    rep_json = args.output / f"tirtcp_{stem}.json"

    # 4. Active 6-surface verification if base_url provided
    if rep_json.exists() and args.base_url:
        ver_cmd = [
            sys.executable, "scripts/surface_active_verifier.py",
            "--report", str(rep_json),
            "--base-url", args.base_url,
        ]
        if args.token_user_a:
            ver_cmd.extend(["--token-user-a", args.token_user_a])
        if args.token_user_b:
            ver_cmd.extend(["--token-user-b", args.token_user_b])
        subprocess.call(ver_cmd)

    # 5. Generate test plan for remaining Manual/Blocked items & run Report QA gate
    if rep_json.exists():
        subprocess.call([
            sys.executable, "scripts/ai_testgen.py", "plan",
            "--report", str(rep_json),
            "--out", str(args.output / "03_verification_testplan"),
        ])
        qa_rc = subprocess.call([sys.executable, "scripts/report_qa.py", str(rep_json)])
        return scan_rc or qa_rc

    return scan_rc


if __name__ == "__main__":
    sys.exit(main())
