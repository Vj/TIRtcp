#!/usr/bin/env python3
"""
TIRtcp Unified Auto-Assessment & Report QA Runner (scripts/auto_assess.py)
Runs analyzer.tirtcp with SBOM + PDF + live-host + active local probing, then runs report_qa.py.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True, help="Target binary or directory")
    ap.add_argument("--engagement-id", default="ENG-AUTO-001")
    ap.add_argument("--compliance", default="bfsi")
    ap.add_argument("--output", default="reports")
    ap.add_argument("--local-url", action="append", default=[])
    ap.add_argument("--mitm-log", default="")
    ap.add_argument("--launch-target", action="store_true")
    args = ap.parse_args()

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(args.target).stem

    cmd = [
        sys.executable, "-m", "analyzer.tirtcp",
        "--target", args.target,
        "--compliance", args.compliance,
        "--engagement-id", args.engagement_id,
        "--authorized",
        "--live-host",
        "--sbom",
        "--pdf",
        "--output", str(out_dir),
    ]
    if args.launch_target:
        cmd.append("--launch-target")
    if args.mitm_log:
        cmd.extend(["--mitm-log", args.mitm_log])
    for u in args.local_url:
        cmd.extend(["--local-url", u])

    rc = subprocess.call(cmd)
    rep_json = out_dir / f"tirtcp_{stem}.json"
    if rep_json.exists():
        qa_rc = subprocess.call([sys.executable, "scripts/report_qa.py", str(rep_json)])
        return rc or qa_rc
    return rc


if __name__ == "__main__":
    sys.exit(main())
