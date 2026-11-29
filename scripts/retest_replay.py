#!/usr/bin/env python3
"""
TIRtcp Retest Diff & Regression Engine (scripts/retest_replay.py)
Compares a baseline JSON report against a retest JSON report to classify every finding as:
  - Fixed
  - Still Vulnerable
  - Regressed (New Finding)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def compare_reports(baseline_path: Path, retest_path: Path, out_path: Path) -> int:
    base = json.loads(baseline_path.read_text(encoding="utf-8"))
    curr = json.loads(retest_path.read_text(encoding="utf-8"))

    def active_map(rep: dict) -> dict[tuple[str, str], dict]:
        out = {}
        for f in rep.get("findings", []):
            if f.get("status") in ("Fail", "Evidence of Retention"):
                out[(f.get("check_id", ""), f.get("title", ""))] = f
        return out

    b_map = active_map(base)
    c_map = active_map(curr)

    fixed = [f"{k[0]}: {k[1]}" for k in sorted(set(b_map) - set(c_map))]
    still_open = [f"{k[0]}: {k[1]}" for k in sorted(set(b_map) & set(c_map))]
    regressed = [f"{k[0]}: {k[1]}" for k in sorted(set(c_map) - set(b_map))]

    summary = {
        "baseline_report": str(baseline_path),
        "retest_report": str(retest_path),
        "counts": {"fixed": len(fixed), "still_vulnerable": len(still_open), "regressed": len(regressed)},
        "fixed": fixed,
        "still_vulnerable": still_open,
        "regressed": regressed,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"Retest Summary -> Fixed: {len(fixed)} | Still Vulnerable: {len(still_open)} | Regressed: {len(regressed)}")
    return 1 if regressed else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", type=Path, required=True)
    ap.add_argument("--retest", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("reports/retest_diff.json"))
    args = ap.parse_args()
    raise SystemExit(compare_reports(args.baseline, args.retest, args.out))
