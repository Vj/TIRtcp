#!/usr/bin/env python3
"""
TIRtcp Ground-Truth Recall Benchmark Runner (scripts/benchmark_corpus.py)
Evaluates a TIRtcp JSON report against an expected ground-truth checklist JSON
to measure recall percentage per surface and identify remaining gaps.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def run_benchmark(report_path: Path, truth_path: Path) -> int:
    rep = json.loads(report_path.read_text(encoding="utf-8"))
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    expected_items = truth.get("items", [])

    findings = [f for f in rep.get("findings", []) if f.get("status") not in ("Verified Pass", "Tooling Gap")]
    matched = 0
    for item in expected_items:
        kw_list = [k.lower() for k in item.get("keywords", [])]
        cids = set(item.get("check_ids", []))
        hit = any(
            f.get("check_id") in cids
            or any(k in f"{f.get('title','')} {f.get('summary','')} {json.dumps(f.get('evidence', {}))}".lower() for k in kw_list)
            for f in findings
        )
        if hit:
            matched += 1

    total = len(expected_items)
    recall = round((matched / total) * 100.0, 1) if total else 0.0
    print(f"Benchmark Recall: {matched}/{total} ({recall}%) against {truth_path.name}")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--truth", type=Path, required=True)
    args = ap.parse_args()
    raise SystemExit(run_benchmark(args.report, args.truth))
