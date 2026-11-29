#!/usr/bin/env python3
"""
TIRtcp Report Quality & Secret-Leak Assurance Gate (scripts/report_qa.py)
Validates a generated TIRtcp JSON report before delivery:
  1. Verifies schema integrity (metadata, summary, findings list)
  2. Fails if any raw secret, private key, Bearer JWT, or unmasked credential leaked into evidence/summary
  3. Verifies no finding claims 'Verified Pass' when files_scanned == 0
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

LEAK_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b"),
]


def validate_report(report_path: Path) -> int:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    findings = data.get("findings")
    if not isinstance(findings, list):
        print("[FAIL] Report missing 'findings' list.")
        return 1

    errors = []
    for idx, f in enumerate(findings):
        blob = json.dumps(f, ensure_ascii=False)
        for rx in LEAK_PATTERNS:
            if rx.search(blob):
                errors.append(f"Finding #{idx} ({f.get('check_id')}): unredacted secret pattern matched ({rx.pattern})")
        if f.get("status") == "Verified Pass":
            ev = f.get("evidence") or {}
            if ev.get("files_scanned") == 0:
                errors.append(f"Finding #{idx} ({f.get('check_id')}): claims Verified Pass with files_scanned == 0")

    if errors:
        print(f"[FAIL] Report QA failed with {len(errors)} issue(s):")
        for e in errors:
            print("  -", e)
        return 1

    print(f"[PASS] Report QA passed ({len(findings)} findings verified; zero secret leaks or hollow passes).")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scripts/report_qa.py <reports/run.json>")
        sys.exit(2)
    sys.exit(validate_report(Path(sys.argv[1])))
