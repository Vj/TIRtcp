#!/usr/bin/env python3
"""
TIRtcp Client-Only Engagement Intake Checklist Generator (scripts/intake_checklist.py)
Generates a formal pre-engagement intake checklist and computes build SHA-256 provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def generate_intake(client_name: str, app_name: str, binary_path: Path | None, out_path: Path) -> None:
    sha256 = ""
    if binary_path and binary_path.exists() and binary_path.is_file():
        h = hashlib.sha256()
        with binary_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        sha256 = h.hexdigest()

    checklist = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "client": client_name,
        "application": app_name,
        "target_build_sha256": sha256 or "<REQUEST_FROM_CLIENT>",
        "required_client_deliverables": [
            {"item": "Exact installer + unpacked runtime build with SHA-256 hash", "status": "Provided" if sha256 else "Pending"},
            {"item": "Non-production / UAT backend URLs and certificate pinning bypass/test build", "status": "Pending"},
            {"item": "At least two test accounts across distinct privilege roles (Standard User + Admin/Creator) for IDOR/AuthZ testing", "status": "Pending"},
            {"item": "OpenAPI / Swagger / Postman / gRPC proto specification", "status": "Pending"},
            {"item": "Signed authorization letter defining IP/host scope, rate limits, and data-destruction rules", "status": "Pending"},
        ],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(checklist, indent=2), encoding="utf-8")
    print(f"[+] Client intake checklist written -> {out_path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--client", required=True)
    ap.add_argument("--app", required=True)
    ap.add_argument("--binary", type=Path)
    ap.add_argument("--out", type=Path, default=Path("reports/client_intake_checklist.json"))
    args = ap.parse_args()
    generate_intake(args.client, args.app, args.binary, args.out)
